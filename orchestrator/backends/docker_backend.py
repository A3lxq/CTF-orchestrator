import asyncio
import contextlib
import socket
import threading
import time

import docker
from docker.errors import NotFound

from .. import config
from ..boxes.registry import BoxSpec, HostSpec
from ..models import Instance
from .base import PortBinding, ProvisionedHost, ProvisionResult, RuntimeBackend

# Docker API calls are blocking (the docker-py SDK is sync-only); every
# call into the client below is wrapped in asyncio.to_thread so the async
# FastAPI event loop isn't blocked waiting on the Docker daemon.


class PortAllocationError(RuntimeError):
    pass


def _limit_kwargs(memory_mb: int, cpus: float, pids_limit: int) -> dict:
    """containers.create() arguments for one box container's limits.
    memswap_limit equals mem_limit so a box can't spill into host swap."""
    return {
        "mem_limit": f"{memory_mb}m",
        "memswap_limit": f"{memory_mb}m",
        "nano_cpus": int(cpus * 1_000_000_000),
        "pids_limit": pids_limit,
    }


class DockerBackend(RuntimeBackend):
    name = "docker"

    def __init__(self):
        self._client = docker.from_env()
        # A real threading.Lock, not asyncio.Lock -- _start_host runs in a
        # worker thread (via asyncio.to_thread), not a coroutine, so an
        # asyncio.Lock can't be correctly acquired here at all. Serializes
        # port allocation + the front-door container's create+start across
        # EVERY concurrent provision call on this backend (see _start_host):
        # _used_host_ports() is a snapshot of live Docker state, and
        # nothing else stops two concurrent provisions from both reading
        # the same "port N is free" snapshot before either has actually
        # bound it -- confirmed by direct reproduction (concurrent
        # POST /instances calls with distinct team_ids, no naming
        # collision involved, still raced on the same port and one lost
        # with Docker's own "port is already allocated" error).
        self._alloc_lock = threading.Lock()

    def _reload_with_retry(self, container, attempts: int = 5, delay: float = 0.3) -> None:
        """container.reload() on a container this call itself just
        created+started can transiently 404 ("No such container") when a
        create happens shortly after an unrelated container on this same
        host was just force-removed -- confirmed by two independent
        reproductions (different boxes, neither using nested_docker, host
        load otherwise idle) as a real Docker-daemon-level eventual-
        consistency gap, not a bug in how this container was named/
        created/started. Retrying briefly is the correct fix: the
        container this method is called on definitely exists (we hold a
        reference to the object this process itself just started), so a
        NotFound here is always transient, never a real "it's gone"."""
        last_exc: NotFound | None = None
        for attempt in range(attempts):
            try:
                container.reload()
                return
            except NotFound as e:
                last_exc = e
                if attempt < attempts - 1:
                    time.sleep(delay)
        raise last_exc

    def _used_host_ports(self) -> set[int]:
        """Ports currently bound by ANY container on this host, derived
        from live Docker state rather than in-memory bookkeeping, so this
        stays correct across orchestrator restarts."""
        used: set[int] = set()
        for container in self._client.containers.list(all=True):
            ports = container.attrs.get("NetworkSettings", {}).get("Ports") or {}
            for bindings in ports.values():
                if not bindings:
                    continue
                for binding in bindings:
                    host_port = binding.get("HostPort")
                    if host_port:
                        used.add(int(host_port))
        return used

    def _port_is_free(self, port: int, used: set[int]) -> bool:
        if port in used:
            return False
        # Belt-and-suspenders: also confirm nothing non-Docker is squatting
        # on it (e.g. a leftover process from a crashed instance).
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("0.0.0.0", port))
                return True
            except OSError:
                return False

    def _allocate_single_port(self, used: set[int]) -> int:
        for port in range(config.PORT_POOL_START, config.PORT_POOL_END + 1):
            if self._port_is_free(port, used):
                used.add(port)
                return port
        raise PortAllocationError("no free port in pool")

    def _allocate_port_range(self, size: int, used: set[int]) -> tuple[int, int]:
        start = config.PORT_POOL_START
        while start + size - 1 <= config.PORT_POOL_END:
            candidate = range(start, start + size)
            if all(self._port_is_free(p, used) for p in candidate):
                used.update(candidate)
                return start, start + size - 1
            start += 1
        raise PortAllocationError(f"no free contiguous block of {size} ports in pool")

    async def provision(
        self, instance: Instance, spec: BoxSpec, team_secret: str, flag_prefix: str = "HLC"
    ) -> ProvisionResult:
        return await asyncio.to_thread(self._provision_sync, instance, spec, team_secret, flag_prefix)

    def _provision_sync(
        self, instance: Instance, spec: BoxSpec, team_secret: str, flag_prefix: str = "HLC"
    ) -> ProvisionResult:
        if spec.nested_docker:
            return self._provision_nested_docker_sync(instance, spec, team_secret, flag_prefix)

        network_name = f"{config.CONTAINER_NAME_PREFIX}{spec.box_id}-{instance.team_id}"

        pub_network = self._get_or_create_network(network_name)
        # One bridge network per distinct internal_groups name referenced
        # across the spec's hosts, instead of always exactly one -- a host
        # joins every group it lists (see HostSpec.internal_groups). Boxes
        # that never set internal_groups all default to the single group
        # "internal", which _internal_network_name maps back onto today's
        # exact "...-internal" name, so this is a fully backward-compatible
        # no-op for every box that doesn't opt into named segments.
        internal_networks: dict[str, object] = {}
        if spec.is_multi_host:
            group_names = sorted({g for h in spec.hosts for g in h.internal_groups})
            for group in group_names:
                internal_networks[group] = self._get_or_create_network(
                    self._internal_network_name(network_name, group), internal=True
                )

        used_ports = self._used_host_ports()
        provisioned: list[ProvisionedHost] = []
        front_door_host_port: int | None = None
        front_door_all_host_ports: list[int] = []
        entry_ports: list[PortBinding] = []
        front_door_container = None
        internal_wait_targets: list[tuple[str, int]] = []
        host_containers: dict[str, object] = {}
        host_groups: dict[str, set[str]] = {h.name: set(h.internal_groups) for h in spec.hosts}

        for host_spec in spec.hosts:
            container = self._start_host(
                instance=instance,
                host_spec=host_spec,
                team_secret=team_secret,
                flag_prefix=flag_prefix,
                pub_network=pub_network,
                internal_networks=internal_networks,
                used_ports=used_ports,
            )
            host_containers[host_spec.name] = container
            self._reload_with_retry(container)
            internal_ip = None
            net_settings = container.attrs.get("NetworkSettings", {}).get("Networks", {})
            # Prefer an internal network's IP when this host is a member of
            # one (multi-host boxes; front-door hosts join both the public
            # network and every internal group they list) -- that's the
            # address siblings (and any future consumer of this field)
            # actually use to reach it, not the public-facing one.
            # Single-host boxes have no internal network at all, so the
            # public network's IP is the only one there is.
            for group in host_spec.internal_groups:
                group_net_name = self._internal_network_name(network_name, group)
                if group_net_name in net_settings:
                    internal_ip = net_settings[group_net_name].get("IPAddress")
                    break
            if internal_ip is None and network_name in net_settings:
                internal_ip = net_settings[network_name].get("IPAddress")

            provisioned.append(
                ProvisionedHost(
                    service_name=host_spec.name,
                    container_ref=container.id,
                    internal_ip=internal_ip,
                    is_front_door=host_spec.front_door,
                )
            )

            if host_spec.front_door:
                front_door_container = container
                ports = container.attrs.get("NetworkSettings", {}).get("Ports") or {}
                # Prefer port 80 (HTTP) as "the" single entry port shown to
                # callers/GZCTF when present -- it's the most meaningful
                # first point of contact for a player -- falling back to
                # the first spec'd TCP port, and only a UDP one (e.g.
                # fathomline-beginner-switchyard's SNMP/161) if that's
                # genuinely all the host has; a UDP port makes for a
                # meaningless "connect here" display port, same reasoning
                # as k8s_backend.py's identical preference. Every published
                # port is still returned via `hosts`/hostports and tracked
                # for the readiness wait below (minus UDP ones, see the
                # protocol check just below), since boxes like this one
                # need SSH/FTP reachable too, not just the "entry" one.
                preferred_order = sorted(
                    host_spec.ports, key=lambda p: (p.container_port != 80, (p.protocol or "tcp").lower() != "tcp")
                )
                for p in preferred_order:
                    bindings = ports.get(f"{p.container_port}/{p.protocol}")
                    if bindings:
                        port_num = int(bindings[0]["HostPort"])
                        # _wait_for_service/_tcp_probe_attempt below is a TCP
                        # connect()-based probe (banner-or-GET) -- meaningless
                        # against a UDP-published port (fathomline-beginner-
                        # switchyard's SNMP/161, *-master-shorerelay's DNS/53,
                        # *-legendary-shiptoshore's SIP/5060 and RTP range):
                        # a bare TCP connect against a host port Docker only
                        # bound as UDP is refused immediately, every attempt,
                        # forever, timing out provisioning for a service that
                        # was actually up the whole time. Same "don't probe
                        # what can't be meaningfully probed" precedent as
                        # pasv_range ports (never added here either) -- still
                        # published and reported in entry_ports, just not
                        # blocking readiness.
                        if (p.protocol or "tcp").lower() == "tcp":
                            front_door_all_host_ports.append((port_num, p.container_port))
                        entry_ports.append(
                            PortBinding(
                                service_name=host_spec.name,
                                container_port=p.container_port,
                                host_port=port_num,
                                protocol=p.protocol,
                            )
                        )
                        if front_door_host_port is None:
                            front_door_host_port = port_num
            else:
                # Internal-only host: no published port to probe from the
                # orchestrator host side, so remember it (name == its
                # network alias, per _start_host) to be probed below via
                # a relay container, once every container has been started.
                # _exec_probe_attempt probes via /dev/tcp, which cannot
                # probe UDP -- same trade-off as the published-port path
                # above: UDP internal services are still created/reported,
                # just not gated on readiness.
                for p in host_spec.ports:
                    if (p.protocol or "tcp").lower() == "tcp":
                        internal_wait_targets.append((host_spec.name, p.container_port))

        if front_door_host_port is None:
            raise RuntimeError("front-door host did not come up with an expected published port")

        # The container process starting isn't the same as the service(s)
        # inside it (nginx/sshd/vsftpd via supervisord) actually accepting
        # connections yet -- wait for EVERY published front-door port to
        # answer before reporting this instance as ready, so callers never
        # get a "running" instance where some service hasn't finished
        # starting. A plain TCP connect isn't a reliable readiness signal
        # here: Docker's userland proxy accepts the handshake immediately
        # once the container exists, then resets the connection if it
        # can't reach a listener inside yet -- so a bare connect() can
        # "succeed" well before the real service is actually up. This bit
        # a non-80 HTTP front door (Intermediate's Flask app on 5000):
        # connect() succeeded but the follow-up GET got a connection
        # reset. Probe every port the same, protocol-agnostic way instead
        # of special-casing port 80.
        for port_num, _container_port in front_door_all_host_ports:
            self._wait_for_service(
                config.DOCKER_HOST_PROBE_ADDRESS, port_num, spec.front_door_host.readiness_timeout_seconds
            )

        # Internal-only hosts (Master's backoffice, Expert's
        # directory/fileserver, God's waystation/vault, ...) have no
        # published port at all, so they never went through the wait
        # above -- without this they'd be reported "running" the instant
        # their container object exists, with no confirmation the service
        # inside has actually finished starting (e.g. real slapd on
        # Expert's directory host). Mirrors the Kubernetes backend's
        # _provision_sync, which waits on every HostSpec via
        # _wait_for_deployment_ready, not just the front door's.
        #
        # Probe each via `docker exec` from a RELAY container that's
        # actually on a shared internal network with it. For most boxes
        # that's always the front door, since every host defaults to the
        # same single "internal" group -- but a segmented box can isolate
        # a host from the front door entirely (e.g. god-the-ferryman's
        # vault, in segment-b while the front door/portal is only in
        # segment-a): there, relay via whichever OTHER already-started
        # host shares a group with the target instead (waystation, the
        # pivot, for vault).
        if internal_wait_targets:
            front_door_name = next(h.name for h in spec.hosts if h.front_door)
            for host, port in internal_wait_targets:
                target_groups = host_groups[host]
                relay = None
                if host_groups[front_door_name] & target_groups:
                    relay = front_door_container
                else:
                    for other_name, other_container in host_containers.items():
                        if other_name != host and host_groups[other_name] & target_groups:
                            relay = other_container
                            break
                assert relay is not None, f"no started container shares an internal network with {host}"
                self._wait_for_internal_service(relay, host, port)

        return ProvisionResult(
            network_name=network_name,
            entry_host=config.DOCKER_HOST_PUBLIC_ADDRESS,
            entry_port=front_door_host_port,
            hosts=provisioned,
            ports=entry_ports,
        )

    def _provision_nested_docker_sync(
        self, instance: Instance, spec: BoxSpec, team_secret: str, flag_prefix: str = "HLC"
    ) -> ProvisionResult:
        """For a box whose NestedDockerSpec is set (see registry.py) --
        its entire stack runs inside ONE disposable nested Docker daemon
        per instance, instead of as top-level containers on this
        backend's real daemon. This is how a box that needs genuine
        Docker-socket access as part of its own puzzle (currently only
        legendary-ferrymans-relay) can be hosted on this shared,
        multi-tenant orchestrator at all: the escalation lands in that
        one team's own throwaway daemon, never the real shared one.
        Returns exactly ONE ProvisionedHost (the front door) -- every
        real container for this instance lives inside that single outer
        container, so there's nothing for 3-4 separate rows to usefully
        distinguish."""
        nd = spec.nested_docker
        front_door = spec.front_door_host

        used_ports = self._used_host_ports()
        with self._alloc_lock:
            # Same race-safety reasoning as _start_host's own lock usage:
            # refresh the snapshot now, holding the lock, right before
            # allocating -- see __init__'s comment on _alloc_lock.
            used_ports |= self._used_host_ports()
            port_map: dict[str, int] = {
                f"{p.container_port}/{p.protocol}": self._allocate_single_port(used_ports)
                for p in front_door.ports
            }
            container_name = f"{config.CONTAINER_NAME_PREFIX}{instance.box_id}-{instance.team_id}-outer"[:63]
            try:
                stale = self._client.containers.get(container_name)
                stale.remove(force=True)
            except NotFound:
                pass
            # Deliberately no `network=` kwarg at all -- this outer
            # container never joins pub_network/internal_networks. Nothing
            # outside it talks to it except via its own published ports
            # (handled by plain Docker `-p`, same as any front door) and
            # via `exec` from this orchestrator host.
            container = self._client.containers.create(
                image=nd.outer_image,
                name=container_name,
                privileged=nd.privileged,
                **_limit_kwargs(
                    nd.memory_mb or config.NESTED_MEMORY_MB,
                    nd.cpus or config.NESTED_CPUS,
                    nd.pids_limit or config.NESTED_PIDS_LIMIT,
                ),
                ports=port_map,
                environment={"CTF_SECRET": team_secret, "FLAG_PREFIX": flag_prefix},
                detach=True,
            )
            container.start()

        self._wait_for_nested_dockerd(container, nd.dockerd_ready_timeout_seconds)

        images = {h.name: h.image for h in spec.hosts if h.nested_docker}
        self._preload_nested_images(container, list(images.values()) + nd.extra_preload_images)

        from .nested_stacks import BRING_UPS

        BRING_UPS[spec.box_id](lambda cmd: container.exec_run(cmd), team_secret, images, flag_prefix)

        self._reload_with_retry(container)
        ports = container.attrs.get("NetworkSettings", {}).get("Ports") or {}
        front_door_host_port: int | None = None
        front_door_all_host_ports: list[int] = []
        entry_ports: list[PortBinding] = []
        # Same preference/filter as the main path's front-door handling:
        # TCP first (port 80 preferred), and only TCP ports get probed
        # below -- a TCP connect against a UDP-only published port is
        # refused immediately, every attempt, even when the service is up.
        preferred_order = sorted(
            front_door.ports, key=lambda p: (p.container_port != 80, (p.protocol or "tcp").lower() != "tcp")
        )
        for p in preferred_order:
            bindings = ports.get(f"{p.container_port}/{p.protocol}")
            if bindings:
                port_num = int(bindings[0]["HostPort"])
                if (p.protocol or "tcp").lower() == "tcp":
                    front_door_all_host_ports.append(port_num)
                entry_ports.append(
                    PortBinding(
                        service_name=front_door.name,
                        container_port=p.container_port,
                        host_port=port_num,
                        protocol=p.protocol,
                    )
                )
                if front_door_host_port is None:
                    front_door_host_port = port_num
        if front_door_host_port is None:
            raise RuntimeError("nested-docker front door did not come up with an expected published port")

        # Same readiness probe every other front door uses, unchanged --
        # the outer container's published port is a real bound port on
        # this real host regardless of what's nested behind it. Probed
        # via DOCKER_HOST_PROBE_ADDRESS (127.0.0.1), not the public
        # address -- see that config constant's own comment.
        for port_num in front_door_all_host_ports:
            self._wait_for_service(config.DOCKER_HOST_PROBE_ADDRESS, port_num)

        return ProvisionResult(
            network_name=f"{config.CONTAINER_NAME_PREFIX}{instance.box_id}-{instance.team_id}",
            entry_host=config.DOCKER_HOST_PUBLIC_ADDRESS,
            entry_port=front_door_host_port,
            hosts=[
                ProvisionedHost(
                    service_name=front_door.name,
                    container_ref=container.id,
                    internal_ip=None,
                    is_front_door=True,
                )
            ],
            ports=entry_ports,
        )

    def _wait_for_nested_dockerd(self, container, timeout_seconds: float) -> None:
        """Cold nested-dockerd init is much slower than anything else this
        backend waits on -- confirmed empirically (~1s on this host, but
        that's not a guarantee under load elsewhere), hence this gets its
        own, longer timeout rather than reusing _wait_for_service's 30s
        default."""
        self._retry_probe(
            lambda: container.exec_run(["docker", "info"])[0] == 0,
            timeout_seconds,
            "nested dockerd",
        )

    def _preload_nested_images(self, container, images: list[str]) -> None:
        """Loads each image into the nested daemon via `docker save |
        docker exec -i <container> docker load` -- the nested daemon has
        no internet egress on this platform, so anything it might need
        (this box's own 3 images, plus e.g. "alpine" that the PLAYER
        spins up fresh via the escaped socket) must already be there.
        This shells out to the real `docker` CLI binary on the
        orchestrator host, not just the daemon the Python SDK talks to --
        there's no clean SDK-only primitive for piping a save into a
        running container's exec stdin."""
        import shlex
        import subprocess

        for image in images:
            subprocess.run(
                ["sh", "-c", f"docker save {shlex.quote(image)} | docker exec -i {shlex.quote(container.name)} docker load"],
                check=True,
                timeout=120,
            )

    def _wait_for_service(self, host: str, port: int, timeout_seconds: float = 30.0) -> None:
        """Protocol-agnostic readiness probe, for a host-reachable
        (published) port -- the front door's own ports, probed directly
        from the orchestrator host. See _retry_probe for the shared
        retry loop and _tcp_probe_attempt for the shared per-attempt
        banner-or-GET decision tree this and _wait_for_internal_service
        both rely on."""
        self._retry_probe(
            lambda: self._tcp_probe_attempt(host, port),
            timeout_seconds,
            f"port {host}:{port}",
        )

    def _wait_for_internal_service(
        self, relay_container, host: str, port: int, timeout_seconds: float = 30.0
    ) -> None:
        """Readiness probe for an internal-only host, which has no
        published port reachable from the orchestrator host at all --
        instead this runs the probe via `docker exec` inside
        relay_container, a container already confirmed to be a member of
        a network `host` is also on (see _provision_sync's relay
        selection -- usually the front door, but not always once a box
        segments its internal networks), which can resolve `host` by its
        network alias. Uses the same retry loop (_retry_probe) as
        _wait_for_service, but NOT the same per-attempt banner-or-GET
        probe -- see _exec_probe_attempt's own comment for why a plain
        connect() is the right (and, for a protocol like raw LDAP, the
        only correct) signal here, unlike for a published front-door
        port."""
        self._retry_probe(
            lambda: self._exec_probe_attempt(relay_container, host, port),
            timeout_seconds,
            f"internal host {host}:{port} (probed via container exec)",
        )

    def _retry_probe(self, probe_once, timeout_seconds: float, description: str) -> None:
        """Shared retry loop: call probe_once() (a single readiness
        attempt, True meaning "got a real response") repeatedly until it
        succeeds or timeout_seconds elapses. Used by both
        _wait_for_service (direct host-side TCP probe) and
        _wait_for_internal_service (docker-exec-based probe from inside
        a relay container) -- only the single-attempt probe differs
        between the two; the wait/retry policy is identical."""
        deadline = time.monotonic() + timeout_seconds
        while time.monotonic() < deadline:
            if probe_once():
                return
            time.sleep(0.5)
        raise RuntimeError(f"{description} never produced a real response within {timeout_seconds}s")

    def _tcp_probe_attempt(self, host: str, port: int) -> bool:
        """Single readiness-probe attempt via a direct host-side TCP
        connection. A plain TCP connect() is not enough (see
        _wait_for_service's call site in _provision_sync for the race
        this guards against): this requires an actual response from the
        listener behind the connection -- either a server-first banner
        (SSH/FTP send one unprompted) or, if nothing arrives unprompted,
        a reply to a generic HTTP GET. A reset at any point (Docker's
        userland-proxy accepting the handshake before a real backend
        exists, then resetting once it tries and fails to forward data)
        means this attempt was not ready; this is the one failure mode
        the whole dance exists to catch, and it always surfaces as an
        OSError (ConnectionResetError), never a timeout.

        A THIRD case, found building domainzero-noob-reception (the
        project's first box to publish raw SMB as a front-door port):
        some real protocols neither send a banner NOR respond to a
        generic HTTP GET at all -- smbd silently ignores unrecognized
        bytes and, confirmed by direct reproduction, leaves the
        connection open rather than closing or resetting it. A second
        timeout (not a reset) after genuinely sending data down an
        already-connected socket is itself proof a real listener
        accepted the connection and is deliberately waiting for
        well-formed input -- exactly the condition this probe exists to
        confirm -- so it counts as ready too, distinct from the
        immediate close/reset the userland-proxy-with-no-backend case
        always produces.

        A FOURTH case, found building domainzero-intermediate-domainedge
        (the project's first box to publish a raw TLS port -- LDAPS/636,
        Global Catalog SSL/3269 -- as a front door): a real TLS listener
        handed this probe's plaintext HTTP GET bytes (not a valid TLS
        record) responds by closing the connection gracefully -- a clean
        EOF (`recv` returns b''), not a timeout and, confirmed by direct
        reproduction, not a reset either. The old code treated that empty
        read as "not ready" and retried forever, timing out the whole
        provisioning attempt even though the real service was already up
        from the first few seconds. Per this function's own documented
        reasoning above, a RESET is the only signal that actually means
        "not ready yet" (Docker's userland-proxy-with-no-backend case) --
        it always surfaces as OSError, caught below. Once the GET has
        been sent without raising, any outcome (real data, a timeout, or
        a graceful close) means a real listener accepted and processed
        the connection, so all three now count as ready."""
        try:
            with socket.create_connection((host, port), timeout=1.0) as s:
                s.settimeout(1.0)
                try:
                    data = s.recv(16)
                    if data:
                        return True
                    return False  # connection closed with no data
                except TimeoutError:
                    pass  # no server-first banner -- try an HTTP probe below

                s.sendall(f"GET / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
                try:
                    s.recv(16)
                    return True  # got a response, even an empty/closed one -- not a reset
                except TimeoutError:
                    return True  # silent protocol, connection still open -- a real listener
        except OSError:
            return False

    # _tcp_probe_attempt's banner-or-GET dance exists ONLY because of
    # Docker's userland-proxy, which sits in front of a *published* host
    # port and accepts the TCP handshake immediately on the host side
    # even before anything inside the container is listening yet, then
    # resets once it tries (and fails) to reach a real listener -- so a
    # bare connect() against a published port can "succeed" well before
    # the real service is up (see _wait_for_service's own docstring).
    # Internal-only hosts have no published port and no userland-proxy
    # in the path at all: this exec's connection is a plain
    # container-to-container hop over the bridge network straight to
    # the target container's own kernel socket, so a successful
    # connect() here already means a real listener accepted it -- no
    # NAT/proxy layer to be fooled by. Trying to layer the SAME
    # banner-or-GET heuristic on top here was tried and is actively
    # wrong, not just unnecessary: confirmed by direct reproduction
    # against Expert's `directory` host, real OpenLDAP slapd on 389,
    # which never sends an unprompted banner and silently ignores (or
    # drops the connection on) a garbage HTTP GET -- so that version of
    # this probe timed out on every attempt forever, even once slapd was
    # genuinely up and accepting connections, misreporting a perfectly
    # healthy service as never-ready. `timeout 5` wraps the whole script
    # as a last-resort guard in case /dev/tcp's connect itself blocks
    # instead of being refused immediately (not expected on a Docker
    # bridge network, but cheap insurance).
    _EXEC_PROBE_SCRIPT = r"""
host="$1"; port="$2"
exec 3<>"/dev/tcp/${host}/${port}" 2>/dev/null && exit 0
exit 1
"""

    def _exec_probe_attempt(self, relay_container, host: str, port: int) -> bool:
        exit_code, _output = relay_container.exec_run(
            ["timeout", "5", "bash", "-c", self._EXEC_PROBE_SCRIPT, "probe", host, str(port)],
            demux=False,
        )
        return exit_code == 0

    def _get_or_create_network(self, name: str, internal: bool = False):
        try:
            return self._client.networks.get(name)
        except NotFound:
            return self._client.networks.create(name, driver="bridge", internal=internal)

    def _internal_network_name(self, network_name: str, group: str) -> str:
        # The implicit default group every box gets when it doesn't set
        # internal_groups keeps today's exact "<network_name>-internal"
        # name -- any other (named-segment) group gets a distinguishing
        # "-internal-<group>" suffix instead, so _destroy_sync's prefix
        # match ("<network_name>-internal*") still catches every internal
        # network this instance ever created, old-style or segmented.
        if group == "internal":
            return f"{network_name}-internal"
        return f"{network_name}-internal-{group}"

    def _start_host(
        self, instance, host_spec: HostSpec, team_secret: str, pub_network, internal_networks: dict,
        used_ports: set[int], flag_prefix: str = "HLC",
    ):
        # Only a front-door host actually consumes host ports from the
        # shared pool, so only it needs _alloc_lock -- held across the
        # ENTIRE allocate-through-start sequence below (not just the
        # allocation), since the real race is between picking a port from
        # a live-but-stale snapshot and Docker actually binding it at
        # start() time. An internal-only host's create+start never touches
        # the port pool and runs fully unlocked/concurrently, same as
        # before.
        lock = self._alloc_lock if host_spec.front_door else contextlib.nullcontext()
        with lock:
            if host_spec.front_door:
                # Refresh the snapshot NOW, holding the lock -- the
                # `used_ports` passed in (captured once per _provision_sync
                # call, before this lock was acquired) can already be
                # stale by the time we get here: another thread may have
                # bound a port in between. Merging in a fresh read closes
                # that window; see __init__'s comment on _alloc_lock for
                # the failure this fixes (confirmed by direct reproduction).
                used_ports |= self._used_host_ports()

            env = {"CTF_SECRET": team_secret, "FLAG_PREFIX": flag_prefix, **host_spec.extra_env}
            ports: dict[str, int] = {}

            if host_spec.front_door:
                for p in host_spec.ports:
                    host_port = self._allocate_single_port(used_ports)
                    ports[f"{p.container_port}/{p.protocol}"] = host_port
                    # The first port in the spec's list is treated as "the"
                    # entry port by the caller (_provision_sync reads it back
                    # off the container's own port bindings after start).

                if host_spec.pasv_range:
                    size = host_spec.pasv_range.container_max - host_spec.pasv_range.container_min + 1
                    range_start, range_end = self._allocate_port_range(size, used_ports)
                    for offset in range(size):
                        ports[f"{range_start + offset}/tcp"] = range_start + offset
                    env[host_spec.pasv_range.env_min_var] = str(range_start)
                    env[host_spec.pasv_range.env_max_var] = str(range_end)
                    if host_spec.pasv_range.env_address_var:
                        env[host_spec.pasv_range.env_address_var] = config.DOCKER_HOST_PUBLIC_ADDRESS
                    # vsftpd needs its OWN internal listen range to match the
                    # host-mapped numbers 1:1 (passive mode announces a raw
                    # port number to the client with no NAT-aware translation),
                    # so container_port == host_port for every pasv port here.

            container_name = f"{config.CONTAINER_NAME_PREFIX}{instance.box_id}-{instance.team_id}-{host_spec.name}"[:63]
            # Remove any stale container left behind from a previous failed run.
            try:
                stale = self._client.containers.get(container_name)
                stale.remove(force=True)
            except NotFound:
                pass

            # Primary network at create()-time: pub_network for the front door
            # (so its published ports bind there), else its first listed
            # internal group -- falling back to pub_network only if this box
            # has no internal networks at all (single-host boxes).
            primary_network = pub_network
            if not host_spec.front_door and internal_networks:
                primary_network = internal_networks.get(host_spec.internal_groups[0], pub_network)

            container = self._client.containers.create(
                image=host_spec.image,
                name=container_name,
                environment=env,
                ports=ports if host_spec.front_door else None,
                network=primary_network.name,
                detach=True,
                cap_add=host_spec.extra_capabilities or None,
                **_limit_kwargs(
                    host_spec.memory_mb or config.BOX_MEMORY_MB,
                    host_spec.cpus or config.BOX_CPUS,
                    host_spec.pids_limit or config.BOX_PIDS_LIMIT,
                ),
            )
            # Several multi-host boxes' own intended solve path has the
            # player, after pivoting in via the front door, type the box's
            # ORIGINAL docker-compose service name as a literal hostname from
            # an internal shell (e.g. `curl http://backoffice:6000/`,
            # `ssh ops@fileserver`, `ssh traveler@vault`) -- this is baked
            # into each box's own writeup, not something settable via an env
            # var, so every network membership needs a DNS alias equal to
            # host_spec.name (which is set to match the original compose
            # service name in every box spec), not just the orchestrator's
            # own ctf-<box_id>-<team_id>-<service> container name. The
            # high-level create() API has no alias parameter, so connect
            # once without one, then disconnect/reconnect with the alias --
            # safe to do before start(): Docker's published-port NAT setup
            # reads the container's network config at `start()` time, not at
            # `create()` time, confirmed by direct test.
            primary_network.disconnect(container)
            primary_network.connect(container, aliases=[host_spec.name])

            # Join every OTHER internal group this host lists beyond its
            # primary one. For a front-door host that's every internal group
            # it has (mirrors the original compose files' frontdesk/gateway
            # services being members of both public-net and internal-net). For
            # an internal-only host with more than one group -- a pivot like
            # god-the-ferryman's waystation, joining both "segment-a" and
            # "segment-b" -- that's every group after the first (its primary).
            # A host that only ever lists one group (every box that doesn't
            # opt into named segments) has nothing left here, same as today.
            extra_groups = host_spec.internal_groups if host_spec.front_door else host_spec.internal_groups[1:]
            for group in extra_groups:
                net = internal_networks.get(group)
                if net:
                    net.connect(container, aliases=[host_spec.name])
            # Internal-only hosts were created with network=<their primary
            # internal network>.name above and never joined to pub_network at
            # all -- "no published ports, no route except via the front door"
            # is simply never giving them a connection to pub_network, matching
            # the original compose design's internal-only services exactly.

            container.start()
            return container

    async def status(self, instance: Instance) -> str:
        return await asyncio.to_thread(self._status_sync, instance)

    def _status_sync(self, instance: Instance) -> str:
        # For a nested-docker box (registry.py's NestedDockerSpec),
        # instance.hosts has exactly one row (the outer container) --
        # "is the outer container running" is a correct, if coarse, signal
        # (it says nothing about the nested stack's own health).
        try:
            healthy = True
            for host in instance.hosts:
                c = self._client.containers.get(host.container_ref)
                if c.status != "running":
                    healthy = False
            return "running" if healthy else "error"
        except NotFound:
            return "destroyed"

    async def destroy(self, instance: Instance) -> None:
        await asyncio.to_thread(self._destroy_sync, instance)

    def _destroy_sync(self, instance: Instance) -> None:
        # network_name (like every host's container_ref) is only assigned
        # once _provision_sync gets far enough to actually create it --
        # an instance whose provision attempt died before that point
        # (e.g. the backend's own init, or an earlier step) has neither,
        # and self._client.networks.get('') raises NullResource, not
        # NotFound (confirmed: NullResource is a ValueError/
        # DockerException, not an APIError the below already catches) --
        # an error the reaper can never recover from by retrying. There
        # is nothing to tear down in that case.
        if not instance.network_name:
            return
        # For a nested-docker box, force-removing the one outer container
        # below tears down its entire nested daemon (all nested containers,
        # networks, volumes) as part of removing that container's own
        # writable layer/storage-driver state -- no separate per-nested-
        # resource cleanup needed. The network cleanup further below is a
        # no-op for these instances (nested-docker provisioning never
        # creates a Docker-level network at this backend's own level), via
        # the existing try/except NotFound already wrapping it.
        for host in instance.hosts:
            try:
                c = self._client.containers.get(host.container_ref)
                c.remove(force=True)
            except NotFound:
                pass
        try:
            net = self._client.networks.get(instance.network_name)
            net.remove()
        except NotFound:
            pass
        except docker.errors.APIError:
            pass
        # Segmented boxes (see HostSpec.internal_groups) can create more
        # than one internal network per instance, named
        # "<network_name>-internal" or "<network_name>-internal-<group>" --
        # rather than re-deriving the exact set of group names from the
        # box's (possibly since-changed) spec, just sweep every network
        # that matches this instance's own internal-network prefix. Catches
        # every internal network this instance ever created, old-style
        # (one, unsuffixed) or segmented (several, suffixed) alike.
        prefix = f"{instance.network_name}-internal"
        for net in self._client.networks.list():
            if net.name == prefix or net.name.startswith(f"{prefix}-"):
                try:
                    net.remove()
                except docker.errors.APIError:
                    pass

    async def cleanup_failed_provision(self, instance: Instance, spec: BoxSpec) -> None:
        await asyncio.to_thread(self._cleanup_failed_provision_sync, instance, spec)

    def _cleanup_failed_provision_sync(self, instance: Instance, spec: BoxSpec) -> None:
        network_name = f"{config.CONTAINER_NAME_PREFIX}{instance.box_id}-{instance.team_id}"

        if spec.nested_docker:
            container_names = [f"{config.CONTAINER_NAME_PREFIX}{instance.box_id}-{instance.team_id}-outer"[:63]]
        else:
            container_names = [
                f"{config.CONTAINER_NAME_PREFIX}{instance.box_id}-{instance.team_id}-{h.name}"[:63] for h in spec.hosts
            ]
        for name in container_names:
            try:
                self._client.containers.get(name).remove(force=True)
            except NotFound:
                pass

        try:
            self._client.networks.get(network_name).remove()
        except NotFound:
            pass
        except docker.errors.APIError:
            pass

        prefix = f"{network_name}-internal"
        for net in self._client.networks.list():
            if net.name == prefix or net.name.startswith(f"{prefix}-"):
                try:
                    net.remove()
                except docker.errors.APIError:
                    pass
