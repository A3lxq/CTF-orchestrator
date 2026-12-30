import os
from dataclasses import dataclass, field

import yaml

from .. import config


@dataclass
class PortSpec:
    container_port: int
    protocol: str = "tcp"


@dataclass
class PasvRangeSpec:
    """Contiguous host==container port range for passive-mode protocols
    (e.g. FTP) where the port NUMBER itself is announced to the client and
    can't be silently remapped across NAT -- see noob-orientation-server's
    vsftpd.conf parameterization for why this needs to stay 1:1."""

    container_min: int
    container_max: int
    env_min_var: str
    env_max_var: str
    env_address_var: str | None = None


@dataclass
class HostSpec:
    name: str
    image: str
    front_door: bool = False
    ports: list[PortSpec] = field(default_factory=list)
    pasv_range: PasvRangeSpec | None = None
    extra_env: dict[str, str] = field(default_factory=dict)
    # Which internal-network segment(s) this host joins, by name. Every box
    # defaults to the single shared group "internal" -- one segment, every
    # host (front door included) a member -- reproducing today's flat
    # topology exactly for boxes that don't set this. A host listing MORE
    # than one group (e.g. a pivot host in a chain) joins all of them, so
    # it can bridge traffic between segments that otherwise can't reach
    # each other; see god-the-ferryman.yaml for the motivating case (a
    # deliberate Portal -> Waystation -> Vault chain, no direct
    # Portal<->Vault reachability, mirroring that box's original VM-build
    # topology).
    internal_groups: list[str] = field(default_factory=lambda: ["internal"])
    # True only on a BoxSpec that also sets `nested_docker` (see below) --
    # marks this host as "no top-level container of its own," just an
    # image to preload into, and run inside, the box's one outer dind
    # container. Meaningless (and never checked) on a box that doesn't set
    # BoxSpec.nested_docker.
    nested_docker: bool = False
    # Extra Linux capabilities this host's own container needs beyond the
    # runtime default set -- e.g. domainzero-intermediate-domainedge's
    # Samba AD DC needs SYS_ADMIN+NET_ADMIN (confirmed empirically via a
    # pre-build spike: this is enough, full --privileged is NOT needed).
    # Deliberately separate from NestedDockerSpec.privileged -- that's an
    # all-or-nothing escape hatch for the one box whose whole design is a
    # Docker-socket escape; this is for a box that just needs a couple of
    # named capabilities for an otherwise-ordinary service to run.
    extra_capabilities: list[str] = field(default_factory=list)
    # Per-front-door-port readiness-probe timeout -- the Docker backend's
    # own default (30s) was found too tight for
    # domainzero-intermediate-domainedge's real boot sequence (a full AD
    # domain provision + ~20 account creations before samba even starts
    # listening on anything), confirmed by direct reproduction: the box
    # was still genuinely booting (reached its own "ready" line) well
    # after the probe had already given up and torn the instance down.
    # Same idea as NestedDockerSpec.dockerd_ready_timeout_seconds, just
    # for the general (non-nested-docker) provisioning path.
    readiness_timeout_seconds: float = 30.0
    # Per-host overrides of config.BOX_MEMORY_MB / BOX_CPUS /
    # BOX_PIDS_LIMIT; None means "use the default".
    memory_mb: int | None = None
    cpus: float | None = None
    pids_limit: int | None = None


@dataclass
class NestedDockerSpec:
    """Present only on a box whose own design needs real Docker-socket
    access as part of the puzzle (currently: legendary-ferrymans-relay).
    Rather than exposing the real per-host Docker daemon to any team's
    container -- which on this shared, multi-tenant orchestrator would
    hand that team control over every OTHER team's containers too, not a
    contained escalation -- the box's entire stack runs inside one
    disposable nested Docker daemon per instance instead. See
    docker_backend.py's _provision_nested_docker_sync for the actual
    bring-up; see legendary-ferrymans-relay.yaml for the motivating case.
    """

    outer_image: str
    privileged: bool = True
    dockerd_ready_timeout_seconds: float = 90.0
    # Any image besides this box's own HostSpec images that the nested
    # bring-up script needs preloaded (e.g. "alpine:latest", spun up fresh
    # by the player via the escaped socket) -- the nested daemon has no
    # internet egress, so anything it might need to `docker run` must be
    # preloaded, not pulled live.
    extra_preload_images: list[str] = field(default_factory=list)
    # Overrides of config.NESTED_* for the outer container.
    memory_mb: int | None = None
    cpus: float | None = None
    pids_limit: int | None = None


@dataclass
class K8sSecretExposureSpec:
    """Present only on a box whose own design needs a deliberately
    over-permissive, narrowly-scoped RBAC grant on the instance's own
    namespace -- currently cloudbreak-expert-k8sedge, whose headline
    technique (mounted ServiceAccount token + RBAC abuse) is only
    meaningful against a real Kubernetes API server. KubernetesBackend
    creates one Secret (holding this flag's value) plus a Role (one
    `get` rule, scoped to that one named Secret) and a RoleBinding
    granting it to the namespace's own `default` ServiceAccount -- the
    one every Pod gets auto-mounted unless it opts out, so the box's
    own in-container RCE can steal that token and use it against the
    real k8s API with no custom ServiceAccount of its own needed.
    Deliberately NOT the same thing as a future generic "give this box
    an over-privileged custom ServiceAccount" capability a full RBAC-
    privesc-chain box (cloudbreak-god-clusterbreak) will eventually
    need -- this is a single fixed Secret-read grant, nothing more.
    DockerBackend has no equivalent (there's no k8s API to attack under
    Docker), so a box that sets this is Kubernetes-only -- see
    BoxSpec.kubernetes_only."""

    secret_name: str
    flag_number: int


@dataclass
class K8sRbacPrivescSpec:
    """The generic 'give this box an over-privileged custom
    ServiceAccount' capability flagged (but deliberately not built) at
    K8sSecretExposureSpec's own definition site -- built for
    cloudbreak-god-clusterbreak. KubernetesBackend creates a Role on
    the instance's own namespace granting the namespace's `default`
    ServiceAccount exactly two things: `get` on one named "recon"
    Secret (readable immediately, no escalation needed), and the real
    headline over-privilege -- `create` on `rolebindings` plus `bind`
    on `clusterroles`, with no other rights at all (no generic secrets
    access). That pair is a real, well-known Kubernetes RBAC
    privilege-escalation primitive: a ServiceAccount holding both verbs
    can create a RoleBinding in its OWN namespace referencing any
    ClusterRole -- including the built-in 'cluster-admin' -- which
    grants that ClusterRole's full rule set scoped to just that one
    namespace. Confirmed empirically against a real kind cluster
    (stolen-token-only, no kubectl credentials) before this was built:
    the self-escalation genuinely works, and stays namespace-scoped --
    a different namespace's identically-shaped Secret stayed
    unreadable even after the escalation succeeded. Several "vault"
    Secrets are created too, readable only once that escalation has
    actually happened.

    Distinct in *kind*, not just scope, from K8sSecretExposureSpec
    (which only ever grants `get` on one fixed Secret, never any
    RBAC-object verb) -- do not conflate the two."""

    recon_secret_name: str
    recon_flag_number: int
    vault_secret_names: list[str]
    vault_flag_numbers: list[int]


@dataclass
class BoxSpec:
    box_id: str
    hosts: list[HostSpec]
    nested_docker: NestedDockerSpec | None = None
    k8s_secret_exposure: K8sSecretExposureSpec | None = None
    k8s_rbac_privesc: K8sRbacPrivescSpec | None = None
    # True only for a box whose entire design has no containerizable (or
    # k8s-pod-able) equivalent at all -- currently just
    # bonus-winlogin-bypass, whose headline technique is bypassing a
    # Windows GUI login screen, which simply doesn't exist inside a
    # container. Unlike kubernetes_only (which picks a backend), this
    # rejects every live-provisioning backend: there's no orchestrator-
    # hosted instance for this box, period. Players get it only via the
    # box's own GitHub release OVA, run locally. `hosts` is still
    # required to satisfy BoxSpec's own front_door invariant and keep the
    # registry/catalog code path uniform, but no backend is ever asked to
    # actually provision it.
    vm_only: bool = False

    @property
    def is_multi_host(self) -> bool:
        return len(self.hosts) > 1

    @property
    def kubernetes_only(self) -> bool:
        return self.k8s_secret_exposure is not None or self.k8s_rbac_privesc is not None

    @property
    def front_door_host(self) -> HostSpec:
        for h in self.hosts:
            if h.front_door:
                return h
        raise ValueError(f"box {self.box_id} has no front_door host defined")


def _parse_host(raw: dict) -> HostSpec:
    ports = [PortSpec(**p) for p in raw.get("ports", [])]
    pasv_raw = raw.get("pasv_range")
    pasv = PasvRangeSpec(**pasv_raw) if pasv_raw else None
    return HostSpec(
        name=raw["name"],
        image=raw["image"],
        front_door=raw.get("front_door", False),
        ports=ports,
        pasv_range=pasv,
        extra_env=raw.get("extra_env", {}),
        internal_groups=list(raw.get("internal_groups") or ["internal"]),
        nested_docker=raw.get("nested_docker", False),
        extra_capabilities=list(raw.get("extra_capabilities") or []),
        readiness_timeout_seconds=float(raw.get("readiness_timeout_seconds", 30.0)),
        memory_mb=raw.get("memory_mb"),
        cpus=raw.get("cpus"),
        pids_limit=raw.get("pids_limit"),
    )


def _parse_nested_docker(raw: dict | None) -> NestedDockerSpec | None:
    if not raw:
        return None
    return NestedDockerSpec(
        outer_image=raw["outer_image"],
        privileged=raw.get("privileged", True),
        dockerd_ready_timeout_seconds=raw.get("dockerd_ready_timeout_seconds", 90.0),
        extra_preload_images=list(raw.get("extra_preload_images") or []),
        memory_mb=raw.get("memory_mb"),
        cpus=raw.get("cpus"),
        pids_limit=raw.get("pids_limit"),
    )


def _parse_k8s_secret_exposure(raw: dict | None) -> K8sSecretExposureSpec | None:
    if not raw:
        return None
    return K8sSecretExposureSpec(
        secret_name=raw["secret_name"],
        flag_number=int(raw["flag_number"]),
    )


def _parse_k8s_rbac_privesc(raw: dict | None) -> K8sRbacPrivescSpec | None:
    if not raw:
        return None
    return K8sRbacPrivescSpec(
        recon_secret_name=raw["recon_secret_name"],
        recon_flag_number=int(raw["recon_flag_number"]),
        vault_secret_names=list(raw["vault_secret_names"]),
        vault_flag_numbers=[int(n) for n in raw["vault_flag_numbers"]],
    )


def load_spec(path: str) -> BoxSpec:
    with open(path) as f:
        raw = yaml.safe_load(f)
    hosts = [_parse_host(h) for h in raw["hosts"]]
    spec = BoxSpec(
        box_id=raw["box_id"],
        hosts=hosts,
        nested_docker=_parse_nested_docker(raw.get("nested_docker")),
        k8s_secret_exposure=_parse_k8s_secret_exposure(raw.get("k8s_secret_exposure")),
        k8s_rbac_privesc=_parse_k8s_rbac_privesc(raw.get("k8s_rbac_privesc")),
        vm_only=bool(raw.get("vm_only", False)),
    )
    if not any(h.front_door for h in spec.hosts):
        raise ValueError(f"box {spec.box_id} spec has no front_door host")
    return spec


class BoxRegistry:
    def __init__(self, specs_dir: str = config.SPECS_DIR):
        self._specs_dir = specs_dir
        self._cache: dict[str, BoxSpec] = {}

    def get(self, box_id: str) -> BoxSpec:
        if box_id not in self._cache:
            path = os.path.join(self._specs_dir, f"{box_id}.yaml")
            if not os.path.isfile(path):
                raise KeyError(f"no box spec found for box_id={box_id!r} (looked at {path})")
            self._cache[box_id] = load_spec(path)
        return self._cache[box_id]

    def reload(self) -> None:
        self._cache.clear()

    def all_box_ids(self) -> list[str]:
        return sorted(
            fname[: -len(".yaml")]
            for fname in os.listdir(self._specs_dir)
            if fname.endswith(".yaml")
        )

    def all(self) -> list[BoxSpec]:
        return [self.get(box_id) for box_id in self.all_box_ids()]


registry = BoxRegistry()
