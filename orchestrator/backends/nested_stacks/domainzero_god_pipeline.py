"""Nested bring-up for domainzero-god-pipeline inside its per-instance
outer dind container (see docker_backend.py's _provision_nested_docker_sync
and registry.py's NestedDockerSpec for why this box runs this way at
all). The God capstone of Domain Zero Directory: a leaked AD onboarding
credential unlocks a CI/CD pipeline dashboard, whose "nightly-build" job
has an unsanitized "target" parameter -- real command-exec on the
runner container, which has /var/run/docker.sock mounted into it. The
docker.sock here is THIS nested daemon's own socket (never the real
host's), reusing exactly the same isolation trick
legendary-ferrymans-relay's own vault service already established.

Three real services (ad-dc, ci-app, ci-runner), all on one shared
bridge network so ci-app can reach `ad-dc` (LDAP bind) and `ci-runner`
(the job-trigger forward) by their network aliases -- Docker's
embedded DNS resolves a container by its --name OR an explicit
--network-alias, never by any other name, the same lesson this
codebase's own _start_host (and legendary-ferrymans-relay's own
bring_up, for "relay") already learned once.
"""
import time


def bring_up(exec_fn, team_secret: str, images: dict[str, str], flag_prefix: str = "HLC") -> None:
    """images maps this box's HostSpec names ("ad-dc"/"ci-app"/
    "ci-runner") to their already-preloaded image tags. `exec_fn` runs
    one command inside the outer dind container/pod and returns
    (exit_code, output_bytes) -- see legendary_ferrymans_relay.bring_up's
    own docstring for the full rationale; the same shape is reused here
    unchanged. flag_prefix is this box's game's prefix (Domain Zero
    Directory's "DZF", not the scheme's original "HLC" default) --
    passed through to every nested container the same way team_secret
    is, since each one's own generate_flags.py reads it from this same
    FLAG_PREFIX env var."""

    def ex(cmd: list[str]) -> None:
        exit_code, output = exec_fn(cmd)
        if exit_code != 0:
            raise RuntimeError(
                f"domainzero-god-pipeline nested bring-up step failed "
                f"({cmd}): {output.decode(errors='replace') if isinstance(output, bytes) else output}"
            )

    ex(["docker", "network", "create", "pipeline-net"])
    ex(["docker", "volume", "create", "meridian-pipeline-host-secrets"])

    ex(
        [
            "docker", "run", "-d", "--name", "meridian-pipeline-ad-dc",
            "--network", "pipeline-net", "--network-alias", "ad-dc",
            "--cap-add", "SYS_ADMIN", "--cap-add", "NET_ADMIN",
            "-e", f"CTF_SECRET={team_secret}", "-e", f"FLAG_PREFIX={flag_prefix}", images["ad-dc"],
        ]
    )
    ex(
        [
            "docker", "run", "-d", "--name", "meridian-pipeline-ci-runner",
            "--network", "pipeline-net", "--network-alias", "ci-runner",
            "-v", "/var/run/docker.sock:/var/run/docker.sock",
            "-e", f"CTF_SECRET={team_secret}", "-e", f"FLAG_PREFIX={flag_prefix}", images["ci-runner"],
        ]
    )

    # ad-dc's own AD provisioning takes several seconds AFTER the
    # container itself starts -- wait for its LDAP port to actually
    # answer before this function returns, the same way every other AD
    # box's own entrypoint already waits for samba internally, just
    # driven from the outer container via a nested exec instead.
    for _ in range(30):
        exit_code, _ = exec_fn(
            ["docker", "exec", "meridian-pipeline-ad-dc", "bash", "-c",
             "echo > /dev/tcp/127.0.0.1/389"]
        )
        if exit_code == 0:
            break
        time.sleep(1)
    else:
        raise RuntimeError("domainzero-god-pipeline ad-dc did not become ready in time")

    # front door, published on the outer container. ci-app also runs
    # sshd with a fixed, discoverable "pipeline-ops" debug-shell
    # account -- ad-dc and ci-runner are both internal-only on
    # pipeline-net, with no foothold of their own, so this shell is
    # the only network path onto them at all (same standing lesson as
    # every other multi-host box in this project: an internal-only
    # host needs a relay from the front door, not a published port of
    # its own).
    ex(
        [
            "docker", "run", "-d", "--name", "meridian-pipeline-ci-app",
            "--network", "pipeline-net", "--network-alias", "ci-app",
            "-p", "8080:8080", "-p", "22:22",
            "-e", f"CTF_SECRET={team_secret}", "-e", f"FLAG_PREFIX={flag_prefix}", images["ci-app"],
        ]
    )

    # init: one-shot, reuses ad-dc's image with a different entrypoint,
    # writing flags 7-10 into the named volume that's never mounted
    # anywhere else -- reachable only via ci-runner's own docker.sock.
    ex(
        [
            "docker", "run", "--rm", "--name", "meridian-pipeline-init",
            "--network", "pipeline-net",
            "--entrypoint", "/opt/init_hostsecrets.sh",
            "-v", "meridian-pipeline-host-secrets:/hostsecrets",
            "-e", f"CTF_SECRET={team_secret}", "-e", f"FLAG_PREFIX={flag_prefix}", images["ad-dc"],
        ]
    )
