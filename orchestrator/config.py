import os

DATABASE_URL = os.environ.get("ORCHESTRATOR_DATABASE_URL", "sqlite:///./orchestrator.db")
# Which RuntimeBackend new instances use by default ("docker" or
# "kubernetes") -- a deployment-wide choice (dev/small-scale vs. a real
# cluster), not something GZCTF picks per-request. CreateInstanceRequest
# can still override it explicitly for testing both backends side by side
# against the same orchestrator.
DEFAULT_BACKEND = os.environ.get("ORCHESTRATOR_DEFAULT_BACKEND", "docker")
BOX_IMAGE_PREFIX = os.environ.get("ORCHESTRATOR_IMAGE_PREFIX", "ctf-boxes")
# Every container/network this orchestrator creates is named with this
# prefix, and container_sweep.py force-removes any container carrying it
# that isn't a live instance's own container_ref. Two orchestrators
# sharing one Docker daemon (e.g. a test stack alongside the real one)
# MUST use different prefixes, or each one's sweep deletes the other's
# containers. A test stack's prefix must not start with this value.
CONTAINER_NAME_PREFIX = os.environ.get("ORCHESTRATOR_CONTAINER_PREFIX", "ctf-")
DOCKER_HOST_PUBLIC_ADDRESS = os.environ.get("ORCHESTRATOR_PUBLIC_ADDRESS", "127.0.0.1")
# Used ONLY for the orchestrator's own readiness probe immediately after
# provisioning a box (docker_backend.py's _wait_for_service calls) --
# deliberately never DOCKER_HOST_PUBLIC_ADDRESS, even though that's the
# address actually reported to players as entry_host. Docker's own `-p
# host:container` publishing always binds the host port on every
# interface, loopback included, regardless of what public/WAN address is
# configured -- so probing via 127.0.0.1 here is always correct for a
# backend that (same as this whole RuntimeBackend) only ever runs
# alongside the Docker daemon it's provisioning against. Probing via the
# PUBLIC address instead failed in exactly the way a classic NAT-hairpin/
# loopback limitation would (confirmed directly on a real deployment,
# not theoretical): the orchestrator's own outbound connection to its
# own public IP+forwarded port never completed, so EVERY instance start
# failed provisioning with "port <public-ip>:<port> never produced a
# real response" -- a box's container was actually healthy throughout.
DOCKER_HOST_PROBE_ADDRESS = os.environ.get("ORCHESTRATOR_PROBE_ADDRESS", "127.0.0.1")
PORT_POOL_START = int(os.environ.get("ORCHESTRATOR_PORT_POOL_START", "20000"))
PORT_POOL_END = int(os.environ.get("ORCHESTRATOR_PORT_POOL_END", "29999"))
DEFAULT_TTL_MINUTES = int(os.environ.get("ORCHESTRATOR_DEFAULT_TTL_MINUTES", "120"))
REAPER_INTERVAL_SECONDS = int(os.environ.get("ORCHESTRATOR_REAPER_INTERVAL_SECONDS", "60"))
# How often container_sweep checks real Docker state against the DB, and
# how old an unmatched "ctf-"-prefixed container must be before it's
# considered orphaned rather than still mid-provision. See
# container_sweep.py's own docstring for why the grace period exists.
CONTAINER_SWEEP_INTERVAL_SECONDS = int(os.environ.get("ORCHESTRATOR_CONTAINER_SWEEP_INTERVAL_SECONDS", "300"))
CONTAINER_SWEEP_GRACE_SECONDS = int(os.environ.get("ORCHESTRATOR_CONTAINER_SWEEP_GRACE_SECONDS", "600"))
# How often health_check.py asks each backend for an instance's REAL
# status, independent of the DB's own stored status -- catches a dead
# instance (e.g. the host rebooted and lost every container) that
# reaper.py's purely time-based sweep can't, since expires_at hasn't
# passed yet. See health_check.py's own docstring.
HEALTH_CHECK_INTERVAL_SECONDS = int(os.environ.get("ORCHESTRATOR_HEALTH_CHECK_INTERVAL_SECONDS", "60"))
_APP_ENV_ALIASES = {
    "": "production",
    "production": "production",
    "prod": "production",
    "development": "development",
    "dev": "development",
}
_raw_app_env = os.environ.get("APP_ENV", "").strip().lower()
if _raw_app_env not in _APP_ENV_ALIASES:
    raise RuntimeError(f"invalid APP_ENV {_raw_app_env!r}: expected production/prod or development/dev")
APP_ENV = _APP_ENV_ALIASES[_raw_app_env]
AUTH_BEARER_TOKEN = os.environ.get("ORCHESTRATOR_AUTH_TOKEN") or None  # None disables auth check (development only)
if APP_ENV != "development" and not AUTH_BEARER_TOKEN:
    raise RuntimeError("ORCHESTRATOR_AUTH_TOKEN is required when APP_ENV is not development")
# Caps non-DESTROYED instances per team_id, enforced in api/instances.py's
# create_instance (only on a genuinely NEW instance -- the idempotent
# reattach-to-an-existing-RUNNING-instance path is never blocked by this).
# Load-bearing now that ctf-platform's self-registration is open to anyone:
# a single anonymous signup can otherwise request all 8 boxes with no limit.
MAX_INSTANCES_PER_TEAM = int(os.environ.get("ORCHESTRATOR_MAX_INSTANCES_PER_TEAM", "4"))
# renew_instance only ever adds to expires_at, with no upper bound of its
# own (confirmed: 30 renew calls at the per-call max pushed a real
# instance's expiry a full month out) -- cap total lifetime from
# created_at here, since the orchestrator has no concept of "game" to
# anchor a smarter per-event limit to. A week comfortably outlasts any
# single CTF event this platform runs while still bounding worst-case
# abuse (a forgotten or scripted renew loop) to something finite.
MAX_INSTANCE_LIFETIME_MINUTES = int(os.environ.get("ORCHESTRATOR_MAX_INSTANCE_LIFETIME_MINUTES", "10080"))
# Platform-wide cap on live instances across all teams (0 disables it).
# MAX_INSTANCES_PER_TEAM alone doesn't bound the host when registration
# is open: enough teams can still exhaust it.
MAX_TOTAL_INSTANCES = int(os.environ.get("ORCHESTRATOR_MAX_TOTAL_INSTANCES", "60"))
# Default resource limits for every box container, so one team can't
# starve the host. A box spec can override them per host (memory_mb,
# cpus, pids_limit). The NESTED_ values cover the one outer dind
# container of a nested-docker box, which holds its whole stack.
BOX_MEMORY_MB = int(os.environ.get("ORCHESTRATOR_BOX_MEMORY_MB", "1024"))
BOX_CPUS = float(os.environ.get("ORCHESTRATOR_BOX_CPUS", "1.0"))
BOX_PIDS_LIMIT = int(os.environ.get("ORCHESTRATOR_BOX_PIDS_LIMIT", "512"))
NESTED_MEMORY_MB = int(os.environ.get("ORCHESTRATOR_NESTED_MEMORY_MB", "4096"))
NESTED_CPUS = float(os.environ.get("ORCHESTRATOR_NESTED_CPUS", "2.0"))
NESTED_PIDS_LIMIT = int(os.environ.get("ORCHESTRATOR_NESTED_PIDS_LIMIT", "4096"))
SPECS_DIR = os.environ.get(
    "ORCHESTRATOR_SPECS_DIR",
    os.path.join(os.path.dirname(__file__), "boxes", "specs"),
)

# KubernetesBackend-specific settings. NodePort's own valid range
# (default 30000-32767, the apiserver's --service-node-port-range) is
# used as the port pool rather than reusing PORT_POOL_START/END above --
# the two ranges don't overlap, but keeping them visibly distinct avoids
# ever assuming NodePort will accept an arbitrary Docker-pool port.
K8S_NODE_PORT_POOL_START = int(os.environ.get("ORCHESTRATOR_K8S_NODE_PORT_POOL_START", "30000"))
K8S_NODE_PORT_POOL_END = int(os.environ.get("ORCHESTRATOR_K8S_NODE_PORT_POOL_END", "32767"))
# None means "auto-detect from the cluster's own Node objects" (first
# node's InternalIP/ExternalIP). Set explicitly for a real multi-node
# cluster behind a known-reachable address (e.g. a cloud LB or a fixed
# node IP) rather than trusting whichever node the API happens to list
# first.
K8S_NODE_PUBLIC_ADDRESS = os.environ.get("ORCHESTRATOR_K8S_NODE_PUBLIC_ADDRESS")
# None means "use the default kubeconfig resolution" (in-cluster config
# if running inside a pod, else ~/.kube/config) -- the standard client-go
# / kubernetes-client-python behavior other k8s tooling expects.
K8S_KUBECONFIG_CONTEXT = os.environ.get("ORCHESTRATOR_K8S_CONTEXT")
# Required, no default: the cluster's pod network CIDR (the CNI's overall
# IP pool, e.g. Calico's IPPool cidr -- NOT any single node's narrower
# Node.spec.podCIDR slice, which only covers that one node). This is what
# lets the front door's NetworkPolicy allow genuinely external traffic
# while still excluding traffic from another team's pod -- getting it
# wrong (or leaving it unset) silently reopens the exact cross-namespace
# isolation hole this was added to close, with no error to signal it, so
# KubernetesBackend refuses to start without it rather than guess.
K8S_POD_CIDR = os.environ.get("ORCHESTRATOR_K8S_POD_CIDR")
