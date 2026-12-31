import hmac
from datetime import timedelta

from fastapi import APIRouter, Depends, Header, HTTPException
from sqlalchemy.exc import IntegrityError

from .. import config
from ..backends.base import RuntimeBackend
from ..backends.docker_backend import DockerBackend
from ..boxes.registry import registry
from ..models import Instance, InstanceHost, InstanceStatus, get_session, utcnow
from ..schemas import CreateInstanceRequest, InstanceResponse, RenewInstanceRequest

router = APIRouter(prefix="/instances", tags=["instances"])

_backends: dict[str, RuntimeBackend] = {}
_BACKEND_FACTORIES = {"docker": DockerBackend}
# KubernetesBackend isn't imported eagerly: constructing it loads a
# kubeconfig/in-cluster config immediately, which would make every
# Docker-only deployment of this orchestrator fail at import time if no
# cluster is reachable. Imported lazily, only the first time "kubernetes"
# is actually requested.


def get_backend(name: str | None = None) -> RuntimeBackend:
    name = name or config.DEFAULT_BACKEND
    if name not in _backends:
        if name == "kubernetes" and name not in _BACKEND_FACTORIES:
            from ..backends.k8s_backend import KubernetesBackend
            _BACKEND_FACTORIES["kubernetes"] = KubernetesBackend
        _backends[name] = _BACKEND_FACTORIES[name]()
    return _backends[name]


def require_auth(authorization: str | None = Header(default=None)) -> None:
    if config.AUTH_BEARER_TOKEN is None:
        return  # dev mode: auth disabled
    expected = f"Bearer {config.AUTH_BEARER_TOKEN}"
    if not hmac.compare_digest((authorization or "").encode("utf-8"), expected.encode("utf-8")):
        raise HTTPException(status_code=401, detail="invalid or missing bearer token")


def _to_response(instance: Instance) -> InstanceResponse:
    return InstanceResponse(
        instance_id=instance.id,
        team_id=instance.team_id,
        box_id=instance.box_id,
        status=instance.status.value,
        entry_host=instance.entry_host,
        entry_port=instance.entry_port,
        ports=instance.ports,
        created_at=instance.created_at,
        expires_at=instance.expires_at,
    )


@router.post("", response_model=InstanceResponse, dependencies=[Depends(require_auth)])
async def create_instance(req: CreateInstanceRequest):
    session = get_session()
    try:
        existing = (
            session.query(Instance)
            .filter(
                Instance.team_id == req.team_id,
                Instance.box_id == req.box_id,
                # Only reattach to a genuinely RUNNING instance -- `!=
                # DESTROYED` also matched ERROR (and PENDING) rows,
                # meaning a single transient provisioning failure got
                # cached forever: every later request for that same
                # (team_id, box_id) silently got handed back the same
                # broken row (status=ERROR, entry_host/entry_port still
                # null from before the exception) instead of ever
                # retrying. Confirmed via direct DB inspection after a
                # real run hit exactly this.
                Instance.status == InstanceStatus.RUNNING,
            )
            .one_or_none()
        )
        if existing is not None:
            # Lazy import: health_check imports this module's own
            # get_backend, so an eager top-level import here would be
            # circular (same reasoning as KubernetesBackend's own lazy
            # import above).
            from .. import health_check

            if await health_check._is_dead(existing):
                # The DB row says RUNNING, but the backend disagrees --
                # e.g. the host rebooted and lost the container. Recover
                # it (DESTROYED) and fall through to provision a fresh
                # one below, rather than handing back stale connection
                # info for an instance that no longer exists.
                await health_check._recover(session, existing)
                session.commit()
            else:
                # Idempotent: a second GZCTF challenge card for the same
                # (team, box) attaches to the already-running instance
                # rather than provisioning a duplicate.
                return _to_response(existing)

        # Per-team cap, enforced only here -- a genuinely NEW instance --
        # never on the idempotent reattach path above. Load-bearing now
        # that ctf-platform's self-registration is open to anyone: a
        # single anonymous signup could otherwise request all 8 boxes
        # with no limit. Excludes ERROR same as the platform-wide
        # live_count below -- `!= DESTROYED` alone let a single failed
        # provision (e.g. a race against another concurrent create for
        # the same box, or any other transient provisioning failure)
        # permanently consume one of the team's 4 slots: nothing ever
        # re-counts it, since the reaper only revisits it once its
        # *full* TTL elapses (not on any shorter cadence), and a holder
        # with no real container behind it has no way to free the slot
        # itself in the meantime. Confirmed via direct reproduction.
        active_count = (
            session.query(Instance)
            .filter(
                Instance.team_id == req.team_id,
                Instance.status.in_([InstanceStatus.PENDING, InstanceStatus.RUNNING]),
            )
            .count()
        )
        if active_count >= config.MAX_INSTANCES_PER_TEAM:
            raise HTTPException(
                status_code=429,
                detail=f"team already has {active_count} active instances (max {config.MAX_INSTANCES_PER_TEAM})",
            )

        # Platform-wide cap. ERROR rows don't count, so a run of failed
        # provisions can't fill the platform. No await between this count
        # and the PENDING commit below, so concurrent requests can't both
        # slip past it.
        live_count = (
            session.query(Instance)
            .filter(Instance.status.in_([InstanceStatus.PENDING, InstanceStatus.RUNNING]))
            .count()
        )
        if config.MAX_TOTAL_INSTANCES and live_count >= config.MAX_TOTAL_INSTANCES:
            raise HTTPException(status_code=429, detail="the platform is at capacity, please try again later")

        try:
            spec = registry.get(req.box_id)
        except KeyError as e:
            raise HTTPException(status_code=404, detail=str(e)) from e

        # A box can set BoxSpec.kubernetes_only (see registry.py's
        # K8sSecretExposureSpec) when its own headline technique only
        # means anything against a real Kubernetes API server -- there's
        # no equivalent capability on DockerBackend, so reject this
        # cleanly here rather than letting a deep, confusing failure
        # surface from inside the backend itself.
        requested_backend = req.backend or config.DEFAULT_BACKEND
        if spec.kubernetes_only and requested_backend != "kubernetes":
            raise HTTPException(
                status_code=400,
                detail=f"box {req.box_id!r} only supports the kubernetes backend",
            )

        # BoxSpec.vm_only boxes (currently just bonus-winlogin-bypass)
        # have no live-provisionable backend at all -- there's no
        # containerized/pod equivalent of their headline technique.
        # Reject every backend cleanly here rather than letting the
        # Docker/Kubernetes backend fail deep inside provisioning.
        if spec.vm_only:
            raise HTTPException(
                status_code=400,
                detail=(
                    f"box {req.box_id!r} is VM-only -- there is no orchestrator-hosted "
                    "instance for this box. Download the OVA from its own GitHub "
                    "release and run it locally instead."
                ),
            )

        # A stale ERROR row at this (team_id, box_id) from an earlier
        # failed attempt would otherwise collide with the INSERT below
        # against ix_instances_team_box_live -- it holds no real
        # resources (the except block below already ran
        # cleanup_failed_provision for it), so there's nothing to lose by
        # retiring it before a legitimate retry, rather than making the
        # retry bounce off a misleading "concurrent request" 429.
        # Confirmed live: retrying the same box after a provisioning
        # failure hit exactly that 429 before this.
        stale_error = (
            session.query(Instance)
            .filter(
                Instance.team_id == req.team_id,
                Instance.box_id == req.box_id,
                Instance.status == InstanceStatus.ERROR,
            )
            .one_or_none()
        )
        if stale_error is not None:
            stale_error.status = InstanceStatus.DESTROYED
            stale_error.destroyed_at = utcnow()
            session.commit()

        ttl = req.ttl_minutes or config.DEFAULT_TTL_MINUTES
        instance = Instance(
            team_id=req.team_id,
            box_id=req.box_id,
            backend=req.backend or config.DEFAULT_BACKEND,
            network_name="",  # filled in after provisioning
            status=InstanceStatus.PENDING,
            expires_at=utcnow() + timedelta(minutes=ttl),
        )
        session.add(instance)
        try:
            session.commit()
        except IntegrityError:
            # Lost the race against another concurrent create_instance call
            # for this same (team_id, box_id) -- the `existing` lookup
            # above ran before either side had committed, so both passed
            # it. ix_instances_team_box_live (a partial unique index on
            # non-destroyed rows) is what actually serializes this; only
            # one commit can win it. Roll back this attempt and adopt
            # whatever the winner ends up as, rather than also trying to
            # provision a second, redundant container.
            session.rollback()
            winner = (
                session.query(Instance)
                .filter(
                    Instance.team_id == req.team_id,
                    Instance.box_id == req.box_id,
                    Instance.status != InstanceStatus.DESTROYED,
                )
                .one()
            )
            if winner.status == InstanceStatus.RUNNING:
                return _to_response(winner)
            raise HTTPException(
                status_code=429,
                detail="a concurrent request is already provisioning this box for this team -- retry shortly",
            )
        session.refresh(instance)

        backend = None
        try:
            # get_backend() belongs inside this try too, not just
            # backend.provision() -- it's the first thing that can fail
            # for a backend that isn't ready (confirmed: a misconfigured
            # KubernetesBackend raises a plain RuntimeError here, not an
            # HTTPException). Left outside the try, that exception was
            # completely unhandled: it skipped the ERROR transition below
            # entirely (leaving this PENDING row stuck forever, still
            # counted against the team's quota -- the instance was
            # already committed above) and propagated to FastAPI's
            # default handler, which returns a non-JSON body that
            # ctf-platform's client can only report as a generic
            # "orchestrator request failed" with no real detail.
            backend = get_backend(instance.backend)
            result = await backend.provision(instance, spec, req.team_secret, req.flag_prefix or "HLC")
        except Exception as e:
            instance.status = InstanceStatus.ERROR
            session.commit()
            if backend is not None:
                try:
                    await backend.cleanup_failed_provision(instance, spec)
                except Exception:
                    pass  # best-effort; don't mask the original provisioning error
            raise HTTPException(status_code=500, detail=f"provisioning failed: {e}") from e

        instance.network_name = result.network_name
        instance.entry_host = result.entry_host
        instance.entry_port = result.entry_port
        instance.ports = [
            {
                "service_name": p.service_name,
                "container_port": p.container_port,
                "host_port": p.host_port,
                "protocol": p.protocol,
            }
            for p in result.ports
        ]
        instance.status = InstanceStatus.RUNNING
        for h in result.hosts:
            session.add(
                InstanceHost(
                    instance_id=instance.id,
                    service_name=h.service_name,
                    container_ref=h.container_ref,
                    internal_ip=h.internal_ip,
                    is_front_door=h.is_front_door,
                )
            )
        session.commit()
        session.refresh(instance)
        return _to_response(instance)
    finally:
        session.close()


@router.get("", response_model=InstanceResponse, dependencies=[Depends(require_auth)])
async def get_instance_by_key(team_id: int, box_id: str):
    session = get_session()
    try:
        instance = (
            session.query(Instance)
            .filter(
                Instance.team_id == team_id,
                Instance.box_id == box_id,
                Instance.status == InstanceStatus.RUNNING,
            )
            .one_or_none()
        )
        if instance is None:
            raise HTTPException(status_code=404, detail="no running instance for this (team_id, box_id)")
        return _to_response(instance)
    finally:
        session.close()


@router.get("/{instance_id}", response_model=InstanceResponse, dependencies=[Depends(require_auth)])
async def get_instance(instance_id: str):
    session = get_session()
    try:
        instance = session.get(Instance, instance_id)
        if instance is None:
            raise HTTPException(status_code=404, detail="instance not found")
        return _to_response(instance)
    finally:
        session.close()


@router.post("/{instance_id}/renew", response_model=InstanceResponse, dependencies=[Depends(require_auth)])
async def renew_instance(instance_id: str, req: RenewInstanceRequest):
    session = get_session()
    try:
        instance = session.get(Instance, instance_id)
        if instance is None:
            raise HTTPException(status_code=404, detail="instance not found")
        if instance.status == InstanceStatus.DESTROYED:
            raise HTTPException(status_code=409, detail="instance already destroyed")
        max_expires_at = instance.created_at + timedelta(minutes=config.MAX_INSTANCE_LIFETIME_MINUTES)
        requested_expires_at = instance.expires_at + timedelta(minutes=req.extra_minutes)
        if requested_expires_at > max_expires_at:
            raise HTTPException(
                status_code=409,
                detail=f"renewal would exceed the max instance lifetime ({config.MAX_INSTANCE_LIFETIME_MINUTES} minutes from creation)",
            )
        instance.expires_at = requested_expires_at
        session.commit()
        session.refresh(instance)
        return _to_response(instance)
    finally:
        session.close()


@router.delete("/{instance_id}", status_code=204, dependencies=[Depends(require_auth)])
async def destroy_instance(instance_id: str):
    session = get_session()
    try:
        instance = session.get(Instance, instance_id)
        if instance is None:
            raise HTTPException(status_code=404, detail="instance not found")
        if instance.status == InstanceStatus.DESTROYED:
            return
        # Same unhandled-crash shape create_instance had: get_backend()
        # or backend.destroy() failing here (e.g. a misconfigured
        # Kubernetes backend) had no handler at all, reaching FastAPI's
        # default one and returning a non-JSON body ctf-platform's
        # client can only report as a generic, undiagnosable failure.
        try:
            backend = get_backend(instance.backend)
            await backend.destroy(instance)
        except Exception as e:
            raise HTTPException(status_code=500, detail=f"destroy failed: {e}") from e
        instance.status = InstanceStatus.DESTROYED
        instance.destroyed_at = utcnow()
        session.commit()
    finally:
        session.close()
