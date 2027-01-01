import asyncio
import logging

from . import config
from .api.instances import get_backend
from .models import Instance, InstanceStatus, get_session, utcnow

logger = logging.getLogger("orchestrator.health_check")


async def check_once() -> int:
    """Destroys (DB-side) any RUNNING instance whose backend reports it
    isn't actually running any more -- e.g. the host rebooted and lost
    every container, but the DB row never heard about it. reaper.py's
    sweep is purely time-based (expires_at) and can't catch this; the
    row would otherwise keep reporting "running" -- including through
    api/instances.py's idempotent reattach path, which is why that path
    also calls this same per-instance check before trusting a cached
    row -- until expires_at naturally catches up, which could be hours."""
    session = get_session()
    recovered = 0
    try:
        running = session.query(Instance).filter(Instance.status == InstanceStatus.RUNNING).all()
        for instance in running:
            if await _is_dead(instance):
                if await _recover(session, instance):
                    recovered += 1
        session.commit()
    finally:
        session.close()
    return recovered


async def _is_dead(instance: Instance) -> bool:
    try:
        backend = get_backend(instance.backend)
        real_status = await backend.status(instance)
    except Exception:
        logger.exception("health check: failed to query real status of instance %s", instance.id)
        return False  # unknown -- don't destroy on a transient query failure
    return real_status != "running"


async def _recover(session, instance: Instance) -> bool:
    # Marking DESTROYED here means "confirmed gone" -- a DinD outer
    # container that fails to die (Docker's own "did not receive an
    # exit event" after a force-kill, seen on legendary-ferrymans-relay)
    # can sit in a non-"running" status forever without actually being
    # torn down. Only mark destroyed once backend.destroy() itself
    # succeeds; on failure, leave status alone so the next sweep (and
    # any player-initiated DELETE retry, which also only short-circuits
    # on an already-DESTROYED row) keeps retrying the real teardown
    # instead of lying about it.
    try:
        backend = get_backend(instance.backend)
        await backend.destroy(instance)
    except Exception:
        logger.exception("health check: best-effort destroy failed for dead instance %s", instance.id)
        return False
    instance.status = InstanceStatus.DESTROYED
    instance.destroyed_at = utcnow()
    return True


async def run_forever() -> None:
    while True:
        try:
            count = await check_once()
            if count:
                logger.info("health check recovered %d dead instance(s)", count)
        except Exception:
            logger.exception("health check sweep failed")
        await asyncio.sleep(config.HEALTH_CHECK_INTERVAL_SECONDS)
