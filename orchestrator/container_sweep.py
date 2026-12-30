"""Periodic sweep that force-removes any real Docker container this
platform created (name prefix config.CONTAINER_NAME_PREFIX) whose ID
isn't the container_ref of any InstanceHost row belonging to a
non-DESTROYED, backend="docker" Instance.

Independent safety net alongside destroy()/reaper.py, for the case a
teardown call leaves a container running despite the DB saying it was
destroyed (confirmed possible in practice on 2026-12-21: one stray
fathomline-noob-chartserver container outlived its own instance's
DELETE). This sweep checks real Docker state against the DB instead of
trusting that destroy() always succeeds.

A container younger than CONTAINER_SWEEP_GRACE_SECONDS is never touched,
even if it doesn't match any live instance yet -- provisioning creates
the container, then starts it, then waits for readiness, and only after
all of that does the API endpoint commit its Instance/InstanceHost rows.
Without this grace period a sweep landing in that window would force-
remove a container that was never actually orphaned, just mid-provision.
"""
import asyncio
import logging

import docker

from . import config
from .models import Instance, InstanceStatus, get_session

logger = logging.getLogger("orchestrator.container_sweep")


def sweep_once() -> int:
    client = docker.from_env()
    session = get_session()
    removed = 0
    try:
        live_refs = {
            host.container_ref
            for instance in session.query(Instance).filter(
                Instance.status != InstanceStatus.DESTROYED,
                Instance.backend == "docker",
            )
            for host in instance.hosts
            if host.container_ref
        }
        for container in client.containers.list(all=True):
            if not container.name.startswith(config.CONTAINER_NAME_PREFIX):
                continue
            if container.id in live_refs:
                continue
            age_seconds = _container_age_seconds(container)
            if age_seconds is None or age_seconds < config.CONTAINER_SWEEP_GRACE_SECONDS:
                continue
            try:
                container.remove(force=True)
                removed += 1
                logger.warning(
                    "container_sweep: force-removed orphaned container %r (id=%s, age=%ds) -- "
                    "not referenced by any live instance",
                    container.name, container.short_id, age_seconds,
                )
            except docker.errors.NotFound:
                pass
    finally:
        session.close()
    return removed


def _container_age_seconds(container) -> float | None:
    from datetime import datetime, timezone

    created = container.attrs.get("Created")
    if not created:
        return None
    try:
        created_dt = datetime.fromisoformat(created.replace("Z", "+00:00"))
    except ValueError:
        return None
    return (datetime.now(timezone.utc) - created_dt).total_seconds()


async def run_forever() -> None:
    while True:
        try:
            count = await asyncio.to_thread(sweep_once)
            if count:
                logger.info("container_sweep: removed %d orphaned container(s)", count)
        except Exception:
            logger.exception("container_sweep failed")
        await asyncio.sleep(config.CONTAINER_SWEEP_INTERVAL_SECONDS)
