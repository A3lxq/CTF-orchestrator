"""Unit tests for orchestrator.health_check's dead-instance recovery (no live
server needed -- exercises the real DB + health_check module directly against
a disposable SQLite file, same pattern as test_unit_auth_failclosed.py).

Regression coverage for a real bug found during a live 12-team simulation:
a DinD outer container that fails to die (Docker's own "tried to kill
container, but did not receive an exit event" after a force-kill, hit on
legendary-ferrymans-relay) got falsely marked DESTROYED in the DB even
though the best-effort re-destroy attempt itself failed, leaking a live
container with no player-side recovery path.
"""
import asyncio
import os
import sys
import uuid
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

import pytest

ROOT = Path(__file__).resolve().parent.parent
os.environ.setdefault("APP_ENV", "development")


@pytest.fixture()
def db_session(tmp_path, monkeypatch):
    db_path = tmp_path / f"health_check_{uuid.uuid4().hex}.db"
    monkeypatch.setenv("ORCHESTRATOR_DATABASE_URL", f"sqlite:///{db_path}")
    for mod in list(sys.modules):
        if mod == "orchestrator" or mod.startswith("orchestrator."):
            del sys.modules[mod]
    from orchestrator import models

    models.Base.metadata.create_all(models._engine)
    yield models


def _make_instance(models, **overrides):
    from orchestrator.models import Instance, InstanceStatus, get_session, utcnow

    session = get_session()
    kwargs = dict(
        id=f"test-{uuid.uuid4().hex[:8]}",
        team_id=1,
        box_id="legendary-ferrymans-relay",
        backend="docker",
        network_name="net-test",
        status=InstanceStatus.RUNNING,
        expires_at=utcnow() + timedelta(minutes=30),
    )
    kwargs.update(overrides)
    inst = Instance(**kwargs)
    session.add(inst)
    session.commit()
    instance_id = inst.id
    session.close()
    return instance_id


class _FailingBackend:
    async def status(self, instance):
        return "error"  # e.g. Docker's "Dead" state after a stuck force-kill

    async def destroy(self, instance):
        raise RuntimeError("could not kill container: tried to kill container, but did not receive an exit event")


class _SucceedingBackend:
    async def status(self, instance):
        return "exited"

    async def destroy(self, instance):
        return None


def test_failed_destroy_does_not_mark_destroyed(db_session):
    from orchestrator import health_check
    from orchestrator.models import Instance, InstanceStatus, get_session

    instance_id = _make_instance(db_session)

    with patch("orchestrator.health_check.get_backend", return_value=_FailingBackend()):
        recovered = asyncio.run(health_check.check_once())

    assert recovered == 0, "a failed best-effort destroy must not be counted as recovered"

    session = get_session()
    row = session.get(Instance, instance_id)
    assert row.status == InstanceStatus.RUNNING, (
        "instance must stay RUNNING (not DESTROYED) when the real container "
        "could not actually be torn down, so the next sweep and any player "
        "DELETE retry both keep attempting the real teardown"
    )
    assert row.destroyed_at is None
    session.close()


def test_successful_destroy_still_marks_destroyed(db_session):
    from orchestrator import health_check
    from orchestrator.models import Instance, InstanceStatus, get_session

    instance_id = _make_instance(db_session)

    with patch("orchestrator.health_check.get_backend", return_value=_SucceedingBackend()):
        recovered = asyncio.run(health_check.check_once())

    assert recovered == 1

    session = get_session()
    row = session.get(Instance, instance_id)
    assert row.status == InstanceStatus.DESTROYED
    assert row.destroyed_at is not None
    session.close()


def test_running_container_is_left_alone(db_session):
    from orchestrator import health_check
    from orchestrator.models import Instance, InstanceStatus, get_session

    instance_id = _make_instance(db_session)

    class _RunningBackend:
        async def status(self, instance):
            return "running"

        async def destroy(self, instance):
            raise AssertionError("destroy() must not be called for a genuinely running instance")

    with patch("orchestrator.health_check.get_backend", return_value=_RunningBackend()):
        recovered = asyncio.run(health_check.check_once())

    assert recovered == 0
    session = get_session()
    row = session.get(Instance, instance_id)
    assert row.status == InstanceStatus.RUNNING
    session.close()
