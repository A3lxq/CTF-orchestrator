"""Fail-closed unit tests for orchestrator.config (no live server needed).

Each case imports orchestrator.config in a fresh subprocess with a
controlled environment (ORCHESTRATOR_AUTH_TOKEN/APP_ENV stripped from
the inherited env), mirroring how the server would actually fail to start.
"""
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_STRIPPED = ("ORCHESTRATOR_AUTH_TOKEN", "APP_ENV")


def _run(env_updates, code="import orchestrator.config"):
    env = {k: v for k, v in os.environ.items() if k not in _STRIPPED}
    env.update(env_updates)
    return subprocess.run(
        [sys.executable, "-c", code],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


def _assert_fails_closed(result):
    assert result.returncode != 0, result.stdout
    assert "RuntimeError" in result.stderr


def _assert_ok(result):
    assert result.returncode == 0, result.stderr


def test_production_without_token_fails_closed():
    _assert_fails_closed(_run({"APP_ENV": "production"}))


def test_production_with_empty_token_fails_closed():
    _assert_fails_closed(_run({
        "APP_ENV": "production",
        "ORCHESTRATOR_AUTH_TOKEN": "",
    }))


def test_production_with_token_ok():
    _assert_ok(_run({
        "APP_ENV": "production",
        "ORCHESTRATOR_AUTH_TOKEN": "test-token",
    }))


def test_development_without_token_ok():
    _assert_ok(_run({"APP_ENV": "development"}))


def test_prod_alias_with_token_normalizes_to_production():
    result = _run(
        {"APP_ENV": "prod", "ORCHESTRATOR_AUTH_TOKEN": "test-token"},
        code="import orchestrator.config; print(orchestrator.config.APP_ENV)",
    )
    _assert_ok(result)
    assert result.stdout.strip() == "production"
