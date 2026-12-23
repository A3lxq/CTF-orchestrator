"""bonus-winlogin-bypass -- the platform's one VM-only box (see its own
repo's README for why: there is no containerized equivalent of
bypassing a Windows GUI login screen). This test covers only the
orchestrator-side wiring added for it -- BoxSpec.vm_only, enforced at
the API layer in orchestrator/api/instances.py -- not the box's own
flag chain, which is built and independently verified against a real
Windows install; see its own repo's README and LIVE-WALKTHROUGH.md.

Unlike BoxSpec.kubernetes_only (which rejects exactly one backend),
vm_only must reject EVERY backend request for this box_id -- there is
no backend it's allowed to run on at all. Both are checked here.
"""
import os

import requests

BASE_URL = os.environ.get("ORCHESTRATOR_TEST_URL", "http://127.0.0.1:9100")
BOX_ID = "bonus-winlogin-bypass"


def test_docker_backend_rejected():
    r = requests.post(
        f"{BASE_URL}/instances",
        json={"team_id": 999990001, "box_id": BOX_ID, "team_secret": "irrelevant", "backend": "docker"},
    )
    assert r.status_code == 400
    assert "vm-only" in r.json()["detail"].lower()


def test_kubernetes_backend_also_rejected():
    r = requests.post(
        f"{BASE_URL}/instances",
        json={"team_id": 999990002, "box_id": BOX_ID, "team_secret": "irrelevant", "backend": "kubernetes"},
    )
    assert r.status_code == 400
    assert "vm-only" in r.json()["detail"].lower()
