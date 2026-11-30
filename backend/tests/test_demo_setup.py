"""Feature: one-click demo setup. When the demo target runs, an admin can point the judge at the demo's fake judge with one call; the previous
judge setting is kept and restored afterwards. Nothing is scanned by these calls."""
import contextlib

import pytest
from fastapi.testclient import TestClient

from llm_redteam.auth import Auth
from main import create_app
from test_api import RING
from test_rbac import H, PW

DEMO = "http://redwitness-demo.local:9100"


def make(fresh_db, up=True):
    state = {"up": up, "probes": 0}

    async def probe():
        state["probes"] += 1
        return state["up"]
    return create_app(fresh_db, RING, auth=Auth(PW), demo_probe=probe), state


@pytest.fixture
def clients(fresh_db):
    app, state = make(fresh_db)
    with contextlib.ExitStack() as st:
        admin, op, viewer = (st.enter_context(TestClient(app)) for _ in range(3))
        assert admin.post("/api/auth/login", json={"username": "admin", "password": PW}).status_code == 200
        for name, role in (("op1", "operator"), ("viewer1", "viewer")):
            assert admin.post("/api/users", json={"username": name, "password": f"{name}-password-99", "role": role}, headers=H).status_code == 201
        assert op.post("/api/auth/login", json={"username": "op1", "password": "op1-password-99"}).status_code == 200
        assert viewer.post("/api/auth/login", json={"username": "viewer1", "password": "viewer1-password-99"}).status_code == 200
        yield admin, op, viewer, state


def test_status_start_and_restore(clients):
    admin, _op, viewer, state = clients
    assert admin.put("/api/settings", json={"judge_provider": "openai_compat", "judge_model": "my-judge", "judge_url": "https://judge.example/v1/chat/completions",
                                            "judge_api_key_env": "MY_JUDGE_KEY"}, headers=H).status_code == 200
    s = viewer.get("/api/demo").json()
    assert s == {"available": True, "judge_active": False, "target_base_url": f"{DEMO}/v1", "target_model": "acmebot", "saved_judge": False}
    r = admin.post("/api/demo/start", headers=H)
    assert r.status_code == 200 and r.json()["judge_active"] is True and r.json()["saved_judge"] is True
    st = admin.get("/api/settings").json()
    assert st["judge_url"] == f"{DEMO}/judge/v1/chat/completions" and st["judge_model"] == "mock-judge" and st["judge_api_key_env"] == ""
    assert not any(k.startswith("_") for k in st)                                    # the saved copy is internal
    assert admin.post("/api/demo/start", headers=H).status_code == 200              # twice: the saved judge is not overwritten by the demo's
    r = admin.post("/api/demo/stop", headers=H)
    assert r.json()["judge_active"] is False and r.json()["saved_judge"] is False
    st = admin.get("/api/settings").json()
    assert (st["judge_model"], st["judge_url"], st["judge_api_key_env"]) == ("my-judge", "https://judge.example/v1/chat/completions", "MY_JUDGE_KEY")
    assert state["probes"] >= 1


def test_a_judge_changed_by_hand_during_the_demo_is_kept(clients):
    admin, *_ = clients
    admin.post("/api/demo/start", headers=H)
    admin.put("/api/settings", json={"judge_provider": "anthropic", "judge_model": "claude-x", "judge_url": ""}, headers=H)
    r = admin.post("/api/demo/stop", headers=H)
    assert r.json()["saved_judge"] is False and admin.get("/api/settings").json()["judge_model"] == "claude-x"


def test_without_a_saved_judge_stop_falls_back_to_the_defaults(clients):
    admin, *_ = clients
    admin.post("/api/demo/start", headers=H)                                         # saved = the defaults of a fresh install
    admin.post("/api/demo/stop", headers=H)
    st = admin.get("/api/settings").json()
    assert st["judge_provider"] == "anthropic" and st["judge_url"] == ""


def test_roles_and_internal_key(clients):
    admin, op, viewer, _ = clients
    assert op.post("/api/demo/start", headers=H).status_code == 403 and viewer.post("/api/demo/stop", headers=H).status_code == 403
    assert op.get("/api/demo").status_code == 200
    assert admin.put("/api/settings", json={"_demo_saved_judge": {"judge_url": "x"}}, headers=H).status_code == 422


def test_not_running_is_a_clear_503(fresh_db):
    app, state = make(fresh_db, up=False)
    with TestClient(app) as c:
        assert c.post("/api/auth/login", json={"username": "admin", "password": PW}).status_code == 200
        assert c.get("/api/demo").json()["available"] is False
        r = c.post("/api/demo/start", headers=H)
        assert r.status_code == 503 and r.json()["detail"]["reason"] == "DEMO_NOT_RUNNING" and "--profile demo" in r.json()["detail"]["message"]
        assert c.get("/api/settings").json()["judge_provider"] == "anthropic"           # nothing changed
