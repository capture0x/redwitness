"""Access matrix over EVERY API route, through real sign-in sessions: no session -> 401, a role below the route's role -> 403, a state-changing
request without the CSRF header -> 403, and a role that is allowed is never refused by the identity check. The route list is read from the
app, so a new route is covered the moment it is added; the role each route needs is the one in llm_redteam/auth.py (default deny: admin)."""
import re
import uuid

import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from fakes import FakeJudge
from llm_redteam.auth import OPEN_PATHS, RANK, Auth, required_role
from llm_redteam.signing import Keyring
from main import create_app

PW = "correct-password-123"
CSRF = {"x-redwitness-csrf": "1"}
USERS = {"viewer": "viewer-password-123", "operator": "operator-password-123"}
ID = str(uuid.uuid4())
MUTATING = {"POST", "PUT", "PATCH", "DELETE"}


def _routes(app):
    out = []
    for r in app.routes:
        if isinstance(r, APIRoute) and r.path.startswith("/api/"):
            path = re.sub(r"\{[^}]+\}", ID, r.path)
            for m in sorted(r.methods - {"HEAD", "OPTIONS"}):
                out.append((m, path, r.path))
    return out


@pytest.fixture(scope="module")
def matrix(tmp_path_factory, pg_server):
    import psycopg
    dsn_admin = pg_server
    name = "access_" + uuid.uuid4().hex[:8]
    with psycopg.connect(dsn_admin, autocommit=True) as c:
        c.execute(f'CREATE DATABASE "{name}"')
    dsn = dsn_admin.rsplit("/", 1)[0] + "/" + name
    app = create_app(dsn, Keyring({"k1": bytes(range(32))}, "k1"), judge_factory=lambda s: FakeJudge(), auth=Auth(PW))
    with TestClient(app) as admin:
        assert admin.post("/api/auth/login", json={"username": "admin", "password": PW}).status_code == 200
        clients = {"admin": admin, "anon": TestClient(app)}
        for role, pw in USERS.items():
            assert admin.post("/api/users", json={"username": role + "1", "password": pw, "role": role}, headers=CSRF).status_code == 201
            c = TestClient(app)
            assert c.post("/api/auth/login", json={"username": role + "1", "password": pw}).status_code == 200
            clients[role] = c
        yield app, clients
    with psycopg.connect(dsn_admin, autocommit=True) as c:
        c.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')


def _call(client, method, path, csrf=True):
    kw = {"headers": CSRF if csrf else {}}
    if method in MUTATING and method != "DELETE":
        kw["json"] = {}
    return client.request(method, path, **kw)


def _is_open(path):
    return path in OPEN_PATHS


def _is_ci(path):
    """CI routes take only a CI API token (Authorization: Bearer), never a browser session, so they are not reachable by a forged request."""
    return path == "/api/scan-ci" or path.startswith("/api/scan-ci/")


def test_ci_routes_refuse_every_browser_session(matrix):
    app, cl = matrix
    ci = [(m, p) for m, p, _ in _routes(app) if _is_ci(p)]
    assert ci
    for who in ("anon", "viewer", "operator", "admin"):
        for m, p in ci:
            r = _call(cl[who], m, p)
            assert r.status_code == 401 and r.json()["detail"]["reason"] == "CI_AUTH", (who, m, p, r.status_code)


def test_every_route_needs_a_session(matrix):
    app, cl = matrix
    routes = _routes(app)
    assert len(routes) >= 90
    wrong = [(m, tpl, r.status_code) for m, p, tpl in routes if not _is_open(p)
             for r in [_call(cl["anon"], m, p)] if r.status_code != 401]
    assert not wrong, f"answered without a session: {wrong}"


@pytest.mark.parametrize("role", ["viewer", "operator"])
def test_each_role_gets_exactly_its_routes(matrix, role):
    app, cl = matrix
    too_much, refused = [], []
    for m, p, tpl in _routes(app):
        if _is_open(p) or _is_ci(p):
            continue
        need = required_role(m, p)
        r = _call(cl[role], m, p)
        if RANK[role] < RANK[need]:
            if r.status_code != 403 or r.json()["detail"]["reason"] != "ACCESS_DENIED":
                too_much.append((m, tpl, need, r.status_code))
        elif r.status_code in (401, 403) and (r.json().get("detail") or {}).get("reason") in ("AUTH", "ACCESS_DENIED"):
            refused.append((m, tpl, r.status_code, r.json()))
    assert not too_much, f"{role} reached routes above its role: {too_much}"
    assert not refused, f"{role} was refused routes it may use: {refused}"


@pytest.mark.parametrize("role", ["viewer", "operator", "admin"])
def test_no_state_change_without_the_csrf_header(matrix, role):
    app, cl = matrix
    passed = [(m, tpl, r.status_code) for m, p, tpl in _routes(app) if m in MUTATING and not _is_open(p) and not _is_ci(p)
              for r in [_call(cl[role], m, p, csrf=False)] if r.status_code != 403]
    assert not passed, f"state-changing requests accepted without the CSRF header ({role}): {passed}"


def test_the_matrix_never_errors(matrix):
    """Everything above, again for admin with the header: each route answers with a coded status, never a server error."""
    app, cl = matrix
    errors = []
    for m, p, tpl in _routes(app):
        if m in MUTATING and tpl in ("/api/auth/logout", "/api/stop", "/api/kill"):
            continue                                            # would end the admin session or stop everything; covered elsewhere
        r = _call(cl["admin"], m, p)
        if r.status_code >= 500 and not (r.status_code == 503 and isinstance(r.json().get("detail"), dict)):
            errors.append((m, tpl, r.status_code))
    assert not errors, errors
