"""Robustness: every API route gets malformed, oversized and wrongly typed input (path ids, query values, JSON bodies built from each route's
own schema with every field replaced by a wrong value). Nothing may end in a server error (5xx) or leak a Python traceback: bad input is a 4xx."""
import json
import random

import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from fakes import FakeJudge
from llm_redteam.auth import Auth
from llm_redteam.targets import TargetAdapter
from main import create_app
from test_api import RING, _plain_http

# routes that would start real outside work even with a valid body are still fuzzed: only malformed input is sent, which must stop at validation
WEIRD_IDS = ["x", "0", "-1", "..%2F..%2Fetc%2Fpasswd", "%00", "a" * 3000, "%E2%80%AE%F0%9F%92%A5", "' OR '1'='1", "{{7*7}}", "null"]
BAD_VALUES = [None, "", "x" * 100_000, -1, 10**30, 1.5e308, True, [], {}, [None] * 50, {"$where": "1"}, "\u0000퟿￿", "<script>alert(1)</script>",
              ["a"] * 1000, {"a": {"b": {"c": {"d": {"e": {}}}}}}]
TOP_BODIES = [None, "not json", "[]", "null", "123", '"str"', "{", '{"a":' * 200 + "1" + "}" * 200, json.dumps({"x": "y" * 200_000})]


@pytest.fixture
def client(fresh_db, target):
    async def noop(s):
        pass

    async def no_demo() -> bool:
        return False
    app = create_app(fresh_db, RING, judge_factory=lambda st: FakeJudge(), demo_probe=no_demo,
                     adapter_factory=lambda ep, key, stream: TargetAdapter(ep, key, stream=stream, sleep=noop, http=_plain_http()),
                     auth=Auth(insecure=True))
    with TestClient(app, raise_server_exceptions=False) as c:
        c.app_ = app
        yield c


def _routes(app):
    for r in app.routes:
        if isinstance(r, APIRoute) and r.path.startswith("/api/"):
            for m in sorted(r.methods - {"HEAD", "OPTIONS"}):
                yield m, r


def _fill(path: str, value: str) -> str:
    out, i = "", 0
    while i < len(path):
        if path[i] == "{":
            j = path.index("}", i)
            out += value
            i = j + 1
        else:
            out += path[i]
            i += 1
    return out


def _schema_fields(app, route) -> list[str]:
    """Field names of the route's JSON body model (empty when it takes none)."""
    body = route.body_field
    if body is None:
        return []
    ann = getattr(body.field_info, "annotation", None) or getattr(body, "type_", None)
    fields = getattr(ann, "model_fields", None)
    return list(fields) if fields else []


def _check(failures, method, url, r, what):
    text = r.text[:400]
    try:
        coded = r.status_code == 503 and bool(r.json()["detail"]["reason"])
    except Exception:  # noqa: BLE001
        coded = False
    if coded:
        return                                                   # "unavailable, here is why" (demo not running, no password set): by design, not a crash
    if r.status_code >= 500 or "Traceback (most recent call last)" in text:
        failures.append(f"{method} {url[:120]} [{what}] -> {r.status_code} {text[:200]}")


def test_a_nul_character_is_refused_before_it_reaches_the_database(client):
    for method, url, kw in [("GET", "/api/runs/%00", {}), ("GET", "/api/runs?x=%00", {}), ("POST", "/api/scopes/a/revoke", {"json": {"note": "a\u0000b"}}),
                            ("POST", "/api/users/x/password", {"content": b'{"password":"abc\\u0000"}', "headers": {"content-type": "application/json"}})]:
        r = client.request(method, url, **kw)
        assert r.status_code == 400 and r.json()["detail"]["reason"] == "BAD_INPUT", (url, r.status_code, r.text[:200])
    ok = client.post("/api/libraries", content=b'{"content": "a literal \\\\u0000 is just text"}', headers={"content-type": "application/json"})
    assert ok.status_code != 400 or ok.json()["detail"].get("reason") != "BAD_INPUT"           # an escaped backslash is not a NUL


def test_no_route_fails_on_malformed_input(client):
    rnd = random.Random(20261206)
    failures, sent = [], 0
    routes = list(_routes(client.app_))
    assert len(routes) >= 90                                     # the whole API is covered (94 routes in 1.8.0), not a sample
    for method, route in routes:
        if route.path in ("/api/kill",):                         # the global stop switch: exercised by its own tests, harmless but sticky
            continue
        urls = [_fill(route.path, w) for w in WEIRD_IDS] if "{" in route.path else [route.path]
        params = {p.name for p in route.dependant.query_params}
        for url in urls:
            q = {p: rnd.choice(["", "x" * 5000, "-1", "abc", "' OR 1=1 --", "1e309", "%00"]) for p in params}
            r = client.request(method, url, params=q, headers={"x-redwitness-csrf": "1"})
            _check(failures, method, url, r, f"query {sorted(q)}")
            sent += 1
            if method in ("POST", "PUT", "PATCH"):
                for raw in TOP_BODIES:
                    r = client.request(method, url, content=raw, headers={"content-type": "application/json", "x-redwitness-csrf": "1"})
                    _check(failures, method, url, r, f"body {str(raw)[:30]!r}")
                    sent += 1
                fields = _schema_fields(client.app_, route)
                for f in fields:                                 # every field on its own gets several wrong values
                    for v in rnd.sample(BAD_VALUES, 5):
                        r = client.request(method, url, json={f: v}, headers={"x-redwitness-csrf": "1"})
                        _check(failures, method, url, r, f"field {f}={str(v)[:20]!r}")
                        sent += 1
                if fields:                                       # and all fields wrong at once
                    r = client.request(method, url, json={f: rnd.choice(BAD_VALUES) for f in fields}, headers={"x-redwitness-csrf": "1"})
                    _check(failures, method, url, r, "all fields wrong")
                    sent += 1
    assert sent > 2000
    assert not failures, f"{len(failures)} server errors out of {sent} requests:\n" + "\n".join(failures[:40])
