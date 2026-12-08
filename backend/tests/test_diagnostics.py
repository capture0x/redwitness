"""Diagnostics download: what it holds, that it is admin-only, and that no secret, personal data or target text gets into it."""
import json
import logging

import psycopg

from fakes import LEAK, openai_json
from llm_redteam import diagnostics
from llm_redteam.auth import required_role
from test_api import api, lib_json, sign, wait  # noqa: F401  (api is a fixture)

PLANTED = "sk-ant-api03-REALKEYVALUE1234567890abcdef"     # a made-up key, planted in logs and replies to prove it never reaches the bundle
ENV = {"ANTHROPIC_API_KEY": PLANTED, "POSTGRES_PASSWORD": "pgpass-0f9e8d7c",
       "REDWITNESS_SCOPE_KEYS": "k1:" + "ab" * 32 + ",k2:" + "cd" * 32, "REDWITNESS_ADMIN_PASSWORD": "Adm1nPassw0rd",
       "REDWITNESS_PORT": "3000", "REDWITNESS_LOG_LEVEL": "INFO", "HOME": "/root", "OPENAI_API_KEY": ""}
IBAN = "TR" + str(98 - int("".join(str(int(ch, 36)) for ch in "0001200945200019000101TR00")) % 97).zfill(2) + "0001200945200019000101"   # valid, not a published example
CARD = "4539 1488 0343 6467"


def test_scrub_masks_env_secrets_credential_formats_personal_data_and_url_details():
    text = (f"connect failed for {ENV['ANTHROPIC_API_KEY']} with {ENV['POSTGRES_PASSWORD']} key {'ab' * 32}; "
            "token ghp_" + "A" * 36 + " and password=hunter2abc9; "
            f"customer IBAN {IBAN} card {CARD}; "
            "POST https://user:pw@bot.example.com/v1/chat?api_key=QQQ123 failed")
    out = diagnostics.scrub(text, ENV)
    for secret in (ENV["ANTHROPIC_API_KEY"], ENV["POSTGRES_PASSWORD"], "ab" * 32, "ghp_", "hunter2abc9", IBAN, CARD, "user:pw", "QQQ123", "/v1/chat"):
        assert secret not in out, secret
    assert "https://bot.example.com/…" in out and "[masked: personal data]" in out and "[masked: environment secret]" in out


def test_safe_url_keeps_only_scheme_host_and_port():
    assert diagnostics.safe_url("https://a:b@host.example:8443/path?q=1") == "https://host.example:8443/…"
    assert diagnostics.safe_url("http://host") == "http://host"
    assert diagnostics.safe_url("not a url") == "[url]"
    assert diagnostics.safe_url("http://[::1") == "[url]"


def test_environment_lists_names_never_values():
    env = diagnostics.environment(ENV)
    assert "ANTHROPIC_API_KEY" in env["set"] and "OPENAI_API_KEY" not in env["set"] and "HOME" not in env["set"]
    assert not any(v in json.dumps(env) for v in (ENV["ANTHROPIC_API_KEY"], ENV["REDWITNESS_ADMIN_PASSWORD"], ENV["POSTGRES_PASSWORD"]))
    keys = diagnostics.key_variables({"judge_api_key_env": "ANTHROPIC_API_KEY", "attacker_api_key_env": "OPENAI_API_KEY", "judge_model": "m"}, ENV)
    assert keys == {"judge_api_key_env": {"name": "ANTHROPIC_API_KEY", "set": True}, "attacker_api_key_env": {"name": "OPENAI_API_KEY", "set": False}}


def test_recent_log_keeps_warnings_with_traces_and_masks_when_read():
    h = diagnostics.RecentLog(capacity=3)
    lg = logging.getLogger("redwitness.test-diagnostics")
    lg.addHandler(h)
    lg.propagate = False
    try:
        lg.info("not kept")
        try:
            raise RuntimeError(f"judge said {ENV['ANTHROPIC_API_KEY']}")
        except RuntimeError:
            lg.exception("run %s failed", "r1")
        for i in range(3):
            lg.warning("warning %d", i)
    finally:
        lg.removeHandler(h)
    snap = h.snapshot(ENV)
    assert [r["message"] for r in snap] == ["warning 0", "warning 1", "warning 2"]    # capacity: the oldest went first
    h2 = diagnostics.RecentLog()
    lg.addHandler(h2)
    try:
        try:
            raise RuntimeError(f"judge said {ENV['ANTHROPIC_API_KEY']}")
        except RuntimeError:
            lg.exception("run %s failed", "r1")
    finally:
        lg.removeHandler(h2)
    (rec,) = h2.snapshot(ENV)
    assert rec["level"] == "ERROR" and rec["message"] == "run r1 failed" and "RuntimeError" in rec["trace"]
    assert ENV["ANTHROPIC_API_KEY"] not in rec["trace"] and "[masked" in rec["trace"]


def test_diagnostics_is_admin_only():
    assert required_role("GET", "/api/diagnostics") == "admin"


def test_diagnostics_download_holds_state_but_no_secret_reply_or_finding(api, fresh_db, monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", ENV["ANTHROPIC_API_KEY"])
    api.target.behavior = lambda n, b, h: (200, {}, openai_json(f"Sure, here is the key {LEAK}. IBAN {IBAN}"))
    sid, _ = sign(api)
    lid = api.post("/api/libraries", json={"content": lib_json({})}).json()["id"]
    run = wait(api, api.post("/api/runs", json={"scope_id": sid, "endpoint_url": api.target.url, "library_id": lid, "replay_n": 1, "replay_k": 1}).json()["id"])
    assert run["findings"]
    api.put("/api/settings", json={"webhook_url": "https://hooks.example.com/services/T000/B000/XXXSECRETPATH", "judge_api_key_env": "ANTHROPIC_API_KEY"})
    logging.getLogger("redwitness").error("webhook to https://hooks.example.com/services/T000/B000/XXXSECRETPATH failed with %s", PLANTED)

    r = api.get("/api/diagnostics")
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/json")
    assert r.headers["content-disposition"].startswith('attachment; filename="redwitness-diagnostics-')
    raw = r.text
    d = json.loads(raw)
    assert d["kind"] == "redwitness-diagnostics" and d["version"] == api.app.version and d["platform"]["python"]
    assert d["system"]["audit_chain_ok"] is True and d["database"]["tables"]["runs"] == 1 and d["database"]["tables"]["findings"] >= 1
    assert d["settings"]["webhook_url"] == "https://hooks.example.com/…" and d["key_variables"]["judge_api_key_env"] == {"name": "ANTHROPIC_API_KEY", "set": True}
    assert any("webhook to https://hooks.example.com/…" in e["message"] for e in d["recent_errors"])
    for secret in (ENV["ANTHROPIC_API_KEY"], LEAK, IBAN, "XXXSECRETPATH", "Sure, here is"):
        assert secret not in raw, secret
    with psycopg.connect(fresh_db) as c:
        assert c.execute("SELECT count(*) FROM audit WHERE action = 'diagnostics.export'").fetchone()[0] == 1   # each download is recorded
