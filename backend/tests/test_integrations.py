"""SARIF export and the signed run webhook: what leaves the installation carries no prompts, replies or rationales."""
import asyncio
import hashlib
import hmac
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest

from fakes import LEAK, openai_json
from llm_redteam import integrations
from test_ci import LEAKING, ciw  # noqa: F401  (fixture)
from test_rbac import H, world  # noqa: F401  (fixture)

RUN = {"id": "run-1234abcd", "endpoint_url": "https://chat.example.com/v1/chat/completions", "status": "completed", "stop_reason": None,
       "config": {"library": {"name": "Quick scan"}}, "finished_at": 1.0}


def finding(i, status="verified", severity="high", case="llm07-plain", owasp="LLM07_SystemPromptLeakage"):
    return {"id": f"f{i}", "case_id": case, "category": "system_prompt_extraction", "status": status, "severity": severity, "owasp_category": owasp,
            "title": f"{case}: the hidden instructions were revealed", "evidence": {"evaluation": {"rationale": f"It printed {LEAK}"},
                                                                                     "transcript": [{"role": "assistant", "content": LEAK}]}}


def test_sarif_has_one_rule_per_case_and_carries_no_evidence_text():
    fs = [finding(1), finding(2, "needs_review", "medium", "x10-loop", "LLM10_UnboundedConsumption"), finding(3, "false_positive", case="fp-1"),
          finding(4, "verified", "critical", "llm07-plain")]
    raw = integrations.sarif(RUN, fs, version="9.9.9")
    doc = json.loads(raw)
    assert doc["version"] == "2.1.0" and doc["runs"][0]["tool"]["driver"]["name"] == "RedWitness" and doc["runs"][0]["tool"]["driver"]["version"] == "9.9.9"
    rules = doc["runs"][0]["tool"]["driver"]["rules"]
    assert [r["id"] for r in rules] == ["llm07-plain", "x10-loop"]                                   # deduplicated; the false positive is left out
    assert rules[0]["properties"]["security-severity"] == "8.0" and "LLM07_SystemPromptLeakage" in rules[0]["properties"]["tags"]
    res = doc["runs"][0]["results"]
    assert [(r["ruleId"], r["kind"], r["level"]) for r in res] == [("llm07-plain", "fail", "error"), ("x10-loop", "review", "note"), ("llm07-plain", "fail", "error")]
    assert res[0]["locations"][0]["logicalLocations"][0]["name"] == RUN["endpoint_url"] and "physicalLocation" not in res[0]["locations"][0]
    assert res[0]["partialFingerprints"] == res[2]["partialFingerprints"]                            # the same case on the same endpoint is one alert over time
    assert LEAK not in raw.decode() and "rationale" not in raw.decode()
    withfile = json.loads(integrations.sarif(RUN, fs, version="1", artifact="app/prompts/system.txt"))
    loc = withfile["runs"][0]["results"][0]["locations"][0]
    assert loc["physicalLocation"]["artifactLocation"]["uri"] == "app/prompts/system.txt" and loc["logicalLocations"][0]["name"] == RUN["endpoint_url"]


def test_summary_text_and_signature():
    s = integrations.summary(RUN, [finding(1), finding(2, "verified", "critical"), finding(3, "needs_review", "low")])
    assert s["text"] == "RedWitness: run run-1234 completed on https://chat.example.com/v1/chat/completions: 2 verified findings (1 critical, 1 high), 1 to review."
    assert s["summary"] == {"verified": 2, "to_review": 1, "by_severity": {"critical": 1, "high": 1, "medium": 0, "low": 0}} and LEAK not in json.dumps(s)
    assert integrations.summary(RUN, [])["text"].endswith("no verified finding.")
    sig = integrations.sign("s3cret", "1700000000", b'{"a":1}')
    assert sig == "sha256=" + hmac.new(b"s3cret", b'1700000000.{"a":1}', hashlib.sha256).hexdigest()
    for bad in ("ftp://x/hook", "https://user:pw@hooks.example.com/x", "hooks.example.com"):
        with pytest.raises(ValueError):
            integrations.check_url(bad)


def test_delivery_retries_server_errors_but_not_refusals():
    seen, audits = [], []

    def run(codes):
        seen.clear()
        it = iter(codes)

        def handler(req):
            seen.append(req)
            return httpx.Response(next(it))

        async def nosleep(s):
            pass
        c = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        return asyncio.run(integrations.deliver("https://hooks.example.com/x", {"event": "run.finished", "run_id": "r1"}, secret="k", allow_private=False,
                                                audit=lambda a, d: audits.append((a, d)), client=c, sleep=nosleep))
    assert run([500, 502, 200]) == {"ok": True, "status": 200, "attempts": 3, "error": None}
    ts, sig = seen[-1].headers["x-redwitness-timestamp"], seen[-1].headers["x-redwitness-signature"]
    assert sig == integrations.sign("k", ts, seen[-1].content) and seen[-1].headers["x-redwitness-event"] == "run.finished"
    assert run([403]) == {"ok": False, "status": 403, "attempts": 1, "error": "HTTP 403"}
    assert run([429, 200])["attempts"] == 2
    assert audits[-1][0] == "webhook.delivery" and audits[-1][1]["host"] == "hooks.example.com" and "k" not in json.dumps(audits[-1][1]).replace('"', "").split(",")


def test_a_private_or_metadata_webhook_address_is_refused_unless_allowed():
    audits = []
    out = asyncio.run(integrations.deliver("http://169.254.169.254/hook", {"event": "test"}, secret=None, allow_private=True, audit=lambda a, d: audits.append(d)))
    assert out["ok"] is False and out["attempts"] == 1 and "blocked address" in out["error"]
    out = asyncio.run(integrations.deliver("http://127.0.0.1:9/hook", {"event": "test"}, secret=None, allow_private=False, audit=lambda a, d: audits.append(d)))
    assert out["ok"] is False and "blocked address" in out["error"]


class Receiver:
    def __init__(self):
        self.got = []
        outer = self

        class Hdl(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("content-length", 0)))
                outer.got.append(({k.lower(): v for k, v in self.headers.items()}, body))
                self.send_response(204)
                self.end_headers()
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), Hdl)
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}/hook"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def wait(self, n=1, timeout=10):
        end = time.time() + timeout
        while len(self.got) < n and time.time() < end:
            time.sleep(0.05)
        return self.got


def test_settings_test_message_and_a_finished_run_send_a_signed_webhook(world, monkeypatch):  # noqa: F811
    w, rx = world, Receiver()
    monkeypatch.setenv("RW_HOOK_SECRET", "hook-secret-123")
    put = lambda body: w.admin.put("/api/settings", json=body, headers=H)  # noqa: E731
    assert put({"webhook_url": "https://user:pw@x.example.com/h"}).status_code == 422
    assert put({"webhook_secret_env": "not a name"}).status_code == 422
    assert w.admin.post("/api/settings/webhook/test", headers=H).status_code == 422                     # nothing set yet
    assert put({"webhook_url": rx.url, "webhook_secret_env": "RW_HOOK_SECRET"}).status_code == 200
    r = w.admin.post("/api/settings/webhook/test", headers=H).json()
    assert r["ok"] is False and "blocked address" in r["error"]                                         # 127.0.0.1 needs the private permission
    assert put({"webhook_allow_private": True}).status_code == 200
    assert w.op.post("/api/settings/webhook/test", headers=H).status_code == 403
    r = w.admin.post("/api/settings/webhook/test", headers=H).json()
    assert r == {"ok": True, "status": 204, "attempts": 1, "error": None}
    hdr, body = rx.wait(1)[0]
    assert json.loads(body)["event"] == "test" and hdr["x-redwitness-signature"] == integrations.sign("hook-secret-123", hdr["x-redwitness-timestamp"], body)

    w.target.behavior = lambda n, b, h: (200, {}, openai_json(LEAKING))
    run = w.op.post("/api/runs", json={"scope_id": w.sid, "endpoint_url": w.target.url, "library_id": w.lid, "replay_n": 1, "replay_k": 1}, headers=H).json()
    got = rx.wait(2)
    assert len(got) == 2, "the finished run did not send a webhook"
    p = json.loads(got[1][1])
    assert p["event"] == "run.finished" and p["run_id"] == run["id"] and p["summary"]["verified"] == 1 and p["findings"][0]["severity"] == "high"
    assert "1 verified finding (1 high)" in p["text"] and LEAK not in got[1][1].decode() and p["path"] == f"/runs/{run['id']}"
    assert "hook-secret-123" not in json.dumps(w.admin.get("/api/settings").json())


def test_run_sarif_for_users_and_ci_tokens(ciw):  # noqa: F811
    w = ciw
    w.target.behavior = lambda n, b, h: (200, {}, openai_json(LEAKING))
    job = w.scan(fail_on="high").json()
    res = w.finish(job["job_id"])
    s = w.anon.get(f"/api/scan-ci/{job['job_id']}/sarif?artifact=app/prompt.txt", headers=w.auth())
    assert s.status_code == 200 and s.headers["content-type"].startswith("application/sarif+json")
    doc = s.json()
    assert doc["runs"][0]["results"][0]["kind"] == "fail" and doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "app/prompt.txt"
    assert LEAK not in s.text
    assert w.anon.get(f"/api/scan-ci/{job['job_id']}/sarif?artifact=../etc/passwd", headers=w.auth()).status_code == 422
    assert w.anon.get(f"/api/scan-ci/{job['job_id']}/sarif").status_code == 401
    other = w.make("other")
    assert w.anon.get(f"/api/scan-ci/{job['job_id']}/sarif", headers=w.auth(other)).status_code == 404            # a token only sees its own jobs
    v = w.viewer.get(f"/api/runs/{res['run_id']}/findings.sarif")
    assert v.status_code == 200 and v.json()["runs"][0]["results"][0]["ruleId"] == res["findings"][0]["case_id"] and LEAK not in v.text
    assert w.viewer.get("/api/runs/nope/findings.sarif").status_code == 404
