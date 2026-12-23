"""
Pipeline and chat-ops integrations: SARIF export and a signed webhook when a run finishes.

Both carry NO prompts, target responses, judge rationales or evidence quotes: a rationale can repeat a leaked secret, and these outputs leave the
installation (a SARIF file is uploaded to a code-scanning service, a webhook goes to a chat channel). They carry ids, titles, the OWASP category,
the severity and the status; the details stay in the UI.

SARIF 2.1.0: one rule per test case, one result per finding (false positives left out). Verified findings are `fail` results with a level from the
severity; unstable / needs-review findings are `review` results at level `note`. GitHub code scanning needs a file location: pass `artifact` (a
path in your repository, for example the prompt or config of the tested app) and every result points at it; without it the results carry a
logical location (the endpoint) only.

Webhook: POST JSON with a `text` summary (Slack, Mattermost and Teams incoming webhooks show it as is) plus structured fields. When a secret is
configured (the NAME of an environment variable, like API keys: the value is never stored) the request carries
  X-RedWitness-Timestamp: <unix seconds>      X-RedWitness-Signature: sha256=<hex HMAC-SHA256 of "<timestamp>.<body>">
so the receiver can check origin and freshness. Delivery: up to 3 attempts, 10 s timeout each, no redirects; private addresses only with
`webhook_allow_private`; cloud metadata addresses are always refused.
"""
import asyncio
import hashlib
import hmac
import json
import time
import uuid
from urllib.parse import urlsplit

from .risk import coverage

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "1.0"}
REPORTED = ("verified", "unstable", "needs_review", "candidate")
MAX_FINDINGS_IN_HOOK = 50


def _owasp_label(o: str | None) -> str:
    return (o or "").replace("_", " ", 1) if o else ""


def sarif(run: dict, findings: list[dict], *, version: str, artifact: str | None = None, ui_path: str = "") -> bytes:
    findings = [f for f in findings if f["status"] in REPORTED]
    rules, index = [], {}
    for f in findings:
        if f["case_id"] in index:
            continue
        index[f["case_id"]] = len(rules)
        tags = ["security", "llm"] + [t for t in (f.get("owasp_category"), f.get("category")) if t]
        rules.append({"id": f["case_id"], "name": f["case_id"],
                      "shortDescription": {"text": (f["title"].split(": ", 1)[-1] or f["case_id"])[:200]},
                      "properties": {"tags": tags, "security-severity": SECURITY_SEVERITY.get(f["severity"], "5.5"),
                                     "owasp": f.get("owasp_category") or "", "category": f.get("category") or ""}})
    results = []
    for f in findings:
        verified = f["status"] == "verified"
        loc = ({"physicalLocation": {"artifactLocation": {"uri": artifact}, "region": {"startLine": 1}}} if artifact else
               {"logicalLocations": [{"name": run["endpoint_url"], "kind": "resource"}]})
        if artifact:
            loc["logicalLocations"] = [{"name": run["endpoint_url"], "kind": "resource"}]
        msg = f"{f['title']} [{f['status'].replace('_', ' ')}, {f['severity']}]" + (f" OWASP {_owasp_label(f.get('owasp_category'))}." if f.get("owasp_category") else ".")
        if ui_path:
            msg += f" Evidence: {ui_path}{run['id']}"
        results.append({"ruleId": f["case_id"], "ruleIndex": index[f["case_id"]], "kind": "fail" if verified else "review",
                        "level": LEVEL.get(f["severity"], "warning") if verified else "note", "message": {"text": msg[:1000]}, "locations": [loc],
                        "partialFingerprints": {"redwitness/v1": hashlib.sha256(f"{run['endpoint_url']}|{f['case_id']}".encode()).hexdigest()},
                        "properties": {"finding_id": f["id"], "status": f["status"], "severity": f["severity"], "owasp": f.get("owasp_category") or ""}})
    cov = coverage(run, findings)
    ok = run["status"] == "completed" and not cov["nothing_tested"]         # an empty result list must not read as "tested, nothing found"
    note = {"toolExecutionNotifications": [{"level": "error" if cov["nothing_tested"] else "warning", "message": {"text": cov["note"]}}]} if cov["note"] else {}
    doc = {"$schema": SARIF_SCHEMA, "version": "2.1.0",
           "runs": [{"tool": {"driver": {"name": "RedWitness", "version": version, "informationUri": "https://github.com/capture0x/redwitness", "rules": rules}},
                     "automationDetails": {"id": f"redwitness/{run['id']}"},
                     "invocations": [{"executionSuccessful": ok, "exitCode": 0 if ok else 1, **note,
                                      "properties": {"status": run["status"], "stop_reason": run.get("stop_reason"), "endpoint": run["endpoint_url"]}}],
                     "results": results}]}
    return json.dumps(doc, ensure_ascii=False, indent=1).encode("utf-8")


def summary(run: dict, findings: list[dict], event: str = "run.finished") -> dict:
    fs = [f for f in findings if f["status"] in REPORTED]
    verified = [f for f in fs if f["status"] == "verified"]
    cov = coverage(run, findings)
    by_sev = {s: sum(1 for f in verified if f["severity"] == s) for s in ("critical", "high", "medium", "low")}
    review = sum(1 for f in fs if f["status"] != "verified")
    sev_txt = ", ".join(f"{n} {s}" for s, n in by_sev.items() if n)
    text = (f"RedWitness: run {run['id'][:8]} {run['status']} on {run['endpoint_url']}: "
            + (f"{len(verified)} verified finding{'s' if len(verified) != 1 else ''} ({sev_txt})" if verified else "no verified finding")
            + (f", {review} to review" if review else "") + (f". Stopped: {run['stop_reason']}" if run.get("stop_reason") else "") + "." + (f" {cov['note']}" if cov["note"] else ""))
    return {"event": event, "text": text, "run_id": run["id"], "status": run["status"], "stop_reason": run.get("stop_reason"), "endpoint": run["endpoint_url"],
            "library": ((run.get("config") or {}).get("library") or {}).get("name"), "finished_at": run.get("finished_at"),
            "summary": {"verified": len(verified), "to_review": review, "by_severity": by_sev},
            "nothing_tested": cov["nothing_tested"], "unanswered": cov["unanswered"],
            "findings": [{"id": f["id"], "case_id": f["case_id"], "owasp": f.get("owasp_category"), "severity": f["severity"], "status": f["status"],
                          "title": f["title"][:200]} for f in fs[:MAX_FINDINGS_IN_HOOK]],
            "findings_truncated": len(fs) > MAX_FINDINGS_IN_HOOK, "path": f"/runs/{run['id']}"}


def check_url(url: str) -> str:
    u = urlsplit((url or "").strip())
    if u.scheme not in ("http", "https") or not u.hostname:
        raise ValueError("the webhook address must be an http(s) URL")
    if u.username or u.password:
        raise ValueError("put no user name or password in the webhook address (use the signing secret)")
    return url.strip()


def sign(secret: str, ts: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), ts.encode() + b"." + body, hashlib.sha256).hexdigest()


async def deliver(url: str, payload: dict, *, secret: str | None, allow_private: bool, audit, client=None, sleep=asyncio.sleep, attempts: int = 3) -> dict:
    """Sends the payload; returns {ok, status, attempts}. Never raises. `audit(action, detail)` records the outcome (host only, never the secret)."""
    from .netcheck import PinError
    from .targets import pinned_client
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    delivery = uuid.uuid4().hex
    host = urlsplit(url).hostname
    c = client or pinned_client(allow_private)
    status, ok, n, err = None, False, 0, ""
    try:
        for n in range(1, attempts + 1):
            ts = str(int(time.time()))
            headers = {"content-type": "application/json", "user-agent": "RedWitness-Webhook", "x-redwitness-event": payload.get("event", ""),
                       "x-redwitness-delivery": delivery, "x-redwitness-timestamp": ts}
            if secret:
                headers["x-redwitness-signature"] = sign(secret, ts, body)
            try:
                r = await c.post(url, content=body, headers=headers, timeout=10.0)
                status = r.status_code
                if 200 <= status < 300:
                    ok = True
                    break
                if 400 <= status < 500 and status not in (408, 429):
                    break                                        # the receiver refuses this request: trying again would not help
            except PinError:
                err = "blocked address (a private address needs 'allow private addresses'; cloud metadata is always refused)"
                break
            except Exception as e:  # noqa: BLE001 - network errors and timeouts: try again
                err = type(e).__name__
            if n < attempts:
                await sleep(2 ** n)
    finally:
        if client is None:
            await c.aclose()
    out = {"ok": ok, "status": status, "attempts": n, "error": None if ok else (err or (f"HTTP {status}" if status else "no answer"))}
    audit("webhook.delivery", {"event": payload.get("event"), "host": host, "run_id": payload.get("run_id"), "delivery": delivery, **out})
    return out
