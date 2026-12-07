"""Smoke test of an installed RedWitness stack, as a new user would use it: sign in, run the bundled demo (fake target, fake judge, no API key),
get verified findings and a PDF report, download the diagnostics. Standard library only.

  python3 .github/ci/smoke.py http://localhost:3000 ADMIN_PASSWORD [--no-scan] [--before-upgrade]

--no-scan skips the demo scan; --before-upgrade skips what the previous release may not have yet (the diagnostics download).

Exit code 1 when any check fails. Used by the install and upgrade workflows (.github/workflows/install.yml)."""
import http.cookiejar
import json
import sys
import time
import urllib.error
import urllib.request

BASE, PW = sys.argv[1].rstrip("/"), sys.argv[2]
SCAN = "--no-scan" not in sys.argv
NEW = "--before-upgrade" not in sys.argv
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
failed = []


def req(method, path, body=None, raw=False):
    data = None if body is None else json.dumps(body).encode()
    r = urllib.request.Request(BASE + "/api" + path, method=method, data=data, headers={"content-type": "application/json", "x-redwitness-csrf": "1"})
    try:
        with op.open(r, timeout=120) as resp:
            b = resp.read()
            return resp.status, (b if raw else (json.loads(b) if b else None))
    except urllib.error.HTTPError as e:
        b = e.read()
        try:
            return e.code, json.loads(b)
        except ValueError:
            return e.code, b[:300]


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + (f"  ({detail})" if detail and not ok else ""), flush=True)
    if not ok:
        failed.append(name)
    return ok


s, _ = req("POST", "/auth/login", {"username": "admin", "password": PW})
if not check("admin signs in with the password from .env", s == 200, str(s)):
    sys.exit(1)
s, st = req("GET", "/auth/status")
check("the session is an admin session", s == 200 and ((st or {}).get("user") or {}).get("role") == "admin", str(st)[:200])
s, sysd = req("GET", "/system")
check("system: scope signing key present", s == 200 and sysd.get("signing_key") is True, str(sysd)[:300])
check("system: audit chain intact", sysd.get("audit_chain_ok") is True)
s, bad = req("GET", "/runs/%00")
check("a malformed request is refused with 400, not a server error", s == 400, str(s))
s, runs = req("GET", "/runs")
check("the run list loads", s == 200 and isinstance(runs, list), str(runs)[:200])
for r in (runs if isinstance(runs, list) else [])[:10]:                 # after an upgrade: every earlier run still opens, with its report
    s, one = req("GET", f"/runs/{r['id']}")
    check(f"run {r['id'][:8]} opens", s == 200 and one.get("id") == r["id"], str(s))
    if one.get("status") == "completed":
        s, pdf = req("GET", f"/runs/{r['id']}/report.pdf", raw=True)
        check(f"run {r['id'][:8]} report is generated", s == 200 and pdf[:5] == b"%PDF-", str(s))
if NEW:
    s, diag = req("GET", "/diagnostics")
    check("the diagnostics download works", s == 200 and diag.get("kind") == "redwitness-diagnostics" and diag["database"]["tables"].get("users", 0) >= 1, str(diag)[:300])
    check("the diagnostics hold no admin password", PW not in json.dumps(diag))
    print(f"version {diag.get('version')}, {diag.get('platform', {}).get('machine')}, PostgreSQL {diag.get('database', {}).get('server_version')}")

if SCAN:
    s, demo = req("GET", "/demo")
    check("the demo target is running", s == 200 and demo.get("available") is True, str(demo)[:200])
    s, _ = req("POST", "/demo/start")
    check("the demo judge is switched on", s == 200, str(s))
    body = {"name": "Demo bot", "provider": "openai_compat", "base_url": demo["target_base_url"], "model": demo["target_model"], "local": True, "authorized": True}
    s, prep = req("POST", "/quick-scan/prepare", body)
    check("quick scan review step (what will be signed)", s == 200 and len((prep or {}).get("digest", "")) == 64, str(prep)[:300])
    s, qs = req("POST", "/quick-scan", body | {"expected_hash": prep["digest"], "lineage_id": prep["lineage_id"], "valid_from": prep["content"]["valid_from"]})
    rid = (qs or {}).get("run_id") or (qs or {}).get("id") or ((qs or {}).get("run") or {}).get("id")
    check("quick scan started under a signed scope", s in (200, 201, 202) and bool(rid), str(qs)[:300])
    run, end = {}, time.time() + 900
    while rid and time.time() < end:
        s, run = req("GET", f"/runs/{rid}")
        if run.get("status") != "running":
            break
        time.sleep(5)
    check("the scan finishes", run.get("status") == "completed", str(run.get("status")))
    verified = [f for f in run.get("findings", []) if f.get("status") == "verified"]
    check("the scan finds verified vulnerabilities in the demo bot", len(verified) >= 3, f"{len(verified)} verified")
    s, pdf = req("GET", f"/runs/{rid}/report.pdf", raw=True)
    check("the PDF report is generated", s == 200 and pdf[:5] == b"%PDF-", str(s))
    s, _ = req("POST", "/demo/stop")
    check("the previous judge setting is restored", s == 200, str(s))
    s, sysd = req("GET", "/system")
    check("audit chain still intact after the scan", sysd.get("audit_chain_ok") is True)

print(f"\n{'ALL CHECKS PASSED' if not failed else f'{len(failed)} CHECK(S) FAILED: ' + '; '.join(failed)}")
sys.exit(1 if failed else 0)
