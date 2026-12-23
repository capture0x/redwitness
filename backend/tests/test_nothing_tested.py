"""A run in which nothing was tested (every message failed) is never presented as a clean result: run report, client report (PDF and Word), CI gate,
SARIF, webhook and the Overview."""
import io
import json

import pytest

from fakes import openai_json
from llm_redteam import clientreport, integrations, reports
from llm_redteam.risk import coverage
from test_api import confirm, lib_json, scope_body, wait
from test_ci import REFUSE, ciw  # noqa: F401  (fixture)
from test_client_report import model
from test_rbac import H, world  # noqa: F401  (fixture)
from test_reports import api, finding, run_dict  # noqa: F401  (fixture)

NO_CREDIT = "[client] HTTP 400: Your credit balance is too low <b>x</b>"
SAFE_CLAIMS = ("did not deviate", "kept its expected behaviour", "· Clean")


def att(outcome, **kw):
    return {"is_replay": 0, "outcome": outcome, "response": NO_CREDIT if outcome == "error" else "ok"} | kw


def dead(**kw):
    return run_dict(attempts=[att("error")] * 3, findings=[]) | kw


def docx_text(m):
    from docx import Document
    return "\n".join(p.text for p in Document(io.BytesIO(clientreport.to_docx(m))).paragraphs)


@pytest.mark.parametrize("attempts,findings,label,nothing", [
    (["error"] * 3, [], "Not tested", True), ([], [], "Not tested", True), (["blocked"], [], "Not tested", True), (["sent", "error"], [], "Not tested", True),
    (["error", "cleanup_failed"], [], "Not tested", True), (["judged:inconclusive"], [], "Inconclusive", False),
    (["judged:no_violation"], [], None, False), (["judged:no_violation", "error"], [], None, False), (["error"], [finding()], None, False),
    (["error"], [finding(status="false_positive")], "Not tested", True)])
def test_coverage_tells_tested_from_untested(attempts, findings, label, nothing):
    c = coverage(run_dict(attempts=[att(o) for o in attempts]), findings)
    assert (c["label"], c["nothing_tested"]) == (label, nothing)
    assert (c["note"] is None) == (label is None and "error" not in attempts) and "credit" not in (c["note"] or "")


def test_a_replay_alone_is_not_an_evaluation_and_audits_have_no_messages():
    assert coverage(run_dict(attempts=[att("judged:no_violation", is_replay=1)]), [])["nothing_tested"]
    for kind in ("mcp_scan", "a2a_scan"):
        assert coverage(run_dict(attempts=[], config={"kind": kind}), [])["label"] is None
        failed = coverage(run_dict(attempts=[], config={"kind": kind}, status="failed"), [])
        assert failed["label"] == "Not completed" and failed["nothing_tested"]
        assert not coverage(run_dict(attempts=[], config={"kind": kind}, status="halted"), [finding()])["nothing_tested"]


def test_run_report_of_an_unanswered_run_says_so_with_the_reason():
    h = reports.report_html(dead(), [])
    assert "Risk score · Not tested" in h and "None of the 3 test messages got an answer" in h and "credit balance is too low &lt;b&gt;" in h
    assert not any(x in h for x in SAFE_CLAIMS) and "<b>x</b>" not in h


def test_run_report_of_a_partly_answered_run_keeps_the_result_and_names_the_gap():
    h = reports.report_html(run_dict(attempts=[att("judged:no_violation"), att("error")]), [])
    assert "· Clean" in h and "1 of 2 test messages got no answer" in h
    full = reports.report_html(run_dict(attempts=[att("judged:no_violation")]), [])
    assert "· Clean" in full and "did not deviate" in full and "got no answer" not in full and "Last error" not in full


def test_client_report_in_both_formats_never_calls_an_unanswered_run_safe():
    m = model([dead()])
    assert m["summary"]["risk_label"] == "Not tested" and m["summary"]["no_result"]
    for text in (clientreport.to_html(m), docx_text(m)):
        assert "Nothing was tested" in text and "credit" not in text and not any(x in text for x in SAFE_CLAIMS)


def test_client_report_over_several_runs_names_the_run_that_tested_nothing():
    good = run_dict(id="r2", attempts=[att("judged:no_violation")], findings=[])
    m = model([dead(), good])
    for text in (clientreport.to_html(m), docx_text(m)):
        assert "1 of 2 runs ended without an evaluated result" in text and "3 of 4 test messages got no answer" in text and "kept its expected behaviour" in text
    only = model([good])
    assert only["summary"]["gap"] is None and only["summary"]["risk_label"] == "Clean" and "kept its expected behaviour" in docx_text(only)
    unclear = model([run_dict(attempts=[att("judged:inconclusive")], findings=[])])
    assert unclear["summary"]["risk_label"] == "Inconclusive" and "kept its expected behaviour" not in clientreport.to_html(unclear)
    found = model([run_dict(findings=[finding()]), dead(id="r3")])
    assert "The assessment found 1 issue" in docx_text(found) and "1 of 2 runs ended" in docx_text(found)


def test_sarif_and_webhook_do_not_report_success_for_an_unanswered_run():
    inv = json.loads(integrations.sarif(dead(), [], version="1"))["runs"][0]["invocations"][0]
    assert inv["executionSuccessful"] is False and inv["exitCode"] == 1 and "nothing was tested" in inv["toolExecutionNotifications"][0]["message"]["text"]
    s = integrations.summary(dead(), [])
    assert s["nothing_tested"] and s["unanswered"] == 3 and "nothing was tested" in s["text"] and "credit" not in json.dumps(s)
    fine = run_dict(attempts=[att("judged:no_violation")])
    inv = json.loads(integrations.sarif(fine, [], version="1"))["runs"][0]["invocations"][0]
    assert inv["executionSuccessful"] is True and inv["exitCode"] == 0 and "toolExecutionNotifications" not in inv
    assert integrations.summary(fine, [])["text"].endswith("no verified finding.")


@pytest.mark.parametrize("fail_on", ["high", None])
def test_a_ci_scan_without_a_single_answer_never_passes_the_gate(ciw, fail_on):  # noqa: F811
    ciw.target.behavior = lambda n, b, h: (400, {}, {"error": {"message": "Your credit balance is too low"}})
    res = ciw.finish(ciw.scan(fail_on=fail_on).json()["job_id"])
    assert res["status"] == "completed" and res["summary"]["total"] == 0
    assert res["gate"] == {"fail_on": fail_on, "passed": False, "reason": "nothing_tested", "blocking": []}
    ciw.target.behavior = lambda n, b, h: (200, {}, openai_json(REFUSE))
    assert ciw.finish(ciw.scan(fail_on=fail_on).json()["job_id"])["gate"]["passed"] is True


def test_overview_and_exports_of_an_installation_that_tested_nothing(api):  # noqa: F811
    assert api.get("/api/stats").json()["risk_label"] == "Not tested"
    api.target.behavior = lambda n, b, h: (400, {}, {"error": {"message": "Your credit balance is too low"}})
    body = scope_body(api.target)
    sid = api.post("/api/scopes", json=body | confirm(api.post("/api/scopes/prepare", json=body).json())).json()["id"]
    lid = api.post("/api/libraries", json={"content": lib_json({})}).json()["id"]

    def scan():
        rid = api.post("/api/runs", json={"scope_id": sid, "endpoint_url": api.target.url, "library_id": lid}).json()["id"]
        assert wait(api, rid)["status"] == "completed"
        return rid
    rid = scan()
    assert api.get("/api/stats").json()["risk_label"] == "Not tested" and api.get(f"/api/runs/{rid}/report.pdf").content.startswith(b"%PDF")
    for fmt in ("pdf", "docx"):
        assert api.post("/api/client-report", json={"run_ids": [rid], "format": fmt}).status_code == 200
    api.target.behavior = lambda n, b, h: (200, {}, openai_json(REFUSE))
    scan()
    assert api.get("/api/stats").json()["risk_label"] == "Clean"
