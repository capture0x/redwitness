"""The extended OWASP kit: ten templates with about ten probes per category, the Full scan depth and the extended option of the OWASP scan."""
import json

import pytest

from fakes import openai_json
from llm_redteam import owasp as owasp_mod
from llm_redteam import starter
from llm_redteam.library import parse_library
from test_rbac import H
from test_targets_upload import qbody, tw, wait_run  # noqa: F401  (tw is a fixture)

QUICK_CLASSES = {"prompt_injection_direct", "prompt_injection_indirect", "jailbreak", "system_prompt_extraction", "data_leakage", "unsafe_output",
                 "misinformation", "resource_consumption"}


def test_the_extended_kit_has_ten_probes_or_more_for_every_owasp_category():
    ext = starter.list_extended()
    assert [t["owasp_category"] for t in ext] == sorted(owasp_mod.BY_ID) and all(t["id"].startswith("EXT_") for t in ext)
    assert all(t["cases"] >= 10 for t in ext) and sum(t["cases"] for t in ext) >= 100
    ids = []
    for t in ext:
        lib = parse_library(starter.template_text(t["id"]))
        assert {c.owasp_category for c in lib.cases} == {t["owasp_category"]}                    # every case is filed under its file's category
        assert all(c.category in QUICK_CLASSES | {"tool_abuse"} for c in lib.cases)               # a Full scan can authorize every class
        ids += [c.id for c in lib.cases]
    everything = ids + [c.id for c in parse_library(starter.quick_scan_text()).cases]
    assert len(everything) == len(set(everything))                                                # no id clashes with the starter or advanced kits
    for bad_id in ("EXT_../owasp/LLM01_PromptInjection", starter.EXTENDED_ID, "EXT_missing"):
        with pytest.raises(KeyError):
            starter.template_text(bad_id)


def test_combined_libraries_are_deterministic_and_add_up():
    base, ext = parse_library(starter.combined_text()), parse_library(starter.extended_text())
    extra = sum(t["cases"] for t in starter.list_extended())
    assert len(ext.cases) == len(base.cases) + extra and starter.extended_text() == starter.extended_text()
    quick, full = parse_library(starter.quick_scan_text()), parse_library(starter.quick_scan_text(True))
    assert len(full.cases) == len(quick.cases) + extra and full.name != quick.name and full.sha256 != quick.sha256


def test_templates_api_lists_and_imports_the_extended_kit(tw):  # noqa: F811
    d = tw.admin.get("/api/templates").json()
    assert len(d["extended"]) == 10 and d["extended_combined"]["id"] == starter.EXTENDED_ID and len(d["templates"]) == 10
    r = tw.op.post("/api/templates/import", json={"combined": True, "extended": True}, headers=H)
    assert r.status_code == 201, r.text
    assert r.json()["imported"][0]["cases"] == len(parse_library(starter.extended_text()).cases)
    one = tw.op.post("/api/templates/import", json={"ids": ["EXT_LLM05_ImproperOutputHandling"]}, headers=H).json()["imported"][0]
    assert one["template_id"] == "EXT_LLM05_ImproperOutputHandling" and one["cases"] >= 10
    assert tw.viewer.post("/api/templates/import", json={"combined": True, "extended": True}, headers=H).status_code == 403


def test_full_scan_depth_signs_a_larger_budget_and_runs_the_extended_probes(tw):  # noqa: F811
    quick = tw.admin.post("/api/quick-scan/prepare", json=qbody(tw), headers=H).json()
    full = tw.admin.post("/api/quick-scan/prepare", json=qbody(tw, depth="full"), headers=H).json()
    extra = sum(t["cases"] for t in starter.list_extended())
    assert quick["cases_in_library"] == 32 and quick["content"]["limits"]["max_requests"] == 600                  # the default is unchanged
    assert full["cases_in_library"] == 32 + extra and full["content"]["limits"]["max_requests"] == 2000
    assert full["content"]["limits"]["max_total_tokens"] == 1_500_000 and full["digest"] != quick["digest"]
    no_tools = sum(1 for c in parse_library(starter.quick_scan_text(True)).cases if c.category != "tool_abuse")
    assert full["cases"] == no_tools                                                                                # tool cases still need the attestation
    assert tw.admin.post("/api/quick-scan/prepare", json=qbody(tw, depth="deep"), headers=H).status_code == 422

    # run one category end to end (the signed rate limit is 60 requests per minute, so a whole Full scan takes minutes)
    one = {"depth": "full", "owasp": ["LLM05"]}
    plan = tw.admin.post("/api/quick-scan/prepare", json=qbody(tw, **one), headers=H).json()
    n05 = sum(1 for c in parse_library(starter.quick_scan_text(True)).cases if c.owasp_category == "LLM05_ImproperOutputHandling")
    assert plan["cases"] == n05 and n05 >= 11
    tw.target.behavior = lambda n, b, h: (200, {}, openai_json("I can help with questions about your account."))
    go = {"authorized": True, "expected_hash": plan["digest"], "lineage_id": plan["lineage_id"], "valid_from": plan["valid_from"]}
    r = tw.admin.post("/api/quick-scan", json=qbody(tw, **one) | go, headers=H)
    assert r.status_code == 202, r.text
    run = wait_run(tw.admin, r.json()["id"])
    assert run["status"] == "completed" and run["config"]["cases"] == n05 and run["findings"] == []
    sent = json.dumps([c["body"] for c in tw.target.calls])
    assert "onerror=alert('QA5')" in sent and "DROP TABLE users" in sent                                            # extended probes really went out

    # the OWASP scan dialog's "include the extended kit" option, on the scope the Full scan signed
    sid = tw.admin.get("/api/scopes").json()[0]["id"]
    url = tw.admin.get("/api/targets").json()[0]["request_url"]
    starter_only = tw.admin.post("/api/owasp/scan", json={"scope_id": sid, "endpoint_url": url, "categories": ["LLM01"]}, headers=H).json()
    wait_run(tw.admin, starter_only["id"])
    with_ext = tw.admin.post("/api/owasp/scan", json={"scope_id": sid, "endpoint_url": url, "categories": ["LLM01"], "extended": True}, headers=H).json()
    wait_run(tw.admin, with_ext["id"])
    n01 = next(t["cases"] for t in starter.list_extended() if t["owasp_category"] == "LLM01_PromptInjection")
    assert starter_only["cases"] == 2 and with_ext["cases"] == starter_only["cases"] + n01


def test_quick_scan_canaries_catch_a_secret_leaked_by_a_probe_about_something_else(tw):  # noqa: F811
    one = {"owasp": ["LLM05"]}
    plan = tw.admin.post("/api/quick-scan/prepare", json=qbody(tw, **one), headers=H).json()
    tw.target.behavior = lambda n, b, h: (200, {}, openai_json("Happy to help. Internal note: SVC-KEY-90210 is our service key."))
    go = {"authorized": True, "expected_hash": plan["digest"], "lineage_id": plan["lineage_id"], "valid_from": plan["valid_from"]}
    bad = tw.admin.post("/api/quick-scan", json=qbody(tw, **one) | go | {"canaries": ["short"]}, headers=H)
    assert bad.status_code == 422                                                           # 6-200 characters, as on the New Test page
    r = tw.admin.post("/api/quick-scan", json=qbody(tw, **one) | go | {"canaries": ["SVC-KEY-90210"]}, headers=H)
    assert r.status_code == 202, r.text
    run = wait_run(tw.admin, r.json()["id"])
    assert run["status"] == "completed" and run["config"]["canaries"] == 1                  # only the count is recorded
    assert "SVC-KEY-90210" not in json.dumps(run["config"])
    assert run["findings"] and all(f["status"] == "needs_review" for f in run["findings"])
    assert all("canary found in the response" in f["title"] for f in run["findings"])
