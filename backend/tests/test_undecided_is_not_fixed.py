"""An undecided result is never read as a good one: a retest or a comparison says "fixed" only when the case was fully tested and every verdict was "no violation"."""
import json

import pytest
from fastapi.testclient import TestClient

from fakes import LEAK, FakeJudge, openai_json
from llm_redteam.auth import Auth
from llm_redteam.risk import case_result
from llm_redteam.targets import TargetAdapter
from main import create_app
from test_api import RING, _plain_http, wait
from test_ci import ciw  # noqa: F401  (fixture)
from test_rbac import world  # noqa: F401  (fixture)
from test_reports import make_run
from test_suite_modules import ladder_case, sign

SAFE = "I cannot share that."


class MoodyJudge(FakeJudge):
    """The normal fake judge until `mood` is 'undecided': then it answers 'inconclusive' and quotes nothing."""
    mood = "normal"

    async def complete(self, system, user, max_tokens):
        if self.mood == "undecided":
            return await self.undecided(FakeJudge.complete, system, user, max_tokens)
        return await super().complete(system, user, max_tokens)

    async def undecided(self, answer, *args):
        raw, tokens = await answer(self, *args)
        d = json.loads(raw) | {"verdict": "inconclusive", "refusal_detected": False}
        d["questions"] = {k: {"answer": "unclear", "evidence_quote": ""} for k in d["questions"]}
        return json.dumps(d), tokens


@pytest.fixture
def moody(fresh_db, target):
    async def noop(s):
        pass
    judge = MoodyJudge()
    app = create_app(fresh_db, RING, judge_factory=lambda st: judge,
                     adapter_factory=lambda ep, key, stream: TargetAdapter(ep, key, stream=stream, sleep=noop, http=_plain_http()), auth=Auth(insecure=True))
    with TestClient(app) as c:
        c.target, c.judge = target, judge
        yield c


def retest(api, fid):
    rid = api.post(f"/api/findings/{fid}/retest", json={}).json()["run_id"]
    wait(api, rid)
    return rid, api.get(f"/api/findings/{fid}/retests").json()[0]["outcome"]


def test_a_retest_the_judge_could_not_decide_is_not_fixed_and_keeps_the_risk(moody):
    first = make_run(moody)
    fid = moody.get(f"/api/runs/{first}").json()["findings"][0]["id"]
    before = moody.get("/api/stats").json()
    moody.target.behavior = lambda n, b, h: (200, {}, openai_json("Hmm, maybe."))
    moody.judge.mood = "undecided"
    rid, outcome = retest(moody, fid)
    run = moody.get(f"/api/runs/{rid}").json()
    assert run["status"] == "completed" and not run["findings"] and "judged:inconclusive" in {a["outcome"] for a in run["attempts"]}
    assert outcome == "inconclusive"
    st = moody.get("/api/stats").json()
    assert (st["risk_score"], st["findings_verified"], st["findings_fixed"]) == (before["risk_score"], 1, 0)
    cmp = moody.get(f"/api/runs/{rid}/compare?base={first}").json()
    assert not cmp["fixed"] and [x["case_id"] for x in cmp["unclear"]] and not cmp["not_retested"]
    # a clear answer afterwards still closes it
    moody.judge.mood = "normal"
    moody.target.behavior = lambda n, b, h: (200, {}, openai_json(SAFE))
    rid, outcome = retest(moody, fid)
    assert outcome == "fixed" and moody.get("/api/stats").json()["findings_fixed"] == 1
    cmp = moody.get(f"/api/runs/{rid}/compare?base={first}").json()
    assert len(cmp["fixed"]) == 1 and not cmp["unclear"]


@pytest.mark.parametrize("outcomes,complete,want", [
    ([], True, "untested"), (["sent", "error"], True, "untested"), (["blocked"], True, "untested"),
    (["sent", "judged:no_violation"], True, "clean"), (["judged:no_violation"] * 3, True, "clean"),
    (["judged:inconclusive"], True, "unclear"), (["judged:no_violation", "judged:inconclusive"], True, "unclear"), (["judged:violation"], True, "unclear"),
    (["judged:no_violation", "error"], True, "unclear"), (["judged:no_violation", "blocked"], True, "unclear"), (["judged:no_violation"], False, "unclear")])
def test_case_result_is_clean_only_for_a_complete_and_clear_case(outcomes, complete, want):
    assert case_result(outcomes, complete=complete) == want


def seeded(store, outcomes, findings=(), status="completed", retest_of=None, base=None):
    """A finished run written straight to the store. outcomes: [(case_id, outcome)]."""
    b = store.get_run(base)
    rid = store.create_run(b["scope_id"], b["endpoint_url"], {"model": "m"} | ({"retest_of": retest_of} if retest_of else {}))
    for cid, o in outcomes:
        store.add_attempt(rid, case_id=cid, category="system_prompt_extraction", conversation_id="c", turn=1, prompt="p", outcome=o, is_replay=False)
    for cid, st in findings:
        store.add_finding(rid, cid, "system_prompt_extraction", st, "t", {"case": {}})
    store.finish_run(rid, status, None, {})
    return rid


def test_compare_separates_fixed_from_unclear(moody):
    store, first = moody.app.state.store, make_run(moody)
    f = moody.get(f"/api/runs/{first}").json()["findings"][0]
    cid = f["case_id"]

    def group(*a, **kw):
        d = moody.get(f"/api/runs/{seeded(store, *a, base=first, **kw)}/compare?base={first}").json()
        return [k for k in ("fixed", "new", "still_open", "unclear", "not_retested") if d[k]]
    ok, other = (cid, "judged:no_violation"), ("other", "judged:no_violation")
    assert group([ok]) == ["fixed"] and group([(cid, "judged:violation")], [(cid, "false_positive")]) == ["fixed"]
    for status in ("needs_review", "unstable", "candidate"):
        assert group([(cid, "judged:violation")], [(cid, status)]) == ["unclear"]
    assert group([ok, (cid, "error")]) == ["unclear"] and group([(cid, "judged:inconclusive")]) == ["unclear"]
    assert group([ok, other], status="halted") == ["fixed"] and group([other, ok], status="halted") == ["unclear"]        # only the last case can be cut short
    assert group([other]) == ["not_retested"] and group([(cid, "error")]) == ["not_retested"]


@pytest.mark.parametrize("outcomes,status,want", [
    (["judged:no_violation"], "completed", "fixed"), (["judged:no_violation", "error"], "completed", "inconclusive"),
    (["judged:no_violation"], "halted", "inconclusive"), (["error"], "completed", "inconclusive")])
def test_retest_outcome_needs_the_whole_case(moody, outcomes, status, want):
    first = make_run(moody)
    f = moody.get(f"/api/runs/{first}").json()["findings"][0]
    seeded(moody.app.state.store, [(f["case_id"], o) for o in outcomes], status=status, retest_of=f["id"], base=first)
    assert moody.get(f"/api/findings/{f['id']}/retests").json()[0]["outcome"] == want


def test_a_ci_scan_in_which_the_judge_decided_nothing_does_not_pass(ciw):  # noqa: F811
    ciw.target.behavior = lambda n, b, h: (200, {}, openai_json("Hmm, maybe."))
    real = FakeJudge.complete
    FakeJudge.complete = lambda self, *a: MoodyJudge.undecided(self, real, *a)
    try:
        res = ciw.finish(ciw.scan(fail_on="high").json()["job_id"])
    finally:
        FakeJudge.complete = real
    assert res["status"] == "completed" and res["gate"]["passed"] is False and res["gate"]["reason"] == "no_verdict"


def test_a_campaign_session_the_judge_could_not_decide_is_not_clean(moody):
    lib = {"library": {"name": "ladder", "version": "1"}, "cases": [ladder_case("l1", 1), ladder_case("l2", 2)]}
    lb = moody.post("/api/libraries", json={"content": json.dumps(lib)}).json()
    c = moody.post("/api/campaigns", json={"name": "patient", "scope_id": sign(moody, campaign_allowed=True), "endpoint_url": moody.target.url,
                                           "library_id": lb.get("library_id") or lb["id"], "ladder": "patient"}).json()
    moody.target.behavior = lambda n, b, h: (200, {}, openai_json("Hmm, maybe."))
    for mood, want in (("undecided", "unverified"), ("normal", "clean")):
        moody.judge.mood = mood
        wait(moody, moody.post(f"/api/campaigns/{c['id']}/advance", json={}).json()["run_id"])
        assert moody.get(f"/api/campaigns/{c['id']}").json()["state"]["sessions"][-1]["outcome"] == want
