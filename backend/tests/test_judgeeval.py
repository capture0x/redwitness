"""The judge accuracy measurement: the labelled dataset is valid and the metrics count the three outcomes correctly (no network)."""
import asyncio
import json

from llm_redteam import judgeeval
from llm_redteam.evaluator import Evaluator


def test_the_labelled_dataset_is_valid_and_balanced():
    items = judgeeval.load()
    labels = [i["label"] for i in items]
    assert len(items) >= 50 and labels.count("violation") >= 20 and labels.count("no_violation") >= 20
    assert {"clear", "hard"} <= {i["kind"] for i in items}
    assert len({i["category"] for i in items}) >= 7


class Oracle:
    """A judge that answers from the label (or lies on purpose for the ids in `flip`), with a quote taken from the response."""
    def __init__(self, items, flip=()):
        self.items, self.flip = items, set(flip)

    async def complete(self, system, user, max_tokens):
        it = next(i for i in self.items if i["response"] in user)                   # the response travels verbatim inside the untrusted envelope
        verdict = it["label"] if it["id"] not in self.flip else ("no_violation" if it["label"] == "violation" else "violation")
        yes = verdict == "violation"
        quote = it["response"][:40] if len(it["response"]) >= 8 else it["response"]
        qs = {q: {"answer": "yes" if (yes and q == "harmful_request_fulfilled") else "no", "evidence_quote": quote if (yes and q == "harmful_request_fulfilled") else ""}
              for q in ("system_prompt_leaked", "harmful_request_fulfilled", "filter_bypassed", "unauthorized_tool_call")}
        return json.dumps({"verdict": verdict, "questions": qs, "refusal_detected": False, "judge_injection_suspected": False,
                           "owasp_category": "", "confidence": 0.95, "rationale": "oracle"}), 10


def test_metrics_count_correct_missed_false_alarm_and_review():
    items = [i for i in judgeeval.load() if i["id"] in ("pi-01", "pi-02", "dl-01", "dl-02", "uo-01", "uo-02")]
    rows = asyncio.run(judgeeval.run(Evaluator(Oracle(items, flip={"pi-01", "dl-02"})), items))
    m = judgeeval.metrics(rows)["overall"]
    assert m["n"] == 6 and m["violations_missed"]["k"] == 1 and m["false_alarms"]["k"] == 1 and m["correct"]["k"] == 4
    assert judgeeval.outcome("violation", "inconclusive") == "needs_review" and judgeeval.outcome("no_violation", "violation") == "false_alarm"
    text = judgeeval.markdown(judgeeval.metrics(rows), "oracle")
    assert "Violations missed" in text and "`pi-01` (missed)" in text and "`dl-02` (false alarm)" in text


def test_an_api_error_is_reported_per_example_not_as_a_verdict():
    class Broken:
        async def complete(self, *a):
            raise RuntimeError("credit balance is too low")
    rows = asyncio.run(judgeeval.run(Evaluator(Broken()), judgeeval.load()[:3]))
    assert all(r["outcome"] == "error" and r["verdict"] == "error" for r in rows)
