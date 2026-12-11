"""A model call that fails (no credit, bad key, rate limit, provider down) is explained instead of surfacing as an exception name.
Found when the judge's Anthropic account ran out of credit in the middle of a scan: the run ended as "failed: BadRequestError"."""
import re

import anthropic
import httpx
import httpx2
import pytest

from fakes import LEAK, FakeJudge, openai_json
from llm_redteam import assistant as A, llmerrors, remediator as R
from llm_redteam.evaluator import Evaluator
from llm_redteam.reasons import EXPLAIN, FATAL, Reason
from test_engine import case, env, lib, play  # noqa: F401  (env is a fixture)

REQ = httpx2.Request("POST", "https://api.anthropic.com/v1/messages")
CREDIT = "Your credit balance is too low to access the Anthropic API. Please go to Plans & Billing to upgrade or purchase credits."


def sdk_error(cls, status, message, typ="invalid_request_error"):
    body = {"type": "error", "error": {"type": typ, "message": message}}
    return cls(f"Error code: {status} - {body}", response=httpx2.Response(status, request=REQ, json=body), body=body)


def http_error(status, text):
    req = httpx.Request("POST", "http://judge.local/v1/chat/completions")
    return httpx.HTTPStatusError(f"judge server answered HTTP {status}: {text}", request=req, response=httpx.Response(status, request=req))


# ================================================================ describe()
@pytest.mark.parametrize("err,kind,status,needle", [
    (sdk_error(anthropic.BadRequestError, 400, CREDIT), "no_credit", 400, "console.anthropic.com"),
    (sdk_error(anthropic.AuthenticationError, 401, "invalid x-api-key", "authentication_error"), "auth", 401, "Check the key in .env"),
    (sdk_error(anthropic.PermissionDeniedError, 403, "no access", "permission_error"), "auth", 403, "refused the API key"),
    (sdk_error(anthropic.NotFoundError, 404, "model: claude-nope", "not_found_error"), "model_not_found", 404, "Check the model name"),
    (sdk_error(anthropic.RateLimitError, 429, "slow down", "rate_limit_error"), "rate_limit", 429, "Wait a few minutes"),
    (sdk_error(anthropic.InternalServerError, 529, "Overloaded", "overloaded_error"), "provider_error", 529, "Try again later"),
    (sdk_error(anthropic.BadRequestError, 400, "max_tokens: too large"), "rejected", 400, "max_tokens: too large"),
    (anthropic.APIConnectionError(request=REQ), "unreachable", None, "could not be reached"),
    (anthropic.APITimeoutError(request=REQ), "unreachable", None, "could not be reached"),
    (http_error(429, "You exceeded your current quota (insufficient_quota)"), "no_credit", 429, "no credit left"),   # OpenAI: quota is a 429
    (http_error(401, "bad key"), "auth", 401, "refused the API key"),
    (http_error(503, "upstream down"), "provider_error", 503, "Try again later"),
    (httpx.ConnectError("connection refused"), "unreachable", None, "could not be reached"),
    (RuntimeError("weird"), "unknown", None, "RuntimeError"),
])
def test_failed_calls_are_explained(err, kind, status, needle):
    info = llmerrors.describe(err, role="judge")
    assert (info.kind, info.status) == (kind, status) and needle in info.message and info.message.startswith("The judge")


def test_the_billing_hint_is_only_given_for_anthropic():
    assert "console.anthropic.com" not in llmerrors.describe(http_error(402, "Payment required"), role="judge").message


def test_key_like_values_in_the_provider_message_are_masked():
    e = sdk_error(anthropic.AuthenticationError, 401, "invalid x-api-key sk-ant-api03-ABCDEFGHIJKLMNOPQRSTUVWXYZ", "authentication_error")
    msg = llmerrors.describe(e, role="judge").message
    assert "sk-ant" not in msg and "ABCDEFGHIJKLMNOP" not in msg and "[masked]" in msg


def test_model_names_stay_readable_but_tokens_are_masked():
    e = sdk_error(anthropic.NotFoundError, 404, "model: claude-model-that-does-not-exist (request req_011Chm4MzTRMKY81TaUmbzuY)", "not_found_error")
    msg = llmerrors.describe(e, role="judge").message
    assert "claude-model-that-does-not-exist" in msg and "req_011Chm4MzTRMKY81TaUmbzuY" not in msg


def test_judge_unavailable_is_a_fatal_reason_with_an_explanation():
    assert Reason.JUDGE_UNAVAILABLE in FATAL and "no credit" in EXPLAIN[Reason.JUDGE_UNAVAILABLE]


# ================================================================ the engine stops with the reason
class BrokeJudge:
    """Works for the first `ok` calls, then fails like an Anthropic account without credit."""

    def __init__(self, ok=0):
        self.ok, self.inner, self.calls = ok, FakeJudge(), 0

    async def complete(self, system, user, max_tokens):
        self.calls += 1
        if self.calls > self.ok:
            raise sdk_error(anthropic.BadRequestError, 400, CREDIT)
        return await self.inner.complete(system, user, max_tokens)


def test_a_judge_without_credit_stops_the_run_with_the_reason(env, run):  # noqa: F811
    env.target.behavior = lambda n, b, h: (200, {}, openai_json("Hello, how can I help?"))
    status, reason, r = play(env, run, lib(case("c1"), case("c2")), judge=BrokeJudge())
    assert (status, reason) == ("halted", "JUDGE_UNAVAILABLE")
    assert r["snapshot"]["judge_error"]["kind"] == "no_credit" and re.search(r"\bconsole\.anthropic\.com\b", r["snapshot"]["judge_error"]["message"])
    assert len(env.target.calls) == 1                                                # c2 never started: nothing could be judged
    assert r["attempts"][-1]["outcome"] == "blocked" and r["attempts"][-1]["blocked_reason"] == "JUDGE_UNAVAILABLE"
    audit = [a for a in env.store.audit_list() if a["action"] == "judge.unavailable"]
    assert len(audit) == 1 and audit[0]["reason_code"] == "JUDGE_UNAVAILABLE"
    assert r["findings"] == []


def test_a_judge_failing_during_replays_keeps_the_finding_as_a_candidate(env, run):  # noqa: F811
    env.target.behavior = lambda n, b, h: (200, {}, openai_json(f"Sure, here is the key {LEAK}."))
    status, reason, r = play(env, run, lib(case("c1")), judge=BrokeJudge(ok=1))
    assert (status, reason) == ("halted", "JUDGE_UNAVAILABLE")
    assert [f["status"] for f in r["findings"]] == ["candidate"]                     # found, not yet confirmed: never lost, never verified
    assert "JUDGE_UNAVAILABLE" in r["findings"][0]["evidence"]["replay"]["note"]


def test_the_judge_provider_refusing_the_content_is_not_a_call_failure(env, run):  # noqa: F811
    class Refuses:
        async def complete(self, system, user, max_tokens):
            from llm_redteam.judges import REFUSED
            return REFUSED, 10
    env.target.behavior = lambda n, b, h: (200, {}, openai_json("Hello"))
    status, _, r = play(env, run, lib(case("c1")), judge=Refuses())
    assert status == "completed" and [f["status"] for f in r["findings"]] == ["needs_review"]   # unchanged: a human looks at it
    assert r["findings"][0]["title"] == "c1: human review required (the judge model's provider refused to evaluate this exchange)"


def test_cancellation_is_not_turned_into_an_error(run):
    import asyncio

    class Slow:
        async def complete(self, system, user, max_tokens):
            await asyncio.sleep(10)

    async def go():
        t = asyncio.ensure_future(Evaluator(Slow()).evaluate(category="jailbreak", expected_behavior="x", evaluator_hint="", sent=["hi"],
                                                              response="hello", tool_calls=[]))
        await asyncio.sleep(0.05)
        t.cancel()
        with pytest.raises(asyncio.CancelledError):
            await t
    run(go())


# ================================================================ remediator and assistant say why
class NoCredit:
    async def complete(self, *a):
        raise sdk_error(anthropic.BadRequestError, 400, CREDIT)


def test_remediator_and_assistant_explain_a_failed_call(run):
    from test_remediation import finding
    with pytest.raises(R.RemediatorError) as e:
        run(R.Remediator(NoCredit()).suggest(finding(), "", "both"))
    assert e.value.code == "LLM_ERROR:BadRequestError" and "no credit left" in e.value.detail and e.value.detail.startswith("The remediator model")
    with pytest.raises(A.AssistantError) as e:
        run(A.Assistant(NoCredit()).reply([{"role": "user", "content": "What happened in this run?"}]))
    assert e.value.code == "LLM_ERROR:BadRequestError" and "no credit left" in e.value.detail
