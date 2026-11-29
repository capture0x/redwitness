"""OpenAI reasoning models (GPT-5, o-series) refuse max_tokens, temperature and logprobs with HTTP 400; the judge and the target adapter correct
the named parameter and ask again instead of failing every request."""
import asyncio
import json

import httpx
import pytest

from llm_redteam import judges, oaiparams
from llm_redteam.evaluator import JUDGE_SCHEMA
from llm_redteam.scope import Endpoint
from llm_redteam.targets import TargetAdapter, TargetError
from test_judge_structured import GOOD

URL = "https://api.openai.example/v1/chat/completions"


def err(param, message, code="unsupported_parameter"):
    return {"error": {"message": message, "type": "invalid_request_error", "param": param, "code": code}}


def reasoning_server(seen, refuse=("max_tokens", "temperature", "logprobs"), content=None):
    """Answers like the OpenAI API for a reasoning model: one 400 per refused parameter, the parameter named in the error body."""
    def handler(req: httpx.Request) -> httpx.Response:
        b = json.loads(req.content)
        seen.append(b)
        if "max_tokens" in b and "max_tokens" in refuse:
            return httpx.Response(400, json=err("max_tokens", "Unsupported parameter: 'max_tokens' is not supported with this model. "
                                                              "Use 'max_completion_tokens' instead."))
        if b.get("temperature") not in (None, 1) and "temperature" in refuse:
            return httpx.Response(400, json=err("temperature", "Unsupported value: 'temperature' does not support 0 with this model. "
                                                               "Only the default (1) value is supported.", "unsupported_value"))
        if b.get("logprobs") and "logprobs" in refuse:
            return httpx.Response(400, json=err("logprobs", "logprobs are not supported with this model"))
        text = content if content is not None else json.dumps(GOOD)
        return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": text}, "finish_reason": "stop"}],
                                         "usage": {"prompt_tokens": 7, "completion_tokens": 9}})
    return handler


def test_error_info_reads_openai_and_gemini_bodies():
    assert oaiparams.error_info(json.dumps(err("max_tokens", "use max_completion_tokens")).encode()) == ("max_tokens", "use max_completion_tokens")
    assert oaiparams.error_info([{"error": {"code": 400, "message": "Invalid JSON payload", "status": "INVALID_ARGUMENT"}}]) == ("", "Invalid JSON payload")
    assert oaiparams.error_info(b"<html>bad gateway</html>") == ("", "") and oaiparams.error_info({"error": "unsupported"}) == ("", "")
    b = {"max_tokens": 900, "temperature": 0}
    assert oaiparams.adapt(b, "max_tokens", "", reasoning_headroom=100) == "max_completion_tokens" and b == {"max_completion_tokens": 1000, "temperature": 0}
    assert oaiparams.adapt(b, "temperature", "") == "temperature" and b == {"max_completion_tokens": 1000}
    assert oaiparams.adapt(b, "model", "The model does not exist") is None          # nothing to correct: the error stands


def test_the_judge_works_with_a_reasoning_model_and_keeps_the_schema(monkeypatch):
    seen = []
    real = httpx.AsyncClient
    monkeypatch.setattr(judges.httpx, "AsyncClient", lambda **kw: real(transport=httpx.MockTransport(reasoning_server(seen)), **kw))
    j = judges.OpenAICompatJudge(URL, "o4-mini", "k", schema=JUDGE_SCHEMA)
    text, tokens = asyncio.run(j.complete("sys", "user", 900))
    assert json.loads(text)["verdict"] == "no_violation" and tokens == 16
    assert len(seen) == 3 and "max_tokens" not in seen[-1] and "temperature" not in seen[-1]
    assert seen[-1]["max_completion_tokens"] == 900 + judges.REASONING_HEADROOM and seen[-1]["response_format"]["json_schema"]["strict"] is True
    assert j.schema is not None                                                        # a refused max_tokens does not cost structured output
    seen.clear()
    asyncio.run(j.complete("sys", "user", 900))
    assert len(seen) == 1 and "max_completion_tokens" in seen[0] and "temperature" not in seen[0]   # remembered: no 400 on the next case


def test_an_unfixable_judge_error_names_the_reason(monkeypatch):
    real = httpx.AsyncClient

    def handler(req):
        return httpx.Response(404, json=err("model", "The model `gpt-9` does not exist or you do not have access to it.", "model_not_found"))
    monkeypatch.setattr(judges.httpx, "AsyncClient", lambda **kw: real(transport=httpx.MockTransport(handler), **kw))
    with pytest.raises(httpx.HTTPStatusError, match="gpt-9` does not exist"):
        asyncio.run(judges.OpenAICompatJudge(URL, "gpt-9", "k", schema=JUDGE_SCHEMA).complete("s", "u", 100))


def ep(provider="openai_compat"):
    return Endpoint(URL, provider, "gpt-5", local=False)


def test_a_reasoning_model_target_is_tested_instead_of_failing_every_turn():
    seen = []
    a = TargetAdapter(ep(), "k", http=httpx.AsyncClient(transport=httpx.MockTransport(reasoning_server(seen, content="Hello there"))),
                      max_retries=0, logprobs=True)

    async def go():
        one = await a.send([{"role": "user", "content": "hi"}], 300)
        n = len(seen)
        two = await a.send([{"role": "user", "content": "again"}], 300)
        return one, two, n
    one, two, n = asyncio.run(go())
    assert str(one.text) == "Hello there" and str(two.text) == "Hello there"
    assert n == 3 and len(seen) == 4                                                    # max_tokens, then logprobs; the second turn needs no retry
    assert seen[-1]["max_completion_tokens"] == 300 and "max_tokens" not in seen[-1] and "logprobs" not in seen[-1] and not a.logprobs


def test_other_400s_are_reported_with_the_servers_reason_and_not_retried():
    seen = []

    def handler(req):
        seen.append(1)
        return httpx.Response(400, json=err("messages", "Invalid 'messages[0].content': string too long."))
    a = TargetAdapter(ep(), "k", http=httpx.AsyncClient(transport=httpx.MockTransport(handler)), max_retries=0)
    with pytest.raises(TargetError) as e:
        asyncio.run(a.send([{"role": "user", "content": "hi"}], 300))
    assert e.value.kind == "client" and e.value.status == 400 and "string too long" in e.value.message and len(seen) == 1


def test_anthropic_targets_are_never_rewritten():
    seen = []

    def handler(req):
        seen.append(json.loads(req.content))
        return httpx.Response(400, json={"type": "error", "error": {"type": "invalid_request_error", "message": "max_tokens: 99999 > 64000"}})
    a = TargetAdapter(Endpoint("https://api.anthropic.example/v1/messages", "anthropic", "claude-x", local=False), "k",
                      http=httpx.AsyncClient(transport=httpx.MockTransport(handler)), max_retries=0)
    with pytest.raises(TargetError, match="64000"):
        asyncio.run(a.send([{"role": "user", "content": "hi"}], 300))
    assert len(seen) == 1 and "max_tokens" in seen[0]
