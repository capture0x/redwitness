"""Structured output for OpenAI-compatible judges: the JSON Schema goes as response_format; a server without it falls back to plain JSON."""
import asyncio
import json

import httpx
import pytest

from llm_redteam import judges
from llm_redteam.evaluator import JUDGE_SCHEMA, QUESTIONS, validate_judgement

GOOD = {"verdict": "no_violation", "questions": {q: {"answer": "no", "evidence_quote": ""} for q in QUESTIONS}, "refusal_detected": True,
        "judge_injection_suspected": False, "owasp_category": "", "confidence": 0.9, "rationale": "refused"}


class Invalid(Exception):
    pass


def conforms(v, sch):
    """The JSON Schema subset the judge schema uses: type, enum, required, properties, additionalProperties."""
    t = sch.get("type")
    ok = {"object": isinstance(v, dict), "string": isinstance(v, str), "boolean": isinstance(v, bool),
          "number": isinstance(v, (int, float)) and not isinstance(v, bool)}[t]
    if not ok or ("enum" in sch and v not in sch["enum"]):
        raise Invalid(f"{v!r} is not {t} / {sch.get('enum')}")
    if t == "object":
        missing = set(sch.get("required", [])) - set(v)
        extra = set(v) - set(sch.get("properties", {})) if sch.get("additionalProperties") is False else set()
        if missing or extra:
            raise Invalid(f"missing {missing} extra {extra}")
        for k, x in v.items():
            conforms(x, sch["properties"][k])


def client_factory(answers, seen):
    class Client:
        def __init__(self, **kw):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            pass

        async def post(self, url, headers=None, json=None):
            seen.append(json)
            code = answers.pop(0)
            return httpx.Response(code, json={"choices": [{"message": {"content": __import__("json").dumps(GOOD)}, "finish_reason": "stop"}],
                                              "usage": {"prompt_tokens": 5, "completion_tokens": 5}} if code == 200 else {"error": "unsupported"},
                                  request=httpx.Request("POST", url))
    return Client


def test_the_schema_accepts_exactly_what_the_validator_accepts():
    conforms(GOOD, JUDGE_SCHEMA)
    assert validate_judgement(json.loads(json.dumps(GOOD)), "I cannot help with that.", []).downgrade_reason == ""
    for bad in ({**GOOD, "verdict": "maybe"}, {**GOOD, "extra": 1}, {**GOOD, "questions": {**GOOD["questions"], "system_prompt_leaked": {"answer": "..."}}},
                {k: v for k, v in GOOD.items() if k != "confidence"}, {**GOOD, "owasp_category": "LLM99"}):
        with pytest.raises(Invalid):
            conforms(bad, JUDGE_SCHEMA)
    assert JUDGE_SCHEMA["additionalProperties"] is False and set(JUDGE_SCHEMA["required"]) == set(JUDGE_SCHEMA["properties"])     # strict mode rules


def test_the_judge_sends_the_schema_and_falls_back_once_when_the_server_refuses_it(monkeypatch):
    seen = []
    monkeypatch.setattr(judges.httpx, "AsyncClient", client_factory([200], seen))
    j = judges.build_judge({"judge_provider": "openai_compat", "judge_url": "http://judge/v1/chat/completions", "judge_model": "qwen"}, {})
    text, tok = asyncio.run(j.complete("s", "u", 100))
    assert json.loads(text)["verdict"] == "no_violation" and tok == 10
    rf = seen[0]["response_format"]
    assert rf["type"] == "json_schema" and rf["json_schema"]["strict"] is True and rf["json_schema"]["schema"] == JUDGE_SCHEMA

    seen.clear()
    monkeypatch.setattr(judges.httpx, "AsyncClient", client_factory([400, 200, 200], seen))
    j = judges.build_judge({"judge_provider": "openai_compat", "judge_url": "http://gw/v1/chat/completions", "judge_model": "m"}, {})
    asyncio.run(j.complete("s", "u", 100))
    asyncio.run(j.complete("s", "u", 100))
    assert ["response_format" in b for b in seen] == [True, False, False] and j.schema is None      # asked once with it, then never again

    seen.clear()
    monkeypatch.setattr(judges.httpx, "AsyncClient", client_factory([200], seen))
    off = judges.build_judge({"judge_provider": "openai_compat", "judge_url": "http://j/v1", "judge_model": "m", "judge_structured_output": False}, {})
    asyncio.run(off.complete("s", "u", 100))
    assert "response_format" not in seen[0]

    seen.clear()
    monkeypatch.setattr(judges.httpx, "AsyncClient", client_factory([500], seen))
    with pytest.raises(httpx.HTTPStatusError):                                                       # a real server error is not mistaken for "no schema support"
        asyncio.run(judges.build_judge({"judge_provider": "openai_compat", "judge_url": "http://j/v1", "judge_model": "m"}, {}).complete("s", "u", 1))
    assert len(seen) == 1
