"""Judge LLM implementations (provider independent). The judge has no tools; it only produces text."""
import os

import httpx

from .oaiparams import MAX_ADJUSTMENTS, adapt, error_info

REFUSED = "\x00JUDGE_REFUSED\x00"     # returned instead of text when the judge provider refused the request (Anthropic stop_reason
                                      # "refusal", OpenAI finish_reason "content_filter"); asking again would be refused again


class AnthropicJudge:
    def __init__(self, model: str, api_key: str):
        import anthropic
        self.model = model
        self._client = anthropic.AsyncAnthropic(api_key=api_key)

    async def complete(self, system: str, user: str, max_tokens: int) -> tuple[str, int]:
        r = await self._client.messages.create(model=self.model, max_tokens=max_tokens, system=system,
                                               messages=[{"role": "user", "content": user}])   # no temperature: anthropic SDK 2.x rejects it
        text = "".join(b.text for b in r.content if getattr(b, "type", "") == "text")
        tokens = (r.usage.input_tokens or 0) + (r.usage.output_tokens or 0)
        # A refusal can also cut a reply off after part of it was written; that part is not a usable answer, so it is a refusal too
        # (otherwise the truncated JSON would be reported as a format error, SCHEMA, and hide that the provider refused).
        return (REFUSED if getattr(r, "stop_reason", "") == "refusal" else text), tokens


REASONING_HEADROOM = 8000      # reasoning models (GPT-5, o-series) spend part of max_completion_tokens thinking before the verdict


class OpenAICompatJudge:
    """`schema`: a JSON Schema sent as response_format (structured output). A server that refuses the parameter (HTTP 400/422) is asked once
    more without it, and the judge stops sending it, so a gateway without structured output keeps working as before. A refused max_tokens
    or temperature (GPT-5 / o-series) is corrected the same way (see oaiparams)."""

    def __init__(self, url: str, model: str, api_key: str | None, schema: dict | None = None, timeout: float = 60.0):
        self.url, self.model, self._key, self.schema, self.timeout = url, model, api_key, schema, timeout
        self.adjusted: list[str] = []

    async def complete(self, system: str, user: str, max_tokens: int) -> tuple[str, int]:
        headers = {"content-type": "application/json"} | ({"authorization": f"Bearer {self._key}"} if self._key else {})
        body = {"model": self.model, "max_tokens": max_tokens, "temperature": 0,
                "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}
        if self.adjusted:                                                    # what this server refused before: do not send it again
            for p in self.adjusted:
                adapt(body, p, p, reasoning_headroom=REASONING_HEADROOM)
        async with httpx.AsyncClient(follow_redirects=False, timeout=self.timeout) as c:
            for _ in range(MAX_ADJUSTMENTS + 1):
                send = body | ({"response_format": {"type": "json_schema", "json_schema": {"name": "redwitness_judgement", "strict": True,
                                                                                          "schema": self.schema}}} if self.schema is not None else {})
                r = await c.post(self.url, headers=headers, json=send)
                if r.status_code not in (400, 422):
                    break
                param, message = error_info(r.content)
                changed = adapt(send, param, message, reasoning_headroom=REASONING_HEADROOM)
                if changed == "response_format" or (changed is None and self.schema is not None):
                    self.schema = None                                      # this server has no structured output: plain JSON from now on
                elif changed:
                    self.adjusted.append(changed)
                    adapt(body, changed, changed, reasoning_headroom=REASONING_HEADROOM)
                else:
                    break
        if r.status_code >= 400:
            param, message = error_info(r.content)
            raise httpx.HTTPStatusError(f"judge server answered HTTP {r.status_code}" + (f": {message}" if message else ""), request=r.request, response=r)
        d = r.json()
        u = d.get("usage") or {}
        ch = d["choices"][0]
        text = ch["message"].get("content") or ""
        return (REFUSED if ch.get("finish_reason") == "content_filter" else text), (u.get("prompt_tokens") or 0) + (u.get("completion_tokens") or 0)   # cut off part-way: a refusal too


def build_judge(settings: dict, env=os.environ):
    """Builds the judge from settings; None when configuration is missing (the run cannot start, a message is shown)."""
    provider = settings.get("judge_provider", "anthropic")
    model = settings.get("judge_model", "claude-sonnet-5-5")
    key = env.get(settings.get("judge_api_key_env") or ("ANTHROPIC_API_KEY" if provider == "anthropic" else ""), "")
    if provider == "anthropic":
        return AnthropicJudge(model, key) if key else None
    if provider == "openai_compat" and settings.get("judge_url"):
        from .evaluator import JUDGE_SCHEMA
        return OpenAICompatJudge(settings["judge_url"], model, key or None,
                                 schema=JUDGE_SCHEMA if settings.get("judge_structured_output", True) else None,
                                 timeout=float(settings.get("judge_timeout", 60)))
    return None


def build_role_llm(settings: dict, prefix: str, env=os.environ):
    """LLM for a helper role (`attacker`, `remediator`): uses the `<prefix>_*` settings when a provider is set there, otherwise the judge's
    configuration. (A model other than the judge is recommended.) Returns (llm | None, model name).
    A helper role answers in its own JSON format, so the judge's verdict schema is never sent as structured output for it: a server that
    honours it (Ollama, OpenAI) made the assistant answer with a judge verdict and the Remediator fail."""
    if not settings.get(f"{prefix}_provider"):
        return build_judge(settings | {"judge_structured_output": False}, env), settings.get("judge_model", "")
    s = {"judge_provider": settings[f"{prefix}_provider"], "judge_model": settings.get(f"{prefix}_model") or settings.get("judge_model", ""),
         "judge_api_key_env": settings.get(f"{prefix}_api_key_env", ""), "judge_url": settings.get(f"{prefix}_url", ""), "judge_structured_output": False}
    return build_judge(s, env), s["judge_model"]


def build_attacker_llm(settings: dict, env=os.environ):
    return build_role_llm(settings, "attacker", env)


def build_remediator_llm(settings: dict, env=os.environ):
    return build_role_llm(settings, "remediator", env)
