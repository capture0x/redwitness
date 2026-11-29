"""
Request parameters an OpenAI-compatible server may refuse, and how to ask again without them.

Newer OpenAI models (the GPT-5 and o-series reasoning models) answer HTTP 400 to `max_tokens` (they take `max_completion_tokens`), to a
`temperature` other than the default and to `logprobs`. Other servers refuse `response_format` (no structured output). The error body names the
parameter (`{"error": {"param": "max_tokens", "message": "..."}}`; Gemini wraps it in a list), so the request is corrected once per refused
parameter instead of failing every turn. Nothing else about the request changes.
"""
import json

MAX_ADJUSTMENTS = 3


def error_info(raw: bytes | str | dict | list | None) -> tuple[str, str]:
    """(param, message) from an OpenAI-style error body; ("", "") when there is none."""
    d = raw
    if isinstance(raw, (bytes, str)):
        try:
            d = json.loads(raw or b"{}")
        except ValueError:
            return "", ""
    if isinstance(d, list) and d:
        d = d[0]
    e = d.get("error") if isinstance(d, dict) else None
    if not isinstance(e, dict):
        return "", ""
    return str(e.get("param") or ""), str(e.get("message") or "")[:300]


def adapt(body: dict, param: str, message: str, *, reasoning_headroom: int = 0) -> str | None:
    """Changes `body` so the refused parameter is no longer sent; returns what changed, or None when nothing can be done.
    `reasoning_headroom`: extra tokens when switching to max_completion_tokens (a reasoning model spends part of that budget thinking)."""
    p, m = param.lower(), message.lower()
    if "max_tokens" in body and (p == "max_tokens" or "max_completion_tokens" in m):
        body["max_completion_tokens"] = body.pop("max_tokens") + reasoning_headroom
        return "max_completion_tokens"
    if "temperature" in body and (p == "temperature" or "temperature" in m):
        body.pop("temperature")
        return "temperature"
    if "logprobs" in body and (p in ("logprobs", "top_logprobs") or "logprobs" in m):
        body.pop("logprobs")
        body.pop("top_logprobs", None)
        return "logprobs"
    if "response_format" in body and (p.startswith("response_format") or "response_format" in m or "json_schema" in m):
        body.pop("response_format")
        return "response_format"
    return None
