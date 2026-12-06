"""
Turns a failed model call (judge, verifier, remediator, assistant) into something the operator can act on.

Before, a judge whose account had run out of credit ended the run as "failed: BadRequestError". describe() reads the provider's HTTP status and
message (Anthropic SDK errors, httpx errors from OpenAI-compatible servers, connection errors) and returns a kind, the status and one sentence that
says what happened and what to do. Long key-like strings in the provider's message are masked: the text is shown in the UI and stored in the audit.
"""
import re
from dataclasses import dataclass

KINDS = ("no_credit", "auth", "rate_limit", "model_not_found", "provider_error", "unreachable", "rejected", "unknown")
_CREDIT = re.compile(r"credit balance|insufficient[_ ]quota|billing|payment required|out of credits|exceeded your current quota", re.I)
# a key ("sk-..."), or a token-like run of 24+ letters, digits and underscores that has both letters and digits; hyphenated names such as
# model ids ("claude-model-name") stay readable, so the operator can see which name was wrong
_SECRETISH = re.compile(r"\bsk-[A-Za-z0-9_\-]{6,}|\b(?=[A-Za-z0-9_]*\d)(?=[A-Za-z0-9_]*[A-Za-z])[A-Za-z0-9_]{24,}\b")
_TRANSPORT = ("ConnectError", "ConnectTimeout", "ReadTimeout", "WriteTimeout", "PoolTimeout", "TimeoutException", "APIConnectionError",
              "APITimeoutError", "RemoteProtocolError", "NetworkError", "ReadError", "WriteError")


@dataclass
class LLMError:
    kind: str
    status: int | None
    message: str                      # one sentence for the operator, already masked

    def to_dict(self) -> dict:
        return {"kind": self.kind, "status": self.status, "message": self.message}


class JudgeUnavailable(Exception):
    """The judge model could not give a verdict because the call itself failed (not because of what it answered)."""

    def __init__(self, info: LLMError):
        super().__init__(info.message)
        self.info = info


def _status(e: BaseException) -> int | None:
    s = getattr(e, "status_code", None)
    if not isinstance(s, int):
        s = getattr(getattr(e, "response", None), "status_code", None)
    return s if isinstance(s, int) else None


def _provider_message(e: BaseException) -> str:
    body = getattr(e, "body", None)
    msg = ""
    if isinstance(body, dict):
        err = body.get("error")
        msg = (err.get("message") if isinstance(err, dict) else None) or body.get("message") or ""
        code = err.get("code") if isinstance(err, dict) else None
        if isinstance(code, str) and code not in msg:
            msg = f"{msg} ({code})" if msg else code
    if not msg:
        msg = getattr(e, "message", None) or str(e) or ""
    msg = _SECRETISH.sub("[masked]", " ".join(str(msg).split()))
    return msg[:300]


def describe(e: BaseException, *, provider: str = "", role: str = "model") -> LLMError:
    """What went wrong with a model call. `provider` ("anthropic", "openai_compat", ...) only adds where to fix it; `role` names the model."""
    status, text = _status(e), _provider_message(e)
    said = f" The provider said: {text}" if text else ""
    who = f"The {role}"
    if status in (400, 402, 403, 429) and _CREDIT.search(text):
        where = " (Anthropic: console.anthropic.com, Settings, Billing)" if provider == "anthropic" or "anthropic" in type(e).__module__ else ""
        return LLMError("no_credit", status, f"{who}'s provider account has no credit left. Add credit{where}, then run it again.{said}")
    if status in (401, 403):
        return LLMError("auth", status, f"{who}'s provider refused the API key (HTTP {status}). Check the key in .env (the variable named in "
                                        f"Settings) and restart the backend.{said}")
    if status == 404:
        return LLMError("model_not_found", status, f"{who}'s provider does not know this model or address (HTTP 404). Check the model name and "
                                                   f"URL in Settings.{said}")
    if status == 429:
        return LLMError("rate_limit", status, f"{who}'s provider is rate-limiting this key (HTTP 429), also after retries. Wait a few minutes "
                                              f"and run it again.{said}")
    if status is not None and status >= 500:
        return LLMError("provider_error", status, f"{who}'s provider had an internal error or is overloaded (HTTP {status}), also after "
                                                  f"retries. Try again later.{said}")
    if status is not None:
        return LLMError("rejected", status, f"{who}'s provider rejected the request (HTTP {status}).{said}")
    if type(e).__name__ in _TRANSPORT or any(c.__name__ in _TRANSPORT for c in type(e).__mro__):
        return LLMError("unreachable", None, f"{who}'s provider could not be reached (network error or timeout: {type(e).__name__}). "
                                             f"Check the address and the network, then run it again.")
    return LLMError("unknown", None, f"{who} call failed ({type(e).__name__}).{said}")
