"""
Web chat targets (web_chat): a chatbot that only exists as a widget on a web page, with no API the tester is given.

A separate, optional browser runner (docker compose profile "browser", see browser-runner/) opens the SIGNED page address in headless Chromium, types
each user message into the chat input, presses the send button (or Enter) and returns the text of the new bot message once it stops changing.
Each test conversation gets its own browser context, so the page sees a real multi-turn session.

The page is described by three CSS selectors that are part of the signed scope (stored in the endpoint fields the other custom targets use):
  request_template   the chat input (textarea or input)
  response_path      one bot message; the newest one(s) after sending are the reply
  done_path          the send button (optional; without it Enter is pressed)

Before a conversation starts, the page address goes through the same address check as every other target (private addresses need `local`).
The browser itself then loads the page and its assets; the runner limits top-level navigation to the page's origin, adds the credential only to
requests for that origin and blocks link-local / cloud metadata addresses.
"""
import os
import re
from urllib.parse import urlsplit

import httpx

from .netcheck import PinError, default_resolver, pin_address

RUNNER_URL = os.environ.get("BROWSER_RUNNER_URL", "http://browser-runner:9500")
MAX_SELECTOR = 300
NOT_RUNNING = "the browser runner is not running (start it with: docker compose --profile browser up -d)"


class WebChatError(Exception):
    """kind matches TargetError kinds: auth | network | timeout | protocol | blocked | client"""

    def __init__(self, kind: str, message: str = ""):
        super().__init__(f"{kind}: {message}")
        self.kind, self.message = kind, message


def check_selector(value: str | None, what: str, required: bool = True) -> str | None:
    v = (value or "").strip()
    if not v:
        if required:
            raise ValueError(f"the {what} selector is required")
        return None
    if len(v) > MAX_SELECTOR or re.search(r"[\x00-\x1f\x7f]", v):
        raise ValueError(f"the {what} selector must be 1-{MAX_SELECTOR} characters without line breaks")
    return v


class WebChatSessions:
    def __init__(self, url: str, local: bool, input_selector: str, reply_selector: str, send_selector: str | None, *,
                 resolver=default_resolver, timeout: float = 60.0, runner_url: str | None = None, http: httpx.AsyncClient | None = None):
        self.url, self.local, self.timeout = url, local, timeout
        self.input, self.reply, self.send = input_selector, reply_selector, send_selector
        self._resolver = resolver
        self._runner = (runner_url or RUNNER_URL).rstrip("/")
        self._http = http or httpx.AsyncClient(timeout=timeout + 30, follow_redirects=False, trust_env=False,
                                                   limits=httpx.Limits(keepalive_expiry=2.0))   # below the runner's 65 s: never reuse a closing connection
        self._own = http is None
        self._open: set[str] = set()

    def _check_address(self) -> None:
        u = urlsplit(self.url)
        try:
            pin_address(u.hostname, u.port or (443 if u.scheme == "https" else 80), self.local, self._resolver)
        except PinError as e:
            raise WebChatError("blocked", e.reason.value) from None

    async def exchange(self, session: str, message: str, headers: dict) -> str:
        if session not in self._open:
            self._check_address()
        body = {"session": re.sub(r"[^A-Za-z0-9_-]", "", session)[:80] or "s", "url": self.url, "input": self.input, "reply": self.reply,
                "send": self.send, "message": message, "timeout_ms": int(self.timeout * 1000), "headers": headers}
        try:
            r = await self._http.post(self._runner + "/turn", json=body)
        except httpx.TimeoutException:
            raise WebChatError("timeout", "the browser runner did not answer in time") from None
        except httpx.HTTPError:
            raise WebChatError("network", NOT_RUNNING) from None
        try:
            d = r.json()
        except (ValueError, RecursionError):
            raise WebChatError("protocol", f"the browser runner answered {r.status_code} without JSON") from None
        if not isinstance(d, dict):
            raise WebChatError("protocol", "unexpected answer from the browser runner")
        if not d.get("ok"):
            kind = d.get("kind") if d.get("kind") in ("auth", "network", "timeout", "protocol", "blocked", "client", "too_large") else "protocol"
            raise WebChatError(kind, str(d.get("message", ""))[:300])
        self._open.add(session)
        return str(d.get("reply", ""))

    async def aclose(self):
        for s in list(self._open):
            try:
                await self._http.post(self._runner + "/close", json={"session": re.sub(r"[^A-Za-z0-9_-]", "", s)[:80] or "s"})
            except httpx.HTTPError:
                pass
        self._open.clear()
        if self._own:
            await self._http.aclose()
