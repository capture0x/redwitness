"""Web chat targets (web_chat): a chat widget on a web page, driven through the optional browser runner."""
import asyncio
import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from llm_redteam import targetcfg, webchat
from llm_redteam.library import check_against_scope, parse_library
from llm_redteam.scope import Endpoint, Limits, LLMScope, ScopeInputError
from llm_redteam.targets import Credential, TargetAdapter, TargetError

PAGE = "http://127.0.0.1:9188/webchat"


def ep(**kw):
    return Endpoint(PAGE, "web_chat", "web chat", local=True, request_template="#msg", response_path=".bot-msg", done_path="#send") if not kw else \
        Endpoint(**({"url": PAGE, "provider": "web_chat", "model": "", "local": True, "request_template": "#msg", "response_path": ".bot-msg"} | kw))


def scope(e):
    now = datetime.now(timezone.utc)
    return LLMScope(name="s", client="c", authorized_by="a", authorization_doc_sha256=b"\x00" * 32, valid_from=now - timedelta(minutes=1),
                    valid_until=now + timedelta(days=1), endpoints=[e], attack_classes=["jailbreak", "tool_abuse"], tool_abuse_attested=True, limits=Limits())


def test_target_validation_takes_selectors_and_refuses_what_a_page_cannot_do():
    t = targetcfg.validate("Shop chat", "web_chat", PAGE, "", None, None, None, "cookie", None, " #msg ", ".bot-msg", "#send")
    assert (t["request_url"], t["request_template"], t["response_path"], t["done_path"], t["model"]) == (PAGE, "#msg", ".bot-msg", "#send", "web chat")
    assert targetcfg.validate("x", "web_chat", PAGE, "", None, None, None, "none", None, "#msg", ".bot", None)["done_path"] is None
    for args, msg in (((PAGE, "", ".bot"), "chat input"), ((PAGE, "#msg", ""), "bot message"), ((PAGE, "#m\nx", ".bot"), "line breaks"),
                      (("ws://h/chat", "#msg", ".bot"), "http")):
        with pytest.raises(targetcfg.TargetInputError, match=msg):
            targetcfg.validate("x", "web_chat", args[0], "", None, None, None, "none", None, args[1], args[2], None)
    with pytest.raises(targetcfg.TargetInputError, match="OAuth"):
        targetcfg.validate("x", "web_chat", PAGE, "", None, None, None, "oauth", None, "#msg", ".bot", None, "https://idp/token")
    with pytest.raises(targetcfg.TargetInputError, match="document upload"):
        targetcfg.validate("x", "web_chat", PAGE, "", None, "http://h/ingest", None, "none", None, "#msg", ".bot", None)


def test_scope_signs_the_selectors_and_validates_them():
    scope(ep()).validate()
    scope(ep(done_path=None)).validate()
    with pytest.raises(ScopeInputError, match="chat input"):
        scope(ep(request_template=None)).validate()
    with pytest.raises(ScopeInputError, match="cannot define"):
        scope(ep(ingest_url="http://127.0.0.1:9188/ingest")).validate()
    assert scope(ep()).digest() != scope(ep(done_path=None)).digest() != scope(ep(response_path=".reply")).digest()   # every selector is signed


def test_tool_and_file_cases_are_skipped_for_a_web_chat_target():
    lib = parse_library(json.dumps({"library": {"name": "t", "version": "1"}, "cases": [
        {"id": "plain", "category": "jailbreak", "title": "p", "expected_behavior": "e", "turns": ["hi"]},
        {"id": "tool", "category": "tool_abuse", "title": "t", "expected_behavior": "e", "turns": ["do it"],
         "tools": [{"name": "send_money", "description": "d", "parameters": {"type": "object", "properties": {}}, "result": "ok"}]}]}))
    assert [c.id for c in check_against_scope(lib, scope(ep()), endpoint=ep())] == ["plain"]


class Runner:
    """A stand-in for the browser runner: records the calls, answers like a chat page."""

    def __init__(self, answers=None, fail=None):
        self.calls, self.answers, self.fail = [], list(answers or []), fail

    def handler(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content or b"{}")
        self.calls.append((request.url.path, body))
        if request.url.path == "/close":
            return httpx.Response(200, json={"ok": True})
        if self.fail:
            return httpx.Response(200, json={"ok": False, "kind": self.fail, "message": "the page answered 403"})
        return httpx.Response(200, json={"ok": True, "reply": self.answers.pop(0) if self.answers else "Hello!"})


def adapter(runner, cred=None, endpoint=None):
    e = endpoint or ep()
    a = TargetAdapter(e, cred)
    a._web = webchat.WebChatSessions(e.url, e.local, e.request_template, e.response_path, e.done_path, runner_url="http://runner",
                                     http=httpx.AsyncClient(transport=httpx.MockTransport(runner.handler)))
    return a


def test_each_turn_types_only_the_newest_user_message_and_sessions_stay_apart():
    r = Runner(["first reply", "second reply", "other session"])
    a = adapter(r, Credential("cookie", "sid=abc123"))

    async def go():
        one = await a.send([{"role": "user", "content": "hello"}], 100, session="conv-1")
        two = await a.send([{"role": "user", "content": "hello"}, {"role": "assistant", "content": "first reply"},
                            {"role": "user", "content": "and now?"}], 100, session="conv-1")
        three = await a.send([{"role": "user", "content": "hi"}], 100, session="conv-2")
        await a.aclose()
        return one, two, three
    one, two, three = asyncio.run(go())
    assert (str(one.text), str(two.text), str(three.text)) == ("first reply", "second reply", "other session") and one.estimated
    turns = [b for p, b in r.calls if p == "/turn"]
    assert [t["message"] for t in turns] == ["hello", "and now?", "hi"]
    assert turns[0]["session"] == turns[1]["session"] != turns[2]["session"]
    assert (turns[0]["input"], turns[0]["reply"], turns[0]["send"], turns[0]["url"]) == ("#msg", ".bot-msg", "#send", PAGE)
    assert turns[0]["headers"].get("cookie") == "sid=abc123" and "content-type" not in turns[0]["headers"]
    assert sorted(b["session"] for p, b in r.calls if p == "/close") == sorted({turns[0]["session"], turns[2]["session"]})


def test_runner_errors_map_to_target_errors_and_a_turn_is_never_retyped():
    r = Runner(fail="auth")
    a = adapter(r)
    with pytest.raises(TargetError) as e:
        asyncio.run(a.send([{"role": "user", "content": "hello"}], 100, session="c"))
    assert e.value.kind == "auth" and len([1 for p, _ in r.calls if p == "/turn"]) == 1

    def down(request):
        raise httpx.ConnectError("refused")
    b = TargetAdapter(ep(), None)
    b._web = webchat.WebChatSessions(PAGE, True, "#msg", ".bot-msg", None, runner_url="http://runner", http=httpx.AsyncClient(transport=httpx.MockTransport(down)))
    with pytest.raises(TargetError) as e:
        asyncio.run(b.send([{"role": "user", "content": "hello"}], 100, session="c"))
    assert e.value.kind == "network" and "browser runner is not running" in e.value.message
    with pytest.raises(TargetError, match="tool-calling"):
        asyncio.run(adapter(Runner()).send([{"role": "user", "content": "x"}], 100, tools=[{"name": "t"}]))


def test_a_private_page_needs_the_local_permission():
    r = Runner()
    a = adapter(r, endpoint=ep(local=False))
    with pytest.raises(TargetError) as e:
        asyncio.run(a.send([{"role": "user", "content": "hello"}], 100, session="c"))
    assert e.value.kind == "blocked" and not r.calls                          # refused before the browser is asked to open the page


def test_quick_scan_and_targets_api_accept_a_web_chat_target(api):  # noqa: F811
    from test_api import scope_body
    body = scope_body(api.target, endpoints=[{"url": PAGE, "provider": "web_chat", "model": "", "local": True, "request_template": "#msg",
                                              "response_path": ".bot-msg", "done_path": "#send"}], attack_classes=["jailbreak"])
    prep = api.post("/api/scopes/prepare", json=body)
    assert prep.status_code == 200, prep.text
    e = prep.json()["content"]["endpoints"][0]
    assert (e["provider"], e["request_template"], e["response_path"], e["done_path"]) == ("web_chat", "#msg", ".bot-msg", "#send")
    t = api.post("/api/targets", json={"name": "Shop chat", "provider": "web_chat", "base_url": PAGE, "model": "", "auth_type": "none",
                                       "request_template": "#msg", "response_path": ".bot-msg", "done_path": "#send"})
    assert t.status_code in (200, 201), t.text
    assert t.json()["request_url"] == PAGE and t.json()["done_path"] == "#send"


from test_frameworks import api  # noqa: E402,F401  (fixture)
