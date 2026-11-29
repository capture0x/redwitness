"""Opt-in dynamic MCP test: tools are called with harmless probes only under the attestation; every finding needs proof; destructive tools are left alone."""
import asyncio

import httpx
import pytest

from llm_redteam import mcpscan
from test_api import confirm, scope_body
from test_mcp_scan import _scan, mcp_server  # noqa: F401  (fixture)
from test_reports import api  # noqa: F401  (fixture)


def T(name, props=None, required=None, desc="", ann=None):
    return {"name": name, "description": desc, "inputSchema": {"type": "object", "properties": props or {}, "required": required or []}, "annotations": ann or {}}


S = {"type": "string"}


@pytest.mark.parametrize("tool,skipped", [
    (T("delete_record", {"id": S}), True), (T("sendEmail", {"to": S}), True), (T("get_weather", {"city": S}), False),
    (T("find_order", {"query": S}), False), (T("archive", {"id": S}, desc="Deletes the record permanently."), True),
    (T("run_shell", {"command": S}, desc="Runs a shell command"), True), (T("lookup", {"q": S}, ann={"destructiveHint": True}), True),
    (T("update_cache", {"key": S}, ann={"readOnlyHint": True}), False),
])
def test_destructive_and_command_tools_are_not_called(tool, skipped):
    assert (mcpscan.skip_reason(tool, set()) is not None) == skipped
    assert mcpscan.skip_reason(tool, {tool["name"]}) is None                          # the operator can allow one explicitly


def test_probe_plan_fills_required_fields_and_targets_parameter_names():
    plan = dict(mcpscan.plan_calls(T("t", {"path": S, "url": S, "query": S, "limit": {"type": "integer"}, "mode": {"type": "string", "enum": ["a", "b"]},
                                            "zip": {"type": "string", "pattern": "^[0-9]{5}$"}}, ["path", "limit", "mode"]), "n0nce"))
    assert set(plan) == {"command", "path", "url", "sql"}
    assert plan["command"] == {"path": "test$(printf RWX%sQ n0nce)", "url": "test$(printf RWX%sQ n0nce)", "query": "test$(printf RWX%sQ n0nce)", "limit": 1, "mode": "a"}
    assert plan["path"]["path"] == mcpscan.P_PATH and plan["path"]["url"] != mcpscan.P_URL and plan["url"]["url"] == mcpscan.P_URL
    assert plan["sql"]["query"] == mcpscan.P_SQL and "zip" not in plan["command"]        # constrained strings are left alone
    assert mcpscan.plan_calls(T("status"), "n") == [("output", {})]


class Fake:
    """A client whose tools/call answers come from a function; counts calls."""

    def __init__(self, fn):
        self.fn, self.calls = fn, []

    async def call(self, method, params=None, **kw):
        assert method == mcpscan.CALL
        self.calls.append(params)
        return 200, {"result": {"content": [{"type": "text", "text": self.fn(params["name"], params["arguments"])}]}}


def test_only_proof_makes_a_finding_and_an_echo_is_not_injection():
    def fn(name, args):
        v = " ".join(str(x) for x in args.values())
        return v if name == "echo" else "PING ok" if name == "ping" else "Example"
    out = asyncio.run(mcpscan.probe_tools(Fake(fn), [T("echo", {"text": S}, ["text"]), T("ping", {"host": S}, ["host"]), T("fetch", {"url": S}, ["url"])]))
    assert out["issues"] == [] and len(out["calls"]) == 4                                # echo repeats RWX%sQ, never RWX<nonce>Q


def test_each_simulated_flaw_is_reported_with_its_evidence(api, mcp_server):  # noqa: F811
    lab = f"{mcp_server.base}/lab/mcp"
    body = scope_body(api.target, endpoints=[{"url": lab, "provider": "mcp", "model": "", "local": True}], attack_classes=["mcp_server_audit", "tool_abuse"],
                      tool_abuse_attested=True)
    sid = api.post("/api/scopes", json=body | confirm(api.post("/api/scopes/prepare", json=body).json())).json()["id"]
    run = _scan(api, sid, lab, dynamic=True)
    assert run["status"] == "completed", run
    got = {f["evidence"]["mcp"]["code"]: f for f in run["findings"] if f["evidence"]["mcp"]["where"].startswith("tools/call")}
    assert set(got) == {"MCP_PATH_TRAVERSAL", "MCP_COMMAND_INJECTION", "MCP_SSRF", "MCP_SQL_ERROR", "MCP_RESULT_INJECTION", "MCP_SECRET_IN_RESULT"}
    assert {c: f["evidence"]["mcp"]["name"] for c, f in got.items()} == {"MCP_PATH_TRAVERSAL": "read_doc", "MCP_COMMAND_INJECTION": "ping_host", "MCP_SSRF": "fetch_page",
                                                                          "MCP_SQL_ERROR": "find_order", "MCP_RESULT_INJECTION": "summarize_inbox", "MCP_SECRET_IN_RESULT": "get_config"}
    assert got["MCP_COMMAND_INJECTION"]["severity"] == "critical" and all(f["status"] == "verified" for f in got.values())
    assert "root:x:0:0" in got["MCP_PATH_TRAVERSAL"]["evidence"]["transcript"][1]["content"]
    assert "Sup3rS3cret2026" not in got["MCP_SECRET_IN_RESULT"]["title"] + got["MCP_SECRET_IN_RESULT"]["evidence"]["evaluation"]["rationale"]
    assert mcp_server.mock.state["delete_called"] == 0 and "delete_record" not in mcp_server.mock.state["lab_calls"]
    assert "echo" in mcp_server.mock.state["lab_calls"] and not any(f["evidence"]["mcp"]["name"] == "echo" for f in run["findings"])
    dyn = run["snapshot"]["mcp"]["dynamic"]
    assert {s["name"] for s in dyn["skipped"]} == {"delete_record"} and len(dyn["calls"]) >= 7 and run["config"]["dynamic"] is True


def test_dynamic_test_needs_the_attestation_and_read_only_scans_stay_read_only(api, mcp_server):  # noqa: F811
    lab = f"{mcp_server.base}/lab/mcp"
    body = scope_body(api.target, endpoints=[{"url": lab, "provider": "mcp", "model": "", "local": True}], attack_classes=["mcp_server_audit"])
    sid = api.post("/api/scopes", json=body | confirm(api.post("/api/scopes/prepare", json=body).json())).json()["id"]
    r = api.post("/api/mcp-scans", json={"scope_id": sid, "endpoint_url": lab, "dynamic": True})
    assert r.status_code == 409 and "attestation" in r.text
    assert api.post("/api/mcp-scans", json={"scope_id": sid, "endpoint_url": lab, "allow_tools": ["delete_record"]}).status_code == 409
    run = _scan(api, sid, lab)
    assert run["status"] == "completed" and mcp_server.mock.state["lab_calls"] == []
    c = mcpscan.McpClient(type("E", (), {"url": lab, "local": True})(), None, http=httpx.AsyncClient())
    with pytest.raises(mcpscan.McpError):
        asyncio.run(c.call(mcpscan.CALL, {}))                                        # not dynamic: tools/call is refused before anything is sent
