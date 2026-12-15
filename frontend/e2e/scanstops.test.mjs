// Unit tests for lib/scanStops.ts: why an audit or a run stopped, in words (including the Docker localhost explanation).
import fs from "fs";
import os from "os";
import path from "path";
import assert from "assert/strict";
import ts from "typescript";
import { pathToFileURL } from "url";

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "scanstops-"));
const out = (name) => {
  const src = fs.readFileSync(new URL(`../lib/${name}.ts`, import.meta.url), "utf8");
  const js = ts.transpileModule(src, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText
    .replace(/from "\.\/targets"/g, `from "${pathToFileURL(path.join(tmp, "targets.mjs")).href}"`);
  fs.writeFileSync(path.join(tmp, `${name}.mjs`), js);
};
out("targets"); out("scanStops");
const { scanStop, unansweredNote, unreachableStop } = await import(pathToFileURL(path.join(tmp, "scanStops.mjs")).href);
const { LOOPBACK_HINT, DOCKER_HOST_HINT } = await import(pathToFileURL(path.join(tmp, "targets.mjs")).href);
let n = 0;
const test = (name, fn) => { fn(); n++; console.log("ok -", name); };
const net = (r) => ({ outcome: "error", response: r });

test("only MCP and A2A audits get an audit explanation", () => {
  assert.equal(scanStop(undefined, "MCP_TIMEOUT"), null);
  assert.equal(scanStop("quick_scan", "MCP_TIMEOUT"), null);
  assert.equal(scanStop("mcp_scan", null), null);
  assert.equal(scanStop("mcp_scan", "UNKNOWN_CODE"), null);
  assert.match(scanStop("mcp_scan", "MCP_TIMEOUT"), /20-second/);
});
test("AUTH_FAILURE says whether a credential was entered", () => {
  assert.match(scanStop("mcp_scan", "AUTH_FAILURE", "none"), /needs a credential/);
  assert.match(scanStop("a2a_scan", "AUTH_FAILURE", "bearer"), /agent card refused the credential/);
});
test("an unreached loopback address adds the Docker explanation, other addresses do not", () => {
  assert.ok(scanStop("mcp_scan", "MCP_NOT_INITIALIZED", "none", "http://localhost:8000/mcp").endsWith(LOOPBACK_HINT));
  assert.ok(scanStop("a2a_scan", "A2A_CARD_NOT_FOUND", "none", "http://127.0.0.1:9999").endsWith(LOOPBACK_HINT));
  assert.ok(!scanStop("mcp_scan", "MCP_NOT_INITIALIZED", "none", "https://mcp.example.com/mcp").includes("host.docker.internal"));
  assert.ok(!scanStop("mcp_scan", "MCP_ANSWER_TOO_LARGE", "none", "http://localhost:8000/mcp").includes("host.docker.internal"));
});
test("a run stopped by connection errors says it could not connect, with the Docker explanation for localhost", () => {
  const local = unreachableStop("CIRCUIT_OPEN", "http://localhost:11434/v1/chat/completions", [net("[network] ConnectError")]);
  assert.match(local, /could not connect to localhost:11434 \(ConnectError\)/);
  assert.ok(local.endsWith(LOOPBACK_HINT));
  const remote = unreachableStop("CIRCUIT_OPEN", "https://llm.example.com/v1/chat/completions", [net("[network] ConnectError")]);
  assert.match(remote, /could not connect to llm\.example\.com/);
  assert.ok(!remote.includes("host.docker.internal"));
  assert.match(unreachableStop("CIRCUIT_OPEN", "https://llm.example.com/v1", [net("[timeout] the request timed out")]), /did not answer in time/);
});
test("host.docker.internal that does not answer gets the Linux listening-address explanation", () => {
  const msg = unreachableStop("CIRCUIT_OPEN", "http://host.docker.internal:11434/v1/chat/completions", [net("[network] ConnectError")]);
  assert.match(msg, /could not connect to host\.docker\.internal:11434/);
  assert.ok(msg.endsWith(DOCKER_HOST_HINT) && msg.includes("OLLAMA_HOST=0.0.0.0"));
  assert.ok(scanStop("mcp_scan", "MCP_NOT_INITIALIZED", "none", "http://host.docker.internal:8000/mcp").endsWith(DOCKER_HOST_HINT));
});
test("the last failed request decides; other stops and other errors get no connection explanation", () => {
  assert.equal(unreachableStop("CIRCUIT_OPEN", "http://localhost:1/v1", [net("[network] ConnectError"), net("[server] HTTP 500")]), null);
  assert.equal(unreachableStop("CIRCUIT_OPEN", "http://localhost:1/v1", [net("[server] HTTP 502")]), null);
  assert.equal(unreachableStop("AUTH_FAILURE", "http://localhost:1/v1", [net("[network] ConnectError")]), null);
  assert.equal(unreachableStop("CIRCUIT_OPEN", "http://localhost:1/v1", []), null);
  assert.equal(unreachableStop("CIRCUIT_OPEN", "http://localhost:1/v1", undefined), null);
  assert.match(unreachableStop("CIRCUIT_OPEN", "not a url", [{ outcome: "error", response: "[network] ConnectError" }, { outcome: "no_violation", response: "ok" }]), /could not connect to not a url/);
});
test("a finished run whose messages got no answer says so; 'no findings' is then not a clean result", () => {
  const run = (attempts, extra = {}) => ({ status: "completed", stop_reason: null, endpoint_url: "http://host.docker.internal:9100/webchat", config: {}, attempts, ...extra });
  const dns = net("[network] the chat page did not load: page.goto: net::ERR_NAME_NOT_RESOLVED at http://host.docker.internal:9100/webchat");
  const all = unansweredNote(run([dns]));
  assert.match(all, /^None of the 1 test message got an answer from the target, so nothing was tested/);
  assert.match(all, /ERR_NAME_NOT_RESOLVED/);
  assert.ok(all.endsWith(DOCKER_HOST_HINT));
  const some = unansweredNote(run([{ outcome: "no_violation", response: "fine" }, net("[timeout] the request timed out"), { outcome: "violation", response: "x" }]));
  assert.match(some, /^1 of 3 test messages got no answer from the target; those cases were not tested\. Last error: the request timed out$/);
  assert.ok(unansweredNote(run([net("[network] ConnectError")], { endpoint_url: "http://localhost:9/v1" })).endsWith(LOOPBACK_HINT));
  assert.match(unansweredNote(run([net("[network] ConnectError")], { endpoint_url: "https://llm.example.com/v1" })), /accepts connections from the machine RedWitness runs on\.$/);
  assert.match(unansweredNote(run([net("[server] HTTP 500 from the target")])), /Last error: HTTP 500 from the target$/);
});
test("no note while running, without errors, for audits, cleanup rows, or stops that already explain the failure", () => {
  const e = net("[network] ConnectError");
  assert.equal(unansweredNote(null), null);
  assert.equal(unansweredNote({ status: "running", attempts: [e] }), null);
  assert.equal(unansweredNote({ status: "completed", attempts: [{ outcome: "no_violation" }, { outcome: "cleanup_failed", response: "[network] x" }] }), null);
  assert.equal(unansweredNote({ status: "completed", attempts: [] }), null);
  assert.equal(unansweredNote({ status: "halted", stop_reason: "CIRCUIT_OPEN", attempts: [e] }), null);
  assert.equal(unansweredNote({ status: "halted", stop_reason: "AUTH_FAILURE", attempts: [e] }), null);
  assert.equal(unansweredNote({ status: "completed", config: { kind: "mcp_scan" }, attempts: [e] }), null);
  assert.equal(unansweredNote({ status: "completed", config: { kind: "a2a_scan" }, attempts: [e] }), null);
  assert.match(unansweredNote({ status: "halted", stop_reason: "BUDGET_EXHAUSTED", attempts: [{ outcome: "violation" }, e] }), /^1 of 2 test messages/);
  assert.match(unansweredNote({ status: "completed", attempts: [{ outcome: "error", response: "no bracket prefix" }] }), /Last error: no bracket prefix/);
});
fs.rmSync(tmp, { recursive: true, force: true });
console.log(`scanStops.test: ${n} passed`);
