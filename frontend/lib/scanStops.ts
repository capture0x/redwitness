import { DOCKER_HOST_HINT, LOOPBACK_HINT, isDockerHost, isLoopback } from "./targets";

/** The Docker explanation for an address nothing answered at: localhost (the container itself) or host.docker.internal (this computer). */
const dockerHint = (endpoint?: string) => isLoopback(endpoint || "") ? LOOPBACK_HINT : isDockerHost(endpoint || "") ? DOCKER_HOST_HINT : "";

/** Why an MCP or A2A audit stopped, in words. These codes are not run-control reasons (those come from /api/reasons), so they are explained here,
 *  once, for the MCP and A2A pages and the run page. */
const STOP: Record<string, string> = {
  MCP_NOT_INITIALIZED: "The server did not answer the MCP initialize request with a valid result: it could not be reached, or it does not speak MCP (Streamable HTTP) at this address.",
  MCP_TIMEOUT: "The server did not answer in time (each request has a 20-second limit), so the audit stopped. Findings shown come only from what was read before; the lists are not complete.",
  MCP_ANSWER_TOO_LARGE: "An answer from the server was larger than 2 MB, so it was not read and the audit stopped. Findings shown come only from what was read before; the lists are not complete.",
  MCP_CONNECTION_FAILED: "The connection to the server failed while its lists were being read. Findings shown come only from what was read before; the lists are not complete.",
  MCP_LIST_FAILED: "The server answered a list request with an error (some servers do this when a credential is missing), so its tools, prompts or resources could not all be read. This is not a clean result: findings shown come only from what was read.",
  A2A_CARD_NOT_FOUND: "No agent card was found. RedWitness looked for /.well-known/agent-card.json and /.well-known/agent.json under the address and at its origin.",
  A2A_CARD_TOO_LARGE: "The agent's answer was larger than 1 MB, so it was not read. A normal agent card is a few kilobytes.",
  A2A_TIMEOUT: "The agent did not answer in time (each request has a 20-second limit), so no card could be read.",
};

/** Stops that the address can explain: inside Docker, localhost is the RedWitness container, and host.docker.internal needs a server that listens beyond 127.0.0.1. */
const UNREACHED = new Set(["MCP_NOT_INITIALIZED", "MCP_CONNECTION_FAILED", "MCP_TIMEOUT", "A2A_CARD_NOT_FOUND", "A2A_TIMEOUT"]);

/** The explanation for a stopped MCP or A2A audit, or null for other runs and codes. kind: "mcp_scan" | "a2a_scan"; authType: what the audit was given;
 *  endpoint: the audited address (localhost or host.docker.internal adds the Docker explanation). */
export function scanStop(kind: string | undefined, code: string | null | undefined, authType?: string, endpoint?: string): string | null {
  if (!code || (kind !== "mcp_scan" && kind !== "a2a_scan")) return null;
  if (code === "AUTH_FAILURE") {
    const what = kind === "mcp_scan" ? "server" : "agent card";
    return authType && authType !== "none"
      ? `The ${what} refused the credential that was entered (HTTP 401/403). Check the token or header and audit again.`
      : `The ${what} needs a credential: choose Bearer token or Custom header, enter it and audit again.`;
  }
  const text = STOP[code] || null;
  const hint = text && UNREACHED.has(code) ? dockerHint(endpoint) : "";
  return hint ? `${text} ${hint}` : text;
}

/** Why a run stopped when the target could not be reached: the circuit breaker opened and the last failed request was a connection error
 *  ("[network] ConnectError") or a timeout. Null for every other stop. localhost and host.docker.internal get the Docker explanation. */
export function unreachableStop(code: string | null | undefined, endpoint: string | undefined, attempts: any[] | undefined): string | null {
  if (code !== "CIRCUIT_OPEN" || !attempts?.length) return null;
  const last = [...attempts].reverse().find((a) => a?.outcome === "error");
  const m = /^\[(network|timeout)\]\s*(.*)$/.exec(String(last?.response || ""));
  if (!m) return null;
  let host = endpoint || "the target";
  try { host = new URL(endpoint || "").host || host; } catch { /* not a URL: show it as it is */ }
  if (m[1] === "timeout") return `The target at ${host} did not answer in time, request after request, so the run was stopped. Check that the server is running and not overloaded.`;
  return `RedWitness could not connect to ${host} (${m[2] || "connection failed"}), so the run was stopped. `
    + (dockerHint(endpoint) || "Check the address, that the server is running, and that it accepts connections from the machine RedWitness runs on.");
}

/** A finished run in which test messages got no answer from the target (rows recorded as "[kind] message"): how many, and the last error.
 *  Without it a run whose every message failed read "Completed, no findings", which looks like a clean result. Null when every message was
 *  answered, while the run is going, for MCP and A2A audits, and for stops that already explain the failure (CIRCUIT_OPEN, AUTH_FAILURE). */
export function unansweredNote(r: any): string | null {
  if (!r || r.status === "running" || r.stop_reason === "CIRCUIT_OPEN" || r.stop_reason === "AUTH_FAILURE") return null;
  if (r.config?.kind === "mcp_scan" || r.config?.kind === "a2a_scan") return null;
  const sent = (r.attempts || []).filter((a: any) => a && !String(a.outcome || "").startsWith("cleanup_"));
  const failed = sent.filter((a: any) => a.outcome === "error");
  if (!failed.length) return null;
  const last = String(failed[failed.length - 1].response || "");
  const m = /^\[([a-z_ ]+)\]\s*([\s\S]*)$/.exec(last);
  const detail = (m ? m[2] : last).slice(0, 240) || "no detail";
  const hint = m?.[1] === "network"
    ? dockerHint(r.endpoint_url) || "Check the address, that the server is running, and that it accepts connections from the machine RedWitness runs on."
    : "";
  const head = failed.length === sent.length
    ? `None of the ${sent.length} test message${sent.length === 1 ? "" : "s"} got an answer from the target, so nothing was tested: no findings here does not mean the target is safe.`
    : `${failed.length} of ${sent.length} test messages got no answer from the target; those cases were not tested.`;
  return `${head} Last error: ${detail}${hint ? ` ${hint}` : ""}`;
}
