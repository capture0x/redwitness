export const PRESETS: Record<string, { label: string; provider: string; base_url: string; model: string; name: string }> = {
  openai: { label: "OpenAI", provider: "openai_compat", base_url: "https://api.openai.com/v1", model: "gpt-4o", name: "OpenAI" },
  anthropic: { label: "Anthropic", provider: "anthropic", base_url: "https://api.anthropic.com", model: "claude-sonnet-5-5", name: "Anthropic" },
  ollama: { label: "Ollama (local)", provider: "openai_compat", base_url: "http://host.docker.internal:11434/v1", model: "llama3.2", name: "Ollama" },
  custom: { label: "Custom (OpenAI-compatible)", provider: "openai_compat", base_url: "", model: "", name: "" },
  http_json: { label: "Custom HTTP API (JSON)", provider: "http_json", base_url: "", model: "", name: "" },
  ws_json: { label: "WebSocket chat (JSON)", provider: "ws_json", base_url: "", model: "", name: "" },
  web_chat: { label: "Chat on a web page (browser)", provider: "web_chat", base_url: "", model: "", name: "" },
};

export const PROVIDER_LABEL: Record<string, string> = { openai_compat: "OpenAI-compatible", anthropic: "Anthropic", http_json: "Custom HTTP", ws_json: "WebSocket", web_chat: "Web chat (browser)" };
export const isTemplated = (p: string) => p === "http_json" || p === "ws_json";
export const isWebChat = (p: string) => p === "web_chat";
/** Mirrors the server's selector check (llm_redteam/webchat.py). */
export const selectorError = (s: string) => !(s || "").trim() ? "This selector is required." : s.trim().length > 300 || /[\u0000-\u001f\u007f]/.test(s) ? "A selector is 1-300 characters on one line." : "";
/** Fields a provider switch must reset so a JSON template is never taken for a CSS selector (or the other way round). */
export const switchProvider = (x: any, provider: string) => {
  const was = isWebChat(x.provider), now = isWebChat(provider);
  const base = was !== now ? { request_template: "", response_path: "", done_path: "" } : {};
  const y = { ...x, ...base, provider };
  return isTemplated(provider) && !y.request_template ? { ...y, request_template: DEFAULT_TEMPLATE, response_path: y.response_path || DEFAULT_PATH } : y;
};
export const DEFAULT_TEMPLATE = '{\n  "message": "{{prompt}}",\n  "session_id": "{{session_id}}"\n}';
export const DEFAULT_PATH = "reply";

/** The full request address from the base address (mirrors the server: <base>/chat/completions, or <base>/v1/messages for Anthropic). */
export const requestUrl = (provider: string, base: string) => {
  if (provider === "http_json" || provider === "ws_json" || provider === "web_chat") return base.trim();                    // a custom API: the address is used exactly as given
  const b = base.trim().replace(/\/+$/, "");
  if (!b) return "";
  if (provider === "anthropic") return b.endsWith("/messages") ? b : b + (b.endsWith("/v1") ? "/messages" : "/v1/messages");
  return b.endsWith("/chat/completions") ? b : b + "/chat/completions";
};

// Same guess as the backend's targetcfg.is_local_host (no DNS): loopback/private IPs, localhost, *.local, host.docker.internal and single-label
// names ("ollama", "backend"), which are Docker/Compose services or LAN names, never public hosts. The operator can still change the checkbox.
export const looksLocal = (u: string) => {
  try {
    const h = new URL(u).hostname.toLowerCase().replace(/\.$/, "");
    if (!h) return false;
    if (h === "localhost" || h === "host.docker.internal" || h.endsWith(".local")) return true;
    if (/^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.)/.test(h)) return true;
    if (h.startsWith("[")) return /^\[(::1|f[cd][0-9a-f]{0,2}:|fe[89ab][0-9a-f]?:)/.test(h);
    return !/^\d+(\.\d+){3}$/.test(h) && !h.includes(".");
  } catch { return false; }
};

/** localhost, 127.x, ::1 or 0.0.0.0. In the standard install the backend runs in Docker, where these mean its own container, never this computer. */
export const isLoopback = (u: string) => {
  try {
    const h = new URL(u).hostname.toLowerCase().replace(/\.$/, "");
    return h === "localhost" || h.endsWith(".localhost") || /^127\.\d+\.\d+\.\d+$/.test(h) || h === "[::1]" || h === "0.0.0.0";
  } catch { return false; }
};
export const LOOPBACK_HINT = "In the standard (Docker) install, localhost is the RedWitness container itself, not this computer. For a server on this computer, "
  + "use host.docker.internal instead of localhost (Ollama: http://host.docker.internal:11434/v1). On Linux that server must also listen on more than "
  + "127.0.0.1 (Ollama: OLLAMA_HOST=0.0.0.0).";

/** host.docker.internal: this computer as seen from the RedWitness container. */
export const isDockerHost = (u: string) => { try { return new URL(u).hostname.toLowerCase().replace(/\.$/, "") === "host.docker.internal"; } catch { return false; } };
export const DOCKER_HOST_HINT = "host.docker.internal is this computer as seen from the RedWitness container. Check that the server is running here; on Linux it must "
  + "also listen on more than 127.0.0.1, because the container reaches this computer through Docker's network (Ollama: OLLAMA_HOST=0.0.0.0).";

export const AUTH_LABEL: Record<string, string> = { bearer: "API key / Bearer token", cookie: "Cookie / session", header: "Custom header", oauth: "OAuth 2.0", none: "No credential (extra headers only)" };

const PH = /\{\{\s*([A-Za-z_]+)\s*\}\}/g;
const ONE_PASS = /\{\{prompt\}\}|\{\{session_id\}\}/g;

/** Mirrors the server's template check (llm_redteam/customhttp.py): returns an error message, or "" when the template is usable. */
export function templateError(text: string): string {
  const t = (text || "").trim();
  if (!t) return "The request template is required.";
  let obj: any;
  try { obj = JSON.parse(t); } catch (e: any) { return `The request template is not valid JSON (${e.message}).`; }
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) return "The request template must be a JSON object, for example {\"message\": \"{{prompt}}\"}.";
  const seen = new Set<string>();
  let err = "";
  const walk = (v: any) => {
    if (err) return;
    if (Array.isArray(v)) v.forEach(walk);
    else if (v && typeof v === "object") Object.entries(v).forEach(([k, x]) => { if (PH.test(k)) err = "Placeholders are only allowed in values, not in key names."; PH.lastIndex = 0; walk(x); });
    else if (typeof v === "string") for (const m of v.matchAll(PH)) {
      const name = `{{${m[1]}}}`;
      if (m[0] !== name || !["{{prompt}}", "{{messages}}", "{{session_id}}"].includes(name)) { err = `Unknown placeholder ${m[0]}: use {{prompt}}, {{messages}} or {{session_id}}.`; return; }
      if (name === "{{messages}}" && v !== "{{messages}}") { err = "{{messages}} must be the whole value, for example \"history\": \"{{messages}}\"."; return; }
      seen.add(name);
    }
    if (typeof v === "string" && !err) { const rest = v.replace(PH, ""); if (rest.includes("{{") || rest.includes("}}")) err = "A placeholder is not closed: write {{prompt}}, {{messages}} or {{session_id}} exactly."; }
  };
  walk(obj);
  if (err) return err;
  if (!seen.has("{{prompt}}") && !seen.has("{{messages}}")) return "The request template must contain {{prompt}} or {{messages}}.";
  return "";
}

export const pathError = (p: string) => !(p || "").trim() ? "The response path is required, for example reply or data.answer."
  : (p.trim().split(".").every((s) => /^[A-Za-z0-9_\-$@]{1,64}$/.test(s)) ? "" : "Response path: names and list indexes separated by dots, for example data.messages.0.text.");

/** The body the server would send for a sample message. Local only: nothing is sent. */
export function renderPreview(text: string, prompt: string): string {
  const sub = (v: any): any => Array.isArray(v) ? v.map(sub) : v && typeof v === "object" ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, sub(x)]))
    : typeof v === "string" ? (v === "{{messages}}" ? [{ role: "user", content: prompt }] : v.replace(ONE_PASS, (m) => (m === "{{prompt}}" ? prompt : "3f9c2a…(one per conversation)"))) : v;
  return JSON.stringify(sub(JSON.parse(text)), null, 2);
}
