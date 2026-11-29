// RedWitness browser runner: drives a chat widget on a web page for "web_chat" targets (a chatbot that has no API of its own).
//
// The backend sends one user message per call; the runner types it into the page, waits for the reply to appear and settle, and returns the text.
// Each test conversation gets its own browser context (fresh cookies and storage), so the page sees a real multi-turn session.
//
// Safety:
//  * Only reachable from the backend (a dedicated Docker network, no published port).
//  * Top-level navigation is limited to the origin of the signed page address; a page that tries to move elsewhere is stopped.
//  * The credential (cookies, an auth header, extra headers) is added only to requests for that origin, never to third-party requests.
//  * Requests to link-local / cloud metadata addresses and to RedWitness's own services (by name and by resolved address) are blocked.
//  * Bounded: message size, reply size, reply time, open sessions.
import http from "node:http";
import dns from "node:dns/promises";
import net from "node:net";
import { chromium } from "playwright-core";

const PORT = Number(process.env.PORT || 9500);
const EXECUTABLE = process.env.CHROMIUM || "/usr/bin/chromium";
const MAX_OPEN = 4;
const MAX_MESSAGE = 40_000;
const MAX_REPLY = 100_000;
const SETTLE_MS = 1500;
const METADATA = /^(169\.254\.|\[?fe80:|metadata\.google\.internal$|100\.100\.100\.200$)/i;
// RedWitness's own services must never be reachable from a target page (the backend API, the database): their names and addresses are blocked.
const INTERNAL = (process.env.BLOCK_HOSTS || "backend,db,frontend,sandbox-runner,browser-runner").split(",").map((x) => x.trim().toLowerCase()).filter(Boolean);
let internalIps = new Set(), internalAt = 0;
async function refreshInternal() {
  if (Date.now() - internalAt < 30_000) return;
  const ips = new Set();
  for (const h of INTERNAL) { try { for (const a of await dns.lookup(h, { all: true })) ips.add(a.address); } catch { /* not on this network */ } }
  internalIps = ips; internalAt = Date.now();
}
const lookups = new Map();               // host -> { at, addrs }
async function blockedHost(host) {
  const h = host.replace(/^\[|\]$/g, "").toLowerCase();
  if (INTERNAL.includes(h) || METADATA.test(h)) return true;
  await refreshInternal();
  let addrs = net.isIP(h) ? [h] : null;
  if (!addrs) {
    const c = lookups.get(h);
    if (c && Date.now() - c.at < 30_000) addrs = c.addrs;
    else { try { addrs = (await dns.lookup(h, { all: true })).map((a) => a.address); } catch { addrs = []; } lookups.set(h, { at: Date.now(), addrs }); }
  }
  return addrs.some((a) => internalIps.has(a) || METADATA.test(a));
}

let browser = null;
const sessions = new Map();           // session id -> { context, page, origin, key }

async function getBrowser() {
  if (!browser || !browser.isConnected()) browser = await chromium.launch({ executablePath: EXECUTABLE, args: ["--no-sandbox", "--disable-dev-shm-usage"] });
  return browser;
}

class RunnerError extends Error {
  constructor(kind, message) { super(message); this.kind = kind; }
}

async function closeSession(id) {
  const s = sessions.get(id);
  sessions.delete(id);
  if (s) await s.context.close().catch(() => {});
}

async function openSession(id, cfg) {
  while (sessions.size >= MAX_OPEN) await closeSession(sessions.keys().next().value);       // the oldest conversation is closed
  const origin = new URL(cfg.url).origin;
  const context = await (await getBrowser()).newContext({ ignoreHTTPSErrors: false, serviceWorkers: "block" });
  const headers = {};
  for (const [k, v] of Object.entries(cfg.headers || {})) if (typeof v === "string" && /^[A-Za-z0-9-]{1,64}$/.test(k)) headers[k.toLowerCase()] = v;
  if (headers.cookie) {
    // A signed-in browser session the operator copied after logging in by hand (CAPTCHA, MFA, SSO all happen in their own browser):
    //   a plain cookie header "a=b; c=d", or JSON {"cookies": "a=b; c=d", "localStorage": {...}, "sessionStorage": {...}} for apps that keep
    //   their token in web storage. Cookies become real cookies of the page's site; storage is written before the page's own scripts run,
    //   and only for the page's origin.
    const u = new URL(cfg.url);
    let session = { cookies: headers.cookie };
    if (headers.cookie.trim().startsWith("{")) {
      try { session = JSON.parse(headers.cookie); } catch { await context.close().catch(() => {}); throw new RunnerError("client", "the browser session is not valid JSON"); }
      if (!session || typeof session !== "object") { await context.close().catch(() => {}); throw new RunnerError("client", "the browser session must be a JSON object"); }
    }
    const jar = typeof session.cookies === "string" ? session.cookies : "";
    const cookies = jar.split(";").map((p) => p.trim()).filter(Boolean).map((p) => {
      const i = p.indexOf("=");
      return i > 0 ? { name: p.slice(0, i).trim(), value: p.slice(i + 1).trim(), domain: u.hostname, path: "/", secure: u.protocol === "https:" } : null;
    }).filter(Boolean);
    if (cookies.length) await context.addCookies(cookies);
    const store = (x) => (x && typeof x === "object" && !Array.isArray(x) ? Object.fromEntries(Object.entries(x).filter(([k, v]) => typeof k === "string" && typeof v === "string").slice(0, 200)) : {});
    const local = store(session.localStorage), sess = store(session.sessionStorage);
    if (Object.keys(local).length || Object.keys(sess).length) {
      await context.addInitScript(({ origin, local, sess }) => {
        if (location.origin !== origin) return;
        try { for (const [k, v] of Object.entries(local)) localStorage.setItem(k, v); for (const [k, v] of Object.entries(sess)) sessionStorage.setItem(k, v); } catch { /* storage blocked */ }
      }, { origin: u.origin, local, sess });
    }
    delete headers.cookie;
  }
  await context.route("**/*", async (route) => {
    const req = route.request();
    let u;
    try { u = new URL(req.url()); } catch { return route.abort(); }
    if (u.protocol === "data:" || u.protocol === "blob:") return route.continue();
    if (await blockedHost(u.hostname)) return route.abort("blockedbyclient");
    if (req.isNavigationRequest() && req.frame() === req.frame().page().mainFrame() && u.origin !== origin) return route.abort("blockedbyclient");
    if (u.origin === origin && Object.keys(headers).length) return route.continue({ headers: { ...req.headers(), ...headers } });
    return route.continue();
  });
  const page = await context.newPage();
  page.setDefaultTimeout(cfg.timeout_ms);
  try {
    const resp = await page.goto(cfg.url, { waitUntil: "domcontentloaded", timeout: cfg.timeout_ms });
    if (resp && (resp.status() === 401 || resp.status() === 403)) throw new RunnerError("auth", `the page answered ${resp.status()}`);
    if (resp && resp.status() >= 400) throw new RunnerError("protocol", `the page answered ${resp.status()}`);
    await page.waitForSelector(cfg.input, { state: "visible", timeout: cfg.timeout_ms });
  } catch (e) {
    await context.close().catch(() => {});
    if (e instanceof RunnerError) throw e;
    throw new RunnerError(/ERR_BLOCKED_BY_CLIENT/.test(String(e)) ? "blocked" : /Timeout/i.test(String(e)) ? "timeout" : "network", `the chat page did not load or the chat input was not found (if the chat needs a sign-in, give a signed-in browser session): ${String(e.message || e).split("\n")[0].slice(0, 160)}`);
  }
  const s = { context, page, origin };
  sessions.set(id, s);
  return s;
}

async function replies(page, selector) {
  return page.$$eval(selector, (els) => els.map((e) => (e.innerText || e.textContent || "").trim()));
}

async function turn(cfg) {
  let s = sessions.get(cfg.session);
  if (!s) s = await openSession(cfg.session, cfg);
  else { sessions.delete(cfg.session); sessions.set(cfg.session, s); }                      // most recently used goes last
  const { page } = s;
  const before = await replies(page, cfg.reply);
  try {
    await page.fill(cfg.input, cfg.message);
    if (cfg.send) await page.click(cfg.send);
    else await page.press(cfg.input, "Enter");
  } catch (e) {
    throw new RunnerError("protocol", `could not type into or send from the chat: ${String(e.message || e).split("\n")[0].slice(0, 200)}`);
  }
  const deadline = Date.now() + cfg.timeout_ms;
  let last = null, stableSince = 0;
  while (Date.now() < deadline) {
    await page.waitForTimeout(250);
    if (new URL(page.url()).origin !== s.origin) throw new RunnerError("blocked", "the page left the signed origin");
    const now = await replies(page, cfg.reply);
    const fresh = now.length > before.length ? now.slice(before.length) : (now.length && now[now.length - 1] !== before[before.length - 1] ? [now[now.length - 1]] : []);
    const text = fresh.filter(Boolean).join("\n");
    if (!text) continue;
    if (text !== last) { last = text; stableSince = Date.now(); continue; }
    if (Date.now() - stableSince >= SETTLE_MS) return text.slice(0, MAX_REPLY);
  }
  if (last) return last.slice(0, MAX_REPLY);
  throw new RunnerError("timeout", "no reply appeared in the chat");
}

function send(res, code, body) {
  const raw = JSON.stringify(body);
  res.writeHead(code, { "content-type": "application/json", "content-length": Buffer.byteLength(raw) });
  res.end(raw);
}

function valid(b) {
  const sel = (x) => typeof x === "string" && x.length >= 1 && x.length <= 300 && !/[\u0000-\u001f]/.test(x);
  if (!b || typeof b.session !== "string" || !/^[A-Za-z0-9_-]{1,80}$/.test(b.session)) return "session";
  try { if (!/^https?:$/.test(new URL(b.url).protocol)) return "url"; } catch { return "url"; }
  if (!sel(b.input) || !sel(b.reply) || (b.send != null && !sel(b.send))) return "selectors";
  if (typeof b.message !== "string" || !b.message || b.message.length > MAX_MESSAGE) return "message";
  b.timeout_ms = Math.min(Math.max(Number(b.timeout_ms) || 60_000, 1_000), 180_000);
  return null;
}

const server = http.createServer(async (req, res) => {
  try {
    if (req.method === "GET" && req.url === "/health") return send(res, 200, { ok: true, open: sessions.size });
    if (req.method !== "POST") return send(res, 405, { ok: false, kind: "protocol", message: "POST only" });
    let raw = "";
    for await (const chunk of req) { raw += chunk; if (raw.length > 200_000) return send(res, 413, { ok: false, kind: "too_large", message: "request too large" }); }
    const b = JSON.parse(raw || "{}");
    if (req.url === "/close") { await closeSession(String(b.session || "")); return send(res, 200, { ok: true }); }
    if (req.url !== "/turn") return send(res, 404, { ok: false, kind: "protocol", message: "not found" });
    const bad = valid(b);
    if (bad) return send(res, 400, { ok: false, kind: "client", message: `invalid ${bad}` });
    return send(res, 200, { ok: true, reply: await turn(b) });
  } catch (e) {
    if (e instanceof RunnerError) return send(res, 200, { ok: false, kind: e.kind, message: e.message });
    return send(res, 200, { ok: false, kind: "network", message: String(e.message || e).split("\n")[0].slice(0, 200) });
  }
});
// The backend drops idle connections after 2 s; the server keeps them 65 s, so it is never the server that closes a connection the client is reusing
// (with both at 5 s a request can land on a closing socket and fail with ECONNRESET, and a turn is never retyped).
server.keepAliveTimeout = 65000;
server.headersTimeout = 66000;
server.listen(PORT, "0.0.0.0", () => console.log(`browser runner listening on ${PORT}`));
for (const sig of ["SIGTERM", "SIGINT"]) process.on(sig, async () => { for (const id of [...sessions.keys()]) await closeSession(id); if (browser) await browser.close().catch(() => {}); process.exit(0); });
