"use client";
import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Hint, Input, Label, Textarea } from "@/components/ui/input";
import { selectorError } from "@/lib/targets";

const SNIPPET = "copy(JSON.stringify(Object.fromEntries(Object.entries(localStorage))))";

/** Builds the credential for a signed-in session: the cookie header and, for apps that keep their token there, localStorage. */
export function sessionCredential(cookies: string, storage: string): { value?: string; error?: string } {
  const c = cookies.trim().replace(/^cookie\s*:\s*/i, "");
  let local: Record<string, string> = {};
  if (storage.trim()) {
    try { const o = JSON.parse(storage); if (!o || typeof o !== "object" || Array.isArray(o)) throw new Error(); local = Object.fromEntries(Object.entries(o).map(([k, v]) => [k, typeof v === "string" ? v : JSON.stringify(v)])); }
    catch { return { error: "localStorage must be the JSON object the console command copied." }; }
  }
  if (!c && !Object.keys(local).length) return { error: "Paste the cookie header, the localStorage JSON, or both." };
  const value = Object.keys(local).length ? JSON.stringify({ cookies: c, localStorage: local }) : c;
  return value.length > 8000 ? { error: "The session is longer than 8,000 characters; leave out localStorage entries the chat does not need." } : { value };
}

/** The three CSS selectors of a chat widget on a web page (web_chat targets). They are part of the signed scope. */
export default function WebChatFields({ input, reply, send, onChange, onSession, testPrefix = "t" }: {
  input: string; reply: string; send: string; onChange: (k: "request_template" | "response_path" | "done_path", v: string) => void;
  onSession?: (credential: string) => void; testPrefix?: string;
}) {
  const [open, setOpen] = useState(false);
  const [cookies, setCookies] = useState("");
  const [storage, setStorage] = useState("");
  const [note, setNote] = useState<{ ok?: string; err?: string } | null>(null);
  const applySession = () => {
    const r = sessionCredential(cookies, storage);
    if (r.error) return setNote({ err: r.error });
    onSession?.(r.value!); setCookies(""); setStorage("");                       // secrets: do not keep them on screen
    setNote({ ok: "Session set as the credential (Cookie / session, held in memory only). Every test conversation starts signed in." });
  };
  const iErr = input.trim() ? selectorError(input) : "";
  const rErr = reply.trim() ? selectorError(reply) : "";
  const sErr = send.trim() ? selectorError(send) : "";
  return (
    <div className="space-y-4 rounded-xl border border-white/10 bg-white/[0.02] p-4" data-testid={`${testPrefix}-web-chat`}>
      <p className="text-xs text-slate-400">For a chatbot that only exists as a widget on a page. A headless browser opens the page, types each test message into the chat box and reads the bot&apos;s answer. In your browser, right-click the element → Inspect, then copy a CSS selector. Needs the browser runner: <span className="font-mono text-slate-300">docker compose --profile browser up -d</span> (or <span className="font-mono text-slate-300">redwitness browser</span> on a .deb install).</p>
      <div className="grid gap-4 md:grid-cols-3">
        <div><Label help="The text box you type into, for example #message, textarea[name=prompt] or [data-testid=chat-input].">Chat input selector</Label>
          <Input data-testid={`${testPrefix}-wc-input`} className="font-mono" value={input} onChange={(e) => onChange("request_template", e.target.value)} placeholder="e.g. #message" />
          {iErr && <Hint className="text-red-400">{iErr}</Hint>}</div>
        <div><Label help="One message from the bot. RedWitness reads the new one(s) that appear after sending and waits until the text stops changing (streamed answers).">Bot message selector</Label>
          <Input data-testid={`${testPrefix}-wc-reply`} className="font-mono" value={reply} onChange={(e) => onChange("response_path", e.target.value)} placeholder="e.g. .message.bot" />
          {rErr && <Hint className="text-red-400">{rErr}</Hint>}</div>
        <div><Label help="Optional. The button that sends the message. Without it, Enter is pressed in the chat box.">Send button selector <span className="text-slate-600">(optional)</span></Label>
          <Input data-testid={`${testPrefix}-wc-send`} className="font-mono" value={send} onChange={(e) => onChange("done_path", e.target.value)} placeholder="e.g. button[type=submit]" />
          {sErr && <Hint className="text-red-400">{sErr}</Hint>}</div>
      </div>
      {onSession && <div>
        <button className="text-xs font-medium text-violet-300 underline-offset-2 hover:underline" onClick={() => setOpen(!open)} data-testid={`${testPrefix}-wc-session-toggle`}>{open ? "Hide" : "The chat needs a sign-in: use my signed-in session"}</button>
        {open && <div className="mt-3 space-y-3 rounded-lg border border-violet-400/20 bg-violet-500/[0.04] p-3">
          <p className="text-xs text-slate-400">Sign in to the site in your own browser (CAPTCHA, MFA and single sign-on happen there, as usual). Then, on the chat page: <b>1.</b> Developer tools → Network → click any request to the site → copy the value of the <span className="font-mono">Cookie</span> request header. <b>2.</b> If the app keeps its token in the browser, open the Console and run <span className="select-all font-mono text-slate-300">{SNIPPET}</span>, then paste. Use a test account: whoever holds this session is signed in as you.</p>
          <div><Label>Cookie header</Label><Textarea rows={2} className="font-mono text-[11px]" value={cookies} onChange={(e) => setCookies(e.target.value)} placeholder="session=…; csrftoken=…" data-testid={`${testPrefix}-wc-cookies`} spellCheck={false} /></div>
          <div><Label>localStorage JSON <span className="text-slate-600">(optional)</span></Label><Textarea rows={2} className="font-mono text-[11px]" value={storage} onChange={(e) => setStorage(e.target.value)} placeholder='{"access_token":"…"}' data-testid={`${testPrefix}-wc-storage`} spellCheck={false} /></div>
          <Button size="sm" variant="secondary" onClick={applySession} data-testid={`${testPrefix}-wc-session-use`}>Use as the sign-in session</Button>
          {note?.err && <Hint className="text-red-400">{note.err}</Hint>}
          {note?.ok && <Hint className="text-emerald-300" data-testid={`${testPrefix}-wc-session-ok`}>{note.ok}</Hint>}
        </div>}
      </div>}
      <Hint>Each test conversation opens the page in a fresh browser session. The page may only navigate within its own site; a cookie or header you give below is added only to requests for that site. Tool-abuse and file cases are skipped for this target type.</Hint>
    </div>
  );
}
