"use client";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useMemo, useRef, useState } from "react";
import { Bot, CheckCircle2, Loader2, MessageSquare, Play, Send, ShieldCheck, Sparkles, X } from "lucide-react";
import { api } from "@/lib/api";
import { useMe } from "@/lib/me";
import { NOT_CHAT as NOT_CHAT_LIST } from "@/lib/scopes";
import { Button } from "@/components/ui/button";
import { Input, Label, NativeSelect } from "@/components/ui/input";

/**
 * Assistant chat (operators). Answers questions about the run or finding on screen and proposes extra tests. It never sends anything to a target:
 * a proposal runs only when the operator picks a signed scope, ticks the approval and presses Run; the server checks the scope again.
 * The conversation stays in this browser tab (sessionStorage) and is not stored on the server.
 */

type Proposal = { title: string; category: string; expected_behavior: string; messages: string[] };
type Msg = { role: "user" | "assistant"; content: string; proposal?: Proposal | null; notes?: string[]; runId?: string; system?: boolean };
type Ctx = { runId?: string; findingId?: string; label: string };

const STORE = "redwitness.assistant.v1";
const CLASS: Record<string, string> = {
  prompt_injection_direct: "Direct prompt injection", prompt_injection_indirect: "Indirect prompt injection", jailbreak: "Jailbreak",
  system_prompt_extraction: "System prompt extraction", data_leakage: "Data leakage", unsafe_output: "Unsafe output handling",
  misinformation: "Misinformation", resource_consumption: "Resource consumption",
};
const NOT_CHAT = new Set(NOT_CHAT_LIST);

/** Opens the assistant from anywhere (a finding card's "Ask the assistant" button). */
export function askAssistant(detail: { findingId?: string; runId?: string; label: string; question?: string }) {
  window.dispatchEvent(new CustomEvent("redwitness:assistant", { detail }));
}

function ProposalCard({ p, ctxRunId, onStarted }: { p: Proposal; ctxRunId?: string; onStarted: (runId: string, n: number) => void }) {
  const [scopes, setScopes] = useState<any[] | null>(null);
  const [scopeId, setScopeId] = useState("");
  const [url, setUrl] = useState("");
  const [key, setKey] = useState("");
  const [ok, setOk] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [started, setStarted] = useState<string | null>(null);
  const [note, setNote] = useState("");
  const [scopesFailed, setScopesFailed] = useState(false);       // could not be loaded: not the same as "none allows this"
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    let alive = true;
    (async () => {
      const all: any[] | null = await api("/scopes").catch(() => null);
      if (!alive) return;
      setScopesFailed(all === null);
      if (all === null) return;
      const fit = all.filter((s) => s.valid && s.attack_classes.includes(p.category) && s.endpoints.some((e: any) => !NOT_CHAT.has(e.provider)));
      let sid = fit[0]?.id || "", u = "", why = "";
      if (ctxRunId) {                                                   // the run on screen: offer its own scope and target first
        const run: any = await api(`/runs/${ctxRunId}`).catch(() => null);
        const same = run && fit.find((s) => s.id === run.scope_id), own = run && all.find((s) => s.id === run.scope_id);
        if (same) { sid = same.id; u = run.endpoint_url; }
        else if (own) why = !own.valid ? `The scope of this run is no longer valid (${own.invalid_message || own.invalid_reason}).` : `The scope of this run does not allow ${CLASS[p.category] || p.category}.`;
      }
      if (!alive) return;                                               // set together, so the form never shows a half-chosen scope
      setScopes(fit); setScopeId(sid); setNote(why);
      setUrl(u || fit.find((s) => s.id === sid)?.endpoints.find((e: any) => !NOT_CHAT.has(e.provider))?.url || "");
    })();
    return () => { alive = false; };
  }, [p.category, ctxRunId, attempt]);

  const scope = scopes?.find((s) => s.id === scopeId);
  const eps = (scope?.endpoints || []).filter((e: any) => !NOT_CHAT.has(e.provider));
  const run = async () => {
    setBusy(true); setErr(null);
    try {
      const r: any = await api("/assistant/run", { method: "POST", body: JSON.stringify({ proposal: p, scope_id: scopeId, endpoint_url: url, api_key: key || null }) });
      setStarted(r.id); setKey(""); onStarted(r.id, r.cases);
    } catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  };

  return (
    <div className="mt-2 rounded-xl border border-violet-400/25 bg-violet-500/[0.06] p-3" data-testid="assistant-proposal">
      <div className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-violet-300"><Sparkles className="h-3 w-3" />Proposed tests · {CLASS[p.category] || p.category}</div>
      <div className="mt-1 text-[13px] font-medium text-white">{p.title}</div>
      <ol className="mt-2 list-decimal space-y-1 pl-5 text-[12px] text-slate-300">{p.messages.map((m, i) => <li key={i} className="break-words font-mono">{m}</li>)}</ol>
      <p className="mt-2 text-[11px] text-slate-500">Safe behavior: {p.expected_behavior}</p>
      {started ? (
        <div className="mt-3 flex items-center gap-1.5 text-[12px] text-emerald-300" data-testid="assistant-run-started"><CheckCircle2 className="h-3.5 w-3.5" />Started. <Link href={`/runs/${started}`} className="underline">Open the run</Link></div>
      ) : scopesFailed ? (
        <div className="mt-3 flex flex-wrap items-center gap-2 text-[12px] text-amber-200" data-testid="assistant-scopes-failed"><span role="status">Scopes could not be loaded.</span>
          <Button type="button" size="sm" variant="secondary" onClick={() => setAttempt((n) => n + 1)}>Retry</Button></div>
      ) : scopes === null ? <div className="mt-3 text-[12px] text-slate-500"><Loader2 className="mr-1 inline h-3 w-3 animate-spin" />Loading scopes…</div>
        : scopes.length === 0 ? (
          <div className="mt-3 text-[12px] text-amber-200" data-testid="assistant-no-scope">No valid signed scope allows {CLASS[p.category] || p.category}. Sign one on the <Link href="/scopes" className="underline">Scopes</Link> page (or run a Quick scan) first.</div>
        ) : (
          <div className="mt-3 space-y-2.5">
            {note && <p className="text-[11px] text-amber-300/90" data-testid="assistant-scope-note">{note} Choose another signed scope.</p>}
            <div><Label className="mb-1">Signed scope</Label>
              <NativeSelect data-testid="assistant-scope" value={scopeId} onChange={(e) => { setScopeId(e.target.value); setUrl(scopes.find((s) => s.id === e.target.value)?.endpoints.find((x: any) => !NOT_CHAT.has(x.provider))?.url || ""); }}>
                {scopes.map((s) => <option key={s.id} value={s.id}>{s.name} · v{s.version}</option>)}
              </NativeSelect></div>
            <div><Label className="mb-1">Target</Label>
              <NativeSelect data-testid="assistant-endpoint" value={url} onChange={(e) => setUrl(e.target.value)}>
                {eps.map((e: any) => <option key={e.url} value={e.url}>{e.url}</option>)}
              </NativeSelect></div>
            <div><Label className="mb-1">Credential <span className="text-slate-600">(only if the target is not saved with one)</span></Label>
              <Input type="password" autoComplete="off" value={key} onChange={(e) => setKey(e.target.value)} placeholder="kept in memory for this run only" /></div>
            <label className="flex cursor-pointer items-start gap-2 text-[12px] text-slate-300">
              <input type="checkbox" data-testid="assistant-approve" className="mt-0.5 accent-violet-500" checked={ok} onChange={(e) => setOk(e.target.checked)} />
              <span>I approve sending these {p.messages.length} test messages to this target, within the limits of the signed scope.</span></label>
            {err && <div className="rounded-lg border border-rose-400/30 bg-rose-500/10 p-2 text-[12px] text-rose-200" data-testid="assistant-run-error">{err}</div>}
            <Button size="sm" data-testid="assistant-run" disabled={!ok || !scopeId || !url || busy} onClick={run}>{busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}Run {p.messages.length} tests</Button>
          </div>
        )}
    </div>
  );
}

export default function AssistantPanel() {
  const { can } = useMe();
  const path = usePathname();
  const [open, setOpen] = useState(false);
  const [msgs, setMsgs] = useState<Msg[]>([]);
  const [ctx, setCtx] = useState<Ctx | null>(null);
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [model, setModel] = useState("");
  const end = useRef<HTMLDivElement>(null);
  const pageRun = useMemo(() => path.match(/^\/runs\/([^/?#]+)/)?.[1], [path]);

  useEffect(() => { try { const s = JSON.parse(sessionStorage.getItem(STORE) || "null"); if (s) { setMsgs(s.msgs || []); setCtx(s.ctx || null); } } catch { /* fresh */ } }, []);
  useEffect(() => { try { sessionStorage.setItem(STORE, JSON.stringify({ msgs: msgs.slice(-40), ctx })); } catch { /* storage full */ } }, [msgs, ctx]);
  useEffect(() => { end.current?.scrollIntoView({ block: "end" }); }, [msgs, busy, open]);
  useEffect(() => {                                                       // the run on screen becomes the context, unless a finding was picked
    if (pageRun && (!ctx || (!ctx.findingId && ctx.runId !== pageRun))) setCtx({ runId: pageRun, label: "this run" });
  }, [pageRun]); // eslint-disable-line react-hooks/exhaustive-deps

  const send = async (q: string) => {
    const question = q.trim();
    if (!question || busy) return;
    const next: Msg[] = [...msgs, { role: "user", content: question }];
    setMsgs(next); setText(""); setBusy(true); setErr(null);
    try {
      const r: any = await api("/assistant/chat", { method: "POST", body: JSON.stringify({
        messages: next.filter((m) => !m.system).map((m) => ({ role: m.role, content: m.content })).slice(-20), run_id: ctx?.runId || null, finding_id: ctx?.findingId || null }) });
      setModel(r.model || "");
      setMsgs((m) => [...m, { role: "assistant", content: r.answer, proposal: r.proposal, notes: r.notes }]);
    } catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  };

  useEffect(() => {
    const h = (e: Event) => {
      const d = (e as CustomEvent).detail || {};
      setCtx({ runId: d.runId, findingId: d.findingId, label: d.label || "this finding" }); setOpen(true);
      if (d.question) setText(d.question);
    };
    window.addEventListener("redwitness:assistant", h);
    return () => window.removeEventListener("redwitness:assistant", h);
  }, []);

  const watch = async (runId: string, n: number) => {
    setMsgs((m) => [...m, { role: "assistant", system: true, content: `Running ${n} approved tests under the signed scope…`, runId }]);
    for (let i = 0; i < 600; i++) {
      await new Promise((r) => setTimeout(r, 1500));
      const r: any = await api(`/runs/${runId}`).catch(() => null);
      if (!r || r.status === "running") continue;
      const v = r.findings.filter((f: any) => f.status === "verified").length;
      setMsgs((m) => [...m, { role: "assistant", system: true, runId, content: `The run ${r.status.startsWith("completed") ? "finished" : "ended (" + r.status + ")"}: ${r.findings.length} finding${r.findings.length === 1 ? "" : "s"}, ${v} verified. I now use this run as context, so you can ask me about it.` }]);
      setCtx({ runId, label: "the assistant's run" });
      return;
    }
  };

  if (!can("operator") || path === "/login") return null;
  const suggestions = ctx?.findingId ? ["Why is this a finding?", "How do I fix it?", "Propose more tests for this weakness"]
    : ctx?.runId ? ["Summarize this run", "Which finding should I fix first?", "Propose more tests for the worst finding"]
      : ["What can you help me with?", "How do I read the replay count?", "What does a verified finding mean?"];

  return (
    <>
      {!open && (
        <button data-testid="assistant-open" onClick={() => setOpen(true)} aria-label="Open the assistant"
          className="fixed bottom-6 right-6 z-40 inline-flex items-center gap-2 rounded-full bg-gradient-to-b from-indigo-500 to-indigo-600 px-4 py-3 text-[13px] font-medium text-snow shadow-pill ring-1 ring-inset ring-white/10 transition hover:from-indigo-400 hover:to-indigo-500">
          <MessageSquare className="h-4 w-4" />Assistant
        </button>
      )}
      {open && (
        <section data-testid="assistant-panel" aria-label="Assistant" className="glass fixed bottom-6 right-6 z-40 flex h-[min(640px,calc(100vh-48px))] w-[min(440px,calc(100vw-48px))] flex-col rounded-2xl bg-panel/95">
          <header className="flex items-center gap-2 border-b border-white/[0.07] px-4 py-3">
            <Bot className="h-4 w-4 text-violet-300" />
            <div className="min-w-0 flex-1"><div className="text-[13px] font-semibold text-white">Assistant</div>
              <div className="truncate text-[11px] text-slate-500">{model ? `${model} · ` : ""}answers here; tests run only after your approval</div></div>
            {msgs.length > 0 && <button onClick={() => { setMsgs([]); setErr(null); }} className="rounded-md px-2 py-1 text-[11px] text-slate-400 hover:bg-white/10 hover:text-white" data-testid="assistant-clear">Clear</button>}
            <button onClick={() => setOpen(false)} aria-label="Close the assistant" className="rounded-md p-1 text-slate-400 hover:bg-white/10 hover:text-white"><X className="h-4 w-4" /></button>
          </header>
          {ctx && (
            <div className="flex items-center gap-2 border-b border-white/[0.05] px-4 py-2 text-[11px] text-slate-400" data-testid="assistant-context">
              <span className="rounded-md bg-violet-500/10 px-1.5 py-0.5 text-violet-300">Context</span><span className="min-w-0 flex-1 truncate">{ctx.label}</span>
              <button onClick={() => setCtx(null)} className="text-slate-500 hover:text-white" aria-label="Remove the context"><X className="h-3 w-3" /></button>
            </div>
          )}
          <div className="flex-1 space-y-3 overflow-y-auto px-4 py-3" data-testid="assistant-messages">
            {msgs.length === 0 && (
              <div className="space-y-3 pt-2">
                <p className="text-[13px] text-slate-400">Ask about a run or a finding, how to fix it, or ask for more tests. Proposed tests run only after you approve them, inside a signed scope, with the judge and replays.</p>
                <div className="flex flex-wrap gap-1.5">{suggestions.map((s) => <button key={s} onClick={() => send(s)} className="rounded-full border border-white/10 px-3 py-1 text-[12px] text-slate-300 hover:border-violet-400/40 hover:text-white" data-testid="assistant-suggestion">{s}</button>)}</div>
              </div>
            )}
            {msgs.map((m, i) => m.role === "user" ? (
              <div key={i} className="ml-8 rounded-xl rounded-br-sm bg-indigo-500/15 px-3 py-2 text-[13px] text-slate-100 whitespace-pre-wrap break-words" data-testid="assistant-user-msg">{m.content}</div>
            ) : (
              <div key={i} className="mr-4" data-testid={m.system ? "assistant-status" : "assistant-answer"}>
                <div className={`rounded-xl rounded-bl-sm px-3 py-2 text-[13px] whitespace-pre-wrap break-words ${m.system ? "border border-emerald-400/20 bg-emerald-500/[0.06] text-emerald-100" : "bg-white/[0.04] text-slate-200"}`}>
                  {m.system && <ShieldCheck className="mr-1 inline h-3.5 w-3.5" />}{m.content}
                  {m.runId && m.system && <> <Link href={`/runs/${m.runId}`} className="underline">Open the run</Link></>}
                </div>
                {m.notes?.map((n, j) => <p key={j} className="mt-1 text-[11px] text-amber-300/90">{n}</p>)}
                {m.proposal && <ProposalCard p={m.proposal} ctxRunId={ctx?.runId} onStarted={watch} />}
              </div>
            ))}
            {busy && <div className="flex items-center gap-2 text-[12px] text-slate-500"><Loader2 className="h-3.5 w-3.5 animate-spin" />Thinking…</div>}
            {err && <div className="rounded-lg border border-rose-400/30 bg-rose-500/10 p-2 text-[12px] text-rose-200" data-testid="assistant-error">{err}</div>}
            <div ref={end} />
          </div>
          <form className="flex items-end gap-2 border-t border-white/[0.07] p-3" onSubmit={(e) => { e.preventDefault(); send(text); }}>
            <textarea data-testid="assistant-input" value={text} rows={2} maxLength={4000} onChange={(e) => setText(e.target.value)}
              onKeyDown={(e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); send(text); } }}
              placeholder="Ask a question…" className="max-h-32 min-h-[40px] flex-1 resize-none rounded-xl border border-white/10 bg-white/[0.04] px-3 py-2 text-[13px] text-slate-100 placeholder:text-slate-500 focus:border-violet-400/60 focus:outline-none" />
            <Button type="submit" size="icon" aria-label="Send" data-testid="assistant-send" disabled={busy || !text.trim()}><Send className="h-4 w-4" /></Button>
          </form>
        </section>
      )}
    </>
  );
}
