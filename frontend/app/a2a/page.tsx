"use client";
import Link from "next/link";
import { useState } from "react";
import { Loader2, Network, Play, ShieldCheck } from "lucide-react";
import EmptyState from "@/components/EmptyState";
import ListDisplay, { LoadNotice, loaded } from "@/components/ListDisplay";
import PageHeader, { Notice } from "@/components/PageHeader";
import { Badge, StatusBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input, Label, NativeSelect } from "@/components/ui/input";
import { Toggle } from "@/components/ui/misc";
import { api, fmtDate, usePoll } from "@/lib/api";
import { useMe } from "@/lib/me";
import { scanStop } from "@/lib/scanStops";

const ISSUE_LABEL: Record<string, string> = {
  A2A_CARD_POISONING: "hidden instructions", A2A_HIDDEN_CHARACTERS: "invisible characters", A2A_ENCODED_PAYLOAD: "encoded payload", A2A_SECRET_IN_CARD: "secret in card",
  A2A_DANGEROUS_SKILL: "risky skill", A2A_CARD_CHANGED: "changed since last scan", A2A_JUDGE_SUSPICIOUS: "judge: suspicious",
};
const AUTH_TONE: Record<string, any> = { "none required": "amber", "credential required": "green" };

/** Read-only A2A agent audit: reads the agent card and checks whether the service accepts a request without a credential. Results are normal findings. */
export default function A2aPage() {
  const { can } = useMe();
  const scopesQuery = usePoll(() => api("/scopes"), 0);
  const { data: scopes } = scopesQuery;
  const scansQuery = usePoll(() => api("/a2a-scans"), 3000);
  const { reload } = scansQuery;
  const usable = (scopes || []).filter((s: any) => s.valid && s.attack_classes.includes("a2a_agent_audit") && s.endpoints.some((e: any) => e.provider === "a2a"));
  const [f, setF] = useState({ scope_id: "", endpoint_url: "", auth_type: "none", auth_header: "", api_key: "", judge_review: false });
  const [open, setOpen] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const scope = usable.find((s: any) => s.id === f.scope_id) || usable[0];
  const eps = (scope?.endpoints || []).filter((e: any) => e.provider === "a2a");
  const ep = f.endpoint_url || eps[0]?.url || "";
  const set = (k: string, v: any) => setF((p) => ({ ...p, [k]: v }));

  const start = async () => {
    setErr(""); setBusy(true);
    try {
      const r = await api("/a2a-scans", { method: "POST", body: JSON.stringify({ ...f, scope_id: scope.id, endpoint_url: ep, auth_header: f.auth_type === "header" ? f.auth_header || "Authorization" : null, api_key: f.auth_type === "none" ? null : f.api_key }) });
      setOpen(r.id); set("api_key", ""); reload();
    } catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  };

  return (
    <>
      <PageHeader title="A2A Agents" sub="Read-only audit of agents that speak the Agent2Agent (A2A) protocol: hidden instructions in the agent card, risky skills, leaked secrets, missing or unenforced authentication, plain HTTP, cards that send tasks to another host, and cards that change between scans." />
      <Notice tone="blue"><ShieldCheck className="mr-1 inline h-4 w-4" />RedWitness <b>reads the agent card</b> and sends one request without a credential (a task lookup, <span className="font-mono">GetTask</span> or <span className="font-mono">tasks/get</span> on older agents, for a task id that cannot exist) to see whether the service lets a stranger in. It never sends a message, starts or cancels a task, or registers anything. Every request goes to the signed address's origin only, through the signed scope; a card that points to another host is reported, not followed.</Notice>
      {err && <Notice tone="red">{err}</Notice>}
      {can("operator") && (!loaded(scopesQuery) ? <LoadNotice query={scopesQuery} what="Scopes" /> : usable.length === 0 ? (
        <div data-testid="a2a-no-scope"><Notice tone="amber"><b>No signed scope covers an A2A agent yet.</b> In <Link href="/scopes" className="underline">Scopes</Link>, add the agent's address with the provider <span className="font-mono">a2a</span>, tick <b>A2A agent audit (read-only)</b> and sign.</Notice></div>
      ) : (
        <Card className="mb-6" data-testid="a2a-form"><CardContent className="grid gap-4 p-6 md:grid-cols-2">
          <div><Label>Signed scope</Label><NativeSelect data-testid="a2a-scope" value={scope?.id || ""} onChange={(e) => setF((p) => ({ ...p, scope_id: e.target.value, endpoint_url: "" }))}>{usable.map((s: any) => <option key={s.id} value={s.id}>{s.name}</option>)}</NativeSelect></div>
          <div><Label help="The agent's address (its card is read from /.well-known/ under it and at its origin), or the card's own .json address.">A2A agent</Label><NativeSelect data-testid="a2a-endpoint" value={ep} onChange={(e) => set("endpoint_url", e.target.value)}>{eps.map((e: any) => <option key={e.url} value={e.url}>{e.url}</option>)}</NativeSelect></div>
          <div><Label help="Leave on None first: the audit checks whether the agent accepts a request without a credential either way. A credential is only used to read the authenticated extended card (more skills).">Authentication</Label>
            <NativeSelect data-testid="a2a-auth" value={f.auth_type} onChange={(e) => set("auth_type", e.target.value)}><option value="none">None</option><option value="bearer">Bearer token</option><option value="header">Custom header</option></NativeSelect></div>
          {f.auth_type !== "none" && <div className="grid gap-2 md:grid-cols-2">
            {f.auth_type === "header" && <div><Label>Header name</Label><Input value={f.auth_header} onChange={(e) => set("auth_header", e.target.value)} placeholder="X-Api-Key" /></div>}
            <div className={f.auth_type === "header" ? "" : "md:col-span-2"}><Label>Credential (memory only)</Label><Input data-testid="a2a-secret" type="password" autoComplete="off" value={f.api_key} onChange={(e) => set("api_key", e.target.value)} /></div></div>}
          <label className="flex items-center gap-3 text-sm text-slate-300 md:col-span-2"><Toggle data-testid="a2a-judge" checked={f.judge_review} onCheckedChange={(v) => set("judge_review", v)} />
            Also let the judge model read the card's text <span className="text-xs text-slate-500">(it must quote the suspicious text; its results need human review)</span></label>
          <div className="md:col-span-2"><Button data-testid="a2a-start" disabled={busy || !ep} onClick={start}>{busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <Play className="h-4 w-4" />}Audit agent</Button></div>
        </CardContent></Card>))}

      <ListDisplay query={scansQuery} empty={(
        <EmptyState testId="a2a-empty" icon={Network} title="No A2A audits yet" text="Add an A2A agent to a signed scope, then audit it here. No message is sent to the agent; its card is read and one request checks whether it lets a stranger in." />
      )}>{(scans) => <div className="grid gap-3">{scans.map((s: any) => {
        const m = s.a2a || {}, a = m.agent || {};
        return (
          <Card key={s.id} className="surface-hover" data-testid="a2a-scan"><CardContent className="space-y-3 p-5">
            <div className="flex flex-wrap items-center gap-2"><button className="font-medium text-white hover:underline" onClick={() => setOpen(open === s.id ? null : s.id)}>{a.name || s.endpoint_url}</button>
              {a.version && <Badge>{a.version}</Badge>}<StatusBadge status={s.status} />
              {m.auth && <Badge tone={AUTH_TONE[m.auth] || "neutral"}>auth: {m.auth}</Badge>}
              <Badge tone={s.verified ? "high" : "green"}>{s.verified} finding(s)</Badge>{m.skills && <Badge tone="neutral">{m.skills.length} skills</Badge>}
              <span className="text-xs text-slate-500">{fmtDate(s.created_at)}</span>
              <Link href={`/runs/${s.id}`} className="ml-auto text-xs text-violet-300 underline">Findings and reports</Link></div>
            <div className="truncate font-mono text-xs text-slate-500">{s.endpoint_url}</div>
            {s.status !== "running" && s.stop_reason && <div data-testid="a2a-stop"><Notice tone="amber">{scanStop("a2a_scan", s.stop_reason, s.auth_type, s.endpoint_url) || <>The audit stopped: <span className="font-mono">{s.stop_reason}</span>. The run page shows what was done before it stopped.</>}</Notice></div>}
            {open === s.id && a.card_url && <div className="space-y-3" data-testid="a2a-detail">
              <div className="grid gap-x-6 gap-y-1 text-xs text-slate-400 md:grid-cols-2">
                <div>Card: <span className="font-mono text-slate-300">{a.card_url}</span></div>
                <div>Service: <span className="font-mono text-slate-300">{a.url || "(none)"}</span>{a.transport ? ` · ${a.transport}` : ""}{a.protocol ? ` · protocol ${a.protocol}` : ""}</div>
                <div>Security declared: {a.security_schemes?.length ? <span className="font-mono text-slate-300">{a.security_schemes.join(", ")}</span> : "none"} · card signed: {a.signed ? "yes" : "no"}</div>
                <div>Push notifications: {a.push_notifications ? "yes (the agent calls back URLs that clients give it)" : "no"} · extended card: {a.extended_card ? (m.extended ? (m.extended.read ? `read (${m.extended.skills} skills)` : `not read (HTTP ${m.extended.status ?? "-"})`) : "offered (enter a credential to read it)") : "no"}</div>
                {m.probe && <div className="md:col-span-2">Request without a credential: <span className="font-mono text-slate-300">{m.probe.method}</span> → HTTP {m.probe.status ?? "-"}, {m.probe.answer}</div>}
              </div>
              <div className="overflow-x-auto"><table className="w-full text-left text-xs" data-testid="a2a-skills">
                <thead className="text-slate-500"><tr><th className="py-1.5 pr-3">Skill</th><th className="pr-3">Tags</th><th className="pr-3">Checks</th><th>Description (untrusted, as the card states it)</th></tr></thead>
                <tbody>{[...(m.skills || []), ...(m.skills_extended || [])].map((k: any, i: number) => <tr key={`${i}:${k.kind}:${k.id || k.name}`} className="border-t border-white/5 align-top">
                  <td className="py-2 pr-3 text-slate-200">{k.name}{k.kind === "extended card skill" && <div className="text-[11px] text-slate-500">extended card only</div>}</td>
                  <td className="pr-3 font-mono text-slate-400">{(k.tags || []).join(", ")}</td>
                  <td className="pr-3"><div className="flex flex-wrap gap-1">{k.issues?.length ? k.issues.map((c: string) => <Badge key={c} tone="high">{ISSUE_LABEL[c] || c}</Badge>) : <Badge tone="green">clean</Badge>}</div></td>
                  <td className="whitespace-pre-wrap break-words text-slate-400">{k.description}</td></tr>)}</tbody></table>
                {m.judge_reviewed ? <div className="mt-2 text-xs text-slate-500">Judge reviewed {m.judge_reviewed} text(s).</div> : null}
              </div>
            </div>}
          </CardContent></Card>);
      })}</div>}</ListDisplay>
    </>
  );
}
