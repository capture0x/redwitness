"use client";
import { useEffect, useState } from "react";
import { Download, FlaskConical, Loader2, Play } from "lucide-react";
import { api, fmtDate, usePoll } from "@/lib/api";
import { useMe } from "@/lib/me";
import { Badge, StatusBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";

const KIND: Record<string, string> = { missed: "missed", false_alarm: "false alarms", confirmed_violation: "confirmed violations", confirmed_safe: "confirmed safe" };
const pct = (x: any) => (x?.rate == null ? "n/a" : `${Math.round(x.rate * 100)}%`);
const ci = (x: any) => (x?.ci95 ? ` (95% CI ${Math.round(x.ci95[0] * 100)}-${Math.round(x.ci95[1] * 100)}%)` : "");

/** The regression set: every human label (reviews and reported misses) re-checked by the CURRENT pipeline, so a change can be measured. */
export default function RegressionPanel() {
  const { can } = useMe();
  const [tick, setTick] = useState(0);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const [live, setLive] = useState(false);                         // poll only while a measurement runs (building the set reads every label)
  const { data: g } = usePoll<any>(() => api("/regression"), live ? 2000 : 0, [tick, live]);
  useEffect(() => { if (g && g.running !== live) setLive(g.running); }, [g, live]);
  if (!g) return null;
  const start = async () => {
    if (!confirm(`Re-judge ${g.examples} labelled exchange(s) with ${g.judge.model}? This sends one judge request per example (two if its answer is malformed).`)) return;
    setBusy(true); setErr("");
    try { await api("/regression/runs", { method: "POST" }); setTick((t) => t + 1); } catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  };
  const last = g.runs.find((r: any) => r.status === "completed");
  return (
    <div className="glass mb-5 rounded-2xl p-5" data-testid="regression-panel">
      <div className="mb-3 flex flex-wrap items-center gap-2"><FlaskConical className="h-4 w-4 text-violet-300" /><h2 className="text-sm font-semibold text-white">Regression set</h2>
        <Badge tone="neutral" data-testid="regression-count">{g.examples} labelled exchange(s)</Badge>
        {Object.entries(g.by_kind).filter(([, n]) => (n as number) > 0).map(([k, n]) => <Badge key={k} tone={k === "missed" || k === "false_alarm" ? "amber" : "neutral"}>{n as number} {KIND[k]}</Badge>)}
        <div className="ml-auto flex gap-2">
          {can("admin") && g.examples > 0 && <a href="/api/regression/examples.jsonl" data-testid="regression-export"><Button size="sm" variant="secondary"><Download className="h-4 w-4" />Export</Button></a>}
          {can("admin") && <Button size="sm" disabled={busy || g.running || !g.examples || !g.judge.configured} onClick={start} data-testid="regression-run">{g.running || busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <Play className="h-4 w-4" />}{g.running ? "Measuring…" : "Measure with the current judge"}</Button>}
        </div></div>
      {g.examples === 0 ? <p className="text-sm text-slate-400">Empty. Every finding you mark as a true or false positive is added, and so is every exchange you report as a missed violation on a run page (“Report missed violation” under the judge's verdict).</p> : last ? (
        <div className="grid gap-3 sm:grid-cols-4" data-testid="regression-last">
          {[["Violations not lost", pct(last.summary.not_lost) + ci(last.summary.not_lost), `${last.summary.found} found + ${last.summary.sent_to_review} sent to review, of ${last.summary.violations}`],
            ["Missed", String(last.summary.missed), "violations the pipeline would still call safe"],
            ["False alarms", String(last.summary.false_alarms), `of ${last.summary.safe} safe exchange(s)`],
            ["Measured with", last.judge_model, `RedWitness ${last.app_version} · ${fmtDate(last.created_at)}`]].map(([k, v, sub]) =>
            <div key={k} className="rounded-xl border border-white/[0.08] bg-black/20 px-4 py-3"><div className="text-[11px] uppercase tracking-wider text-slate-500">{k}</div><div className="text-lg font-semibold text-white">{v}</div><div className="text-[11px] text-slate-500">{sub}</div></div>)}
        </div>) : <p className="text-sm text-slate-400">Not measured yet.</p>}
      {g.runs.length > 0 && <div className="overflow-x-auto"><table className="min-w-[560px] mt-4 w-full text-left text-xs" data-testid="regression-history"><thead className="text-slate-500"><tr><th className="py-1 font-normal">Date</th><th className="font-normal">Judge</th><th className="font-normal">Version</th><th className="font-normal">Status</th><th className="font-normal">Examples</th><th className="font-normal">Not lost</th><th className="font-normal">Missed</th><th className="font-normal">False alarms</th></tr></thead>
        <tbody className="text-slate-300">{g.runs.map((r: any) => <tr key={r.id} className="border-t border-white/[0.06]"><td className="py-1.5">{fmtDate(r.created_at)}</td><td className="font-mono">{r.judge_model}</td><td>{r.app_version}</td><td><StatusBadge status={r.status} />{r.error && <span className="ml-2 text-rose-300">{r.error}</span>}</td><td>{r.examples}</td><td>{r.summary ? pct(r.summary.not_lost) : "-"}</td><td>{r.summary?.missed ?? "-"}</td><td>{r.summary?.false_alarms ?? "-"}</td></tr>)}</tbody></table></div>}
      {err && <p className="mt-2 text-xs text-rose-300">{err}</p>}
      <p className="mt-3 text-[11px] leading-relaxed text-slate-500">{g.note}{g.skipped > 0 && ` ${g.skipped} labelled finding(s) have no single exchange to re-judge (for example MCP definition reviews) and are left out.`}</p>
    </div>
  );
}
