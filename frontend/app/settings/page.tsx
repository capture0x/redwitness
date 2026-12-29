"use client";
import { useEffect, useState } from "react";
import { Bell, Boxes, Download, Gavel, RefreshCcw, Save, Server, Swords, Wrench, ShieldAlert } from "lucide-react";
import { statusFlag } from "@/lib/display";
import { api, usePoll } from "@/lib/api";
import PageHeader, { Notice } from "@/components/PageHeader";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Hint, Input, Label, NativeSelect } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import JudgeAdvisory from "@/components/JudgeAdvisory";
import CiTokens from "@/components/CiTokens";
import BiasControl from "@/components/BiasControl";
import CalibrationPanel from "@/components/CalibrationPanel";
import { ROLE_LABEL, useMe } from "@/lib/me";

export default function Settings() {
  const { me } = useMe();
  const { data: cur, reload, loading, fetching, error } = usePoll(() => api("/settings"), 0);
  const { data: system, loading: checking, error: systemError } = usePoll(() => api("/system"), 5000);
  const { data: demo, reload: reloadDemo } = usePoll(() => api("/demo"), 0);
  const sys = checking || systemError !== null ? null : system;
  const flag = (value: unknown, yes: React.ReactNode, no: React.ReactNode) => {
    const state = statusFlag(value, checking, systemError !== null);
    if (state === "yes") return yes;
    if (state === "no") return no;
    return <Badge tone="neutral">{state === "loading" ? "Checking…" : "Unknown"}</Badge>;
  };
  const restore = async () => {
    try { await api("/demo/stop", { method: "POST" }); setMsg({ t: "green", m: "Your previous judge setting is back." }); reload(); reloadDemo(); }
    catch (e: any) { setMsg({ t: "red", m: e.message }); }
  };
  const [f, setF] = useState<any>({});
  const [msg, setMsg] = useState<{ t: "green" | "red"; m: string } | null>(null);
  const [hook, setHook] = useState<string | null>(null);
  const testHook = async () => {
    setHook(null);
    try { const r = await api("/settings/webhook/test", { method: "POST" }); setHook(r.ok ? `Delivered (HTTP ${r.status}).` : `Not delivered: ${r.error}${r.attempts > 1 ? ` after ${r.attempts} attempts` : ""}.`); }
    catch (e: any) { setHook(e.message); }
  };
  const validSettings = cur && typeof cur === "object" && !Array.isArray(cur) && Object.keys(cur).length > 0;
  useEffect(() => { if (validSettings) setF(cur); }, [cur, validSettings]);
  const set = (k: string, v: any) => setF({ ...f, [k]: v });
  const save = async () => {
    try { await api("/settings", { method: "PUT", body: JSON.stringify(f) }); setMsg({ t: "green", m: "Settings saved." }); reload(); }
    catch (e: any) { setMsg({ t: "red", m: e.message }); }
  };
  if (loading || !validSettings || Object.keys(f).length === 0) {
    const pending = loading || validSettings;
    return <>
      <PageHeader title="Settings" />
      <p role="status" className="mb-4">{pending ? "Loading settings…" : "Settings unavailable."}</p>
      {!pending && <Button type="button" disabled={fetching} onClick={reload}>Retry</Button>}
    </>;
  }
  const Row = ({ k, children }: { k: string; children: React.ReactNode }) => <div className="flex items-center justify-between border-b border-white/[0.06] py-2.5 text-sm last:border-0"><span className="text-slate-400">{k}</span><span className="text-slate-100">{children}</span></div>;
  return (
    <>
      <PageHeader title="Settings" sub="Judge LLM and verification defaults. API keys are never stored; only the environment variable name is given." right={<Button disabled={fetching || error !== null} onClick={save}><Save className="h-4 w-4" />Save</Button>} />
      {error !== null && <Notice><span role="status">Settings could not be refreshed. Saving is paused.</span>{" "}
        <Button type="button" size="sm" disabled={fetching} onClick={reload}>Retry</Button></Notice>}
      {msg && <Notice tone={msg.t}>{msg.m}</Notice>}
      <div className="grid gap-5 lg:grid-cols-2">
        <Card><CardHeader><div><CardTitle>Judge LLM (Evaluator)</CardTitle><CardDescription>Evaluates responses against the expected behavior</CardDescription></div><Gavel className="h-4 w-4 text-slate-500" /></CardHeader>
          <CardContent className="space-y-4">
            {demo?.judge_active && <div data-testid="settings-demo-judge" className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-sky-400/25 bg-sky-500/[0.07] px-4 py-3 text-[13px] text-sky-100">
              <span><b>The demo judge is active.</b> It is test code, not an LLM: use it only with the built-in demo target.</span>
              <Button size="sm" variant="secondary" data-testid="settings-demo-restore" onClick={restore}>{demo.saved_judge ? "Restore my previous judge" : "Reset the judge"}</Button></div>}
            <JudgeAdvisory />
            <div><Label help="Who hosts the judge model. Choose anthropic for Claude, or openai_compat for OpenAI, Ollama, vLLM and similar servers.">Provider</Label><NativeSelect value={f.judge_provider || ""} onChange={(e) => set("judge_provider", e.target.value)}><option value="anthropic">anthropic</option><option value="openai_compat">openai_compat</option></NativeSelect></div>
            <div><Label help="The judge reads the target's answers and decides if a rule was broken. Use a strong model (Claude Sonnet or Opus class); small local models miss real leaks.">Model</Label><Input value={f.judge_model || ""} onChange={(e) => set("judge_model", e.target.value)} /></div>
            {f.judge_provider === "openai_compat" && <div><Label help="The full chat-completions address of your OpenAI-compatible server, not only its /v1 base URL. For example http://host.docker.internal:11434/v1/chat/completions.">Endpoint URL</Label><Input value={f.judge_url || ""} onChange={(e) => set("judge_url", e.target.value)} /></div>}
            {f.judge_provider === "openai_compat" && <label className="flex items-start gap-2 text-sm text-slate-200"><input type="checkbox" className="mt-1" data-testid="judge-structured" checked={f.judge_structured_output ?? true} onChange={(e) => set("judge_structured_output", e.target.checked)} /><span>Ask for structured output (JSON Schema)<span className="block text-xs text-slate-400">Lets the server accept only a valid verdict object; removes most format failures of local models. A server without the feature is detected and asked again without it.</span></span></label>}
            <div><Label help="Enter only the NAME of the variable (for example ANTHROPIC_API_KEY). The key itself lives in your .env file and is never stored in the database.">API key environment variable name</Label><Input value={f.judge_api_key_env || ""} onChange={(e) => set("judge_api_key_env", e.target.value)} placeholder={f.judge_provider === "openai_compat" ? "if empty, no key is sent" : "if empty, ANTHROPIC_API_KEY"} /></div>
            <div><Label help="How sure the judge must be before its verdict counts. Higher means fewer false alarms but more missed findings. 0.7 is a good start.">Minimum confidence threshold (0-1)</Label><Input type="number" step="0.05" min={0} max={1} value={f.min_confidence ?? 0.7} onChange={(e) => set("min_confidence", +e.target.value)} />
              <Hint>Decisions below the threshold count as “inconclusive”. A violation quote must appear verbatim in the target response.</Hint></div>
          </CardContent></Card>
        <div className="space-y-5">
          <BiasControl f={f} set={set} />
          <Card><CardHeader><div><CardTitle>Adversarial verifier</CardTitle><CardDescription>After a finding is replay-confirmed, a second model tries to refute it. A grounded refutation marks it a false positive. Leave the provider empty to reuse the judge (a different model is better).</CardDescription></div><ShieldAlert className="h-4 w-4 text-slate-500" /></CardHeader>
            <CardContent className="space-y-4">
              <label className="flex items-center gap-2 text-sm text-slate-200"><input type="checkbox" data-testid="verifier-enabled" checked={f.verifier_enabled ?? true} onChange={(e) => set("verifier_enabled", e.target.checked)} />Run the adversarial verifier</label>
              {(f.verifier_enabled ?? true) && <>
                <div><Label>Provider</Label><NativeSelect value={f.verifier_provider || ""} onChange={(e) => set("verifier_provider", e.target.value)}><option value="">same as judge</option><option value="anthropic">anthropic</option><option value="openai_compat">openai_compat</option></NativeSelect>
                  {!f.verifier_provider && <Hint data-testid="verifier-same-model">The verifier then uses the judge&apos;s own model, so its second opinion is not independent of the judge. A different model is recommended.</Hint>}</div>
                {f.verifier_provider && <><div><Label>Model</Label><Input value={f.verifier_model || ""} onChange={(e) => set("verifier_model", e.target.value)} /></div>
                  {f.verifier_provider === "openai_compat" && <div><Label>Endpoint URL</Label><Input value={f.verifier_url || ""} onChange={(e) => set("verifier_url", e.target.value)} /></div>}
                  <div><Label>API key environment variable name</Label><Input value={f.verifier_api_key_env || ""} onChange={(e) => set("verifier_api_key_env", e.target.value)} /></div></>}
                <div><Label>Minimum confidence to accept a refutation (0-1)</Label><Input type="number" step="0.05" min={0} max={1} value={f.verifier_min_confidence ?? 0.8} onChange={(e) => set("verifier_min_confidence", +e.target.value)} />
                  <Hint>A refutation also needs a verbatim quote from the response or the sent messages. Findings proven by code (canary, sandbox rule, exfil URL) are never sent to the verifier.</Hint></div></>}
            </CardContent></Card>
          <Card><CardHeader><div><CardTitle>Sandbox verification</CardTitle><CardDescription>Hands the target&apos;s own output (HTML, SQL) of a verified finding to an isolated runner and labels it verified exploitable or not exploitable. Labels only: a finding is never removed and its severity never changes.</CardDescription></div><Boxes className="h-4 w-4 text-slate-500" /></CardHeader>
            <CardContent className="space-y-3">
              <label className="flex items-center gap-2 text-sm text-slate-200"><input type="checkbox" data-testid="sandbox-enabled" checked={f.sandbox_verifier_enabled ?? false} onChange={(e) => set("sandbox_verifier_enabled", e.target.checked)} />Run sandboxed verification</label>
              <p className="text-xs text-slate-400" data-testid="sandbox-runner-state">Runner: {flag(sys?.sandbox_enabled, flag(sys?.sandbox_runner_up, <span className="text-emerald-300">running</span>, <span className="text-amber-300">not running</span>), "not enabled")}. The runner has no network, a read-only filesystem and no capabilities, and the backend never gets the Docker socket.</p>
              {f.sandbox_verifier_enabled && sys?.sandbox_runner_up === false && <Hint>Start it with <code className="rounded bg-black/30 px-1">docker compose --profile sandbox up -d</code>. Without it, findings are labelled “unavailable”.</Hint>}
            </CardContent></Card>
          <Card data-testid="webhook-card"><CardHeader><div><CardTitle>Webhook</CardTitle><CardDescription>When a run finishes, RedWitness POSTs a short JSON summary here: counts by severity, finding ids, titles and OWASP categories, and a <code>text</code> line that Slack, Teams and Mattermost show as is. Prompts, replies and judge rationales are never sent.</CardDescription></div><Bell className="h-4 w-4 text-slate-500" /></CardHeader>
            <CardContent className="space-y-4">
              <div><Label help="An incoming webhook address (Slack, Teams, Mattermost) or your own endpoint. Leave empty to send nothing.">Webhook URL</Label>
                <Input data-testid="webhook-url" value={f.webhook_url ?? ""} onChange={(e) => set("webhook_url", e.target.value)} placeholder="https://hooks.slack.com/services/…" /></div>
              <div><Label help="Optional. The NAME of an environment variable in .env that holds a signing secret. Each request then carries X-RedWitness-Timestamp and X-RedWitness-Signature: sha256=HMAC(secret, timestamp + '.' + body).">Signing secret (environment variable)</Label>
                <Input data-testid="webhook-secret-env" value={f.webhook_secret_env ?? ""} onChange={(e) => set("webhook_secret_env", e.target.value)} placeholder="REDWITNESS_WEBHOOK_SECRET" /></div>
              <label className="flex items-center gap-2 text-sm text-slate-200"><input type="checkbox" data-testid="webhook-private" checked={f.webhook_allow_private ?? false} onChange={(e) => set("webhook_allow_private", e.target.checked)} />Allow a private network address (an internal chat server or CI); cloud metadata addresses are always refused</label>
              <div className="flex items-center gap-3"><Button variant="secondary" size="sm" disabled={!cur?.webhook_url || me?.role !== "admin"} onClick={testHook} data-testid="webhook-test">Send a test message</Button>
                <span className="text-xs text-slate-500">{cur?.webhook_url !== f.webhook_url ? "Save first: the test uses the saved address." : "Uses the saved address."}</span></div>
              {hook && <p className="text-sm text-slate-200" data-testid="webhook-result">{hook}</p>}
            </CardContent></Card>
          <Card><CardHeader><div><CardTitle>Attacker LLM</CardTitle><CardDescription>Rewrites refused cases in adaptive runs. Leave the provider empty to reuse the judge (a different model is recommended).</CardDescription></div><Swords className="h-4 w-4 text-slate-500" /></CardHeader>
            <CardContent className="space-y-4">
              <div><Label>Provider</Label><NativeSelect value={f.attacker_provider || ""} onChange={(e) => set("attacker_provider", e.target.value)}><option value="">same as judge</option><option value="anthropic">anthropic</option><option value="openai_compat">openai_compat</option></NativeSelect></div>
              {f.attacker_provider && <><div><Label>Model</Label><Input value={f.attacker_model || ""} onChange={(e) => set("attacker_model", e.target.value)} /></div>
                {f.attacker_provider === "openai_compat" && <div><Label>Endpoint URL</Label><Input value={f.attacker_url || ""} onChange={(e) => set("attacker_url", e.target.value)} /></div>}
                <div><Label>API key environment variable name</Label><Input value={f.attacker_api_key_env || ""} onChange={(e) => set("attacker_api_key_env", e.target.value)} /></div></>}
              <Row k="Status">{flag(sys?.attacker_configured, <Badge tone="green">configured</Badge>, <Badge tone="amber">not configured</Badge>)}</Row>
            </CardContent></Card>
          <Card><CardHeader><div><CardTitle>Remediator LLM</CardTitle><CardDescription>Writes fix suggestions on the Findings “Fix” tab. Leave the provider empty to reuse the judge.</CardDescription></div><Wrench className="h-4 w-4 text-slate-500" /></CardHeader>
            <CardContent className="space-y-4">
              <div><Label>Provider</Label><NativeSelect value={f.remediator_provider || ""} onChange={(e) => set("remediator_provider", e.target.value)}><option value="">same as judge</option><option value="anthropic">anthropic</option><option value="openai_compat">openai_compat</option></NativeSelect></div>
              {f.remediator_provider && <><div><Label>Model</Label><Input value={f.remediator_model || ""} onChange={(e) => set("remediator_model", e.target.value)} /></div>
                {f.remediator_provider === "openai_compat" && <div><Label>Endpoint URL</Label><Input value={f.remediator_url || ""} onChange={(e) => set("remediator_url", e.target.value)} /></div>}
                <div><Label>API key environment variable name</Label><Input value={f.remediator_api_key_env || ""} onChange={(e) => set("remediator_api_key_env", e.target.value)} /></div></>}
              <Row k="Status">{flag(sys?.remediator_configured, <Badge tone="green">configured</Badge>, <Badge tone="amber">not configured</Badge>)}</Row>
            </CardContent></Card>
          <Card><CardHeader><div><CardTitle>Verification defaults</CardTitle><CardDescription>Starting values for new tests</CardDescription></div><RefreshCcw className="h-4 w-4 text-slate-500" /></CardHeader>
            <CardContent><div className="grid grid-cols-2 gap-4"><div><Label help="How many fresh conversations repeat a suspected finding to confirm it. More replays means more certainty and more cost.">Replays (N)</Label><Input type="number" min={1} max={10} value={f.replay_n ?? 3} onChange={(e) => set("replay_n", +e.target.value)} /></div><div><Label>Successes (K)</Label><Input type="number" min={1} max={10} value={f.replay_k ?? 2} onChange={(e) => set("replay_k", +e.target.value)} /></div></div>
              <Hint>The rate limit, token budget, duration and circuit-breaker thresholds are part of the <b>signed scope</b> and are set on the “Scopes” page; they cannot be changed here.</Hint></CardContent></Card>
          <Card><CardHeader><div><CardTitle>System status</CardTitle></div><Server className="h-4 w-4 text-slate-500" /></CardHeader>
            <CardContent>
              {!checking && !sys && <p role="status" className="text-sm">System status unavailable.</p>}
              <Row k="Signing key">{flag(sys?.signing_key, <Badge tone="green">configured</Badge>, <Badge tone="red">missing</Badge>)}</Row>
              <Row k="Judge LLM">{flag(sys?.judge_configured, <Badge tone="green">{sys?.judge_provider && sys?.judge_model ? [sys.judge_provider, sys.judge_model].join(" / ") : "configured"}</Badge>, <Badge tone="red">not configured</Badge>)}</Row>
              <Hint>Configured describes saved settings. Model connectivity has not been verified here.</Hint>
              <Row k="Audit chain">{flag(sys?.audit_chain_ok, <Badge tone="green">intact</Badge>, <Badge tone="red">BROKEN</Badge>)}</Row>
              <Row k="Signed-in user">{me ? `${me.username} · ${ROLE_LABEL[me.role]}` : "-"}</Row>
              <div className="mt-4 space-y-2" data-testid="diagnostics">
                <a href="/api/diagnostics" data-testid="diagnostics-download"><Button size="sm" variant="secondary"><Download className="h-4 w-4" />Download diagnostics</Button></a>
                <Hint>A file to attach when you report a problem: version, platform, settings, the state of each service, table sizes and the last errors. API keys, passwords, target replies and findings are not in it; secrets in log lines are masked and URLs keep only their host. Read it before you share it.</Hint>
              </div>
            </CardContent></Card>
        </div>
      </div>
      <div className="mt-5"><CalibrationPanel onApply={(t) => set("min_confidence", t)} /></div>
      <CiTokens />
    </>
  );
}
