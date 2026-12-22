"use client";
import { useRouter } from "next/navigation";
import BrandMark from "@/components/BrandMark";
import { useEffect, useRef, useState } from "react";
import { Lock, ShieldAlert } from "lucide-react";
import { api } from "@/lib/api";
import { Button } from "@/components/ui/button";
import { Input, Label } from "@/components/ui/input";

export default function Login() {
  const router = useRouter();
  const [user, setUser] = useState("admin");
  const [pw, setPw] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const userRef = useRef<HTMLInputElement>(null), pwRef = useRef<HTMLInputElement>(null);
  // The card is visible before the page script has loaded: what was typed (or filled in by a password manager) by then is in the
  // fields but not in the state. Take it over, so the name on screen is the name that is sent.
  useEffect(() => {
    const u = userRef.current?.value ?? "", p = pwRef.current?.value ?? "";
    if (u && u !== user) setUser(u);
    if (p && p !== pw) setPw(p);
  }, []); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { api("/auth/status").then((s) => { if (s.authenticated) router.replace("/"); else setProblem(s.problem); }).catch(() => {}); }, [router]);
  const submit = async (e: React.FormEvent) => {
    e.preventDefault(); setBusy(true); setErr(null);
    const username = userRef.current?.value || user, password = pwRef.current?.value || pw;     // what is on screen
    try { await api("/auth/login", { method: "POST", body: JSON.stringify({ username, password }) }); router.replace("/"); } catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  };
  return (
    <div className="relative flex min-h-screen items-center justify-center overflow-hidden p-4 sm:p-6 land:p-2">
      <div className="grid-bg pointer-events-none absolute inset-0 opacity-70" />
      {/* "land": a phone turned sideways. The name sits beside the fields so the Sign in button fits on the screen. */}
      <form onSubmit={submit} className="card-enter glass relative w-full max-w-sm rounded-3xl p-5 sm:p-8 land:grid land:max-w-2xl land:grid-cols-2 land:items-center land:gap-x-8 land:px-6 land:py-4">
        <div className="mb-6 flex flex-col items-center text-center land:mb-0">
          <BrandMark size={64} className="mb-4" />
          <h1 className="text-white text-2xl font-semibold">RedWitness</h1>
          <p className="mt-1 text-sm text-slate-400">AI Orchestration &amp; Test Platform</p>
        </div>
        <div>
          {problem && <div role="status" className="mb-4 flex gap-2 rounded-xl border border-amber-400/30 bg-amber-500/10 p-3 text-xs text-amber-200"><ShieldAlert className="h-4 w-4 shrink-0" />{problem}</div>}
          {err && <div role="alert" className="mb-4 rounded-xl border border-red-400/30 bg-red-500/10 p-3 text-xs text-red-200">{err}</div>}
          <Label htmlFor="username" className="block text-sm">Username</Label>
          <Input ref={userRef} id="username" required autoComplete="username" value={user} onChange={(e) => setUser(e.target.value)} className="mb-4 text-base sm:text-sm land:mb-3" />
          <Label htmlFor="password" className="block text-sm">Password</Label>
          <Input ref={pwRef} id="password" required className="text-base sm:text-sm" type="password" autoFocus autoComplete="current-password" value={pw} onChange={(e) => setPw(e.target.value)} />
          <Button type="submit" className="mt-5 w-full land:mt-4" size="lg" disabled={busy || !pw || !user}><Lock className="h-4 w-4" />{busy ? "Signing in…" : "Sign in"}</Button>
          <p className="mt-4 text-center text-xs leading-5 text-slate-400 land:mt-3">Sessions last 8 hours. Failed attempts are locked out and recorded.</p>
        </div>
      </form>
    </div>
  );
}
