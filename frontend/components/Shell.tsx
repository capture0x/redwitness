"use client";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import AuroraBackground from "./AuroraBackground";
import Sidebar from "./Sidebar";
import AssistantPanel from "./AssistantPanel";
import { TooltipProvider } from "./ui/misc";
import { Button } from "./ui/button";
import { api } from "@/lib/api";
import { MeContext, RANK, Role, routeRole, ROLE_LABEL } from "@/lib/me";
import { Menu, ShieldOff } from "lucide-react";
import BrandMark from "./BrandMark";

/** Session gate: redirects to /login when not signed in; the sidebar is not shown on the login page. */
export default function Shell({ children }: { children: React.ReactNode }) {
  const path = usePathname();
  const router = useRouter();
  const [ok, setOk] = useState<boolean | null>(null);
  const [me, setMe] = useState<{ username: string; role: Role } | null>(null);
  const [navOpen, setNavOpen] = useState(false);
  const [unreachable, setUnreachable] = useState(false);
  const [attempt, setAttempt] = useState(0);
  useEffect(() => setNavOpen(false), [path]);            // opening a page closes the menu drawer

  useEffect(() => {
    let alive = true;
    // Signed out is an answer (authenticated: false) and goes to the sign-in page. A check that got no answer (server restarting,
    // network down, request cut off by a page load) is not: the session is kept and the check is repeated.
    api("/auth/status").then((s) => { if (!alive) return; setUnreachable(false); setOk(!!s.authenticated); setMe(s.user ?? null); if (!s.authenticated && path !== "/login") router.replace("/login"); })
      .catch(() => { if (alive) setUnreachable(true); });
    const un = () => { setOk(false); router.replace("/login"); };
    window.addEventListener("redwitness:unauthorized", un);
    return () => { alive = false; window.removeEventListener("redwitness:unauthorized", un); };
  }, [path, router, attempt]);
  useEffect(() => {
    if (!unreachable || ok) return;
    const t = setTimeout(() => setAttempt((n) => n + 1), 3000);
    return () => clearTimeout(t);
  }, [unreachable, ok, attempt]);

  if (path === "/login") return <TooltipProvider><AuroraBackground />{children}</TooltipProvider>;
  const can = (need: Role) => !!me && RANK[me.role] >= RANK[need];
  if (!ok && unreachable) return (
    <div className="flex h-screen flex-col items-center justify-center gap-3 text-sm text-slate-400">
      <p role="status" data-testid="session-unreachable">The server cannot be reached. Trying again…</p>
      <Button type="button" variant="secondary" onClick={() => setAttempt((n) => n + 1)}>Retry now</Button>
    </div>
  );
  if (!ok) return <div className="flex h-screen items-center justify-center text-sm text-slate-500">Verifying session…</div>;
  const need = routeRole(path);
  return (
    <TooltipProvider><MeContext.Provider value={{ me, can }}>
      <AuroraBackground />
      <div className="flex h-screen flex-col lg:flex-row">
        {/* Below 1024 px the sidebar is a drawer opened from this bar; from 1024 px up it is always shown and the bar is hidden */}
        <header className="relative z-30 flex h-14 shrink-0 items-center gap-3 border-b border-white/[0.06] bg-sidebar/80 px-4 backdrop-blur-xl lg:hidden">
          <button type="button" data-testid="nav-open" aria-label="Open the menu" aria-expanded={navOpen} aria-controls="app-sidebar" onClick={() => setNavOpen(true)}
            className="-ml-1.5 rounded-lg p-2 text-slate-300 transition hover:bg-white/10 hover:text-white"><Menu className="h-5 w-5" /></button>
          <BrandMark size={26} />
          <span className="text-[15px] font-semibold tracking-tight text-white">RedWitness</span>
        </header>
        <Sidebar open={navOpen} onClose={() => setNavOpen(false)} />
        <main className="relative min-w-0 flex-1 overflow-y-auto">
          <div className="grid-bg pointer-events-none absolute inset-x-0 top-0 h-80 opacity-50" />
          <AnimatePresence mode="wait">
            <motion.div key={path} initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0 }} transition={{ duration: 0.28 }} className="relative mx-auto max-w-[1360px] px-4 py-6 sm:px-6 md:px-8 md:py-8 lg:px-12 lg:py-12">
              {can(need) ? children : (
                <div className="glass mx-auto mt-24 max-w-md rounded-2xl p-10 text-center">
                  <ShieldOff className="mx-auto mb-3 h-10 w-10 text-amber-300" />
                  <h2 className="text-lg font-semibold text-white">You do not have access to this page</h2>
                  <p className="mt-1 text-sm text-slate-400">This page requires at least the “{ROLE_LABEL[need]}” role (your role: {me ? ROLE_LABEL[me.role] : "-"}).</p>
                </div>
              )}
            </motion.div>
          </AnimatePresence>
        </main>
      </div>
      <AssistantPanel />
    </MeContext.Provider></TooltipProvider>
  );
}
