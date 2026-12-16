"use client";
import { Monitor, Moon, Sun } from "lucide-react";
import { cn } from "@/lib/utils";
import { setTheme, useThemeChoice, type ThemeChoice } from "@/lib/theme";

const OPTIONS: { id: ThemeChoice; label: string; icon: typeof Sun }[] = [
  { id: "light", label: "Light", icon: Sun },
  { id: "dark", label: "Dark", icon: Moon },
  { id: "system", label: "System", icon: Monitor },
];

/** Three-way theme switch (Light / Dark / System). Light is the default. The choice is remembered in this browser. */
export default function ThemeToggle({ className }: { className?: string }) {
  const choice = useThemeChoice();
  return (
    <div role="radiogroup" aria-label="Colour theme" data-testid="theme-toggle" className={cn("grid grid-cols-3 gap-0.5 rounded-xl border border-white/10 bg-white/[0.035] p-1", className)}>
      {OPTIONS.map(({ id, label, icon: Icon }, index) => {
        const on = choice === id;
        return (
          <button key={id} type="button" role="radio" aria-checked={on} tabIndex={on ? 0 : -1}
            onKeyDown={(event) => {
              const step = event.key === "ArrowLeft" || event.key === "ArrowUp" ? -1
                : event.key === "ArrowRight" || event.key === "ArrowDown" ? 1 : 0;
              if (!step) return;
              event.preventDefault();
              const next = (index + step + OPTIONS.length) % OPTIONS.length;
              setTheme(OPTIONS[next].id);
              event.currentTarget.parentElement?.querySelectorAll<HTMLButtonElement>('[role="radio"]')[next]?.focus();
            }}
            title={`${label} theme`} data-testid={`theme-${id}`} onClick={() => setTheme(id)}
            className={cn("flex min-h-10 focus-visible:outline focus-visible:outline-2 focus-visible:outline-indigo-400 items-center justify-center gap-1 rounded-lg text-xs font-medium transition-colors",
              on ? "bg-indigo-500/15 text-indigo-200 font-semibold ring-1 ring-inset ring-indigo-400/35" : "text-slate-400 hover:bg-white/[0.04] hover:text-slate-300")}>
            <Icon className="h-3.5 w-3.5 shrink-0" />{label}
          </button>
        );
      })}
    </div>
  );
}
