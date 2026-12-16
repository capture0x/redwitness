"use client";
import { useSyncExternalStore } from "react";

/** Colour theme. The choice lives in this browser (localStorage); "system" follows the operating system. Light is the default. */
export type ThemeChoice = "dark" | "light" | "system";
export type Theme = "dark" | "light";
export const THEME_KEY = "redwitness.theme";
const listeners = new Set<() => void>();
let colourPreference: MediaQueryList | undefined;
function media() {
  if (typeof window === "undefined") return null;
  return colourPreference ??= window.matchMedia("(prefers-color-scheme: light)");
}

let temporaryChoice: ThemeChoice | undefined;
function readChoice(): ThemeChoice {
  if (temporaryChoice) return temporaryChoice;
  try { const v = localStorage.getItem(THEME_KEY); return v === "dark" || v === "system" ? v : "light"; } catch { return "light"; }
}
function resolve(c: ThemeChoice): Theme { return c === "system" ? (media()?.matches ? "light" : "dark") : c; }
/** Puts the resolved theme on <html> (class + color-scheme). The inline script in app/layout.tsx does the same before first paint. */
function apply() {
  const t = resolve(readChoice());
  const el = document.documentElement;
  el.classList.toggle("light", t === "light");
  el.classList.toggle("dark", t === "dark");
}
export function setTheme(c: ThemeChoice) {
  try { if (c === "light") localStorage.removeItem(THEME_KEY); else localStorage.setItem(THEME_KEY, c); temporaryChoice = undefined; }
  catch { temporaryChoice = c; }
  refresh();
}
function refresh() {
  apply();
  listeners.forEach(listener => listener());
}
function onStorage(event: StorageEvent) {
  if (event.key !== THEME_KEY && event.key !== null) return;
  temporaryChoice = undefined;
  refresh();
}
function subscribe(listener: () => void) {
  if (listeners.size === 0) {
    media()?.addEventListener("change", refresh);
    window.addEventListener("storage", onStorage);
  }
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
    if (listeners.size === 0) {
      media()?.removeEventListener("change", refresh);
      window.removeEventListener("storage", onStorage);
    }
  };
}

/** The stored choice (dark / light / system). Server snapshot is "light" so the first render matches the static HTML. */
export function useThemeChoice(): ThemeChoice { return useSyncExternalStore(subscribe, readChoice, () => "light"); }
/** The theme actually shown, for code that needs real colour values (charts, attack tree). */
export function useTheme(): Theme { return useSyncExternalStore(subscribe, () => resolve(readChoice()), () => "light"); }

/** Runs in <head> before the first paint so the page never flashes the wrong theme. Keep in sync with readChoice/resolve and THEME_KEY
 *  (a plain literal: no value is ever interpolated into this script). */
export const THEME_BOOT = `(function(){try{var c=localStorage.getItem("redwitness.theme");var l=!(c==="dark"||(c==="system"&&!matchMedia("(prefers-color-scheme: light)").matches));var e=document.documentElement;e.classList.toggle("light",l);e.classList.toggle("dark",!l)}catch(_){}})()`;
