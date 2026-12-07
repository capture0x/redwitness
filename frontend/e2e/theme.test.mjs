// lib/theme.ts: the pre-paint boot script reads the same localStorage key as the app (THEME_KEY), written as a plain literal.
// The module imports React, so its source text is checked instead of importing it.
import fs from "fs";
import assert from "assert/strict";

const src = fs.readFileSync(new URL("../lib/theme.ts", import.meta.url), "utf8");
const key = src.match(/export const THEME_KEY = "([^"]+)";/)?.[1];
const boot = src.match(/export const THEME_BOOT = `([^`]*)`;/)?.[1];
assert.ok(key && /^[a-z.]+$/.test(key), "THEME_KEY is a plain literal");
assert.ok(boot, "THEME_BOOT is a template literal");
assert.ok(boot.includes(`localStorage.getItem("${key}")`), "THEME_BOOT and THEME_KEY name the same key");
assert.ok(!boot.includes("${"), "nothing is interpolated into the boot script");
console.log("1 theme test passed");
