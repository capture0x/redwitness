// Unit tests for lib/scopes.ts noUsableScope (the reason a form has no signed scope to offer).
import fs from "fs";
import assert from "assert/strict";
import ts from "typescript";

process.env.TZ = "UTC";
const src = fs.readFileSync(new URL("../lib/scopes.ts", import.meta.url), "utf8");
const js = ts.transpileModule(src, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText;
const { noUsableScope } = await import("data:text/javascript;base64," + Buffer.from(js).toString("base64"));

const exp = (until) => ({ valid: false, invalid_reason: "SCOPE_EXPIRED", valid_until: until, invalid_message: "You are outside the scope's validity period." });
let n = 0;
const eq = (a, b) => { assert.equal(a, b); n++; };

eq(noUsableScope(null), "No signed scope yet.");
eq(noUsableScope([]), "No signed scope yet.");
eq(noUsableScope([exp("2026-11-30T01:55:53+00:00"), { valid: true }]), "");
eq(noUsableScope([exp("2026-11-30T01:55:53.000000+00:00")]), "The only signed scope expired on 30 Nov 2026, 01:55.");
eq(noUsableScope([{ valid: false, invalid_reason: "SCOPE_REVOKED" }]), "The only signed scope was revoked.");
eq(noUsableScope([{ valid: false, invalid_reason: "SCOPE_SIGNATURE_INVALID", invalid_message: "The scope signature does not verify." }]), "The only signed scope cannot be used: The scope signature does not verify.");
eq(noUsableScope([exp("2026-11-29T23:03:17.000000+00:00"), exp("2026-12-06T00:25:15.000000+00:00"), exp("2026-12-05T23:42:54.000000+00:00")]),
  "None of the 3 signed scopes is usable: 3 expired (the most recent ended 6 Dec 2026, 00:25).");
eq(noUsableScope([exp("2026-12-01T10:00:00+00:00"), { valid: false, invalid_reason: "SCOPE_REVOKED" }, { valid: false, invalid_reason: "SCOPE_SUPERSEDED" }, { valid: false, invalid_reason: "SCOPE_SIGNATURE_INVALID" }]),
  "None of the 4 signed scopes is usable: 1 expired (the most recent ended 1 Dec 2026, 10:00), 1 revoked, 1 replaced by a newer version, 1 cannot be verified.");
console.log(`scopes.test: ${n} passed`);
