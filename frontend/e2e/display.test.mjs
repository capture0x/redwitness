import assert from "node:assert/strict";
import fs from "node:fs";
import ts from "typescript";

const src = fs.readFileSync(new URL("../lib/display.ts", import.meta.url), "utf8");
const js = ts.transpileModule(src, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText;
const { displayNumber, dataNotice } = await import("data:text/javascript;base64," + Buffer.from(js).toString("base64"));
for (const value of [null, undefined, NaN, Infinity, "", false]) {
  assert.equal(displayNumber(value), null);
}
assert.equal(displayNumber(0), 0);
assert.equal(displayNumber(17), 17);
assert.equal(dataNotice(true, false, false, 0), "");
assert.equal(dataNotice(false, false, true, 1), "");
assert.equal(dataNotice(false, true, false, 0), "Data unavailable.");
assert.equal(dataNotice(false, false, false, 0), "Data unavailable.");
assert.ok(dataNotice(false, true, true, 1234).includes(new Date(1234).toLocaleString()));
for (const stamp of [0, -1, NaN, Infinity, Number.MAX_VALUE]) {
  assert.match(dataNotice(false, true, true, stamp), /outdated/);
}
for (const failed of [true, false]) {
  for (const hasData of [true, false]) {
    assert.equal(dataNotice(true, failed, hasData, 1234), "");
  }
}
console.log("Display state checks passed");
