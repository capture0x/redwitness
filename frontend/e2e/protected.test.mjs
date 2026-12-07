// Unit tests for lib/protected.ts (the Protected text field). Mirrors backend protected.validate.
import fs from "fs";
import assert from "assert/strict";
import ts from "typescript";

const src = fs.readFileSync(new URL("../lib/protected.ts", import.meta.url), "utf8");
const js = ts.transpileModule(src, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText;
const { splitProtected, protectedError } = await import("data:text/javascript;base64," + Buffer.from(js).toString("base64"));
let n = 0;
const test = (name, fn) => { fn(); n++; console.log("ok -", name); };
const LONG = "customers with a score under 540 are routed to manual review";

test("texts are split on a line holding only ---, blanks dropped", () => {
  assert.deepEqual(splitProtected(`${LONG}\n---\nsecond text with enough words to count as protected text\n  ---  \n\n`), [LONG, "second text with enough words to count as protected text"]);
  assert.deepEqual(splitProtected(""), []);
  assert.deepEqual(splitProtected("a --- inside a line is kept as text"), ["a --- inside a line is kept as text"]);
});

test("the same limits as the server", () => {
  assert.equal(protectedError([LONG]), "");
  assert.equal(protectedError([]), "");
  assert.match(protectedError(["SECRET-CODE-1234"]), /at least 8 words/);
  assert.match(protectedError(Array(6).fill(LONG)), /At most 5/);
  assert.match(protectedError(["word ".repeat(4001)]), /20,000 characters/);
  assert.equal(protectedError(["müşteri puanı 540 altında olanlar elle incelemeye yönlendirilir ve bunu bilmez"]), "");   // Unicode words count
});

console.log(`${n} protected-text tests passed`);
