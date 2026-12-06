// Unit tests for lib/targets.ts looksLocal (the automatic "Local / private network address" tick). Mirrors backend targetcfg.is_local_host.
import fs from "fs";
import assert from "assert/strict";
import ts from "typescript";

const src = fs.readFileSync(new URL("../lib/targets.ts", import.meta.url), "utf8");
const js = ts.transpileModule(src, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText;
const { looksLocal } = await import("data:text/javascript;base64," + Buffer.from(js).toString("base64"));
let n = 0;
const test = (name, fn) => { fn(); n++; console.log("ok -", name); };

test("loopback, private ranges, localhost and *.local are local", () => {
  for (const u of ["http://127.0.0.1:11434/v1", "http://10.1.2.3/v1", "http://192.168.1.5/v1", "http://172.20.0.4:9000/v1", "http://localhost:8000",
                   "http://printer.local/v1", "http://[::1]:8080/v1", "http://[fd00::5]/v1"])
    assert.equal(looksLocal(u), true, u);
});
test("host.docker.internal and single-label Docker/Compose service names are local", () => {
  for (const u of ["http://host.docker.internal:11434/v1", "http://ollama:11434/v1", "http://acme-bot:9301/v1", "http://backend:8000", "http://OLLAMA./v1"])
    assert.equal(looksLocal(u), true, u);
});
test("public names and public addresses are not local", () => {
  for (const u of ["https://api.openai.com/v1", "https://api.anthropic.com", "http://8.8.8.8/v1", "http://172.32.0.1/v1", "http://[2001:db8::1]/v1", "https://llm.corp.example.com/v1"])
    assert.equal(looksLocal(u), false, u);
});
test("not a URL is not local", () => {
  for (const u of ["", "ollama", "::::"]) assert.equal(looksLocal(u), false, u);
});
console.log(`${n} looksLocal tests passed`);
