import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import {fileURLToPath} from "node:url";

const root = fileURLToPath(new URL("../../", import.meta.url));
const read = name => fs.readFileSync(path.join(root, name), "utf8");
const manifest = JSON.parse(read("frontend/package.json"));
const lock = JSON.parse(read("frontend/package-lock.json"));
const changelog = read("CHANGELOG.md");
const latest = changelog.match(/^## \[(\d+\.\d+\.\d+)\]/m)?.[1];
for (const version of [manifest.version, lock.version, lock.packages[""].version]) {
  assert.equal(version, latest, "Published version mismatch");
}
assert.ok((changelog.match(/^## Unreleased$/gm)?.length ?? 0) <= 1, "More than one Unreleased section");
const sample = read("docs/SAMPLE_REPORT.md");
function verifyReport(text) {
  const rows = [...text.matchAll(/^\| ([^|]+?) \| (\d+) \|$/gm)];
  assert.equal(rows.length, 5);
  const [clear, verified, pending, missing, total] = rows.map(row => Number(row[2]));
  const final = clear + verified;
  const evaluated = final + pending;
  assert.equal(evaluated + missing, total);
  assert.ok(total > 0);
  assert.ok(text.includes(evaluated + " of " + total + " records were evaluated (" + Math.round(evaluated * 100 / total) + "%)"));
  assert.ok(text.includes(final + " have a final decision and " + pending + " await human review"));
  assert.ok(text.includes("The " + missing + " incomplete records"));
}
verifyReport(sample);
assert.throws(() => verifyReport(sample.replace("| Total | 100 |", "| Total | 101 |")));
assert.throws(() => verifyReport(sample.replace("84%", "85%")));
let links = 0;
for (const file of ["README.md", "CHANGELOG.md", "docs/SAMPLE_REPORT.md", "docs/INTERFACE_TESTS.md"]) {
  for (const match of read(file).matchAll(/(?:\]\(|src=")([^)"\s]+)/g)) {
    const ref = match[1].split("#")[0];
    if (!ref || /^(?:https?:|\/)/.test(ref)) continue;
    const target = path.resolve(root, path.dirname(file), ref);
    if (!target.startsWith(root)) continue;
    assert.ok(fs.existsSync(target), file + " missing " + ref);
    links++;
  }
}
console.log(latest, links, "local references and sample report totals passed");
