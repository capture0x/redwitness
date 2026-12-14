// Why a form has no signed scope to offer: says when the scopes exist but none can be used (expired, revoked, replaced), instead of "No signed scope".
// Self-contained (no imports) so e2e/scopes.test.mjs can load it.

// Endpoints that are not chat targets: vector stores, MCP servers and A2A agents are audited from their own pages, never sent prompts.
export const NOT_CHAT = ["chroma", "qdrant", "weaviate", "mcp", "a2a"];

const when = (v: string) => new Date(v).toLocaleString("en-GB", { dateStyle: "medium", timeStyle: "short" });

export function noUsableScope(scopes: any[] | null | undefined): string {
  const all = scopes || [];
  if (all.length === 0) return "No signed scope yet.";
  if (all.some((s) => s.valid)) return "";
  const by = (r: string) => all.filter((s) => s.invalid_reason === r);
  const expired = by("SCOPE_EXPIRED"), revoked = by("SCOPE_REVOKED"), replaced = by("SCOPE_SUPERSEDED");
  const parts: string[] = [];
  if (expired.length) {
    const last = expired.map((s) => s.valid_until).filter(Boolean).sort().pop();
    parts.push(`${expired.length} expired${last ? ` (the most recent ended ${when(last)})` : ""}`);
  }
  if (revoked.length) parts.push(`${revoked.length} revoked`);
  if (replaced.length) parts.push(`${replaced.length} replaced by a newer version`);
  const other = all.length - expired.length - revoked.length - replaced.length;
  if (other) parts.push(`${other} cannot be verified`);
  if (all.length === 1) {
    const s = all[0];
    if (s.invalid_reason === "SCOPE_EXPIRED" && s.valid_until) return `The only signed scope expired on ${when(s.valid_until)}.`;
    if (s.invalid_reason === "SCOPE_REVOKED") return "The only signed scope was revoked.";
    return `The only signed scope cannot be used${s.invalid_message ? `: ${s.invalid_message}` : "."}`;
  }
  return `None of the ${all.length} signed scopes is usable: ${parts.join(", ")}.`;
}
