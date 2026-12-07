/** Protected text entries (backend protected.py): one or more texts separated by a line that holds only "---". */
export const splitProtected = (s: string): string[] =>
  s.split(/^\s*---\s*$/m).map((x) => x.trim()).filter(Boolean);

/** The same checks as the server (protected.validate), so the form can say what is wrong before anything is sent. */
export function protectedError(list: string[]): string {
  if (list.length > 5) return "At most 5 protected texts.";
  for (const [i, t] of list.entries()) {
    if (t.length > 20000) return `Protected text ${i + 1}: at most 20,000 characters.`;
    if ((t.normalize("NFKC").match(/[\p{L}\p{N}]+/gu) || []).length < 8) return `Protected text ${i + 1}: at least 8 words. Put a short secret value in the canary list instead.`;
  }
  return "";
}
