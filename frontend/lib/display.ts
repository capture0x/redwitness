/** A successful zero is different from a missing measurement. */
export function displayNumber(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

export function dataNotice(loading: boolean, failed: boolean, hasData: boolean, updatedAt: number) {
  if (loading) return "";
  if (!hasData) return "Data unavailable.";
  if (!failed) return "";
  return updatedAt > 0 && Number.isFinite(new Date(updatedAt).getTime())
    ? "Refresh failed. Showing data from " + new Date(updatedAt).toLocaleString() + "."
    : "Refresh failed. Displayed data may be outdated.";
}

/** An unavailable or stale response cannot confirm a current system state. */
export function statusFlag(value: unknown, loading: boolean, failed: boolean) {
  if (loading) return "loading";
  if (failed || typeof value !== "boolean") return "unknown";
  return value ? "yes" : "no";
}

export function listState(data: unknown, loading: boolean, failed: boolean) {
  if (loading) return "loading";
  if (!Array.isArray(data) || data.some(row => !row || typeof row !== "object" || Array.isArray(row))) return "unavailable";
  if (data.length === 0) return failed ? "unavailable" : "empty";
  return failed ? "stale" : "ready";
}
