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
