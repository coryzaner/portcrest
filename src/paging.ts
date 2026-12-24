export function pageOf<T>(rows: T[], query: { q?: string; cursor?: string; limit?: number }, id: (row: T) => string, text: (row: T) => string) {
  const limit = Math.min(100, Math.max(1, query.limit || 25));
  const q = (query.q || "").trim().toLowerCase();
  const filtered = q ? rows.filter((row) => text(row).toLowerCase().includes(q)) : rows;
  let start = 0;
  if (query.cursor) {
    const index = filtered.findIndex((row) => id(row) === query.cursor);
    start = index >= 0 ? index + 1 : 0;
  }
  const page = filtered.slice(start, start + limit);
  const next = start + limit < filtered.length && page.length ? id(page[page.length - 1]) : "";
  return { rows: page, total: filtered.length, next, start };
}
