import { inParsedRange, parseDateRange } from "./date-range.js";

export type UsageRow = {
  id: string;
  at: string;
  user: string;
  computer: string;
  vendorId: string;
  productId: string;
  serial: string;
  bytes: number;
  access: "read" | "write";
};

export function filterUsage(rows: UsageRow[], query: { from?: string; to?: string; user?: string }): UsageRow[] {
  const user = (query.user || "").trim().toLowerCase();
  const range = parseDateRange(query.from || "", query.to || "");
  return rows.filter((row) => {
    if ((query.from || query.to) && !inParsedRange(row.at, range)) return false;
    if (user && !row.user.toLowerCase().includes(user)) return false;
    return true;
  }).sort((a, b) => b.at.localeCompare(a.at));
}

export function topUsers(rows: UsageRow[]): { user: string; count: number; bytes: number }[] {
  const map = new Map<string, { user: string; count: number; bytes: number }>();
  for (const row of rows) {
    const current = map.get(row.user) || { user: row.user, count: 0, bytes: 0 };
    current.count += 1;
    current.bytes += row.bytes;
    map.set(row.user, current);
  }
  return [...map.values()].sort((a, b) => b.count - a.count || a.user.localeCompare(b.user));
}

export function usageCsv(rows: UsageRow[]): string {
  const lines = ["when,user,computer,vendor,product,serial,bytes,access"];
  for (const row of rows) {
    lines.push([row.at, row.user, row.computer, row.vendorId, row.productId, row.serial, String(row.bytes), row.access].map(cell).join(","));
  }
  return lines.join("\n");
}

export function scheduleDue(nextAt: string, now = Date.now()): boolean {
  const parsed = Date.parse(nextAt);
  return Number.isFinite(parsed) && parsed <= now;
}

function cell(value: string): string {
  const safe = /^[=+\-@]/.test(value) ? `'${value}` : value;
  return /[",\n]/.test(safe) ? `"${safe.replace(/"/g, '""')}"` : safe;
}
