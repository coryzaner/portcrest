import { inParsedRange, parseDateRange } from "./date-range.js";
import type { StoredEvent } from "./store.js";

export type InvestigationQuery = {
  user?: string;
  device?: string;
  endpoint?: string;
  from?: string;
  to?: string;
  types?: string[];
  q?: string;
  cursor?: string;
  limit?: number;
  excludeEndpointIds?: string[];
};

export function investigate(events: StoredEvent[], query: InvestigationQuery) {
  const range = parseDateRange(query.from || "", query.to || "");
  const user = (query.user || "").trim().toLowerCase();
  const device = (query.device || "").trim().toLowerCase();
  const endpoint = (query.endpoint || "").trim();
  const q = (query.q || "").trim().toLowerCase();
  const types = new Set((query.types || []).map((item) => item.trim()).filter(Boolean));
  const filtered = events.filter((event) => {
    if (endpoint && event.endpointId !== endpoint) return false;
    if ((query.excludeEndpointIds || []).length > 0 && event.endpointId && query.excludeEndpointIds!.includes(event.endpointId)) return false;
    if (user && !`${event.actor} ${event.detail}`.toLowerCase().includes(user)) return false;
    if (device) {
      const hay = `${event.serial} ${event.vendorId} ${event.productId} ${event.deviceName}`.toLowerCase();
      if (!hay.includes(device)) return false;
    }
    if (q && !`${event.type} ${event.detail} ${event.actor} ${event.deviceName} ${event.serial}`.toLowerCase().includes(q)) return false;
    if (types.size > 0 && !types.has(event.type)) return false;
    if ((query.from || query.to) && !inParsedRange(event.recordedAt, range)) return false;
    return true;
  });
  const ordered = [...filtered].sort((a, b) => b.recordedAt.localeCompare(a.recordedAt) || b.seq - a.seq);
  const limit = Math.min(200, Math.max(1, query.limit || 50));
  let start = 0;
  if (query.cursor) {
    const index = ordered.findIndex((event) => String(event.seq) === query.cursor);
    start = index >= 0 ? index + 1 : 0;
  }
  const page = ordered.slice(start, start + limit);
  const next = start + limit < ordered.length ? String(page[page.length - 1]?.seq || "") : "";
  return { total: ordered.length, next, events: page, logEmpty: events.length === 0 };
}

export function investigationCsv(events: StoredEvent[]): string {
  const lines = ["seq,recordedAt,type,decision,actor,endpointId,serial,vendorId,productId,detail"];
  for (const event of events) {
    lines.push([event.seq, event.recordedAt, event.type, event.decision, event.actor, event.endpointId, event.serial, event.vendorId, event.productId, event.detail].map(cell).join(","));
  }
  return lines.join("\n");
}

function cell(value: string | number): string {
  const text = String(value ?? "");
  const safe = /^[=+\-@]/.test(text) ? `'${text}` : text;
  return /[",\n]/.test(safe) ? `"${safe.replace(/"/g, '""')}"` : safe;
}
