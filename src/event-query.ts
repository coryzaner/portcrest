import { inParsedRange, parseDateRange } from "./date-range.js";
import type { StoredEvent } from "./store.js";

export type EventQuery = {
  types?: string[];
  typePrefixes?: string[];
  decision?: string;
  /** `decision === "block"` or `type === "device.blocked"`. */
  blocked?: boolean;
  /** Executive/report blocks: `device.blocked`, or a `device.*` row with `decision === "block"`. */
  blockedDevice?: boolean;
  from?: string;
  to?: string;
  fromMs?: number;
  toMs?: number;
  /** When set, window against `observedAt || recordedAt` instead of `recordedAt`. */
  activityWindow?: boolean;
  endpointId?: string;
  excludeEndpointIds?: string[];
  afterSeq?: number;
  seq?: number;
  /** Cursor for recordedAt DESC, seq DESC pages: keep rows that sort after this stamp. */
  afterRecorded?: string;
  afterSeqCursor?: number;
  hasDevice?: boolean;
  q?: string;
  user?: string;
  device?: string;
  limit?: number;
  offset?: number;
  order?: "seqAsc" | "seqDesc" | "recordedDesc";
};

export type DeviceEventStat = {
  vendorId: string;
  productId: string;
  serial: string;
  className: string;
  mounts: number;
  blocks: number;
};

export type InvestigationPage = {
  total: number;
  next: string;
  events: StoredEvent[];
  logEmpty: boolean;
};

const SCAN_TYPES = ["scan.clean", "scan.infected", "scan.failed", "scan.incomplete", "scan.exempt", "exception.scan_exempt"];
const DLP_TYPES = ["dlp.block", "dlp.audit"];
const INSIGHT_TYPES = ["device.blocked", "device.allowed", "storage.used", "scan.exempt", "exception.scan_exempt"];

export { SCAN_TYPES, DLP_TYPES, INSIGHT_TYPES };

export function likeContains(value: string): string {
  return `%${value.replace(/[!%_]/g, "!$&")}%`;
}

export function eventTime(event: StoredEvent, activityWindow = false): string {
  if (activityWindow) return event.observedAt || event.recordedAt || "";
  return event.recordedAt || "";
}

export function matchEvent(event: StoredEvent, query: EventQuery = {}): boolean {
  if (query.types && query.types.length > 0 && !query.types.includes(event.type)) return false;
  if (query.typePrefixes && query.typePrefixes.length > 0 && !query.typePrefixes.some((prefix) => event.type.startsWith(prefix))) return false;
  if (query.decision && event.decision !== query.decision) return false;
  if (query.blocked && !(event.decision === "block" || event.type === "device.blocked")) return false;
  if (query.blockedDevice && !(event.type === "device.blocked" || (event.decision === "block" && event.type.startsWith("device.")))) return false;
  if (query.endpointId && event.endpointId !== query.endpointId) return false;
  if (query.excludeEndpointIds && query.excludeEndpointIds.length > 0 && event.endpointId && query.excludeEndpointIds.includes(event.endpointId)) return false;
  if (query.afterSeq !== undefined && event.seq <= query.afterSeq) return false;
  if (query.seq !== undefined && event.seq !== query.seq) return false;
  if (query.afterRecorded !== undefined && query.afterSeqCursor !== undefined) {
    const cmp = event.recordedAt.localeCompare(query.afterRecorded);
    if (!(cmp < 0 || (cmp === 0 && event.seq < query.afterSeqCursor))) return false;
  }
  if (query.hasDevice && !event.vendorId && !event.productId) return false;
  const user = (query.user || "").trim().toLowerCase();
  if (user && !`${event.actor} ${event.detail}`.toLowerCase().includes(user)) return false;
  const device = (query.device || "").trim().toLowerCase();
  if (device) {
    const hay = `${event.serial} ${event.vendorId} ${event.productId} ${event.deviceName}`.toLowerCase();
    if (!hay.includes(device)) return false;
  }
  const q = (query.q || "").trim().toLowerCase();
  if (q && !`${event.type} ${event.detail} ${event.actor} ${event.deviceName} ${event.serial}`.toLowerCase().includes(q)) return false;
  const stamp = eventTime(event, query.activityWindow);
  if (query.from || query.to) {
    const range = parseDateRange(query.from || "", query.to || "");
    if (!inParsedRange(stamp, range)) return false;
  }
  if (query.fromMs !== undefined || query.toMs !== undefined) {
    const time = Date.parse(stamp);
    if (!Number.isFinite(time)) return false;
    if (query.fromMs !== undefined && time < query.fromMs) return false;
    if (query.toMs !== undefined && time > query.toMs) return false;
  }
  return true;
}

export function sortEvents(events: StoredEvent[], order: EventQuery["order"] = "seqAsc"): StoredEvent[] {
  const rows = [...events];
  if (order === "seqDesc") return rows.sort((a, b) => b.seq - a.seq);
  if (order === "recordedDesc") return rows.sort((a, b) => b.recordedAt.localeCompare(a.recordedAt) || b.seq - a.seq);
  return rows.sort((a, b) => a.seq - b.seq);
}

export function applyEventQuery(events: StoredEvent[], query: EventQuery = {}): StoredEvent[] {
  const filtered = sortEvents(events.filter((event) => matchEvent(event, query)), query.order || "seqAsc");
  const offset = Math.max(0, query.offset || 0);
  const limit = query.limit === undefined ? filtered.length : Math.max(0, query.limit);
  return filtered.slice(offset, offset + limit);
}

export function deviceStatsFromEvents(events: StoredEvent[]): DeviceEventStat[] {
  const map = new Map<string, DeviceEventStat>();
  for (const event of events) {
    if (!event.vendorId && !event.productId) continue;
    const key = `${event.vendorId}:${event.productId}:${event.serial || ""}:${event.class}`;
    const current = map.get(key) || { vendorId: event.vendorId, productId: event.productId, serial: event.serial || "", className: event.class, mounts: 0, blocks: 0 };
    if (event.type === "device.blocked" || event.decision === "block") current.blocks += 1;
    if (event.type === "device.allowed" || event.type === "storage.used" || event.decision === "allow") current.mounts += 1;
    map.set(key, current);
  }
  return [...map.values()];
}

type Dialect = "postgres" | "sqlite";

function jsonText(dialect: Dialect, field: string): string {
  return dialect === "postgres" ? `json->>'${field}'` : `json_extract(json, '$.${field}')`;
}

function placeholder(dialect: Dialect, index: number): string {
  return dialect === "postgres" ? `$${index}` : "?";
}

export function buildEventWhere(dialect: Dialect, tenantId: string, query: EventQuery = {}): { sql: string; params: unknown[] } {
  const params: unknown[] = [tenantId];
  const clauses = [`tenant_id = ${placeholder(dialect, 1)}`];
  const add = (sql: string, ...values: unknown[]) => {
    let next = sql;
    for (const value of values) {
      params.push(value);
      next = next.replace("?", placeholder(dialect, params.length));
    }
    clauses.push(next);
  };
  const typeExpr = jsonText(dialect, "type");
  const decisionExpr = jsonText(dialect, "decision");
  if (query.types && query.types.length > 0) {
    if (dialect === "postgres") {
      params.push(query.types);
      clauses.push(`${typeExpr} = ANY(${placeholder(dialect, params.length)}::text[])`);
    } else {
      clauses.push(`${typeExpr} IN (${query.types.map(() => "?").join(", ")})`);
      params.push(...query.types);
    }
  }
  if (query.typePrefixes && query.typePrefixes.length > 0) {
    const parts = query.typePrefixes.map((prefix) => {
      params.push(`${prefix.replace(/[!%_]/g, "!$&")}%`);
      return `${typeExpr} LIKE ${placeholder(dialect, params.length)} ESCAPE '!'`;
    });
    clauses.push(`(${parts.join(" OR ")})`);
  }
  if (query.decision) add(`${decisionExpr} = ?`, query.decision);
  if (query.blocked) clauses.push(`(${decisionExpr} = 'block' OR ${typeExpr} = 'device.blocked')`);
  if (query.blockedDevice) clauses.push(`(${typeExpr} = 'device.blocked' OR (${decisionExpr} = 'block' AND ${typeExpr} LIKE 'device.%'))`);
  if (query.endpointId) add(`${dialect === "postgres" ? "endpoint_id" : "endpoint_id"} = ?`, query.endpointId);
  if (query.excludeEndpointIds && query.excludeEndpointIds.length > 0) {
    if (dialect === "postgres") {
      params.push(query.excludeEndpointIds);
      clauses.push(`(endpoint_id IS NULL OR endpoint_id = '' OR NOT (endpoint_id = ANY(${placeholder(dialect, params.length)}::text[])))`);
    } else {
      clauses.push(`(endpoint_id IS NULL OR endpoint_id = '' OR endpoint_id NOT IN (${query.excludeEndpointIds.map(() => "?").join(", ")}))`);
      params.push(...query.excludeEndpointIds);
    }
  }
  if (query.afterSeq !== undefined) add(`seq > ?`, query.afterSeq);
  if (query.seq !== undefined) add(`seq = ?`, query.seq);
  if (query.afterRecorded !== undefined && query.afterSeqCursor !== undefined) {
    const recorded = jsonText(dialect, "recordedAt");
    params.push(query.afterRecorded, query.afterRecorded, query.afterSeqCursor);
    const a = placeholder(dialect, params.length - 2);
    const b = placeholder(dialect, params.length - 1);
    const c = placeholder(dialect, params.length);
    clauses.push(`(${recorded} < ${a} OR (${recorded} = ${b} AND seq < ${c}))`);
  }
  if (query.hasDevice) clauses.push(`(coalesce(${jsonText(dialect, "vendorId")}, '') <> '' OR coalesce(${jsonText(dialect, "productId")}, '') <> '')`);
  const user = (query.user || "").trim().toLowerCase();
  if (user) add(`LOWER(coalesce(${jsonText(dialect, "actor")}, '') || ' ' || coalesce(${jsonText(dialect, "detail")}, '')) LIKE ? ESCAPE '!'`, likeContains(user));
  const device = (query.device || "").trim().toLowerCase();
  if (device) {
    add(
      `LOWER(coalesce(${jsonText(dialect, "serial")}, '') || ' ' || coalesce(${jsonText(dialect, "vendorId")}, '') || ' ' || coalesce(${jsonText(dialect, "productId")}, '') || ' ' || coalesce(${jsonText(dialect, "deviceName")}, '')) LIKE ? ESCAPE '!'`,
      likeContains(device),
    );
  }
  const q = (query.q || "").trim().toLowerCase();
  if (q) {
    add(
      `LOWER(coalesce(${typeExpr}, '') || ' ' || coalesce(${jsonText(dialect, "detail")}, '') || ' ' || coalesce(${jsonText(dialect, "actor")}, '') || ' ' || coalesce(${jsonText(dialect, "deviceName")}, '') || ' ' || coalesce(${jsonText(dialect, "serial")}, '')) LIKE ? ESCAPE '!'`,
      likeContains(q),
    );
  }
  const stamp = query.activityWindow
    ? `coalesce(nullif(${jsonText(dialect, "observedAt")}, ''), ${jsonText(dialect, "recordedAt")})`
    : jsonText(dialect, "recordedAt");
  if (query.from || query.to) {
    const range = parseDateRange(query.from || "", query.to || "");
    if (Number.isFinite(range.fromMs)) add(`${stamp} >= ?`, new Date(range.fromMs).toISOString());
    if (Number.isFinite(range.toMs)) add(`${stamp} <= ?`, new Date(range.toMs).toISOString());
  }
  if (query.fromMs !== undefined) add(`${stamp} >= ?`, new Date(query.fromMs).toISOString());
  if (query.toMs !== undefined) add(`${stamp} <= ?`, new Date(query.toMs).toISOString());
  return { sql: clauses.join(" AND "), params };
}

export function eventOrderSql(dialect: Dialect, order: EventQuery["order"] = "seqAsc"): string {
  if (order === "seqDesc") return "seq DESC";
  if (order === "recordedDesc") return `${jsonText(dialect, "recordedAt")} DESC, seq DESC`;
  return "seq ASC";
}

export function investigationEventQuery(query: { user?: string; device?: string; endpoint?: string; from?: string; to?: string; types?: string[]; q?: string; excludeEndpointIds?: string[] }): EventQuery {
  return {
    endpointId: (query.endpoint || "").trim() || undefined,
    excludeEndpointIds: query.excludeEndpointIds,
    user: query.user,
    device: query.device,
    q: query.q,
    types: (query.types || []).map((item) => item.trim()).filter(Boolean),
    from: query.from,
    to: query.to,
    order: "recordedDesc",
  };
}

export function investigateFromQueries(
  tenantId: string,
  query: { user?: string; device?: string; endpoint?: string; from?: string; to?: string; types?: string[]; q?: string; cursor?: string; limit?: number; excludeEndpointIds?: string[] },
  api: {
    countEvents: (tenantId: string, query?: EventQuery) => number;
    queryEvents: (tenantId: string, query?: EventQuery) => StoredEvent[];
  },
): InvestigationPage {
  const filters = investigationEventQuery(query);
  if (filters.types && filters.types.length === 0) delete filters.types;
  parseDateRange(query.from || "", query.to || "");
  const logEmpty = api.countEvents(tenantId) === 0;
  const total = api.countEvents(tenantId, filters);
  const limit = Math.min(200, Math.max(1, query.limit || 50));
  let pageQuery: EventQuery = { ...filters, limit: limit + 1 };
  if (query.cursor) {
    const cursorSeq = Number(query.cursor);
    const cursor = Number.isFinite(cursorSeq) ? api.queryEvents(tenantId, { ...filters, seq: cursorSeq, limit: 1 })[0] : undefined;
    if (cursor) pageQuery = { ...filters, afterRecorded: cursor.recordedAt, afterSeqCursor: cursor.seq, limit: limit + 1 };
  }
  const rows = api.queryEvents(tenantId, pageQuery);
  const events = rows.slice(0, limit);
  const next = rows.length > limit ? String(events[events.length - 1]?.seq || "") : "";
  return { total, next, events, logEmpty };
}

export function eventLimitSql(dialect: Dialect, query: EventQuery, params: unknown[]): string {
  const parts: string[] = [];
  if (query.limit !== undefined) {
    params.push(Math.max(0, query.limit));
    parts.push(`LIMIT ${placeholder(dialect, params.length)}`);
  }
  if (query.offset) {
    params.push(Math.max(0, query.offset));
    parts.push(`OFFSET ${placeholder(dialect, params.length)}`);
  }
  return parts.join(" ");
}
