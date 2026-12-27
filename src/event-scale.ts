import type { StoredEvent } from "./store.js";

export const DEFAULT_COALESCE_WINDOW_SEC = 300;
export const DEFAULT_ENDPOINT_MAX_PER_MIN = 120;
export const DEFAULT_RETENTION_DAYS = 90;
export const MIN_RETENTION_DAYS = 7;
export const MAX_RETENTION_DAYS = 3650;
export const COALESCE_TYPES = new Set(["device.allowed", "device.blocked", "device.audited"]);

export type RollupRow = {
  tenantId: string;
  day: string;
  endpointId: string;
  actor: string;
  eventType: string;
  decision: string;
  count: number;
};

export type ChainCheckpoint = {
  tenantId: string;
  lastSeq: number;
  lastHash: string;
  prunedAt: string;
};

export function coalesceWindowSec(env: NodeJS.ProcessEnv = process.env): number {
  return boundedInt(env.EVENT_COALESCE_WINDOW_SEC, DEFAULT_COALESCE_WINDOW_SEC, 0, 86_400);
}

export function endpointMaxPerMin(env: NodeJS.ProcessEnv = process.env): number {
  return boundedInt(env.EVENT_ENDPOINT_MAX_PER_MIN, DEFAULT_ENDPOINT_MAX_PER_MIN, 1, 10_000);
}

export function retentionDays(tenantDays: number | undefined, env: NodeJS.ProcessEnv = process.env): number {
  const fromTenant = Number(tenantDays);
  if (Number.isFinite(fromTenant) && fromTenant > 0) return clampRetention(fromTenant);
  return clampRetention(boundedInt(env.EVENT_RETENTION_DAYS, DEFAULT_RETENTION_DAYS, MIN_RETENTION_DAYS, MAX_RETENTION_DAYS));
}

export function clampRetention(value: number): number {
  if (!Number.isFinite(value)) return DEFAULT_RETENTION_DAYS;
  return Math.max(MIN_RETENTION_DAYS, Math.min(MAX_RETENTION_DAYS, Math.round(value)));
}

export function coalesceKey(event: {
  tenantId: string;
  endpointId: string;
  type: string;
  decision: string;
  vendorId: string;
  productId: string;
  serial: string;
  deviceName: string;
  ruleId: string;
  detail: string;
}): string {
  return [
    event.tenantId,
    event.endpointId,
    event.type,
    event.decision,
    event.vendorId,
    event.productId,
    event.serial,
    event.deviceName,
    event.ruleId,
    event.detail,
  ].join("\u001f");
}

export function canCoalesce(type: string): boolean {
  return COALESCE_TYPES.has(type);
}

export function withinWindow(previous: StoredEvent, nowMs: number, windowSec: number): boolean {
  if (windowSec <= 0) return false;
  const stamp = Date.parse(previous.lastObservedAt || previous.observedAt || previous.recordedAt);
  return Number.isFinite(stamp) && nowMs - stamp <= windowSec * 1000;
}

export function bumpCoalesce(event: StoredEvent, observedAt: string): StoredEvent {
  return {
    ...event,
    repeatCount: Math.max(1, event.repeatCount || 1) + 1,
    lastObservedAt: observedAt,
  };
}

export function unresolvedActor(actor: string, hostname = ""): boolean {
  const text = (actor || "").trim().toLowerCase();
  if (!text) return true;
  if (text === "unknown" || text === "unresolved user" || text === "no signed-in user" || text === "system") return true;
  if (hostname && text === hostname.trim().toLowerCase()) return true;
  return false;
}

export function peopleLabel(actor: string, hostname = ""): string {
  return unresolvedActor(actor, hostname) ? "Unresolved user" : actor;
}

export function rollupKey(row: Omit<RollupRow, "count">): string {
  return [row.tenantId, row.day, row.endpointId, row.actor, row.eventType, row.decision].join("\u001f");
}

export function dayOf(iso: string): string {
  const stamp = Date.parse(iso);
  if (!Number.isFinite(stamp)) return (iso || "").slice(0, 10);
  return new Date(stamp).toISOString().slice(0, 10);
}

function boundedInt(raw: string | undefined, fallback: number, min: number, max: number): number {
  const value = Number(raw);
  if (!Number.isFinite(value)) return fallback;
  return Math.max(min, Math.min(max, Math.round(value)));
}
