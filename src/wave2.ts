import { createHash } from "node:crypto";
import { decideStorage } from "./access.js";
import { completePolicy } from "./policy.js";
import type { DirectoryGroup, DirectorySnapshot, DirectoryUser } from "./store.js";
import type { DlpSettings, PolicyDocument, ScanException } from "./types.js";
import type { UsageRow } from "./usage.js";
import { usbChartLabel } from "./usb-ids.js";

export type ScanEventRow = {
  id: string;
  at: string;
  outcome: string;
  engine: string;
  engineVersion: string;
  signatureVersion: string;
  signatureAgeHours: number;
  durationMs: number;
  filesScanned: number;
  detections: { name: string; sha256: string; path: string }[];
  exceptionId: string;
  summary: string;
  actor: string;
  computer: string;
  serial: string;
  vendorId: string;
  productId: string;
  threat: string;
};

export type LogEvent = {
  hash?: string;
  seq?: number;
  type: string;
  decision?: string;
  detail?: string;
  actor?: string;
  serial?: string;
  vendorId?: string;
  productId?: string;
  endpointId?: string;
  deviceName?: string;
  observedAt?: string;
  recordedAt?: string;
};

const SCAN_TYPES = new Set(["scan.clean", "scan.infected", "scan.failed", "scan.incomplete", "scan.exempt", "exception.scan_exempt"]);

export function scanBoard(events: LogEvent[], names = new Map<string, string>()) {
  const rows = events.filter((event) => SCAN_TYPES.has(event.type)).map((event) => toScanRow(event, names)).sort((a, b) => b.at.localeCompare(a.at));
  const kpis = { clean: 0, infected: 0, failed: 0, incomplete: 0, exempt: 0 };
  for (const row of rows) {
    if (row.outcome === "clean") kpis.clean += 1;
    else if (row.outcome === "infected") kpis.infected += 1;
    else if (row.outcome === "incomplete") kpis.incomplete += 1;
    else if (row.outcome === "exempt") kpis.exempt += 1;
    else kpis.failed += 1;
  }
  return { rows, kpis };
}

function toScanRow(event: LogEvent, names: Map<string, string>): ScanEventRow {
  const parsed = parseObject(event.detail || "");
  const outcome = String(parsed.outcome || event.type.replace("scan.", "").replace("exception.scan_exempt", "exempt"));
  const detections = Array.isArray(parsed.detections) ? parsed.detections.slice(0, 20).map((item) => {
    const row = item && typeof item === "object" ? item as Record<string, unknown> : {};
    return { name: clip(String(row.name || ""), 80), sha256: hex64(String(row.sha256 || "")), path: clip(String(row.path || ""), 180) };
  }) : [];
  return {
    id: event.hash || `${event.seq || 0}`,
    at: event.observedAt || event.recordedAt || "",
    outcome,
    engine: clip(String(parsed.engine || ""), 40),
    engineVersion: clip(String(parsed.engineVersion || ""), 40),
    signatureVersion: clip(String(parsed.signatureVersion || ""), 80),
    signatureAgeHours: numberOr(parsed.signatureAgeHours, -1),
    durationMs: numberOr(parsed.durationMs, 0),
    filesScanned: numberOr(parsed.filesScanned, 0),
    detections,
    exceptionId: clip(String(parsed.exceptionId || ""), 80),
    summary: clip(String(parsed.summary || event.detail || ""), 240),
    actor: event.actor || "",
    computer: names.get(event.endpointId || "") || event.actor || "",
    serial: event.serial || "",
    vendorId: event.vendorId || "",
    productId: event.productId || "",
    threat: clip(String(parsed.threat || detections[0]?.name || ""), 80),
  };
}

export type DlpEventRow = {
  id: string;
  at: string;
  action: string;
  detector: string;
  rule: string;
  path: string;
  sha256: string;
  masked: string;
  count: number;
  user: string;
  computer: string;
  serial: string;
};

export function dlpEvents(events: LogEvent[], names = new Map<string, string>()): DlpEventRow[] {
  return events.filter((event) => event.type === "dlp.block" || event.type === "dlp.audit").map((event) => {
    const parsed = parseObject(sanitizeSensitiveDetail(event.type, event.detail || ""));
    return {
      id: event.hash || `${event.seq || 0}`,
      at: event.observedAt || event.recordedAt || "",
      action: event.type === "dlp.audit" ? "audit" : "block",
      detector: clip(String(parsed.detector || ""), 40),
      rule: clip(String(parsed.rule || ""), 80),
      path: clip(String(parsed.path || ""), 180),
      sha256: hex64(String(parsed.sha256 || "")),
      masked: cleanMasked(String(parsed.masked || "")),
      count: numberOr(parsed.count, 1),
      user: clip(String(parsed.user || ""), 180),
      computer: names.get(event.endpointId || "") || event.actor || "",
      serial: event.serial || "",
    };
  }).sort((a, b) => b.at.localeCompare(a.at));
}

export function dlpCsv(rows: DlpEventRow[]): string {
  const lines = ["when,action,detector,rule,path,sha256,masked,count,user,computer,serial"];
  for (const row of rows) lines.push([row.at, row.action, row.detector, row.rule, row.path, row.sha256, row.masked, String(row.count), row.user, row.computer, row.serial].map(cell).join(","));
  return lines.join("\n");
}

const DETAIL_KEYS = new Set(["detector", "rule", "path", "sha256", "masked", "count", "action", "user", "computer", "engine", "engineVersion", "signatureVersion", "signatureAgeHours", "durationMs", "filesScanned", "detections", "exceptionId", "outcome", "summary", "threat"]);

/** Drops anything that is not an allow-listed scan or DLP field, and masks values that still look raw. */
export function sanitizeSensitiveDetail(type: string, detail: string): string {
  if (!type.startsWith("dlp.") && !type.startsWith("scan.")) return detail.slice(0, 4000);
  const parsed = parseObject(detail);
  if (!Object.keys(parsed).length) return clip(detail.replace(/[0-9]{13,19}/g, "****"), 400);
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(parsed)) {
    if (!DETAIL_KEYS.has(key)) continue;
    if (key === "detections" && Array.isArray(value)) {
      out.detections = value.slice(0, 20).map((item) => {
        const row = item && typeof item === "object" ? item as Record<string, unknown> : {};
        return { name: clip(String(row.name || ""), 80), sha256: hex64(String(row.sha256 || "")), path: clip(String(row.path || ""), 180) };
      });
      continue;
    }
    if (key === "masked") {
      out.masked = cleanMasked(String(value || ""));
      continue;
    }
    if (typeof value === "string") out[key] = clip(value, 240);
    else if (typeof value === "number" && Number.isFinite(value)) out[key] = value;
  }
  return JSON.stringify(out).slice(0, 4000);
}

export function cleanMasked(value: string): string {
  const digits = value.replace(/\D/g, "");
  if (digits.length >= 13 && luhn(digits)) return "****";
  if (/\d{3}-\d{2}-\d{4}/.test(value)) return "***-**-****";
  if (/PRIVATE KEY/.test(value) && value.length > 80) return "-----BEGIN PRIVATE KEY-----";
  if (/^AKIA[0-9A-Z]{16}$/.test(value) || /^ASIA[0-9A-Z]{16}$/.test(value)) return "AKIA****************";
  if (/^ghp_[A-Za-z0-9]{20,}/.test(value)) return "ghp_****";
  return clip(value, 80);
}

function luhn(digits: string): boolean {
  if (digits.length < 13 || digits.length > 19) return false;
  if ([...digits].every((char) => char === digits[0])) return false;
  let sum = 0;
  let alt = false;
  for (let index = digits.length - 1; index >= 0; index -= 1) {
    let digit = digits.charCodeAt(index) - 48;
    if (digit < 0 || digit > 9) return false;
    if (alt) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    alt = !alt;
  }
  return sum % 10 === 0;
}

export type UnusedRow = {
  id: string;
  kind: "user" | "group";
  name: string;
  access: string;
  source: string;
  policyId: string;
  policyName: string;
  exceptionId: string;
};

export type TopDevice = {
  serial: string;
  vendorId: string;
  productId: string;
  name: string;
  className: string;
  label: string;
  primaryUser: string;
  lastSeen: string;
  mounts: number;
  bytes: number;
  blocks: number;
};

export type AnomalyRow = {
  id: string;
  severity: "high" | "medium" | "low";
  kind: string;
  title: string;
  explanation: string;
  status: "open" | "acknowledged" | "investigating";
  subject: string;
  at: string;
};

export type InsightDevice = { serial: string; vendorId: string; productId: string; className: string; endpointId: string; lastSeenAt: string; name?: string; consoleUser?: string };
export type InsightPolicy = { id: string; name: string; document: Partial<PolicyDocument> };

export function anomalyId(tenantId: string, kind: string, subject: string): string {
  return createHash("sha256").update(`${tenantId}|${kind}|${subject}`).digest("hex").slice(0, 16);
}

export function insights(input: {
  policies: InsightPolicy[];
  directory?: DirectorySnapshot | null;
  usage: UsageRow[];
  events: LogEvent[];
  devices: InsightDevice[];
  names?: Map<string, string>;
  windowDays: number;
  now?: number;
  states?: Record<string, string>;
  tenantId?: string;
}) {
  const now = input.now ?? Date.now();
  const days = input.windowDays === 1 || input.windowDays === 7 || input.windowDays === 60 || input.windowDays === 90 ? input.windowDays : 30;
  const start = now - days * 86400000;
  const usage = input.usage.filter((row) => inRange(row.at, start, now));
  const events = input.events.filter((event) => inRange(event.observedAt || event.recordedAt || "", start, now));
  const unused = unusedPermissions(input.policies, input.directory, input.usage, start, now);
  const top = topDevices(input.devices, input.usage, input.events, input.names || new Map(), start, now);
  const anomalies = detectAnomalies({
    tenantId: input.tenantId || "", policies: input.policies, directory: input.directory, usage: input.usage, events: input.events, devices: input.devices, names: input.names, windowStart: start, now, states: input.states || {},
  });
  const groups = input.directory?.groups || [];
  const unusedState = usage.length === 0 || groups.length === 0
    ? "insufficient" as const
    : unused.length === 0
      ? "none" as const
      : "unused" as const;
  return { windowDays: days, unused, unusedState, top, anomalies, usageCount: usage.length, eventCount: events.length };
}

export function unusedCsv(rows: UnusedRow[]): string {
  const lines = ["kind,name,access,source,policy"];
  for (const row of rows) lines.push([row.kind, row.name, row.access, row.source, row.policyName].map(cell).join(","));
  return lines.join("\n");
}

export function unusedJson(rows: UnusedRow[]): string {
  return JSON.stringify(rows.map(({ id: _id, exceptionId: _exception, policyId: _policy, ...row }) => row), null, 2);
}

function unusedPermissions(policies: InsightPolicy[], directory: DirectorySnapshot | null | undefined, usage: UsageRow[], start: number, now: number): UnusedRow[] {
  const used = new Set(usage.filter((row) => inRange(row.at, start, now)).map((row) => row.user.toLowerCase()));
  const users = directory?.users || [];
  const groups = directory?.groups || [];
  const rows: UnusedRow[] = [];
  for (const policy of policies) {
    const document = completePolicy(policy.document);
    for (const groupRule of document.storage.groups) {
      const group = groups.find((item) => item.id === groupRule.groupId);
      const members = memberUpns(group, users);
      if (members.some((upn) => used.has(upn))) continue;
      rows.push({
        id: `group:${policy.id}:${groupRule.groupId}`, kind: "group", name: group?.name || "Group", access: groupRule.access,
        source: "storage group", policyId: policy.id, policyName: policy.name, exceptionId: "",
      });
      for (const upn of members) {
        if (used.has(upn)) continue;
        rows.push({
          id: `user:${policy.id}:${upn}`, kind: "user", name: upn, access: groupRule.access,
          source: group?.name || "group", policyId: policy.id, policyName: policy.name, exceptionId: "",
        });
      }
    }
    for (const item of document.exceptions) {
      if (item.access === "deny" || !activeUntil(item.expiresAt, now)) continue;
      if (item.kind === "user" && item.upn && !used.has(item.upn.toLowerCase())) {
        rows.push({
          id: `ex:${item.id}`, kind: "user", name: item.upn, access: item.access === "read" ? "read" : "write",
          source: "user exception", policyId: policy.id, policyName: policy.name, exceptionId: item.id,
        });
      }
    }
  }
  const seen = new Set<string>();
  return rows.filter((row) => {
    const key = `${row.kind}:${row.name}:${row.policyId}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

function memberUpns(group: DirectoryGroup | undefined, users: DirectoryUser[]): string[] {
  if (!group) return [];
  const upns: string[] = [];
  for (const member of group.memberIds) {
    const user = users.find((item) => item.id === member || item.upn.toLowerCase() === member.toLowerCase());
    if (user?.upn) upns.push(user.upn.toLowerCase());
    else if (member.includes("@")) upns.push(member.toLowerCase());
  }
  return [...new Set(upns)];
}

export function topDevices(devices: InsightDevice[], usage: UsageRow[], events: LogEvent[], names: Map<string, string>, start: number, now: number): TopDevice[] {
  const map = new Map<string, TopDevice & { users: Map<string, number> }>();
  const slot = (serial: string, vendorId: string, productId: string, name = "", className = "") => {
    const cleanSerial = serialLabelValue(serial);
    const key = `${vendorId}:${productId}:${cleanSerial || name || className || "device"}`;
    const current = map.get(key) || { serial: cleanSerial, vendorId, productId, name, className, label: "", primaryUser: "", lastSeen: "", mounts: 0, bytes: 0, blocks: 0, users: new Map() };
    if (!current.name && name) current.name = name;
    if (!current.className && className) current.className = className;
    map.set(key, current);
    return current;
  };
  for (const row of usage) {
    if (!inRange(row.at, start, now)) continue;
    const item = slot(row.serial, row.vendorId, row.productId);
    item.mounts += 1;
    item.bytes += row.bytes || 0;
    item.users.set(row.user, (item.users.get(row.user) || 0) + 1);
    if (row.at > item.lastSeen) item.lastSeen = row.at;
  }
  for (const event of events) {
    if (!inRange(event.observedAt || event.recordedAt || "", start, now)) continue;
    if (!event.serial && !event.vendorId && !event.productId && !event.deviceName) continue;
    const item = slot(event.serial || "", event.vendorId || "", event.productId || "", event.deviceName || "");
    if (event.type === "device.blocked") item.blocks += 1;
    if (event.type === "device.allowed" || event.type === "storage.used") item.mounts += 1;
    const who = userOf(event);
    if (who) item.users.set(who, (item.users.get(who) || 0) + 1);
    const at = event.observedAt || event.recordedAt || "";
    if (at > item.lastSeen) item.lastSeen = at;
  }
  for (const device of devices) {
    if (!inRange(device.lastSeenAt, start, now)) continue;
    const item = slot(device.serial, device.vendorId, device.productId, device.name || "", device.className || "");
    if (device.lastSeenAt > item.lastSeen) item.lastSeen = device.lastSeenAt;
    const host = names.get(device.endpointId);
    if (host && item.users.size === 0) item.users.set(host, 1);
  }
  const ranked = [...map.values()].map((item) => {
    const primary = [...item.users.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))[0];
    const label = usbChartLabel({ vendorId: item.vendorId, productId: item.productId, name: item.name, className: item.className });
    return { serial: item.serial, vendorId: item.vendorId, productId: item.productId, name: item.name, className: item.className, label, primaryUser: primary?.[0] || "", lastSeen: item.lastSeen, mounts: item.mounts, bytes: item.bytes, blocks: item.blocks };
  }).sort((a, b) => (b.mounts + b.blocks) - (a.mounts + a.blocks) || b.bytes - a.bytes || a.label.localeCompare(b.label)).slice(0, 10);
  const counts = new Map<string, number>();
  for (const row of ranked) counts.set(row.label, (counts.get(row.label) || 0) + 1);
  return ranked.map((row) => counts.get(row.label)! > 1 && row.serial ? { ...row, label: `${row.label} · ${row.serial}` } : row);
}

function serialLabelValue(serial: string): string {
  const value = (serial || "").trim();
  if (!value || value.toLowerCase() === "unknown") return "";
  return value;
}

function detectAnomalies(input: {
  tenantId: string;
  policies: InsightPolicy[];
  directory?: DirectorySnapshot | null;
  usage: UsageRow[];
  events: LogEvent[];
  devices: InsightDevice[];
  names?: Map<string, string>;
  windowStart: number;
  now: number;
  states: Record<string, string>;
}): AnomalyRow[] {
  const rows: AnomalyRow[] = [];
  const byUser = new Map<string, UsageRow[]>();
  for (const row of input.usage) {
    const list = byUser.get(row.user.toLowerCase()) || [];
    list.push(row);
    byUser.set(row.user.toLowerCase(), list);
  }
  for (const [user, list] of byUser) {
    const ordered = [...list].sort((a, b) => a.at.localeCompare(b.at));
    const baseline = ordered.filter((row) => Date.parse(row.at) < input.now - 7 * 86400000);
    const mid = median(baseline.map((row) => row.bytes));
    const spike = ordered.find((row) => inRange(row.at, input.windowStart, input.now) && mid > 0 && row.bytes > mid * 3);
    if (baseline.length >= 2 && spike) {
        rows.push(anomaly(input.tenantId, "volume-spike", "high", user, spike.at, "Transfer volume spike", `${user} moved ${spike.bytes} bytes against a baseline of ${Math.round(mid)} bytes.`));
    }
    const seenDay = new Set<string>();
    for (const row of ordered) {
      if (row.access !== "write" || !inRange(row.at, input.windowStart, input.now)) continue;
      const hour = new Date(row.at).getUTCHours();
      if (hour >= 6 && hour < 22) continue;
      const day = row.at.slice(0, 10);
      if (seenDay.has(day)) continue;
      seenDay.add(day);
      rows.push(anomaly(input.tenantId, "off-hours", "medium", `${user}:${day}`, row.at, "Off-hours write", `${user} wrote to removable storage at ${String(hour).padStart(2, "0")}:00 UTC.`));
    }
  }
  const blocks = new Map<string, LogEvent[]>();
  for (const event of input.events) {
    if (event.type !== "device.blocked" || !event.serial || !inRange(event.observedAt || event.recordedAt || "", input.windowStart, input.now)) continue;
    const list = blocks.get(event.serial) || [];
    list.push(event);
    blocks.set(event.serial, list);
  }
  for (const [serial, list] of blocks) {
    if (list.length < 3) continue;
    rows.push(anomaly(input.tenantId, "repeated-blocks", "medium", serial, list[0].observedAt || list[0].recordedAt || "", "Repeated blocked attempts", `${serial} was blocked ${list.length} times in this window.`));
  }
  for (const event of input.events) {
    if (event.type !== "scan.exempt" && event.type !== "exception.scan_exempt") continue;
    if (!inRange(event.observedAt || event.recordedAt || "", input.windowStart, input.now)) continue;
    rows.push(anomaly(input.tenantId, "scan-bypass", "high", event.hash || `${event.seq}`, event.observedAt || event.recordedAt || "", "Scan bypass", `A scan exception was applied${event.serial ? ` for ${event.serial}` : ""}. ${clip(event.detail || "", 160)}`));
  }
  const known = knownSerials(input.policies);
  for (const device of input.devices) {
    if (device.className !== "storage" && device.className !== "volume") continue;
    if (!device.serial || known.has(device.serial.toLowerCase()) || !inRange(device.lastSeenAt, input.windowStart, input.now)) continue;
    if (!sensitiveDevice(device, input.policies, input.directory, input.names?.get(device.endpointId) || "")) continue;
    rows.push(anomaly(input.tenantId, "new-serial", "high", device.serial, device.lastSeenAt, "Unrecognized serial", `${device.serial} (${device.vendorId}:${device.productId}) appeared on a computer or person that can use USB storage.`));
  }
  return rows.map((row) => ({ ...row, status: normalizeStatus(input.states[row.id]) })).sort((a, b) => rank(a.severity) - rank(b.severity) || b.at.localeCompare(a.at));
}

function sensitiveDevice(device: InsightDevice, policies: InsightPolicy[], directory: DirectorySnapshot | null | undefined, hostname: string): boolean {
  const upn = (device.consoleUser || "").split(",")[0].trim().toLowerCase();
  const person = (directory?.users || []).find((user) => user.upn.toLowerCase() === upn);
  const groupIds = new Set<string>();
  for (const group of directory?.groups || []) {
    if (person && (group.memberIds.includes(person.id) || group.memberIds.some((member) => member.toLowerCase() === upn))) groupIds.add(group.id);
  }
  for (const policy of policies) {
    const document = completePolicy(policy.document);
    if (document.exceptions.some((item) => item.access !== "deny" && item.kind === "computer" && (item.endpointId === device.endpointId || (item.hostname && hostname && item.hostname.toLowerCase() === hostname.toLowerCase())) && activeUntil(item.expiresAt, Date.now()))) return true;
    if (document.storage.groups.some((group) => groupIds.has(group.groupId))) return true;
    if (upn && document.exceptions.some((item) => item.kind === "user" && item.access !== "deny" && item.upn.toLowerCase() === upn && activeUntil(item.expiresAt, Date.now()))) return true;
  }
  return false;
}

function knownSerials(policies: InsightPolicy[]): Set<string> {
  const known = new Set<string>();
  for (const policy of policies) {
    const document = completePolicy(policy.document);
    for (const rule of document.usb.rules) if (rule.serial) known.add(rule.serial.toLowerCase());
    for (const item of document.exceptions) if (item.serial) known.add(item.serial.toLowerCase());
    for (const item of document.catalog) if (item.serial) known.add(item.serial.toLowerCase());
    for (const item of document.scanExceptions) if (item.kind === "serial" && item.serial) known.add(item.serial.toLowerCase());
  }
  return known;
}

function anomaly(tenantId: string, kind: string, severity: AnomalyRow["severity"], subject: string, at: string, title: string, explanation: string): AnomalyRow {
  return { id: anomalyId(tenantId, kind, subject), severity, kind, title, explanation, status: "open", subject, at };
}

function normalizeStatus(value: string | undefined): AnomalyRow["status"] {
  if (value === "acknowledged" || value === "investigating") return value;
  return "open";
}

function rank(severity: string): number {
  if (severity === "high") return 0;
  if (severity === "medium") return 1;
  return 2;
}

function median(values: number[]): number {
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  if (sorted.length % 2) return sorted[mid];
  return (sorted[mid - 1] + sorted[mid]) / 2;
}

function userOf(event: LogEvent): string {
  if ((event.actor || "").includes("@")) return event.actor || "";
  const match = (event.detail || "").match(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i);
  return match ? match[0] : "";
}

function inRange(iso: string, start: number, now: number): boolean {
  const time = Date.parse(iso);
  return Number.isFinite(time) && time >= start && time <= now + 60_000;
}

function activeUntil(expiresAt: string, now: number): boolean {
  if (!expiresAt) return true;
  const time = Date.parse(expiresAt);
  return Number.isFinite(time) && time > now;
}

function parseObject(detail: string): Record<string, unknown> {
  if (!detail.trim().startsWith("{")) return {};
  try {
    const parsed = JSON.parse(detail) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return {};
    return parsed as Record<string, unknown>;
  } catch {
    return {};
  }
}

function numberOr(value: unknown, fallback: number): number {
  const number = Number(value);
  return Number.isFinite(number) ? number : fallback;
}

function hex64(value: string): string {
  return /^[a-fA-F0-9]{64}$/.test(value) ? value.toLowerCase() : "";
}

function clip(value: string, max: number): string {
  return value.length > max ? value.slice(0, max) : value;
}

function cell(value: string): string {
  const text = /^[=+\-@\t\r]/.test(value) ? `'${value}` : value;
  return /[",\n\t\r]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}

export function windowDays(value: string | null | undefined): number {
  const number = Number(value);
  if (number === 1 || number === 7 || number === 60 || number === 90) return number;
  return 30;
}

export function effectivePreview(document: Partial<PolicyDocument>, user: { upn: string; sid?: string; groupIds: string[] }, device = { vendorId: "0b0d", productId: "5501", serial: "PREVIEW" }) {
  const decision = decideStorage({ policy: completePolicy(document), user: { upn: user.upn, sid: user.sid || "", groupIds: user.groupIds }, device, computer: { endpointId: "", hostname: "" }, now: Date.now() });
  return { access: decision.access, reason: decision.reason, scan: decision.scan };
}

export type { ScanException, DlpSettings };
