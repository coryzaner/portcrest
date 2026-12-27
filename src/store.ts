import { timingSafeEqual } from "node:crypto";
import { mkdirSync } from "node:fs";
import path from "node:path";
import type { IntuneState, PolicyDocument } from "./types.js";
import type { ChainedEvent } from "./chain.js";
import { applyEventQuery, buildEventWhere, deviceStatsFromEvents, eventLimitSql, eventOrderSql, investigateFromQueries, type DeviceEventStat, type EventQuery, type InvestigationPage } from "./event-query.js";
import { type InvestigationQuery } from "./investigations.js";
import "pg";
import { repairSampleLabApprovers, seedDemo } from "./seed.js";

/** Thrown when a write would move a record onto another organization. */
export class RecordConflict extends Error {
  status = 403;
  constructor() {
    super("That record belongs to another organization.");
    this.name = "ServiceError";
  }
}

export type Tenant = {
  id: string;
  name: string;
  createdAt: string;
  entraTenantId: string;
  adBaseDn: string;
  setupDismissed: boolean;
  autoUpdateEnabled?: boolean;
  updatePaused?: boolean;
  targetVersion?: string;
  minVersion?: string;
  uninstallPinHash?: string;
  autoArchiveRevoked?: boolean;
  autoArchiveStaleDays?: number;
  eventRetentionDays?: number;
};

export type Endpoint = {
  id: string;
  tenantId: string;
  hostname: string;
  os: string;
  osVersion: string;
  agentVersion: string;
  tokenHash: string;
  certFingerprint: string;
  unlockKey: string;
  lastSeenAt: string;
  createdAt: string;
  entraDeviceId: string;
  groupIds: string[];
  reportedAdGroups: string[];
  intune: IntuneState;
  sample: boolean;
  tokenExpiresAt: string;
  revokedAt: string;
  consoleUser?: string;
  scanner?: string;
  /** Last policy version the agent reported after a verified snapshot. */
  appliedPolicyVersion?: number;
  /** SHA-256 of the signed policy identity the agent is enforcing. */
  appliedPolicyHash?: string;
  /** Generation the agent acknowledged. */
  appliedSyncGeneration?: number;
  /** When the agent last reported the current signed policy. */
  lastSyncAt?: string;
  /** When an operator asked the agent to pull on its next check-in. */
  syncRequestedAt?: string;
  /** Bumped by a push. Included in the signed policy identity. */
  syncGeneration?: number;
  /** SHA-256 of the ClamAV bundle this endpoint last reported. */
  appliedSignatureSha256?: string;
  /** Version string of that ClamAV bundle. */
  appliedSignatureVersion?: string;
  /** When the endpoint last reported its ClamAV bundle. */
  appliedSignatureAt?: string;
  /** SHA-256 of the YARA bundle this endpoint last reported. */
  appliedYaraSha256?: string;
  /** Version string of that YARA bundle. */
  appliedYaraVersion?: string;
  /** When set, this computer uses the named policy instead of scope matching. */
  assignedPolicyId?: string;
  /** Last policy-apply error reported by the agent. */
  applyError?: string;
  trayVersion?: string;
  desiredVersion?: string;
  machineId?: string;
  archivedAt?: string;
  /** Set when an administrator restores a host so auto-archive does not immediately hide it again. */
  restoredAt?: string;
  updateStatus?: string;
  updateError?: string;
  updateRequestedAt?: string;
  lastUpdatedAt?: string;
  devicePublicKey?: string;
  uninstallPinHash?: string;
  consoleUserSid?: string;
  consoleUserUpn?: string;
  consoleGroups?: string[];
  ipAddresses?: string[];
  clientIp?: string;
  domain?: string;
  reportedDomain?: string;
  tags?: string[];
};

export type Membership = {
  id: string;
  tenantId: string;
  memberId: string;
  role: "admin" | "approver" | "auditor" | "manager" | "requester" | "viewer" | "operator";
};

export type StoredPolicy = {
  id: string;
  tenantId: string;
  name: string;
  priority: number;
  version: number;
  updatedAt: string;
  document: PolicyDocument;
  archived?: boolean;
};

export type DeviceRow = {
  id: string;
  tenantId: string;
  endpointId: string;
  vendorId: string;
  productId: string;
  serial: string;
  className: string;
  name: string;
  lastDecision: string;
  lastSeenAt: string;
  /** null means the agent could not tell. Omitted means this row has no reading. */
  encrypted?: boolean | null;
};

export type StoredEvent = ChainedEvent & {
  clientEventId: string;
  policyId?: string;
  policyName?: string;
  ruleName?: string;
  repeatCount?: number;
  lastObservedAt?: string;
};

export type EventRollup = {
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
  signature?: string;
};

export type EnrollToken = {
  id: string;
  tenantId: string;
  tokenHash: string;
  label: string;
  createdAt: string;
  expiresAt: string;
  usedAt: string;
  createdBy?: string;
  revokedAt?: string;
};

export type Grant = {
  id: string;
  tenantId: string;
  endpointId: string;
  vendorId: string;
  productId: string;
  serial: string;
  className: string;
  deviceName: string;
  reason: string;
  minutes: number;
  status: "pending" | "approved" | "denied" | "expired";
  requestedAt: string;
  decidedAt: string;
  expiresAt: string;
  approver: string;
  code: string;
  clientRequestId: string;
  expiryAudited: boolean;
  subjectUpn?: string;
  subjectSid?: string;
  access?: "read" | "write";
  requestedBy?: string;
  managerObjectId?: string;
  managerUpn?: string;
  approvalRoute?: "manager" | "security";
  approvalPolicy?: "security" | "manager" | "manager-then-security";
  routeNote?: string;
  decisionComment?: string;
  approvalTokenHash?: string;
};

export type DirectoryGroup = { id: string; name: string; description: string; memberIds: string[]; source: "entra" | "ad"; sam?: string; owner?: string };
export type DirectoryUser = {
  id: string;
  upn: string;
  sid: string;
  name: string;
  objectId?: string;
  sam?: string;
  managerObjectId?: string;
  managerUpn?: string;
  riskLevel?: string;
  riskState?: string;
};
export type JsonRecord = { id: string; tenantId: string; kind: string; json: unknown };
export type IntuneDevice = {
  id: string;
  name: string;
  compliance: "compliant" | "noncompliant" | "unknown";
  os: string;
  entraDeviceId: string;
  user: string;
  enrolledAt: string;
  lastSync: string;
};
export type DirectorySnapshot = {
  source: "sample" | "live";
  syncedAt: string;
  entraTenantId: string;
  groups: DirectoryGroup[];
  intuneDevices: IntuneDevice[];
  users?: DirectoryUser[];
  riskStatus?: "ok" | "unknown";
  riskWarning?: string;
};

export interface Store {
  mode: "memory" | "sqlite" | "postgres";
  demo: boolean;
  ping(): void;
  listTenants(): Tenant[];
  getTenant(id: string): Tenant | undefined;
  insertTenant(row: Tenant): void;
  updateTenant(row: Tenant): void;
  listEndpoints(tenantId: string): Endpoint[];
  getEndpoint(id: string): Endpoint | undefined;
  endpointByToken(hash: string): Endpoint | undefined;
  endpointByCert(fingerprint: string): Endpoint | undefined;
  insertEndpoint(row: Endpoint): void;
  updateEndpoint(row: Endpoint): void;
  listPolicies(tenantId: string): StoredPolicy[];
  getPolicy(id: string): StoredPolicy | undefined;
  insertPolicy(row: StoredPolicy): void;
  updatePolicy(row: StoredPolicy): void;
  listDevices(tenantId: string): DeviceRow[];
  upsertDevice(row: DeviceRow): void;
  listEvents(tenantId: string): StoredEvent[];
  lastEvent(tenantId: string): StoredEvent | undefined;
  insertEvent(row: StoredEvent): void;
  updateEvent(row: StoredEvent): void;
  eventByClient(endpointId: string, clientEventId: string): StoredEvent | undefined;
  recentEndpointEvents(tenantId: string, endpointId: string, limit: number): StoredEvent[];
  upsertRollup(row: EventRollup): void;
  listRollups(tenantId: string, fromDay?: string, toDay?: string): EventRollup[];
  rollupCount(tenantId: string): number;
  deleteEventsBefore(tenantId: string, beforeIso: string, limit: number): { deleted: number; lastSeq: number; lastHash: string };
  getChainCheckpoint(tenantId: string): ChainCheckpoint | undefined;
  putChainCheckpoint(row: ChainCheckpoint): void;
  countEvents(tenantId: string, query?: EventQuery): number;
  queryEvents(tenantId: string, query?: EventQuery): StoredEvent[];
  hasEventType(tenantId: string, type: string): boolean;
  recentEvents(tenantId: string, limit: number): StoredEvent[];
  eventsAfter(tenantId: string, afterSeq: number, limit?: number): StoredEvent[];
  blocksByClass(tenantId: string): { key: string; count: number }[];
  eventTypeCounts(tenantId: string, query?: EventQuery): Record<string, number>;
  eventDecisionCounts(tenantId: string, query?: EventQuery): Record<string, number>;
  deviceEventStats(tenantId: string): DeviceEventStat[];
  investigateEvents(tenantId: string, query: InvestigationQuery): InvestigationPage;
  insertToken(row: EnrollToken): void;
  tokenByHash(hash: string): EnrollToken | undefined;
  listTokens(tenantId: string): EnrollToken[];
  markTokenUsed(id: string, at: string): void;
  updateToken(row: EnrollToken): void;
  tryLease(name: string, holder: string, ttlMs: number, now?: number): boolean;
  releaseLease(name: string, holder: string): void;
  listGrants(tenantId: string): Grant[];
  getGrant(id: string): Grant | undefined;
  insertGrant(row: Grant): void;
  updateGrant(row: Grant): void;
  /** Clear a pending grant's approval token only if the hash still matches. One caller wins. */
  consumeApprovalToken(hash: string): Grant | undefined;
  grantByClient(endpointId: string, clientRequestId: string): Grant | undefined;
  getDirectory(tenantId: string): DirectorySnapshot | undefined;
  setDirectory(tenantId: string, snapshot: DirectorySnapshot): void;
  listMemberships(memberId: string): Membership[];
  listTenantMemberships(tenantId: string): Membership[];
  membership(tenantId: string, memberId: string): Membership | undefined;
  insertMembership(row: Membership): void;
  deleteMembership(tenantId: string, memberId: string): void;
  claimToken(hash: string, at: string): EnrollToken | undefined;
  listRecords(tenantId: string, kind: string): JsonRecord[];
  putRecord(row: JsonRecord): void;
  deleteRecord(id: string): void;
}

export class MemoryStore implements Store {
  mode = "memory" as const;
  tenants: Tenant[] = [];
  endpoints: Endpoint[] = [];
  policies: StoredPolicy[] = [];
  devices: DeviceRow[] = [];
  events: StoredEvent[] = [];
  rollups: EventRollup[] = [];
  checkpoints = new Map<string, ChainCheckpoint>();
  tokens: EnrollToken[] = [];
  grants: Grant[] = [];
  memberships: Membership[] = [];
  directories = new Map<string, DirectorySnapshot>();
  records: JsonRecord[] = [];
  leases = new Map<string, { holder: string; expiresAt: number }>();
  constructor(public demo: boolean) {}
  ping() {}
  tryLease(name: string, holder: string, ttlMs: number, now = Date.now()) {
    const current = this.leases.get(name);
    if (current && current.expiresAt > now && current.holder !== holder) return false;
    this.leases.set(name, { holder, expiresAt: now + ttlMs });
    return true;
  }
  releaseLease(name: string, holder: string) {
    const current = this.leases.get(name);
    if (current?.holder === holder) this.leases.delete(name);
  }
  listTenants() { return [...this.tenants]; }
  getTenant(id: string) { return this.tenants.find((row) => row.id === id); }
  insertTenant(row: Tenant) { this.tenants.push(row); }
  updateTenant(row: Tenant) { this.tenants = this.tenants.map((item) => item.id === row.id ? row : item); }
  listEndpoints(tenantId: string) { return this.endpoints.filter((row) => row.tenantId === tenantId); }
  getEndpoint(id: string) { return this.endpoints.find((row) => row.id === id); }
  endpointByToken(hash: string) { return this.endpoints.find((row) => row.tokenHash === hash); }
  endpointByCert(fingerprint: string) { return this.endpoints.find((row) => row.certFingerprint === fingerprint); }
  insertEndpoint(row: Endpoint) { this.endpoints.push(row); }
  updateEndpoint(row: Endpoint) { this.endpoints = this.endpoints.map((item) => item.id === row.id ? row : item); }
  listPolicies(tenantId: string) { return this.policies.filter((row) => row.tenantId === tenantId); }
  getPolicy(id: string) { return this.policies.find((row) => row.id === id); }
  insertPolicy(row: StoredPolicy) { this.policies.push(row); }
  updatePolicy(row: StoredPolicy) { this.policies = this.policies.map((item) => item.id === row.id ? row : item); }
  listDevices(tenantId: string) { return this.devices.filter((row) => row.tenantId === tenantId); }
  upsertDevice(row: DeviceRow) {
    const index = this.devices.findIndex((item) => item.tenantId === row.tenantId && item.endpointId === row.endpointId && item.vendorId === row.vendorId && item.productId === row.productId && item.serial === row.serial);
    if (index >= 0) {
      const prev = this.devices[index];
      this.devices[index] = { ...prev, ...row, id: prev.id, encrypted: row.encrypted !== undefined ? row.encrypted : prev.encrypted };
    }
    else this.devices.push(row);
  }
  listEvents(tenantId: string) { return this.events.filter((row) => row.tenantId === tenantId).sort((a, b) => a.seq - b.seq); }
  lastEvent(tenantId: string) {
    const rows = this.listEvents(tenantId);
    return rows[rows.length - 1];
  }
  insertEvent(row: StoredEvent) {
    if (this.events.some((event) => event.tenantId === row.tenantId && event.seq === row.seq)) throw new Error("duplicate sequence");
    this.events.push(row);
  }
  updateEvent(row: StoredEvent) {
    this.events = this.events.map((item) => item.tenantId === row.tenantId && item.seq === row.seq ? row : item);
  }
  recentEndpointEvents(tenantId: string, endpointId: string, limit: number) {
    return this.events.filter((row) => row.tenantId === tenantId && row.endpointId === endpointId).sort((a, b) => b.seq - a.seq).slice(0, limit);
  }
  upsertRollup(row: EventRollup) {
    const index = this.rollups.findIndex((item) => item.tenantId === row.tenantId && item.day === row.day && item.endpointId === row.endpointId && item.actor === row.actor && item.eventType === row.eventType && item.decision === row.decision);
    if (index >= 0) this.rollups[index] = { ...this.rollups[index], count: this.rollups[index].count + row.count };
    else this.rollups.push({ ...row });
  }
  listRollups(tenantId: string, fromDay = "", toDay = "") {
    return this.rollups.filter((row) => row.tenantId === tenantId && (!fromDay || row.day >= fromDay) && (!toDay || row.day <= toDay));
  }
  rollupCount(tenantId: string) { return this.rollups.filter((row) => row.tenantId === tenantId).length; }
  deleteEventsBefore(tenantId: string, beforeIso: string, limit: number) {
    const cutoff = Date.parse(beforeIso);
    const doomed = this.events.filter((row) => row.tenantId === tenantId && Date.parse(row.recordedAt) < cutoff).sort((a, b) => a.seq - b.seq).slice(0, limit);
    if (doomed.length === 0) return { deleted: 0, lastSeq: 0, lastHash: "" };
    const first = this.listEvents(tenantId)[0];
    if (!first || doomed[0].seq !== first.seq) return { deleted: 0, lastSeq: 0, lastHash: "" };
    const keep = new Set(doomed.map((row) => row.seq));
    this.events = this.events.filter((row) => !(row.tenantId === tenantId && keep.has(row.seq)));
    const last = doomed[doomed.length - 1];
    return { deleted: doomed.length, lastSeq: last.seq, lastHash: last.hash };
  }
  getChainCheckpoint(tenantId: string) { return this.checkpoints.get(tenantId); }
  putChainCheckpoint(row: ChainCheckpoint) { this.checkpoints.set(row.tenantId, row); }
  eventByClient(endpointId: string, clientEventId: string) {
    if (!clientEventId) return undefined;
    return this.events.find((row) => row.endpointId === endpointId && row.clientEventId === clientEventId);
  }
  countEvents(tenantId: string, query: EventQuery = {}) { return applyEventQuery(this.listEvents(tenantId), { ...query, limit: undefined, offset: undefined }).length; }
  queryEvents(tenantId: string, query: EventQuery = {}) { return applyEventQuery(this.listEvents(tenantId), query); }
  hasEventType(tenantId: string, type: string) { return this.events.some((row) => row.tenantId === tenantId && row.type === type); }
  recentEvents(tenantId: string, limit: number) { return this.queryEvents(tenantId, { order: "seqDesc", limit }); }
  eventsAfter(tenantId: string, afterSeq: number, limit?: number) { return this.queryEvents(tenantId, { afterSeq, order: "seqAsc", limit }); }
  blocksByClass(tenantId: string) {
    const classCounts = new Map<string, number>();
    for (const event of this.queryEvents(tenantId, { blocked: true })) {
      const key = event.class || "other";
      classCounts.set(key, (classCounts.get(key) || 0) + 1);
    }
    return [...classCounts.entries()].map(([key, count]) => ({ key, count })).sort((a, b) => b.count - a.count);
  }
  eventTypeCounts(tenantId: string, query: EventQuery = {}) {
    const counts: Record<string, number> = {};
    for (const event of this.queryEvents(tenantId, query)) counts[event.type] = (counts[event.type] || 0) + 1;
    return counts;
  }
  eventDecisionCounts(tenantId: string, query: EventQuery = {}) {
    const counts: Record<string, number> = {};
    for (const event of this.queryEvents(tenantId, query)) {
      const key = event.decision || "unknown";
      counts[key] = (counts[key] || 0) + 1;
    }
    return counts;
  }
  deviceEventStats(tenantId: string) { return deviceStatsFromEvents(this.listEvents(tenantId)); }
  investigateEvents(tenantId: string, query: InvestigationQuery) {
    return investigateFromQueries(tenantId, query, this);
  }
  insertToken(row: EnrollToken) { this.tokens.push(row); }
  tokenByHash(hash: string) { return this.tokens.find((row) => row.tokenHash === hash); }
  listTokens(tenantId: string) { return this.tokens.filter((row) => row.tenantId === tenantId); }
  markTokenUsed(id: string, at: string) {
    this.tokens = this.tokens.map((row) => row.id === id ? { ...row, usedAt: at } : row);
  }
  updateToken(row: EnrollToken) {
    this.tokens = this.tokens.map((item) => item.id === row.id ? row : item);
  }
  claimToken(hash: string, at: string) {
    const token = this.tokens.find((row) => row.tokenHash === hash);
    if (!token || token.usedAt) return undefined;
    token.usedAt = at;
    return token;
  }
  listGrants(tenantId: string) { return this.grants.filter((row) => row.tenantId === tenantId); }
  getGrant(id: string) { return this.grants.find((row) => row.id === id); }
  insertGrant(row: Grant) { this.grants.push(row); }
  updateGrant(row: Grant) { this.grants = this.grants.map((item) => item.id === row.id ? row : item); }
  consumeApprovalToken(hash: string): Grant | undefined {
    if (!hash) return undefined;
    const index = this.grants.findIndex((grant) => grant.status === "pending" && sameHash(grant.approvalTokenHash, hash));
    if (index < 0) return undefined;
    const next = { ...this.grants[index], approvalTokenHash: "" };
    this.grants[index] = next;
    return next;
  }
  grantByClient(endpointId: string, clientRequestId: string) {
    if (!clientRequestId) return undefined;
    return this.grants.find((row) => row.endpointId === endpointId && row.clientRequestId === clientRequestId);
  }
  getDirectory(tenantId: string) { return this.directories.get(tenantId); }
  setDirectory(tenantId: string, snapshot: DirectorySnapshot) { this.directories.set(tenantId, snapshot); }
  listMemberships(memberId: string) { return this.memberships.filter((row) => row.memberId === memberId); }
  listTenantMemberships(tenantId: string) { return this.memberships.filter((row) => row.tenantId === tenantId); }
  membership(tenantId: string, memberId: string) { return this.memberships.find((row) => row.tenantId === tenantId && row.memberId === memberId); }
  insertMembership(row: Membership) {
    const existing = this.membership(row.tenantId, row.memberId);
    if (existing) { existing.role = row.role; return; }
    this.memberships.push(row);
  }
  deleteMembership(tenantId: string, memberId: string) {
    this.memberships = this.memberships.filter((row) => !(row.tenantId === tenantId && row.memberId === memberId));
  }
  listRecords(tenantId: string, kind: string) { return this.records.filter((row) => row.tenantId === tenantId && row.kind === kind); }
  putRecord(row: JsonRecord) {
    const index = this.records.findIndex((item) => item.id === row.id);
    if (index >= 0 && this.records[index].tenantId !== row.tenantId) throw new RecordConflict();
    if (index >= 0) this.records[index] = row;
    else this.records.push(row);
  }
  deleteRecord(id: string) { this.records = this.records.filter((row) => row.id !== id); }
}

type Cache = { preview?: MemoryStore; prod?: Store };

function cache(): Cache {
  const g = globalThis as { __usbcStore?: Cache };
  if (!g.__usbcStore) g.__usbcStore = {};
  return g.__usbcStore;
}

export function memoryDemo(): MemoryStore {
  const store = new MemoryStore(true);
  seedDemo(store);
  return store;
}

export function databaseUrl(env: NodeJS.ProcessEnv = process.env): string {
  if (env.DATABASE_URL) return env.DATABASE_URL;
  const host = env.PGHOST || "";
  const user = env.PGUSER || "";
  const password = env.PGPASSWORD || "";
  const database = env.PGDATABASE || "";
  if (!host || !user || !password || !database) return "";
  const port = env.PGPORT || "5432";
  const ssl = env.PGSSLMODE || "verify-full";
  return `postgres://${encodeURIComponent(user)}:${encodeURIComponent(password)}@${host}:${port}/${encodeURIComponent(database)}?sslmode=${encodeURIComponent(ssl)}`;
}

/** Preview always stays on the sample memory store, even when a database URL is present. */
export function storeMode(stage: "preview" | "production", env: NodeJS.ProcessEnv = process.env): "memory" | "sqlite" | "postgres" {
  if (stage === "preview") return "memory";
  if (databaseUrl(env)) return "postgres";
  if (env.DATA_DIR) return "sqlite";
  return "memory";
}

export async function storeFor(stage: "preview" | "production"): Promise<Store> {
  const box = cache();
  const mode = storeMode(stage);
  if (mode === "memory") {
    if (!box.preview) box.preview = memoryDemo();
    return box.preview;
  }
  if (!box.prod) {
    box.prod = mode === "postgres" ? (await import("./pg-store.js")).openPostgres(databaseUrl()) : await openSqlite(process.env.DATA_DIR || "");
  }
  return box.prod;
}

export async function openSqlite(dir: string): Promise<Store> {
  mkdirSync(dir, { recursive: true });
  const { DatabaseSync } = await import("node:sqlite");
  const db = new DatabaseSync(path.join(dir, "guard.sqlite"));
  db.exec("PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000;");
  db.exec(`
    CREATE TABLE IF NOT EXISTS tenants (id TEXT PRIMARY KEY, json TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS endpoints (id TEXT PRIMARY KEY, tenant_id TEXT, token_hash TEXT, cert_fp TEXT, json TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS policies (id TEXT PRIMARY KEY, tenant_id TEXT, json TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS devices (id TEXT PRIMARY KEY, tenant_id TEXT, json TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT, endpoint_id TEXT, client_event_id TEXT, seq INTEGER, json TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS tokens (id TEXT PRIMARY KEY, tenant_id TEXT, token_hash TEXT, json TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS grants (id TEXT PRIMARY KEY, tenant_id TEXT, endpoint_id TEXT, client_request_id TEXT, json TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS directories (tenant_id TEXT PRIMARY KEY, json TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS memberships (id TEXT PRIMARY KEY, tenant_id TEXT, member_id TEXT, json TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS records (id TEXT PRIMARY KEY, tenant_id TEXT, kind TEXT, json TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS leases (name TEXT PRIMARY KEY, holder TEXT NOT NULL, expires_at INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS policy_versions (id TEXT PRIMARY KEY, tenant_id TEXT, policy_id TEXT, version INTEGER, actor TEXT, change_summary TEXT, created_at TEXT, snapshot TEXT NOT NULL);
    CREATE UNIQUE INDEX IF NOT EXISTS policy_versions_tenant_policy_version ON policy_versions (tenant_id, policy_id, version);
    CREATE TABLE IF NOT EXISTS role_assignments (id TEXT PRIMARY KEY, tenant_id TEXT, member_id TEXT, role TEXT, json TEXT NOT NULL);
    CREATE UNIQUE INDEX IF NOT EXISTS role_assignments_tenant_member ON role_assignments (tenant_id, member_id);
    CREATE TABLE IF NOT EXISTS notification_channels (id TEXT PRIMARY KEY, tenant_id TEXT, json TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS notification_deliveries (id TEXT PRIMARY KEY, tenant_id TEXT, json TEXT NOT NULL);
    CREATE INDEX IF NOT EXISTS records_tenant_kind ON records (tenant_id, kind);
    CREATE UNIQUE INDEX IF NOT EXISTS events_tenant_seq_uq ON events (tenant_id, seq);
    CREATE INDEX IF NOT EXISTS events_tenant_seq ON events (tenant_id, seq);
    CREATE INDEX IF NOT EXISTS events_endpoint_client ON events (endpoint_id, client_event_id);
    CREATE INDEX IF NOT EXISTS events_tenant_type ON events (tenant_id, json_extract(json, '$.type'));
    CREATE INDEX IF NOT EXISTS events_tenant_recorded ON events (tenant_id, json_extract(json, '$.recordedAt'));
    CREATE INDEX IF NOT EXISTS events_tenant_decision ON events (tenant_id, json_extract(json, '$.decision'));
    CREATE INDEX IF NOT EXISTS events_tenant_endpoint ON events (tenant_id, endpoint_id);
    CREATE TABLE IF NOT EXISTS event_rollups_daily (
      tenant_id TEXT NOT NULL,
      day TEXT NOT NULL,
      endpoint_id TEXT NOT NULL,
      actor TEXT NOT NULL,
      event_type TEXT NOT NULL,
      decision TEXT NOT NULL,
      count INTEGER NOT NULL,
      PRIMARY KEY (tenant_id, day, endpoint_id, actor, event_type, decision)
    );
    CREATE TABLE IF NOT EXISTS event_chain_checkpoints (
      tenant_id TEXT PRIMARY KEY,
      last_seq INTEGER NOT NULL,
      last_hash TEXT NOT NULL,
      pruned_at TEXT NOT NULL,
      signature TEXT NOT NULL DEFAULT ''
    );
  `);
  try { db.exec("ALTER TABLE event_chain_checkpoints ADD COLUMN signature TEXT NOT NULL DEFAULT ''"); } catch { /* already present */ }
  const store = new SqliteStore(db);
  if (store.listTenants().length === 0 && process.env.USBC_DEMO !== "0") seedDemo(store);
  else repairSampleLabApprovers(store);
  return store;
}

type Stmt = { get(...args: unknown[]): unknown; all(...args: unknown[]): unknown[]; run(...args: unknown[]): unknown };

class SqliteStore implements Store {
  mode = "sqlite" as const;
  demo = true;
  constructor(private db: { prepare(sql: string): Stmt; exec(sql: string): void }) {}
  ping() { this.db.prepare("SELECT 1").get(); }
  tryLease(name: string, holder: string, ttlMs: number, now = Date.now()) {
    this.db.prepare("DELETE FROM leases WHERE expires_at <= ?").run(now);
    const current = this.db.prepare("SELECT holder, expires_at FROM leases WHERE name = ?").get(name) as { holder: string; expires_at: number } | undefined;
    if (current && current.expires_at > now && current.holder !== holder) return false;
    this.db.prepare("INSERT INTO leases (name, holder, expires_at) VALUES (?, ?, ?) ON CONFLICT(name) DO UPDATE SET holder = excluded.holder, expires_at = excluded.expires_at").run(name, holder, now + ttlMs);
    return true;
  }
  releaseLease(name: string, holder: string) {
    this.db.prepare("DELETE FROM leases WHERE name = ? AND holder = ?").run(name, holder);
  }
  private rows<T>(sql: string, ...args: unknown[]): T[] {
    return this.db.prepare(sql).all(...args).map((row) => JSON.parse((row as { json: string }).json) as T);
  }
  private one<T>(sql: string, ...args: unknown[]): T | undefined {
    const row = this.db.prepare(sql).get(...args) as { json: string } | undefined;
    return row ? JSON.parse(row.json) as T : undefined;
  }
  listTenants() { return this.rows<Tenant>("SELECT json FROM tenants ORDER BY json"); }
  getTenant(id: string) { return this.one<Tenant>("SELECT json FROM tenants WHERE id = ?", id); }
  insertTenant(row: Tenant) { this.db.prepare("INSERT INTO tenants (id, json) VALUES (?, ?)").run(row.id, JSON.stringify(row)); }
  updateTenant(row: Tenant) { this.db.prepare("UPDATE tenants SET json = ? WHERE id = ?").run(JSON.stringify(row), row.id); }
  listEndpoints(tenantId: string) { return this.rows<Endpoint>("SELECT json FROM endpoints WHERE tenant_id = ?", tenantId); }
  getEndpoint(id: string) { return this.one<Endpoint>("SELECT json FROM endpoints WHERE id = ?", id); }
  endpointByToken(hash: string) { return this.one<Endpoint>("SELECT json FROM endpoints WHERE token_hash = ?", hash); }
  endpointByCert(fingerprint: string) { return this.one<Endpoint>("SELECT json FROM endpoints WHERE cert_fp = ?", fingerprint); }
  insertEndpoint(row: Endpoint) {
    this.db.prepare("INSERT INTO endpoints (id, tenant_id, token_hash, cert_fp, json) VALUES (?, ?, ?, ?, ?)").run(row.id, row.tenantId, row.tokenHash, row.certFingerprint, JSON.stringify(row));
  }
  updateEndpoint(row: Endpoint) {
    this.db.prepare("UPDATE endpoints SET tenant_id = ?, token_hash = ?, cert_fp = ?, json = ? WHERE id = ?").run(row.tenantId, row.tokenHash, row.certFingerprint, JSON.stringify(row), row.id);
  }
  listPolicies(tenantId: string) { return this.rows<StoredPolicy>("SELECT json FROM policies WHERE tenant_id = ?", tenantId); }
  getPolicy(id: string) { return this.one<StoredPolicy>("SELECT json FROM policies WHERE id = ?", id); }
  insertPolicy(row: StoredPolicy) { this.db.prepare("INSERT INTO policies (id, tenant_id, json) VALUES (?, ?, ?)").run(row.id, row.tenantId, JSON.stringify(row)); }
  updatePolicy(row: StoredPolicy) { this.db.prepare("UPDATE policies SET json = ? WHERE id = ?").run(JSON.stringify(row), row.id); }
  listDevices(tenantId: string) { return this.rows<DeviceRow>("SELECT json FROM devices WHERE tenant_id = ?", tenantId); }
  upsertDevice(row: DeviceRow) {
    const existing = this.listDevices(row.tenantId).find((item) => item.endpointId === row.endpointId && item.vendorId === row.vendorId && item.productId === row.productId && item.serial === row.serial);
    if (existing) {
      const next = { ...existing, ...row, id: existing.id, encrypted: row.encrypted !== undefined ? row.encrypted : existing.encrypted };
      this.db.prepare("UPDATE devices SET json = ? WHERE id = ?").run(JSON.stringify(next), existing.id);
    } else {
      this.db.prepare("INSERT INTO devices (id, tenant_id, json) VALUES (?, ?, ?)").run(row.id, row.tenantId, JSON.stringify(row));
    }
  }
  listEvents(tenantId: string) { return this.rows<StoredEvent>("SELECT json FROM events WHERE tenant_id = ? ORDER BY seq", tenantId); }
  lastEvent(tenantId: string) {
    return this.one<StoredEvent>("SELECT json FROM events WHERE tenant_id = ? ORDER BY seq DESC LIMIT 1", tenantId);
  }
  insertEvent(row: StoredEvent) {
    this.db.prepare("INSERT INTO events (tenant_id, endpoint_id, client_event_id, seq, json) VALUES (?, ?, ?, ?, ?)").run(row.tenantId, row.endpointId, row.clientEventId, row.seq, JSON.stringify(row));
  }
  updateEvent(row: StoredEvent) {
    this.db.prepare("UPDATE events SET json = ? WHERE tenant_id = ? AND seq = ?").run(JSON.stringify(row), row.tenantId, row.seq);
  }
  recentEndpointEvents(tenantId: string, endpointId: string, limit: number) {
    return this.rows<StoredEvent>("SELECT json FROM events WHERE tenant_id = ? AND endpoint_id = ? ORDER BY seq DESC LIMIT ?", tenantId, endpointId, limit);
  }
  upsertRollup(row: EventRollup) {
    this.db.prepare(`INSERT INTO event_rollups_daily (tenant_id, day, endpoint_id, actor, event_type, decision, count)
      VALUES (?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(tenant_id, day, endpoint_id, actor, event_type, decision)
      DO UPDATE SET count = count + excluded.count`).run(row.tenantId, row.day, row.endpointId, row.actor, row.eventType, row.decision, row.count);
  }
  listRollups(tenantId: string, fromDay = "", toDay = "") {
    return this.db.prepare("SELECT tenant_id AS tenantId, day, endpoint_id AS endpointId, actor, event_type AS eventType, decision, count FROM event_rollups_daily WHERE tenant_id = ? AND (? = '' OR day >= ?) AND (? = '' OR day <= ?)").all(tenantId, fromDay, fromDay, toDay, toDay) as EventRollup[];
  }
  rollupCount(tenantId: string) {
    const row = this.db.prepare("SELECT COUNT(*) AS n FROM event_rollups_daily WHERE tenant_id = ?").get(tenantId) as { n: number };
    return Number(row?.n || 0);
  }
  deleteEventsBefore(tenantId: string, beforeIso: string, limit: number) {
    const rows = this.rows<StoredEvent>("SELECT json FROM events WHERE tenant_id = ? ORDER BY seq ASC LIMIT ?", tenantId, Math.max(limit * 4, limit));
    const doomed: StoredEvent[] = [];
    for (const row of rows) {
      if (Date.parse(row.recordedAt) >= Date.parse(beforeIso)) break;
      doomed.push(row);
      if (doomed.length >= limit) break;
    }
    if (doomed.length === 0) return { deleted: 0, lastSeq: 0, lastHash: "" };
    const first = this.one<StoredEvent>("SELECT json FROM events WHERE tenant_id = ? ORDER BY seq ASC LIMIT 1", tenantId);
    if (!first || doomed[0].seq !== first.seq) return { deleted: 0, lastSeq: 0, lastHash: "" };
    for (const row of doomed) this.db.prepare("DELETE FROM events WHERE tenant_id = ? AND seq = ?").run(tenantId, row.seq);
    const last = doomed[doomed.length - 1];
    return { deleted: doomed.length, lastSeq: last.seq, lastHash: last.hash };
  }
  getChainCheckpoint(tenantId: string) {
    const row = this.db.prepare("SELECT tenant_id AS tenantId, last_seq AS lastSeq, last_hash AS lastHash, pruned_at AS prunedAt, signature FROM event_chain_checkpoints WHERE tenant_id = ?").get(tenantId) as ChainCheckpoint | undefined;
    return row;
  }
  putChainCheckpoint(row: ChainCheckpoint) {
    this.db.prepare("INSERT INTO event_chain_checkpoints (tenant_id, last_seq, last_hash, pruned_at, signature) VALUES (?, ?, ?, ?, ?) ON CONFLICT(tenant_id) DO UPDATE SET last_seq = excluded.last_seq, last_hash = excluded.last_hash, pruned_at = excluded.pruned_at, signature = excluded.signature").run(row.tenantId, row.lastSeq, row.lastHash, row.prunedAt, row.signature || "");
  }
  eventByClient(endpointId: string, clientEventId: string) {
    if (!clientEventId) return undefined;
    return this.one<StoredEvent>("SELECT json FROM events WHERE endpoint_id = ? AND client_event_id = ?", endpointId, clientEventId);
  }
  countEvents(tenantId: string, query: EventQuery = {}) {
    const where = buildEventWhere("sqlite", tenantId, query);
    const row = this.db.prepare(`SELECT COUNT(*) AS n FROM events WHERE ${where.sql}`).get(...where.params) as { n: number };
    return Number(row?.n || 0);
  }
  queryEvents(tenantId: string, query: EventQuery = {}) {
    const where = buildEventWhere("sqlite", tenantId, query);
    const params = [...where.params];
    const limit = eventLimitSql("sqlite", query, params);
    return this.rows<StoredEvent>(`SELECT json FROM events WHERE ${where.sql} ORDER BY ${eventOrderSql("sqlite", query.order)} ${limit}`, ...params);
  }
  hasEventType(tenantId: string, type: string) {
    return Boolean(this.db.prepare("SELECT 1 AS n FROM events WHERE tenant_id = ? AND json_extract(json, '$.type') = ? LIMIT 1").get(tenantId, type));
  }
  recentEvents(tenantId: string, limit: number) { return this.queryEvents(tenantId, { order: "seqDesc", limit }); }
  eventsAfter(tenantId: string, afterSeq: number, limit?: number) { return this.queryEvents(tenantId, { afterSeq, order: "seqAsc", limit }); }
  blocksByClass(tenantId: string) {
    return (this.db.prepare(`SELECT coalesce(nullif(json_extract(json, '$.class'), ''), 'other') AS key, COUNT(*) AS count FROM events WHERE tenant_id = ? AND (json_extract(json, '$.decision') = 'block' OR json_extract(json, '$.type') = 'device.blocked') GROUP BY 1 ORDER BY count DESC`).all(tenantId) as { key: string; count: number }[]).map((row) => ({ key: row.key, count: Number(row.count) }));
  }
  eventTypeCounts(tenantId: string, query: EventQuery = {}) {
    const where = buildEventWhere("sqlite", tenantId, query);
    const rows = this.db.prepare(`SELECT json_extract(json, '$.type') AS key, COUNT(*) AS count FROM events WHERE ${where.sql} GROUP BY 1`).all(...where.params) as { key: string; count: number }[];
    return Object.fromEntries(rows.map((row) => [row.key || "unknown", Number(row.count)]));
  }
  eventDecisionCounts(tenantId: string, query: EventQuery = {}) {
    const where = buildEventWhere("sqlite", tenantId, query);
    const rows = this.db.prepare(`SELECT coalesce(nullif(json_extract(json, '$.decision'), ''), 'unknown') AS key, COUNT(*) AS count FROM events WHERE ${where.sql} GROUP BY 1`).all(...where.params) as { key: string; count: number }[];
    return Object.fromEntries(rows.map((row) => [row.key, Number(row.count)]));
  }
  deviceEventStats(tenantId: string) {
    return this.db.prepare(`
      SELECT coalesce(json_extract(json, '$.vendorId'), '') AS vendorId,
             coalesce(json_extract(json, '$.productId'), '') AS productId,
             coalesce(json_extract(json, '$.serial'), '') AS serial,
             coalesce(json_extract(json, '$.class'), '') AS className,
             SUM(CASE WHEN json_extract(json, '$.type') = 'device.blocked' OR json_extract(json, '$.decision') = 'block' THEN 1 ELSE 0 END) AS blocks,
             SUM(CASE WHEN json_extract(json, '$.type') IN ('device.allowed', 'storage.used') OR json_extract(json, '$.decision') = 'allow' THEN 1 ELSE 0 END) AS mounts
      FROM events
      WHERE tenant_id = ? AND (coalesce(json_extract(json, '$.vendorId'), '') <> '' OR coalesce(json_extract(json, '$.productId'), '') <> '')
      GROUP BY 1, 2, 3, 4
    `).all(tenantId) as DeviceEventStat[];
  }
  investigateEvents(tenantId: string, query: InvestigationQuery) {
    return investigateFromQueries(tenantId, query, this);
  }
  insertToken(row: EnrollToken) { this.db.prepare("INSERT INTO tokens (id, tenant_id, token_hash, json) VALUES (?, ?, ?, ?)").run(row.id, row.tenantId, row.tokenHash, JSON.stringify(row)); }
  tokenByHash(hash: string) { return this.one<EnrollToken>("SELECT json FROM tokens WHERE token_hash = ?", hash); }
  listTokens(tenantId: string) { return this.rows<EnrollToken>("SELECT json FROM tokens WHERE tenant_id = ?", tenantId); }
  markTokenUsed(id: string, at: string) {
    const row = this.one<EnrollToken>("SELECT json FROM tokens WHERE id = ?", id);
    if (!row) return;
    row.usedAt = at;
    this.db.prepare("UPDATE tokens SET json = ? WHERE id = ?").run(JSON.stringify(row), id);
  }
  updateToken(row: EnrollToken) {
    this.db.prepare("UPDATE tokens SET json = ? WHERE id = ?").run(JSON.stringify(row), row.id);
  }
  claimToken(hash: string, at: string) {
    const result = this.db.prepare("UPDATE tokens SET json = json_set(json, '$.usedAt', ?) WHERE token_hash = ? AND coalesce(json_extract(json, '$.usedAt'), '') = ''").run(at, hash) as { changes?: number };
    if (!result?.changes) return undefined;
    return this.tokenByHash(hash);
  }
  listMemberships(memberId: string) { return this.rows<Membership>("SELECT json FROM memberships WHERE member_id = ?", memberId); }
  listTenantMemberships(tenantId: string) { return this.rows<Membership>("SELECT json FROM memberships WHERE tenant_id = ?", tenantId); }
  membership(tenantId: string, memberId: string) { return this.one<Membership>("SELECT json FROM memberships WHERE tenant_id = ? AND member_id = ?", tenantId, memberId); }
  insertMembership(row: Membership) {
    if (this.membership(row.tenantId, row.memberId)) {
      this.db.prepare("UPDATE memberships SET json = ? WHERE tenant_id = ? AND member_id = ?").run(JSON.stringify(row), row.tenantId, row.memberId);
      return;
    }
    this.db.prepare("INSERT INTO memberships (id, tenant_id, member_id, json) VALUES (?, ?, ?, ?)").run(row.id, row.tenantId, row.memberId, JSON.stringify(row));
  }
  deleteMembership(tenantId: string, memberId: string) {
    this.db.prepare("DELETE FROM memberships WHERE tenant_id = ? AND member_id = ?").run(tenantId, memberId);
  }
  listGrants(tenantId: string) { return this.rows<Grant>("SELECT json FROM grants WHERE tenant_id = ?", tenantId); }
  getGrant(id: string) { return this.one<Grant>("SELECT json FROM grants WHERE id = ?", id); }
  insertGrant(row: Grant) {
    this.db.prepare("INSERT INTO grants (id, tenant_id, endpoint_id, client_request_id, json) VALUES (?, ?, ?, ?, ?)").run(row.id, row.tenantId, row.endpointId, row.clientRequestId, JSON.stringify(row));
  }
  updateGrant(row: Grant) { this.db.prepare("UPDATE grants SET json = ? WHERE id = ?").run(JSON.stringify(row), row.id); }
  consumeApprovalToken(hash: string): Grant | undefined {
    if (!hash) return undefined;
    return this.one<Grant>(
      `UPDATE grants
       SET json = json_set(json, '$.approvalTokenHash', '')
       WHERE id = (
         SELECT id FROM grants
         WHERE json_extract(json, '$.status') = 'pending'
           AND json_extract(json, '$.approvalTokenHash') = ?
         LIMIT 1
       )
       AND json_extract(json, '$.status') = 'pending'
       AND json_extract(json, '$.approvalTokenHash') = ?
       RETURNING json`,
      hash,
      hash,
    );
  }
  grantByClient(endpointId: string, clientRequestId: string) {
    if (!clientRequestId) return undefined;
    return this.one<Grant>("SELECT json FROM grants WHERE endpoint_id = ? AND client_request_id = ?", endpointId, clientRequestId);
  }
  getDirectory(tenantId: string) { return this.one<DirectorySnapshot>("SELECT json FROM directories WHERE tenant_id = ?", tenantId); }
  setDirectory(tenantId: string, snapshot: DirectorySnapshot) {
    this.db.prepare("INSERT INTO directories (tenant_id, json) VALUES (?, ?) ON CONFLICT(tenant_id) DO UPDATE SET json = excluded.json").run(tenantId, JSON.stringify(snapshot));
  }
  listRecords(tenantId: string, kind: string) {
    return this.db.prepare("SELECT id, tenant_id, kind, json FROM records WHERE tenant_id = ? AND kind = ?").all(tenantId, kind).map((row) => readRecord(row as { id: string; tenant_id: string; kind: string; json: string }));
  }
  putRecord(row: JsonRecord) {
    const existing = this.db.prepare("SELECT tenant_id FROM records WHERE id = ?").get(row.id) as { tenant_id: string } | undefined;
    if (existing && existing.tenant_id !== row.tenantId) throw new RecordConflict();
    this.db.prepare("INSERT INTO records (id, tenant_id, kind, json) VALUES (?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET kind = excluded.kind, json = excluded.json WHERE records.tenant_id = excluded.tenant_id").run(row.id, row.tenantId, row.kind, JSON.stringify(row.json));
    this.syncGovernanceTable(row);
  }
  deleteRecord(id: string) {
    this.db.prepare("DELETE FROM records WHERE id = ?").run(id);
    this.db.prepare("DELETE FROM policy_versions WHERE id = ?").run(id);
    this.db.prepare("DELETE FROM role_assignments WHERE id = ?").run(id);
    this.db.prepare("DELETE FROM notification_channels WHERE id = ?").run(id);
    this.db.prepare("DELETE FROM notification_deliveries WHERE id = ?").run(id);
  }
  private syncGovernanceTable(row: JsonRecord) {
    const json = row.json as Record<string, unknown>;
    if (row.kind === "policy-version") {
      this.db.prepare("INSERT INTO policy_versions (id, tenant_id, policy_id, version, actor, change_summary, created_at, snapshot) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO NOTHING").run(
        row.id, row.tenantId, String(json.policyId || ""), Number(json.version) || 0, String(json.actor || ""), String(json.changeSummary || ""), String(json.createdAt || ""), JSON.stringify(json.snapshot || {}),
      );
    }
    if (row.kind === "role-assignment") {
      this.db.prepare("INSERT INTO role_assignments (id, tenant_id, member_id, role, json) VALUES (?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET role = excluded.role, json = excluded.json").run(
        row.id, row.tenantId, String(json.memberId || ""), String(json.role || ""), JSON.stringify(row.json),
      );
    }
    if (row.kind === "notify-channel") {
      this.db.prepare("INSERT INTO notification_channels (id, tenant_id, json) VALUES (?, ?, ?) ON CONFLICT(id) DO UPDATE SET json = excluded.json").run(row.id, row.tenantId, JSON.stringify(row.json));
    }
    if (row.kind === "notify-delivery") {
      this.db.prepare("INSERT INTO notification_deliveries (id, tenant_id, json) VALUES (?, ?, ?) ON CONFLICT(id) DO UPDATE SET json = excluded.json").run(row.id, row.tenantId, JSON.stringify(row.json));
    }
  }
}

function readRecord(row: { id: string; tenant_id: string; kind: string; json: string }): JsonRecord {
  return { id: row.id, tenantId: row.tenant_id, kind: row.kind, json: JSON.parse(row.json) as unknown };
}

function sameHash(stored: string | undefined, hash: string): boolean {
  if (!stored || stored.length !== hash.length) return false;
  return timingSafeEqual(Buffer.from(stored), Buffer.from(hash));
}
