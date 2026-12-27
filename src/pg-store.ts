import { schemaSql, openPgSync, type PgSync } from "./pg-sync.js";
import { repairSampleLabApprovers, seedDemo } from "./seed.js";
import { buildEventWhere, eventLimitSql, eventOrderSql, investigateFromQueries, type DeviceEventStat, type EventQuery } from "./event-query.js";
import type { InvestigationQuery } from "./investigations.js";
import { RecordConflict, type ChainCheckpoint, type DeviceRow, type DirectorySnapshot, type Endpoint, type EnrollToken, type EventRollup, type Grant, type JsonRecord, type Membership, type Store, type StoredEvent, type StoredPolicy, type Tenant } from "./store.js";

type Row = { json: unknown };

function read<T>(value: unknown): T {
  if (typeof value === "string") return JSON.parse(value) as T;
  return value as T;
}

export function openPostgres(connectionString: string): Store {
  const db = openPgSync(connectionString);
  db.exec(schemaSql());
  const store = new PostgresStore(db);
  if (store.listTenants().length === 0 && process.env.USBC_DEMO !== "0") seedDemo(store);
  else repairSampleLabApprovers(store);
  return store;
}

class PostgresStore implements Store {
  mode = "postgres" as const;
  demo = true;
  constructor(private db: PgSync) {}
  ping() { this.db.query("SELECT 1"); }
  tryLease(name: string, holder: string, ttlMs: number, now = Date.now()) {
    this.db.query("SELECT pg_try_advisory_lock(872341)");
    this.db.query("DELETE FROM leases WHERE expires_at <= $1", [now]);
    const current = this.db.query<{ holder: string; expires_at: string | number }>("SELECT holder, expires_at FROM leases WHERE name = $1", [name])[0];
    if (current && Number(current.expires_at) > now && current.holder !== holder) {
      this.db.query("SELECT pg_advisory_unlock(872341)");
      return false;
    }
    this.db.query(
      "INSERT INTO leases (name, holder, expires_at) VALUES ($1, $2, $3) ON CONFLICT (name) DO UPDATE SET holder = excluded.holder, expires_at = excluded.expires_at",
      [name, holder, now + ttlMs],
    );
    this.db.query("SELECT pg_advisory_unlock(872341)");
    return true;
  }
  releaseLease(name: string, holder: string) {
    this.db.query("DELETE FROM leases WHERE name = $1 AND holder = $2", [name, holder]);
  }
  private rows<T>(sql: string, ...params: unknown[]): T[] {
    return this.db.query<Row>(sql, params).map((row) => read<T>(row.json));
  }
  private one<T>(sql: string, ...params: unknown[]): T | undefined {
    return this.rows<T>(sql, ...params)[0];
  }
  listTenants() { return this.rows<Tenant>("SELECT json FROM tenants ORDER BY id"); }
  getTenant(id: string) { return this.one<Tenant>("SELECT json FROM tenants WHERE id = $1", id); }
  insertTenant(row: Tenant) { this.db.query("INSERT INTO tenants (id, json) VALUES ($1, $2::jsonb)", [row.id, JSON.stringify(row)]); }
  updateTenant(row: Tenant) {
    this.db.query("UPDATE tenants SET json = $1::jsonb WHERE id = $2", [JSON.stringify(row), row.id]);
    this.db.query(
      `INSERT INTO tenant_update_policy (tenant_id, auto_update_enabled, target_version, paused, min_version, json)
       VALUES ($1, $2, $3, $4, $5, $6::jsonb)
       ON CONFLICT (tenant_id) DO UPDATE SET auto_update_enabled = excluded.auto_update_enabled, target_version = excluded.target_version, paused = excluded.paused, min_version = excluded.min_version, json = excluded.json`,
      [row.id, row.autoUpdateEnabled !== false, row.targetVersion || "", Boolean(row.updatePaused), row.minVersion || "", JSON.stringify({ autoUpdateEnabled: row.autoUpdateEnabled !== false, paused: Boolean(row.updatePaused), targetVersion: row.targetVersion || "", minVersion: row.minVersion || "" })],
    );
  }
  listEndpoints(tenantId: string) { return this.rows<Endpoint>("SELECT json FROM endpoints WHERE tenant_id = $1", tenantId); }
  getEndpoint(id: string) { return this.one<Endpoint>("SELECT json FROM endpoints WHERE id = $1", id); }
  endpointByToken(hash: string) { return this.one<Endpoint>("SELECT json FROM endpoints WHERE token_hash = $1", hash); }
  endpointByCert(fingerprint: string) { return this.one<Endpoint>("SELECT json FROM endpoints WHERE cert_fp = $1", fingerprint); }
  insertEndpoint(row: Endpoint) {
    this.db.query(
      "INSERT INTO endpoints (id, tenant_id, token_hash, cert_fp, json, agent_version, tray_version, desired_version, update_status, update_error, update_requested_at, last_updated_at) VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7, $8, $9, $10, $11, $12)",
      [row.id, row.tenantId, row.tokenHash, row.certFingerprint, JSON.stringify(row), row.agentVersion || "", row.trayVersion || "", row.desiredVersion || "", row.updateStatus || "", row.updateError || "", row.updateRequestedAt || "", row.lastUpdatedAt || ""],
    );
  }
  updateEndpoint(row: Endpoint) {
    this.db.query(
      "UPDATE endpoints SET tenant_id = $1, token_hash = $2, cert_fp = $3, json = $4::jsonb, agent_version = $5, tray_version = $6, desired_version = $7, update_status = $8, update_error = $9, update_requested_at = $10, last_updated_at = $11 WHERE id = $12",
      [row.tenantId, row.tokenHash, row.certFingerprint, JSON.stringify(row), row.agentVersion || "", row.trayVersion || "", row.desiredVersion || "", row.updateStatus || "", row.updateError || "", row.updateRequestedAt || "", row.lastUpdatedAt || "", row.id],
    );
  }
  listPolicies(tenantId: string) { return this.rows<StoredPolicy>("SELECT json FROM policies WHERE tenant_id = $1", tenantId); }
  getPolicy(id: string) { return this.one<StoredPolicy>("SELECT json FROM policies WHERE id = $1", id); }
  insertPolicy(row: StoredPolicy) { this.db.query("INSERT INTO policies (id, tenant_id, json) VALUES ($1, $2, $3::jsonb)", [row.id, row.tenantId, JSON.stringify(row)]); }
  updatePolicy(row: StoredPolicy) { this.db.query("UPDATE policies SET json = $1::jsonb WHERE id = $2", [JSON.stringify(row), row.id]); }
  listDevices(tenantId: string) { return this.rows<DeviceRow>("SELECT json FROM devices WHERE tenant_id = $1", tenantId); }
  upsertDevice(row: DeviceRow) {
    const existing = this.listDevices(row.tenantId).find((item) => item.endpointId === row.endpointId && item.vendorId === row.vendorId && item.productId === row.productId && item.serial === row.serial);
    if (existing) {
      const next = { ...existing, ...row, id: existing.id, encrypted: row.encrypted !== undefined ? row.encrypted : existing.encrypted };
      this.db.query("UPDATE devices SET json = $1::jsonb WHERE id = $2", [JSON.stringify(next), existing.id]);
    } else {
      this.db.query("INSERT INTO devices (id, tenant_id, json) VALUES ($1, $2, $3::jsonb)", [row.id, row.tenantId, JSON.stringify(row)]);
    }
  }
  listEvents(tenantId: string) { return this.rows<StoredEvent>("SELECT json FROM events WHERE tenant_id = $1 ORDER BY seq", tenantId); }
  lastEvent(tenantId: string) { return this.one<StoredEvent>("SELECT json FROM events WHERE tenant_id = $1 ORDER BY seq DESC LIMIT 1", tenantId); }
  insertEvent(row: StoredEvent) {
    this.db.query("INSERT INTO events (tenant_id, endpoint_id, client_event_id, seq, json) VALUES ($1, $2, $3, $4, $5::jsonb)", [row.tenantId, row.endpointId, row.clientEventId, row.seq, JSON.stringify(row)]);
  }
  updateEvent(row: StoredEvent) {
    this.db.query("UPDATE events SET json = $1::jsonb WHERE tenant_id = $2 AND seq = $3", [JSON.stringify(row), row.tenantId, row.seq]);
  }
  recentEndpointEvents(tenantId: string, endpointId: string, limit: number) {
    return this.rows<StoredEvent>("SELECT json FROM events WHERE tenant_id = $1 AND endpoint_id = $2 ORDER BY seq DESC LIMIT $3", tenantId, endpointId, limit);
  }
  upsertRollup(row: EventRollup) {
    this.db.query(
      `INSERT INTO event_rollups_daily (tenant_id, day, endpoint_id, actor, event_type, decision, count)
       VALUES ($1, $2, $3, $4, $5, $6, $7)
       ON CONFLICT (tenant_id, day, endpoint_id, actor, event_type, decision)
       DO UPDATE SET count = event_rollups_daily.count + excluded.count`,
      [row.tenantId, row.day, row.endpointId, row.actor, row.eventType, row.decision, row.count],
    );
  }
  listRollups(tenantId: string, fromDay = "", toDay = "") {
    return this.db.query<EventRollup>(
      `SELECT tenant_id AS "tenantId", day, endpoint_id AS "endpointId", actor, event_type AS "eventType", decision, count
       FROM event_rollups_daily
       WHERE tenant_id = $1 AND ($2 = '' OR day >= $2) AND ($3 = '' OR day <= $3)`,
      [tenantId, fromDay, toDay],
    ).map((row) => ({ ...row, count: Number(row.count) }));
  }
  rollupCount(tenantId: string) {
    const row = this.db.query<{ n: string | number }>("SELECT COUNT(*)::int AS n FROM event_rollups_daily WHERE tenant_id = $1", [tenantId])[0];
    return Number(row?.n || 0);
  }
  deleteEventsBefore(tenantId: string, beforeIso: string, limit: number) {
    const rows = this.rows<StoredEvent>("SELECT json FROM events WHERE tenant_id = $1 ORDER BY seq ASC LIMIT $2", tenantId, Math.max(limit * 4, limit));
    const doomed: StoredEvent[] = [];
    for (const row of rows) {
      if (Date.parse(row.recordedAt) >= Date.parse(beforeIso)) break;
      doomed.push(row);
      if (doomed.length >= limit) break;
    }
    if (doomed.length === 0) return { deleted: 0, lastSeq: 0, lastHash: "" };
    const first = this.one<StoredEvent>("SELECT json FROM events WHERE tenant_id = $1 ORDER BY seq ASC LIMIT 1", tenantId);
    if (!first || doomed[0].seq !== first.seq) return { deleted: 0, lastSeq: 0, lastHash: "" };
    for (const row of doomed) this.db.query("DELETE FROM events WHERE tenant_id = $1 AND seq = $2", [tenantId, row.seq]);
    const last = doomed[doomed.length - 1];
    return { deleted: doomed.length, lastSeq: last.seq, lastHash: last.hash };
  }
  getChainCheckpoint(tenantId: string) {
    return this.db.query<ChainCheckpoint>(
      `SELECT tenant_id AS "tenantId", last_seq AS "lastSeq", last_hash AS "lastHash", pruned_at AS "prunedAt", signature FROM event_chain_checkpoints WHERE tenant_id = $1`,
      [tenantId],
    )[0];
  }
  putChainCheckpoint(row: ChainCheckpoint) {
    this.db.query(
      `INSERT INTO event_chain_checkpoints (tenant_id, last_seq, last_hash, pruned_at, signature) VALUES ($1, $2, $3, $4, $5)
       ON CONFLICT (tenant_id) DO UPDATE SET last_seq = excluded.last_seq, last_hash = excluded.last_hash, pruned_at = excluded.pruned_at, signature = excluded.signature`,
      [row.tenantId, row.lastSeq, row.lastHash, row.prunedAt, row.signature || ""],
    );
  }
  eventByClient(endpointId: string, clientEventId: string) {
    if (!clientEventId) return undefined;
    return this.one<StoredEvent>("SELECT json FROM events WHERE endpoint_id = $1 AND client_event_id = $2", endpointId, clientEventId);
  }
  countEvents(tenantId: string, query: EventQuery = {}) {
    const where = buildEventWhere("postgres", tenantId, query);
    const row = this.db.query<{ n: string | number }>(`SELECT COUNT(*)::int AS n FROM events WHERE ${where.sql}`, where.params)[0];
    return Number(row?.n || 0);
  }
  queryEvents(tenantId: string, query: EventQuery = {}) {
    const where = buildEventWhere("postgres", tenantId, query);
    const params = [...where.params];
    const limit = eventLimitSql("postgres", query, params);
    return this.rows<StoredEvent>(`SELECT json FROM events WHERE ${where.sql} ORDER BY ${eventOrderSql("postgres", query.order)} ${limit}`, ...params);
  }
  hasEventType(tenantId: string, type: string) {
    return this.db.query("SELECT 1 AS n FROM events WHERE tenant_id = $1 AND json->>'type' = $2 LIMIT 1", [tenantId, type]).length > 0;
  }
  recentEvents(tenantId: string, limit: number) { return this.queryEvents(tenantId, { order: "seqDesc", limit }); }
  eventsAfter(tenantId: string, afterSeq: number, limit?: number) { return this.queryEvents(tenantId, { afterSeq, order: "seqAsc", limit }); }
  blocksByClass(tenantId: string) {
    return this.db.query<{ key: string; count: string | number }>(
      `SELECT coalesce(nullif(json->>'class', ''), 'other') AS key, COUNT(*)::int AS count
       FROM events
       WHERE tenant_id = $1 AND (json->>'decision' = 'block' OR json->>'type' = 'device.blocked')
       GROUP BY 1
       ORDER BY count DESC`,
      [tenantId],
    ).map((row) => ({ key: row.key, count: Number(row.count) }));
  }
  eventTypeCounts(tenantId: string, query: EventQuery = {}) {
    const where = buildEventWhere("postgres", tenantId, query);
    const rows = this.db.query<{ key: string; count: string | number }>(`SELECT json->>'type' AS key, COUNT(*)::int AS count FROM events WHERE ${where.sql} GROUP BY 1`, where.params);
    return Object.fromEntries(rows.map((row) => [row.key || "unknown", Number(row.count)]));
  }
  eventDecisionCounts(tenantId: string, query: EventQuery = {}) {
    const where = buildEventWhere("postgres", tenantId, query);
    const rows = this.db.query<{ key: string; count: string | number }>(`SELECT coalesce(nullif(json->>'decision', ''), 'unknown') AS key, COUNT(*)::int AS count FROM events WHERE ${where.sql} GROUP BY 1`, where.params);
    return Object.fromEntries(rows.map((row) => [row.key, Number(row.count)]));
  }
  deviceEventStats(tenantId: string) {
    return this.db.query<DeviceEventStat>(
      `SELECT coalesce(json->>'vendorId', '') AS "vendorId",
              coalesce(json->>'productId', '') AS "productId",
              coalesce(json->>'serial', '') AS serial,
              coalesce(json->>'class', '') AS "className",
              SUM(CASE WHEN json->>'type' = 'device.blocked' OR json->>'decision' = 'block' THEN 1 ELSE 0 END)::int AS blocks,
              SUM(CASE WHEN json->>'type' IN ('device.allowed', 'storage.used') OR json->>'decision' = 'allow' THEN 1 ELSE 0 END)::int AS mounts
       FROM events
       WHERE tenant_id = $1 AND (coalesce(json->>'vendorId', '') <> '' OR coalesce(json->>'productId', '') <> '')
       GROUP BY 1, 2, 3, 4`,
      [tenantId],
    ).map((row) => ({ ...row, mounts: Number(row.mounts), blocks: Number(row.blocks) }));
  }
  investigateEvents(tenantId: string, query: InvestigationQuery) {
    return investigateFromQueries(tenantId, query, this);
  }
  insertToken(row: EnrollToken) { this.db.query("INSERT INTO tokens (id, tenant_id, token_hash, json) VALUES ($1, $2, $3, $4::jsonb)", [row.id, row.tenantId, row.tokenHash, JSON.stringify(row)]); }
  tokenByHash(hash: string) { return this.one<EnrollToken>("SELECT json FROM tokens WHERE token_hash = $1", hash); }
  listTokens(tenantId: string) { return this.rows<EnrollToken>("SELECT json FROM tokens WHERE tenant_id = $1", tenantId); }
  markTokenUsed(id: string, at: string) {
    const row = this.one<EnrollToken>("SELECT json FROM tokens WHERE id = $1", id);
    if (!row) return;
    row.usedAt = at;
    this.db.query("UPDATE tokens SET json = $1::jsonb WHERE id = $2", [JSON.stringify(row), id]);
  }
  updateToken(row: EnrollToken) {
    this.db.query("UPDATE tokens SET json = $1::jsonb WHERE id = $2", [JSON.stringify(row), row.id]);
  }
  claimToken(hash: string, at: string) {
    const rows = this.db.query<{ json: unknown }>("UPDATE tokens SET json = jsonb_set(json, '{usedAt}', to_jsonb($2::text)) WHERE token_hash = $1 AND coalesce(json->>'usedAt', '') = '' RETURNING json", [hash, at]);
    return rows[0] ? read<EnrollToken>(rows[0].json) : undefined;
  }
  listMemberships(memberId: string) { return this.rows<Membership>("SELECT json FROM memberships WHERE member_id = $1", memberId); }
  listTenantMemberships(tenantId: string) { return this.rows<Membership>("SELECT json FROM memberships WHERE tenant_id = $1", tenantId); }
  membership(tenantId: string, memberId: string) { return this.one<Membership>("SELECT json FROM memberships WHERE tenant_id = $1 AND member_id = $2", tenantId, memberId); }
  insertMembership(row: Membership) {
    if (this.membership(row.tenantId, row.memberId)) {
      this.db.query("UPDATE memberships SET json = $1::jsonb WHERE tenant_id = $2 AND member_id = $3", [JSON.stringify(row), row.tenantId, row.memberId]);
      return;
    }
    this.db.query("INSERT INTO memberships (id, tenant_id, member_id, json) VALUES ($1, $2, $3, $4::jsonb)", [row.id, row.tenantId, row.memberId, JSON.stringify(row)]);
  }
  deleteMembership(tenantId: string, memberId: string) {
    this.db.query("DELETE FROM memberships WHERE tenant_id = $1 AND member_id = $2", [tenantId, memberId]);
  }
  listGrants(tenantId: string) { return this.rows<Grant>("SELECT json FROM grants WHERE tenant_id = $1", tenantId); }
  getGrant(id: string) { return this.one<Grant>("SELECT json FROM grants WHERE id = $1", id); }
  insertGrant(row: Grant) {
    this.db.query("INSERT INTO grants (id, tenant_id, endpoint_id, client_request_id, json) VALUES ($1, $2, $3, $4, $5::jsonb)", [row.id, row.tenantId, row.endpointId, row.clientRequestId, JSON.stringify(row)]);
  }
  updateGrant(row: Grant) { this.db.query("UPDATE grants SET json = $1::jsonb WHERE id = $2", [JSON.stringify(row), row.id]); }
  consumeApprovalToken(hash: string): Grant | undefined {
    if (!hash) return undefined;
    const rows = this.db.query<{ json: unknown }>(
      `UPDATE grants
       SET json = jsonb_set(json, '{approvalTokenHash}', '""'::jsonb)
       WHERE id = (
         SELECT id FROM grants
         WHERE json->>'status' = 'pending'
           AND json->>'approvalTokenHash' = $1
         FOR UPDATE SKIP LOCKED
         LIMIT 1
       )
       RETURNING json`,
      [hash],
    );
    return rows[0] ? read<Grant>(rows[0].json) : undefined;
  }
  grantByClient(endpointId: string, clientRequestId: string) {
    if (!clientRequestId) return undefined;
    return this.one<Grant>("SELECT json FROM grants WHERE endpoint_id = $1 AND client_request_id = $2", endpointId, clientRequestId);
  }
  getDirectory(tenantId: string) { return this.one<DirectorySnapshot>("SELECT json FROM directories WHERE tenant_id = $1", tenantId); }
  setDirectory(tenantId: string, snapshot: DirectorySnapshot) {
    this.db.query("INSERT INTO directories (tenant_id, json) VALUES ($1, $2::jsonb) ON CONFLICT (tenant_id) DO UPDATE SET json = excluded.json", [tenantId, JSON.stringify(snapshot)]);
  }
  listRecords(tenantId: string, kind: string) {
    return this.db.query<{ id: string; tenant_id: string; kind: string; json: unknown }>("SELECT id, tenant_id, kind, json FROM records WHERE tenant_id = $1 AND kind = $2", [tenantId, kind]).map((row) => ({ id: row.id, tenantId: row.tenant_id, kind: row.kind, json: row.json }));
  }
  putRecord(row: JsonRecord) {
    const existing = this.db.query<{ tenant_id: string }>("SELECT tenant_id FROM records WHERE id = $1", [row.id])[0];
    if (existing && existing.tenant_id !== row.tenantId) throw new RecordConflict();
    this.db.query("INSERT INTO records (id, tenant_id, kind, json) VALUES ($1, $2, $3, $4::jsonb) ON CONFLICT (id) DO UPDATE SET kind = excluded.kind, json = excluded.json WHERE records.tenant_id = excluded.tenant_id", [row.id, row.tenantId, row.kind, JSON.stringify(row.json)]);
    this.syncPatchTable(row);
    this.syncGovernanceTable(row);
  }
  deleteRecord(id: string) {
    this.db.query("DELETE FROM records WHERE id = $1", [id]);
    this.db.query("DELETE FROM patch_inventory WHERE endpoint_id = $1 OR ('patchinv_' || endpoint_id) = $1", [id.replace(/^patchinv_/, "")]);
    this.db.query("DELETE FROM patch_packages WHERE id = $1", [id]);
    this.db.query("DELETE FROM patch_jobs WHERE id = $1", [id]);
    this.db.query("DELETE FROM policy_versions WHERE id = $1", [id]);
    this.db.query("DELETE FROM role_assignments WHERE id = $1", [id]);
    this.db.query("DELETE FROM notification_channels WHERE id = $1", [id]);
    this.db.query("DELETE FROM notification_deliveries WHERE id = $1", [id]);
  }
  private syncGovernanceTable(row: JsonRecord) {
    const json = row.json as Record<string, unknown>;
    if (row.kind === "policy-version") {
      this.db.query(
        `INSERT INTO policy_versions (id, tenant_id, policy_id, version, actor, change_summary, created_at, snapshot)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb)
         ON CONFLICT (id) DO NOTHING`,
        [row.id, row.tenantId, String(json.policyId || ""), Number(json.version) || 0, String(json.actor || ""), String(json.changeSummary || ""), String(json.createdAt || ""), JSON.stringify(json.snapshot || {})],
      );
    }
    if (row.kind === "role-assignment") {
      this.db.query(
        `INSERT INTO role_assignments (id, tenant_id, member_id, role, json)
         VALUES ($1, $2, $3, $4, $5::jsonb)
         ON CONFLICT (id) DO UPDATE SET role = excluded.role, json = excluded.json`,
        [row.id, row.tenantId, String(json.memberId || ""), String(json.role || ""), JSON.stringify(row.json)],
      );
    }
    if (row.kind === "notify-channel") {
      this.db.query(
        "INSERT INTO notification_channels (id, tenant_id, json) VALUES ($1, $2, $3::jsonb) ON CONFLICT (id) DO UPDATE SET json = excluded.json",
        [row.id, row.tenantId, JSON.stringify(row.json)],
      );
    }
    if (row.kind === "notify-delivery") {
      this.db.query(
        "INSERT INTO notification_deliveries (id, tenant_id, json) VALUES ($1, $2, $3::jsonb) ON CONFLICT (id) DO UPDATE SET json = excluded.json",
        [row.id, row.tenantId, JSON.stringify(row.json)],
      );
    }
  }
  private syncPatchTable(row: JsonRecord) {
    const json = row.json as Record<string, unknown>;
    if (row.kind === "patch-inventory") {
      this.db.query(
        `INSERT INTO patch_inventory (endpoint_id, tenant_id, hostname, missing_critical, missing_important, oldest_critical_days, reboot_pending, collected_at, json)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb)
         ON CONFLICT (endpoint_id) DO UPDATE SET hostname = excluded.hostname, missing_critical = excluded.missing_critical, missing_important = excluded.missing_important, oldest_critical_days = excluded.oldest_critical_days, reboot_pending = excluded.reboot_pending, collected_at = excluded.collected_at, json = excluded.json`,
        [String(json.endpointId || row.id.replace(/^patchinv_/, "")), row.tenantId, String(json.hostname || ""), Number(json.missingCriticalPatches) || 0, Number(json.missingImportantPatches) || 0, Number(json.oldestCriticalPatchDays) || 0, Boolean(json.rebootPending), String(json.collectedAt || ""), JSON.stringify(row.json)],
      );
    }
    if (row.kind === "patch-package") {
      this.db.query(
        "INSERT INTO patch_packages (id, tenant_id, sha256, stored_name, json) VALUES ($1, $2, $3, $4, $5::jsonb) ON CONFLICT (id) DO UPDATE SET sha256 = excluded.sha256, stored_name = excluded.stored_name, json = excluded.json",
        [row.id, row.tenantId, String(json.sha256 || ""), String(json.storedName || ""), JSON.stringify(row.json)],
      );
    }
    if (row.kind === "patch-job") {
      this.db.query(
        "INSERT INTO patch_jobs (id, tenant_id, status, json) VALUES ($1, $2, $3, $4::jsonb) ON CONFLICT (id) DO UPDATE SET status = excluded.status, json = excluded.json",
        [row.id, row.tenantId, String(json.status || "queued"), JSON.stringify(row.json)],
      );
    }
  }
}
