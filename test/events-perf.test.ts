import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { seal } from "../src/chain.js";
import { cachedChainStatus, chainTtlMs, MAX_CHAIN_TTL_MS, resetChainCache, verifyTenantChain } from "../src/chain-cache.js";
import { deviceTypeReport, deviceTypeReportFromStats } from "../src/device-types.js";
import { executiveSummary } from "../src/executive.js";
import { investigate } from "../src/investigations.js";
import { summarize } from "../src/reports.js";
import { Service } from "../src/service.js";
import { memoryDemo, openSqlite, type Store } from "../src/store.js";
import { dlpEvents, insights, scanBoard } from "../src/wave2.js";
import { DatabaseSync } from "node:sqlite";
import { openPgSync } from "../src/pg-sync.js";

test("schema and migrations create idempotent events indexes", () => {
  const schema = readFileSync(new URL("../db/schema.sql", import.meta.url), "utf8");
  const migration = readFileSync(new URL("../db/migrations/003_events_indexes.sql", import.meta.url), "utf8");
  for (const name of ["events_endpoint_client", "events_tenant_type", "events_tenant_recorded", "events_tenant_decision", "events_tenant_endpoint", "events_tenant_seq"]) {
    assert.match(schema, new RegExp(`CREATE INDEX IF NOT EXISTS ${name}`));
  }
  assert.match(schema, /events_endpoint_client ON events \(endpoint_id, client_event_id\)/);
  assert.match(migration, /CREATE INDEX IF NOT EXISTS events_endpoint_client/);
  assert.doesNotMatch(schema, /CREATE INDEX events_/);
});

test("sqlite eventByClient uses the endpoint/client index", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "usbc-events-"));
  try {
    const store = await openSqlite(dir);
    const plan = sqlitePlan(dir, "SELECT json FROM events WHERE endpoint_id = ? AND client_event_id = ?", "ep_lab_win", "missing");
    assert.match(plan, /events_endpoint_client|USING INDEX/i);
    const row = store.eventByClient("ep_lab_win", "missing");
    assert.equal(row, undefined);
    const lab = store.listEvents("ten_lab");
    assert.equal(store.countEvents("ten_lab"), lab.length);
    assert.equal(store.hasEventType("ten_northwind", "directory.entra_consented"), store.listEvents("ten_northwind").some((event) => event.type === "directory.entra_consented"));
    assert.deepEqual(store.recentEvents("ten_lab", 24).map((event) => event.seq), [...lab].slice(-24).reverse().map((event) => event.seq));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("targeted event queries match in-memory aggregations", async () => {
  const memory = memoryDemo();
  assertQueryParity(memory);
  const dir = mkdtempSync(path.join(tmpdir(), "usbc-events-parity-"));
  try {
    const sqlite = await openSqlite(dir);
    assertQueryParity(sqlite);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
  const url = process.env.USBC_TEST_DATABASE_URL || "";
  if (url) {
    const { openPostgres } = await import("../src/pg-store.js");
    const postgres = openPostgres(url);
    assertQueryParity(postgres);
    const indexes = postgresIndexes(url);
    assert.equal(indexes.includes("events_endpoint_client"), true);
    assert.equal(indexes.includes("events_tenant_type"), true);
    assert.equal(indexes.includes("events_tenant_recorded"), true);
    const plan = postgresPlan(url);
    assert.match(plan, /events_endpoint_client|Index Scan|Bitmap/i);
  }
});

test("cached audit-chain verification still catches historical and appended tampering", () => {
  const previous = process.env.USBC_CHAIN_TTL_MS;
  process.env.USBC_CHAIN_TTL_MS = "60000";
  try {
    const store = memoryDemo();
    const service = new Service(store);
    resetChainCache(store);
    const first = service.home("ten_lab");
    assert.equal(first.chain.intact, true);
    const again = service.home("ten_lab");
    assert.equal(again.chain.intact, true);
    assert.equal(again.chain.checked, first.chain.checked);

    const events = store.listEvents("ten_lab");
    events[1].detail = "tampered-historical";
    const cached = service.home("ten_lab");
    assert.equal(cached.chain.intact, true, "TTL cache may still report the previous full verification");
    const forced = service.verify("ten_lab");
    assert.equal(forced.intact, false);
    assert.equal(forced.brokenAt, events[1].seq);
    process.env.USBC_CHAIN_TTL_MS = "0";
    const expired = service.home("ten_lab");
    assert.equal(expired.chain.intact, false);

    const fresh = memoryDemo();
    const live = new Service(fresh);
    resetChainCache(fresh);
    assert.equal(live.home("ten_lab").chain.intact, true);
    const last = fresh.lastEvent("ten_lab")!;
    fresh.insertEvent({ ...last, seq: last.seq + 1, prevHash: last.hash, hash: "0".repeat(64), detail: "tampered-append", clientEventId: "tamper-append" });
    const appended = live.home("ten_lab");
    assert.equal(appended.chain.intact, false);
    assert.equal(verifyTenantChain(fresh, "ten_lab").intact, false);
    assert.equal(cachedChainStatus(fresh, "ten_lab", { full: true }).intact, false);
  } finally {
    if (previous === undefined) delete process.env.USBC_CHAIN_TTL_MS;
    else process.env.USBC_CHAIN_TTL_MS = previous;
  }
});

test("full audit-chain re-check still runs after the TTL even when new events keep arriving", () => {
  const previous = process.env.USBC_CHAIN_TTL_MS;
  process.env.USBC_CHAIN_TTL_MS = "30000";
  try {
    assert.equal(chainTtlMs({ USBC_CHAIN_TTL_MS: "9999999" }), MAX_CHAIN_TTL_MS);
    const store = memoryDemo();
    resetChainCache(store);
    const started = 1_700_000_000_000;
    const first = cachedChainStatus(store, "ten_lab", { now: started });
    assert.equal(first.intact, true);

    const events = store.listEvents("ten_lab");
    events[1].detail = "tampered-historical-while-busy";
    const last = store.lastEvent("ten_lab")!;
    const { prevHash: _prev, hash: _hash, clientEventId: _client, ...body } = last;
    const appended = seal(last.hash, { ...body, seq: last.seq + 1, recordedAt: "2026-12-26T19:00:00.000Z", detail: "busy-tenant-append" });
    store.insertEvent({ ...appended, clientEventId: "busy-append" });

    const duringTtl = cachedChainStatus(store, "ten_lab", { now: started + 10_000 });
    assert.equal(duringTtl.intact, true, "incremental verification may still report the previous full pass inside the TTL");

    const afterTtl = cachedChainStatus(store, "ten_lab", { now: started + 30_000 });
    assert.equal(afterTtl.intact, false);
    assert.equal(afterTtl.brokenAt, events[1].seq);
  } finally {
    if (previous === undefined) delete process.env.USBC_CHAIN_TTL_MS;
    else process.env.USBC_CHAIN_TTL_MS = previous;
  }
});

function assertQueryParity(store: Store) {
  const service = new Service(store);
  for (const tenantId of ["ten_lab", "ten_northwind"]) {
    const events = store.listEvents(tenantId);
    const endpoints = store.listEndpoints(tenantId);
    const names = new Map(endpoints.map((row) => [row.id, row.hostname]));
    assert.equal(store.countEvents(tenantId), events.length);
    assert.equal(store.countEvents(tenantId, { blocked: true }), events.filter((event) => event.decision === "block" || event.type === "device.blocked").length);
    assert.deepEqual(
      store.recentEvents(tenantId, 24).map((event) => event.hash),
      events.slice(-24).reverse().map((event) => event.hash),
    );
    const investigated = investigate(events, { limit: 50 });
    const queried = store.investigateEvents(tenantId, { limit: 50 });
    assert.equal(queried.total, investigated.total);
    assert.deepEqual(queried.events.map((event) => event.seq), investigated.events.map((event) => event.seq));
    if (investigated.next) {
      const next = store.investigateEvents(tenantId, { limit: 50, cursor: investigated.next });
      const expected = investigate(events, { limit: 50, cursor: investigated.next });
      assert.deepEqual(next.events.map((event) => event.seq), expected.events.map((event) => event.seq));
    }
    const page = service.investigations(tenantId, { device: events.find((event) => event.serial)?.serial || "none", limit: 5 });
    const memoryPage = investigate(events, { device: events.find((event) => event.serial)?.serial || "none", limit: 5 });
    assert.equal(page.total, memoryPage.total);

    const home = service.home(tenantId);
    assert.equal(home.counts.blocked, events.filter((event) => event.decision === "block" || event.type === "device.blocked").length);
    assert.deepEqual(home.recent.map((event) => event.hash), events.slice(-24).reverse().map((event) => event.hash));

    const now = Date.now();
    const day = 24 * 3600_000;
    const detections = (days: number) => events.filter((event) => now - Date.parse(event.recordedAt) <= days * day && (event.type.startsWith("scan.") || event.type.startsWith("dlp."))).length;
    const ops = service.operationsDashboard(tenantId);
    assert.equal(ops.detections7d, detections(7));
    assert.equal(ops.detections30d, detections(30));

    const scans = scanBoard(events, names);
    const scanView = service.scanView(tenantId);
    assert.deepEqual(scanView.kpis, scans.kpis);
    assert.equal(scanView.rows.length, scans.rows.length);

    const dlp = dlpEvents(events, names);
    assert.equal(service.dlpView(tenantId).events.length, dlp.length);

    const insight = insights({
      policies: store.listPolicies(tenantId),
      directory: store.getDirectory(tenantId),
      usage: store.listRecords(tenantId, "usage").map((row) => row.json as never),
      events,
      devices: store.listDevices(tenantId),
      names,
      windowDays: 30,
      tenantId,
    });
    const insightView = service.insightView(tenantId, 30);
    assert.equal(insightView.eventCount, insight.eventCount);
    assert.equal(insightView.top.length, insight.top.length);

    const summary = executiveSummary({
      now,
      range: "30d",
      exceptions: store.listPolicies(tenantId).flatMap((policy) => policy.document.exceptions || []),
      grants: store.listGrants(tenantId),
      events,
      reviews: [],
      endpointNames: names,
    });
    const executive = service.executive(tenantId, "30d", now);
    assert.deepEqual(executive.blockedByDay, summary.blockedByDay);
    assert.deepEqual(executive.topUsers, summary.topUsers);

    const devices = deviceTypeReport(store.listDevices(tenantId), events);
    const stats = deviceTypeReportFromStats(store.listDevices(tenantId), store.deviceEventStats(tenantId));
    assert.deepEqual(stats, devices);
    assert.deepEqual(service.deviceTypeView(tenantId), devices);

    const report = summarize(events, endpoints, names);
    assert.deepEqual(service.dashboard(tenantId).summary.scans, report.scans);
    assert.equal(service.dashboard(tenantId).summary.blockedByUser.reduce((sum, row) => sum + row.count, 0), report.blockedByUser.reduce((sum, row) => sum + row.count, 0));

    assert.equal(service.connectorsView(tenantId, "preview").microsoft.consented, events.some((event) => event.type === "directory.entra_consented"));
    assert.equal(store.hasEventType(tenantId, "directory.entra_consented"), events.some((event) => event.type === "directory.entra_consented"));
    assert.equal(service.verify(tenantId).intact, true);
    const pack = service.evidencePack(tenantId);
    assert.equal(pack.chain.intact, true);
    assert.equal(pack.chain.checked, events.length);
  }
  assert.equal(store.countEvents("ten_lab") > 0, true);
  assert.equal(store.queryEvents("ten_lab", { types: ["directory.entra_consented"] }).every((event) => event.tenantId === "ten_lab"), true);
  assert.equal(store.queryEvents("ten_northwind").every((event) => event.tenantId === "ten_northwind"), true);
}

function sqlitePlan(dir: string, sql: string, ...params: unknown[]): string {
  const db = new DatabaseSync(path.join(dir, "guard.sqlite"));
  const rows = db.prepare(`EXPLAIN QUERY PLAN ${sql}`).all(...params) as { detail: string }[];
  return rows.map((row) => row.detail).join("\n");
}

function postgresIndexes(url: string): string[] {
  const db = openPgSync(url);
  return db.query<{ indexname: string }>("SELECT indexname FROM pg_indexes WHERE tablename = 'events'").map((row) => row.indexname);
}

function postgresPlan(url: string): string {
  const db = openPgSync(url);
  db.query("SET enable_seqscan = off");
  const rows = db.query<Record<string, string>>("EXPLAIN SELECT json FROM events WHERE endpoint_id = $1 AND client_event_id = $2", ["ep_lab_win", "missing"]);
  return rows.map((row) => Object.values(row).join(" ")).join("\n");
}
