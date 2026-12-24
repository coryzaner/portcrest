import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { organizationFor } from "../src/http.js";
import { Service, ServiceError } from "../src/service.js";
import { MemoryStore, memoryDemo, type Tenant } from "../src/store.js";
import { investigate } from "../src/investigations.js";
import { insights } from "../src/wave2.js";
import { emptyPolicy } from "../src/policy.js";
import { verifyChain } from "../src/chain.js";

const tenant = (id: string, name: string): Tenant => ({ id, name, createdAt: "", entraTenantId: "", adBaseDn: "", setupDismissed: false });
const actor = { label: "Admin", kind: "person" as const, memberId: "user:dev", email: "dev@example.com", stage: "production" as const, role: "admin" as const };

test("P0-1 unconfigured directory produces zero directory.synced events", async () => {
  const store = new MemoryStore(false);
  store.insertTenant(tenant("ten_empty", "Empty"));
  const service = new Service(store);
  await service.maintain(Date.now());
  await service.maintain(Date.now() + 24 * 3600_000);
  const synced = store.listEvents("ten_empty").filter((event) => event.type === "directory.synced");
  assert.equal(synced.length, 0);
});

test("P0-1 a real configured sync records connector, result, counts, and duration", async () => {
  const store = memoryDemo();
  const service = new Service(store);
  const before = store.listEvents("ten_lab").filter((event) => event.type === "directory.synced").length;
  await service.sync("ten_lab", "preview", actor);
  const synced = store.listEvents("ten_lab").filter((event) => event.type === "directory.synced");
  assert.ok(synced.length >= before);
  const last = synced[synced.length - 1];
  assert.match(last.detail, /connector=/);
  assert.match(last.detail, /result=/);
  assert.match(last.detail, /groups=/);
  assert.match(last.detail, /durationMs=/);
});

test("P0-1 prior unconfigured sync rows are corrected without rewriting the hash chain", () => {
  const store = memoryDemo();
  const service = new Service(store);
  const events = store.listEvents("ten_lab");
  const intact = verifyChain(events);
  assert.equal(intact.intact, true);
  service.noteUnconfiguredSyncCorrection("ten_lab");
  const after = store.listEvents("ten_lab");
  assert.equal(verifyChain(after).intact, true);
  assert.equal(after.length >= events.length, true);
  assert.equal(after.some((event) => event.type === "directory.sync_corrected"), true);
});

test("P0-2 directory status is one computed source of truth", () => {
  const store = new MemoryStore(false);
  store.insertTenant(tenant("ten_plain", "Plain"));
  const service = new Service(store);
  assert.equal(service.directoryStatus("ten_plain", "production").status, "not_configured");
  const home = service.home("ten_plain");
  const directoryItem = home.checklist.find((item) => item.id === "directory");
  assert.equal(directoryItem?.done, false);
  const demo = new Service(memoryDemo());
  assert.equal(demo.directoryStatus("ten_lab", "preview").status, "sample");
});

test("P0-3 endpoint states use first-match order and tiles add up", () => {
  const store = memoryDemo();
  const service = new Service(store);
  const rows = service.endpoints("ten_lab");
  const allowed = new Set(["never_synced", "offline", "error", "stale", "sync_pending", "synced"]);
  for (const row of rows) {
    assert.equal(allowed.has(row.state), true, row.state);
    assert.equal(row.syncStatus.includes("Cached Policy") && !row.appliedPolicyHash, false);
    assert.ok("assignedPolicyVersion" in row);
    assert.ok("appliedPolicyVersion" in row);
  }
  const counts = service.endpointStateCounts("ten_lab");
  const enrolled = rows.filter((row) => !row.revoked).length;
  const sum = counts.never_synced + counts.offline + counts.error + counts.stale + counts.sync_pending + counts.synced;
  assert.equal(sum, enrolled);
});

test("P0-3 heartbeat rejects a hash that does not match the signed policy", () => {
  const store = memoryDemo();
  const service = new Service(store);
  const endpoint = store.getEndpoint("ep_lab_linux");
  assert.ok(endpoint);
  assert.throws(
    () => service.heartbeat(endpoint, { appliedPolicyHash: "ab".repeat(32), appliedPolicyVersion: 1 }),
    (error: unknown) => error instanceof ServiceError && error.status === 400,
  );
});

test("P0-4 inclusive date ranges match across investigations and reject reversed ranges", () => {
  const events = [
    { recordedAt: "2026-12-01T00:00:00.000Z", seq: 1, type: "device.blocked", actor: "a", detail: "", endpointId: "", serial: "", vendorId: "", productId: "", deviceName: "" },
    { recordedAt: "2026-12-02T23:59:59.999Z", seq: 2, type: "device.blocked", actor: "a", detail: "", endpointId: "", serial: "", vendorId: "", productId: "", deviceName: "" },
    { recordedAt: "2026-12-03T00:00:00.000Z", seq: 3, type: "device.blocked", actor: "a", detail: "", endpointId: "", serial: "", vendorId: "", productId: "", deviceName: "" },
  ];
  const page = investigate(events as never, { from: "2026-12-01", to: "2026-12-02" });
  assert.equal(page.total, 2);
  assert.throws(() => investigate(events as never, { from: "2026-12-03", to: "2026-12-01" }), /reversed|before|range/i);
  assert.throws(() => investigate(events as never, { from: "not-a-date", to: "2026-12-01" }), /invalid|date/i);
});

test("P0-5 insights distinguish unused permissions from insufficient data", () => {
  const empty = insights({ policies: [{ id: "p", name: "Office", document: emptyPolicy() }], directory: { source: "live", syncedAt: "", groups: [], users: [], intuneDevices: [] }, usage: [], events: [], devices: [], windowDays: 30 });
  assert.equal(empty.unusedState, "insufficient");
  assert.equal(empty.unused.length, 0);
});

test("PC-C01 explicit foreign tenant is denied instead of falling back", () => {
  const store = new MemoryStore(false);
  store.insertTenant(tenant("ten_a", "A"));
  store.insertTenant(tenant("ten_b", "B"));
  store.insertMembership({ id: "m1", tenantId: "ten_a", memberId: "oid-1", role: "admin" });
  const viewer = {
    label: "A", kind: "person" as const, stage: "production" as const, simulated: false,
    mode: "entra" as const, memberId: "oid-1", email: "a@example.com", role: "admin" as const,
  };
  assert.throws(() => organizationFor(store, viewer, "ten_b"), (error: unknown) => error instanceof ServiceError && (error.status === 403 || error.status === 404));
  assert.equal(organizationFor(store, viewer, "ten_a"), "ten_a");
});

test("PC-D05 access review auto-revoke defaults off", () => {
  const store = memoryDemo();
  const service = new Service(store);
  const campaign = service.startReview("ten_lab", actor, { name: "Default review", days: 7 });
  assert.equal(campaign.autoRevoke, false);
});

test("PC-G01 reading home does not expire grants", () => {
  const store = memoryDemo();
  const service = new Service(store);
  const grant = store.listGrants("ten_lab").find((row) => row.id === "gr_approved");
  assert.ok(grant);
  grant.expiresAt = new Date(Date.now() - 1000).toISOString();
  grant.status = "approved";
  grant.expiryAudited = false;
  store.updateGrant(grant);
  const before = store.listEvents("ten_lab").filter((event) => event.type === "jit.expired").length;
  service.home("ten_lab");
  const afterGrant = store.getGrant("gr_approved");
  assert.equal(afterGrant?.status, "approved");
  assert.equal(store.listEvents("ten_lab").filter((event) => event.type === "jit.expired").length, before);
});

test("P0-6 policy editor source does not treat initial load as saved", () => {
  const source = readFileSync(new URL("../components/PolicyEditor.tsx", import.meta.url), "utf8");
  assert.match(source, /useState\(false\)/);
  assert.match(source, /justSaved|savedOnce|confirmed/);
});

test("P2-1 DLP controls are labeled", () => {
  const source = readFileSync(new URL("../components/ops/dlp-board.tsx", import.meta.url), "utf8");
  assert.match(source, /aria-label="DLP policy"/);
  assert.match(source, /aria-label="Inspect files before a USB transfer"/);
  assert.match(source, /aria-label=\{`Enable \$\{rule\.name \|\| rule\.kind\}`\}/);
});
