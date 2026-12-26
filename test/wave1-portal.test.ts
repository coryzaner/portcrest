import assert from "node:assert/strict";
import test from "node:test";
import { purviewBadge } from "../src/connectors.js";
import { fleetMetrics } from "../src/fleet.js";
import { formatInstalledDate } from "../src/installed-date.js";
import { handle } from "../src/http.js";
import { Service } from "../src/service.js";
import { memoryDemo, storeFor } from "../src/store.js";
import { usbChartLabel, usbFriendlyName, usbIdPair, usbProductName, usbVendorName } from "../src/usb-ids.js";
import { topDevices } from "../src/wave2.js";

const actor = { label: "Dev Viewer", kind: "person" as const, memberId: "user:dev", stage: "preview" as const, role: "admin" as const };

test("USB ID lookup resolves known pairs, vendor-only fallback, and never renders a bare colon", () => {
  assert.equal(usbVendorName("046d"), "Logitech");
  assert.equal(usbProductName("046d", "c52b"), "Unifying Receiver");
  assert.equal(usbChartLabel({ vendorId: "046d", productId: "c52b" }), "Logitech Unifying Receiver");
  assert.equal(usbChartLabel({ vendorId: "0781", productId: "5581" }), "SanDisk Ultra");
  assert.equal(usbVendorName("0781"), "SanDisk");
  assert.equal(usbChartLabel({ vendorId: "0781", productId: "ffff", name: "Field stick" }), "Field stick");
  assert.equal(usbChartLabel({ vendorId: "0781", productId: "" }), "SanDisk");
  assert.equal(usbIdPair("", ""), "—");
  assert.equal(usbIdPair("046d", ""), "046d");
  assert.equal(usbIdPair("zzzz", "!!!!"), "—");
  assert.equal(usbIdPair("", "").includes(":"), false);
  assert.equal(usbFriendlyName({ vendorId: "", productId: "", className: "storage" }).label.includes(":"), false);
  assert.match(usbFriendlyName({ vendorId: "046d", productId: "c52b", className: "hid" }).label, /Logitech/);
});

test("usage top devices separate mounts from blocks and use friendly labels", () => {
  const now = Date.parse("2026-12-20T00:00:00.000Z");
  const start = now - 30 * 86400000;
  const rows = topDevices(
    [{ serial: "unknown", vendorId: "046d", productId: "c52b", className: "hid", endpointId: "ep", lastSeenAt: "2026-12-19T00:00:00.000Z", name: "Receiver" }],
    [{ id: "u1", at: "2026-12-18T00:00:00.000Z", user: "alex@example.com", computer: "lab", vendorId: "0781", productId: "5581", serial: "SAND-1", bytes: 100, access: "write" }],
    [
      { type: "device.allowed", serial: "SAND-1", vendorId: "0781", productId: "5581", deviceName: "Ultra", observedAt: "2026-12-18T01:00:00.000Z", actor: "alex@example.com" },
      { type: "device.blocked", serial: "unknown", vendorId: "046d", productId: "c52b", deviceName: "Receiver", observedAt: "2026-12-19T00:00:00.000Z", actor: "alex@example.com" },
      { type: "device.blocked", serial: "unknown", vendorId: "046d", productId: "c52b", deviceName: "Receiver", observedAt: "2026-12-19T01:00:00.000Z", actor: "alex@example.com" },
    ],
    new Map([["ep", "lab-win"]]),
    start,
    now,
  );
  const sandisk = rows.find((row) => row.vendorId === "0781");
  const logitech = rows.find((row) => row.vendorId === "046d");
  assert.ok(sandisk);
  assert.ok(logitech);
  assert.match(sandisk?.label || "", /SanDisk Ultra/);
  assert.match(logitech?.label || "", /Logitech Unifying Receiver/);
  assert.equal(logitech?.serial, "");
  assert.ok((sandisk?.mounts || 0) >= 1);
  assert.equal(logitech?.blocks, 2);
  assert.equal(logitech?.mounts, 0);
  assert.equal(rows.some((row) => row.label === "unknown" || row.serial === "unknown"), false);
});

test("YYYYMMDD installed dates become readable labels", () => {
  assert.equal(formatInstalledDate("20261010"), "Oct 10, 2026");
  assert.equal(formatInstalledDate("2026-10-10"), "Oct 10, 2026");
  assert.equal(formatInstalledDate(""), "—");
  assert.equal(formatInstalledDate("not-a-date"), "not-a-date");
});

test("Purview shows a warning when zero labels are synced", () => {
  assert.equal(purviewBadge({ source: "live", warning: "", syncedAt: "", microsoft: "Ready", labelCount: 0 }), "Needs sync");
  assert.equal(purviewBadge({ source: "live", warning: "", syncedAt: "2026-12-01T00:00:00.000Z", microsoft: "Connected", labelCount: 0 }), "No labels synced");
  assert.equal(purviewBadge({ source: "live", warning: "", syncedAt: "2026-12-01T00:00:00.000Z", microsoft: "Connected", labelCount: 3 }), "Connected");
  assert.notEqual(purviewBadge({ source: "sample", warning: "", syncedAt: "", microsoft: "Ready", labelCount: 0 }), "Ready");
});

test("host dedup by machineId archives extras and live fleet counts ignore revoked or archived hosts", () => {
  const store = memoryDemo();
  const service = new Service(store);
  const firstToken = service.createToken("ten_lab", "Dedup one", 3600_000, actor);
  const first = service.enroll(firstToken.token, { hostname: "dedup-a", os: "linux", osVersion: "test", agentVersion: "2612.9", csrPem: "csr", machineId: "hw-dedup" });
  const clone = { ...first.endpoint, id: "ep_dedup_clone", hostname: "dedup-b", lastSeenAt: "2020-01-01T00:00:00.000Z" };
  store.insertEndpoint(clone);
  const listed = service.endpoints("ten_lab");
  assert.equal(listed.filter((row) => row.machineId === "hw-dedup" && !row.archived).length, 1);
  assert.equal(store.getEndpoint("ep_dedup_clone")?.archivedAt ? true : false, true);

  const before = service.fleetView("ten_lab");
  service.revokeEndpoint("ten_lab", first.endpoint.id, actor);
  const afterRevoke = service.fleetView("ten_lab");
  assert.equal(afterRevoke.activeEndpoints, before.activeEndpoints - 1);

  const staleToken = service.createToken("ten_lab", "Stale host", 3600_000, actor);
  const stale = service.enroll(staleToken.token, { hostname: "stale-pc", os: "linux", osVersion: "test", agentVersion: "2612.8", csrPem: "csr", machineId: "hw-stale" });
  const staleRow = store.getEndpoint(stale.endpoint.id);
  assert.ok(staleRow);
  staleRow.lastSeenAt = "2020-01-01T00:00:00.000Z";
  store.updateEndpoint(staleRow);
  service.setArchiveSettings("ten_lab", { autoArchiveRevoked: true, autoArchiveStaleDays: 30 }, actor);
  const hidden = service.endpoints("ten_lab").find((row) => row.id === stale.endpoint.id);
  assert.equal(hidden?.archived, true);

  const home = service.home("ten_lab");
  const endpointsFleet = service.fleetView("ten_lab");
  const executive = service.executive("ten_lab", "30d");
  assert.equal(home.counts.activeEndpoints, endpointsFleet.activeEndpoints);
  assert.equal(home.operations.fleet.activeEndpoints, endpointsFleet.activeEndpoints);
  assert.equal(executive.fleet.activeEndpoints, endpointsFleet.activeEndpoints);
  assert.equal(home.counts.agentsBehind, endpointsFleet.agentsBehind);
  assert.equal(executive.fleet.agentsBehind, endpointsFleet.agentsBehind);
  assert.equal(home.counts.waiting, endpointsFleet.pendingJit);
  assert.equal(executive.fleet.pendingJit, endpointsFleet.pendingJit);
  assert.equal(home.counts.activeJit, endpointsFleet.activeJit);
  assert.equal(executive.fleet.activeJit, endpointsFleet.activeJit);

  const metrics = fleetMetrics({
    endpoints: [
      { id: "a", revokedAt: "", archivedAt: "", agentVersion: "1" },
      { id: "b", revokedAt: "2026-01-01T00:00:00.000Z", agentVersion: "1" },
      { id: "c", archivedAt: "2026-01-01T00:00:00.000Z", agentVersion: "1" },
    ],
    grants: [
      { status: "pending", expiresAt: "2027-01-01T00:00:00.000Z", endpointId: "a" },
      { status: "pending", expiresAt: "2027-01-01T00:00:00.000Z", endpointId: "b" },
      { status: "approved", expiresAt: "2027-01-01T00:00:00.000Z", endpointId: "a" },
    ],
    latestVersion: "2",
    now: Date.parse("2026-12-01T00:00:00.000Z"),
  });
  assert.equal(metrics.activeEndpoints, 1);
  assert.equal(metrics.agentsBehind, 1);
  assert.equal(metrics.pendingJit, 1);
  assert.equal(metrics.activeJit, 1);
});

test("re-enrollment restores an archived machine id onto the same endpoint row", () => {
  const store = memoryDemo();
  const service = new Service(store);
  const token = service.createToken("ten_lab", "Archive reenroll", 3600_000, actor);
  const first = service.enroll(token.token, { hostname: "archive-hw", os: "linux", osVersion: "test", agentVersion: "2612.9", csrPem: "csr", machineId: "hw-archive" });
  service.archiveEndpoint("ten_lab", first.endpoint.id, actor);
  const again = service.createToken("ten_lab", "Archive reenroll 2", 3600_000, actor);
  const second = service.enroll(again.token, { hostname: "archive-hw", os: "linux", osVersion: "test", agentVersion: "2612.9", csrPem: "csr", machineId: "hw-archive", agentToken: first.plainToken });
  assert.equal(second.endpoint.id, first.endpoint.id);
  assert.equal(store.getEndpoint(first.endpoint.id)?.archivedAt || "", "");
  assert.equal(store.listEndpoints("ten_lab").filter((row) => row.machineId === "hw-archive").length, 1);
});

test("kept endpoint heartbeats after dedupe even when an archived duplicate still holds the machine id", async () => {
  const previous = process.env.USBC_STAGE;
  process.env.USBC_STAGE = "preview";
  try {
    const store = await storeFor("preview");
    const service = new Service(store);
    const token = service.createToken("ten_lab", "Dedupe heartbeat", 3600_000, actor);
    const first = service.enroll(token.token, { hostname: "keep-hw", os: "linux", osVersion: "test", agentVersion: "2612.9", csrPem: "csr", machineId: "hw-keep" });
    const keeper = store.getEndpoint(first.endpoint.id);
    assert.ok(keeper);
    keeper.certFingerprint = "ab".repeat(32);
    store.updateEndpoint(keeper);
    store.insertEndpoint({ ...keeper, id: "ep_keep_dup", hostname: "keep-hw-old", lastSeenAt: "2020-01-01T00:00:00.000Z", archivedAt: "", certFingerprint: "", tokenHash: "" });
    service.endpoints("ten_lab");
    assert.equal(store.getEndpoint("ep_keep_dup")?.archivedAt ? true : false, true);
    assert.equal(store.getEndpoint("ep_keep_dup")?.machineId, "hw-keep");
    const live = store.getEndpoint(first.endpoint.id);
    assert.ok(live);
    assert.doesNotThrow(() => service.heartbeat(live, { machineId: "hw-keep", agentVersion: "2612.9" }));
    const beat = await handle(new Request("https://gateway.example/api/v1/agent/heartbeat", {
      method: "POST",
      headers: { authorization: `Bearer ${first.plainToken}`, "content-type": "application/json" },
      body: JSON.stringify({ machineId: "hw-keep", agentVersion: "2612.9" }),
    }), { clientCertFingerprint: "ab".repeat(32) });
    assert.equal(beat.status, 200);

    const again = service.createToken("ten_lab", "Dedupe reenroll", 3600_000, actor);
    const rebound = service.enroll(again.token, { hostname: "keep-hw", os: "linux", osVersion: "test", agentVersion: "2612.9", csrPem: "csr", machineId: "hw-keep", agentToken: first.plainToken });
    assert.equal(rebound.endpoint.id, first.endpoint.id);
    assert.equal(store.getEndpoint("ep_keep_dup")?.archivedAt ? true : false, true);
  } finally {
    if (previous === undefined) delete process.env.USBC_STAGE;
    else process.env.USBC_STAGE = previous;
  }
});

test("manual restore is not immediately undone by auto-archive", () => {
  const store = memoryDemo();
  const service = new Service(store);
  service.setArchiveSettings("ten_lab", { autoArchiveRevoked: true, autoArchiveStaleDays: 30 }, actor);
  const token = service.createToken("ten_lab", "Restore host", 3600_000, actor);
  const enrolled = service.enroll(token.token, { hostname: "restore-pc", os: "linux", osVersion: "test", agentVersion: "2612.9", csrPem: "csr", machineId: "hw-restore" });
  const row = store.getEndpoint(enrolled.endpoint.id);
  assert.ok(row);
  row.lastSeenAt = "2020-01-01T00:00:00.000Z";
  store.updateEndpoint(row);
  service.endpoints("ten_lab");
  assert.equal(store.getEndpoint(enrolled.endpoint.id)?.archivedAt ? true : false, true);
  service.restoreEndpoint("ten_lab", enrolled.endpoint.id, actor);
  const listed = service.endpoints("ten_lab").find((item) => item.id === enrolled.endpoint.id);
  assert.equal(listed?.archived, false);
  assert.equal(Boolean(store.getEndpoint(enrolled.endpoint.id)?.restoredAt), true);
  service.home("ten_lab");
  assert.equal(store.getEndpoint(enrolled.endpoint.id)?.archivedAt || "", "");
});

test("reports and endpoint detail keep archived host events, and investigations hide them before pagination", () => {
  const store = memoryDemo();
  const service = new Service(store);
  const endpoint = store.getEndpoint("ep_lab_linux");
  assert.ok(endpoint);
  service.ingest(endpoint, [
    { clientEventId: "arch-1", type: "device.blocked", decision: "block", observedAt: "2026-12-01T00:00:00.000Z", device: { vendorId: "0b0d", productId: "5501", serial: "ARCH-PAGE", class: "storage" } },
    { clientEventId: "arch-2", type: "device.blocked", decision: "block", observedAt: "2026-12-01T00:01:00.000Z", device: { vendorId: "0b0d", productId: "5501", serial: "ARCH-PAGE", class: "storage" } },
    { clientEventId: "arch-3", type: "device.allowed", decision: "allow", observedAt: "2026-12-01T00:02:00.000Z", device: { vendorId: "0b0d", productId: "5501", serial: "ARCH-PAGE", class: "storage" } },
  ]);
  service.archiveEndpoint("ten_lab", "ep_lab_linux", actor);
  const reports = service.investigations("ten_lab", { device: "ARCH-PAGE", limit: 10, includeHidden: true });
  assert.equal(reports.events.length, 3);
  const detail = service.investigations("ten_lab", { endpoint: "ep_lab_linux", device: "ARCH-PAGE", limit: 10, includeHidden: true });
  assert.equal(detail.events.length, 3);
  const hidden = service.investigations("ten_lab", { device: "ARCH-PAGE", limit: 2, includeHidden: false });
  assert.equal(hidden.events.length, 0);
  assert.equal(hidden.total, 0);
  const shown = service.investigations("ten_lab", { device: "ARCH-PAGE", limit: 2, includeHidden: true });
  assert.equal(shown.events.length, 2);
  assert.equal(shown.total, 3);
  assert.ok(shown.next);
  const next = service.investigations("ten_lab", { device: "ARCH-PAGE", limit: 2, includeHidden: true, cursor: shown.next });
  assert.equal(next.events.length, 1);
});
