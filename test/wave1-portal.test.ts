import assert from "node:assert/strict";
import test from "node:test";
import { purviewBadge } from "../src/connectors.js";
import { fleetMetrics } from "../src/fleet.js";
import { formatInstalledDate } from "../src/installed-date.js";
import { Service } from "../src/service.js";
import { memoryDemo } from "../src/store.js";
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
