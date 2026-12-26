import assert from "node:assert/strict";
import test from "node:test";
import { coverageReport } from "../src/coverage.js";
import { deviceTypeReport } from "../src/device-types.js";
import { serialLabel, usbFriendlyName } from "../src/usb-ids.js";
import { memoryDemo } from "../src/store.js";
import { Service } from "../src/service.js";

test("USB friendly names and missing serials stay readable", () => {
  const name = usbFriendlyName({ vendorId: "046d", productId: "c52b", className: "hid" });
  assert.match(name.label, /Logitech/);
  assert.equal(serialLabel(""), "No serial");
  assert.equal(serialLabel("unknown"), "No serial");
});

test("coverage and device type reports use directory and inventory rows", () => {
  const store = memoryDemo();
  const service = new Service(store);
  const coverage = service.coverageView("ten_lab");
  assert.ok(coverage.directoryDevices >= coverage.enrolled);
  const types = deviceTypeReport(store.listDevices("ten_lab"), store.listEvents("ten_lab"));
  assert.ok(Array.isArray(types));
  const report = coverageReport(store.listEndpoints("ten_lab"), store.getDirectory("ten_lab"));
  assert.equal(typeof report.coveragePct, "number");
});

test("re-enrollment with the same machine id requires the current agent credential", () => {
  const store = memoryDemo();
  const service = new Service(store);
  const actor = { label: "Dev Viewer", kind: "person" as const, memberId: "user:dev", stage: "preview" as const, role: "admin" as const };
  const token = service.createToken("ten_lab", "Hardware reenroll", 3600_000, actor);
  const first = service.enroll(token.token, { hostname: "lab-hw", os: "linux", osVersion: "test", agentVersion: "2612.6", csrPem: "csr", machineId: "machine-1" });
  const token2 = service.createToken("ten_lab", "Hardware reenroll 2", 3600_000, actor);
  assert.throws(() => service.enroll(token2.token, { hostname: "lab-hw-renamed", os: "linux", osVersion: "test", agentVersion: "2612.6", csrPem: "csr", machineId: "machine-1" }), /already enrolled/);
  const second = service.enroll(token2.token, { hostname: "lab-hw-renamed", os: "linux", osVersion: "test", agentVersion: "2612.6", csrPem: "csr", machineId: "machine-1", agentToken: first.plainToken });
  assert.equal(second.endpoint.id, first.endpoint.id);
  assert.equal(store.listEndpoints("ten_lab").filter((row) => row.machineId === "machine-1").length, 1);
});
