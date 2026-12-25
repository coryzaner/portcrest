import assert from "node:assert/strict";
import test from "node:test";
import { devicePreview } from "../src/onboarding.js";
import { emptyPolicy, scanExceptionError, validateDocument } from "../src/policy.js";
import { Service, ServiceError } from "../src/service.js";
import { memoryDemo } from "../src/store.js";
import { anomalyId, cleanMasked, dlpCsv, insights, sanitizeSensitiveDetail, unusedCsv } from "../src/wave2.js";

const actor = { label: "Dev Viewer", kind: "person" as const, memberId: "user:dev", stage: "production" as const, role: "admin" as const };
const auditor = { ...actor, role: "auditor" as const, label: "Auditor" };

test("scan exceptions require an owner and a real hash", () => {
  const document = emptyPolicy();
  document.scan.forceBeforeMount = true;
  document.scanExceptions = [{ id: "sx", kind: "sha256", serial: "", sha256: "zz", pathPattern: "", upn: "", groupId: "", owner: "", reason: "no", expiresAt: "", createdAt: "" }];
  assert.match(validateDocument(document) || "", /owner|SHA-256|reason/);
  assert.equal(scanExceptionError({ ...document.scanExceptions[0], owner: "Ava", reason: "known file", sha256: "ab".repeat(32) }), null);
});

test("auditor cannot create a scan exception or change DLP", () => {
  const service = new Service(memoryDemo());
  assert.throws(() => service.addScanException("ten_lab", "pol_lab", { kind: "serial", serial: "NEW-1", owner: "Ava", reason: "lab drive" }, auditor), (error: unknown) => error instanceof ServiceError && error.status === 403);
  assert.throws(() => service.saveDlp("ten_lab", "pol_lab", emptyPolicy().dlp, auditor), (error: unknown) => error instanceof ServiceError && error.status === 403);
  assert.throws(() => service.revokeUnused("ten_lab", { policyId: "pol_lab", kind: "user", name: "bench@example.com" }, auditor), (error: unknown) => error instanceof ServiceError && error.status === 403);
});

test("sensitive detail drops raw values", () => {
  const detail = JSON.stringify({ detector: "credit-card", masked: "4111111111111111", secret: "4111111111111111", path: "a.txt", sha256: "ab".repeat(32), count: 1 });
  const clean = sanitizeSensitiveDetail("dlp.block", detail);
  assert.equal(clean.includes("4111111111111111"), false);
  assert.equal(clean.includes("secret"), false);
  assert.equal(cleanMasked("123-45-6789"), "***-**-****");
});

test("insights list unused access, top devices, and anomalies", () => {
  const service = new Service(memoryDemo());
  const view = service.insightView("ten_lab", 30);
  assert.ok(view.unused.some((row) => row.name === "bench@example.com"));
  assert.ok(view.top.length >= 1 && view.top.length <= 10);
  assert.ok(view.anomalies.some((row) => row.kind === "scan-bypass"));
  assert.ok(view.anomalies.some((row) => row.kind === "repeated-blocks"));
  assert.ok(view.anomalies.some((row) => row.kind === "new-serial"));
  const scans = service.scanView("ten_lab");
  assert.equal(scans.kpis.clean >= 1, true);
  assert.equal(scans.kpis.infected >= 1, true);
  const dlp = service.dlpView("ten_lab");
  assert.equal(dlp.events.some((row) => row.detector === "credit-card" && !row.masked.includes("4111-1111")), true);
});

test("device onboarding verifies a rule and logs the scan exception", () => {
  const service = new Service(memoryDemo());
  const result = service.onboardDevice("ten_lab", { policyId: "pol_lab", vendorId: "1a2b", productId: "1001", serial: "ONBOARD-1", className: "storage", owner: "Lab owner", scanException: true, reason: "Onboarding a labeled drive" }, actor);
  assert.equal(result.preview.rule.serial, "ONBOARD-1");
  assert.ok(result.scanExceptionId);
  assert.equal(devicePreview({ vendorId: "zzzz", productId: "1001", serial: "A", className: "storage", owner: "A", encryption: false, scanException: false }).error?.includes("hex"), true);
});

test("insight window is 30, 60, or 90", () => {
  const empty = insights({ policies: [], usage: [], events: [], devices: [], windowDays: 45 });
  assert.equal(empty.windowDays, 30);
  assert.equal(insights({ policies: [], usage: [], events: [], devices: [], windowDays: 1 }).windowDays, 1);
  assert.equal(insights({ policies: [], usage: [], events: [], devices: [], windowDays: 7 }).windowDays, 7);
});

test("anomaly ids include the organization and a foreign record cannot be overwritten", () => {
  assert.notEqual(anomalyId("ten_lab", "new-serial", "NEW-SERIAL-9"), anomalyId("ten_northwind", "new-serial", "NEW-SERIAL-9"));
  const store = memoryDemo();
  const service = new Service(store);
  const foreign = anomalyId("ten_northwind", "new-serial", "NEW-SERIAL-9");
  store.putRecord({ id: foreign, tenantId: "ten_northwind", kind: "anomaly-state", json: { status: "open" } });
  store.putRecord({ id: "use_sample_fin", tenantId: "ten_northwind", kind: "usage", json: { id: "use_sample_fin", user: "finance@example.com" } });
  assert.throws(() => service.setAnomalyStatus("ten_lab", foreign, "acknowledged", actor), (error: unknown) => error instanceof ServiceError && error.status === 403);
  assert.throws(() => store.putRecord({ id: "use_sample_fin", tenantId: "ten_lab", kind: "usage", json: { user: "replaced" } }), (error: unknown) => error instanceof Error && error.message.includes("another organization"));
  const kept = store.listRecords("ten_northwind", "anomaly-state").find((row) => row.id === foreign);
  assert.equal((kept?.json as { status: string }).status, "open");
  const usage = store.listRecords("ten_northwind", "usage").find((row) => row.id === "use_sample_fin");
  assert.equal((usage?.json as { user: string }).user, "finance@example.com");
  assert.equal(store.listRecords("ten_lab", "anomaly-state").some((row) => row.id === foreign), false);
});

test("csv cells neutralize leading tab and carriage return", () => {
  const csv = unusedCsv([{ id: "1", kind: "user", name: "\t=cmd", access: "write", source: "group", policyId: "p", policyName: "Office", exceptionId: "" }]);
  assert.match(csv, /'\t=cmd/);
  const events = dlpCsv([{ id: "1", at: "2026-12-18", action: "block", detector: "email", rule: "Email", path: "\rnotes", sha256: "", masked: "***@***", count: 1, user: "a@example.com", computer: "pc", serial: "" }]);
  assert.match(events, /'\rnotes/);
});
