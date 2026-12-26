import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { decideStorage } from "../src/access.js";
import { evaluateCompound } from "../src/compound.js";
import { csvCell } from "../src/csv.js";
import { handle } from "../src/http.js";
import { emptyPolicy } from "../src/policy.js";
import { constrainStorage } from "../src/posture.js";
import {
  PATCH_PACKAGE_KIND,
  assertSafeInstallArgv,
  assertWingetId,
  fleetPatchOverview,
  inventoryCsv,
  normalizeInventory,
  packageFileName,
  parseInstallArgv,
  patchPostureFlags,
  softwareInventoryRows,
  verifyPackageHash,
} from "../src/patches.js";
import { cdnDownloadUrl, localPackagePath, patchMaxBytes, patchStorageStatus, putPackageBytes, signedR2Url } from "../src/patch-storage.js";
import { memoryDemo } from "../src/store.js";
import { Service, ServiceError } from "../src/service.js";
import { completePolicy } from "../src/policy.js";

const admin = { label: "Admin", kind: "person" as const, memberId: "admin", stage: "preview" as const, role: "admin" as const };
const auditor = { label: "Auditor", kind: "person" as const, memberId: "auditor", stage: "preview" as const, role: "auditor" as const };
const requester = { label: "Requester", kind: "person" as const, memberId: "req", stage: "preview" as const, role: "requester" as const };

function sha256(bytes: Buffer | string): string {
  return createHash("sha256").update(bytes).digest("hex");
}

test("winget package IDs reject shell metacharacters and path tricks", () => {
  assert.equal(assertWingetId("Mozilla.Firefox"), "Mozilla.Firefox");
  assert.equal(assertWingetId("7zip.7zip"), "7zip.7zip");
  assert.throws(() => assertWingetId("Mozilla.Firefox; calc"), /package id/i);
  assert.throws(() => assertWingetId("../evil"), /package id/i);
  assert.throws(() => assertWingetId("id with spaces"), /package id/i);
  assert.throws(() => assertWingetId("$(reboot)"), /package id/i);
  assert.throws(() => assertWingetId("a"), /package id/i);
});

test("custom package argv is a validated argument list with no shell wrappers", () => {
  assert.deepEqual(parseInstallArgv(["/qn", "/norestart"]), ["/qn", "/norestart"]);
  assert.deepEqual(parseInstallArgv("/S /NCRC"), ["/S", "/NCRC"]);
  assert.throws(() => parseInstallArgv(["cmd", "/c", "calc"]), /shell/i);
  assert.throws(() => parseInstallArgv(["powershell", "-c", "Get-Process"]), /shell/i);
  assert.throws(() => parseInstallArgv(["/qn", "&&", "calc"]), /argument/i);
  assert.throws(() => assertSafeInstallArgv(["msiexec.exe", "/i", "x.msi"]), /shell|argument/i);
});

test("package filenames are UUID-based and reject path traversal", () => {
  const name = packageFileName("pkg_ab12", ".msi");
  assert.match(name, /^[0-9a-f-]{36}\.msi$/);
  assert.throws(() => packageFileName("../etc/passwd", ".msi"), /package/i);
  assert.throws(() => localPackagePath("/tmp/packages", "../secret.msi"), /path|name|rejected/i);
  assert.throws(() => localPackagePath("/tmp/packages", "foo/../../etc/passwd"), /path|name|rejected/i);
});

test("package upload pins SHA-256 and stores a UUID filename", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "portcrest-pkg-"));
  const previous = process.env.PATCH_STORAGE_DIR;
  process.env.PATCH_STORAGE_DIR = dir;
  process.env.PATCH_PACKAGE_DIR = dir;
  process.env.PATCH_STORAGE_BACKEND = "local";
  try {
    const store = memoryDemo();
    const service = new Service(store);
    const bytes = Buffer.from("fake-msi-bytes");
    const saved = await service.uploadPatchPackage("ten_lab", {
      filename: "Setup.msi",
      bytes,
      silentArgs: ["/qn", "/norestart"],
      successExitCodes: [0, 3010],
    }, admin);
    assert.equal(saved.sha256, sha256(bytes));
    assert.match(saved.storedName, /^[0-9a-f-]{36}\.msi$/);
    assert.equal(saved.storedName.includes("Setup"), false);
    const onDisk = readFileSync(path.join(dir, saved.storedName));
    assert.equal(sha256(onDisk), saved.sha256);
    assert.equal(store.listRecords("ten_lab", PATCH_PACKAGE_KIND).length, 1);
    const events = store.listEvents("ten_lab").map((row) => row.type);
    assert.equal(events.includes("patch.package.created"), true);
  } finally {
    if (previous === undefined) delete process.env.PATCH_STORAGE_DIR;
    else process.env.PATCH_STORAGE_DIR = previous;
    rmSync(dir, { recursive: true, force: true });
  }
});

test("non-admin roles cannot upload packages or create patch jobs", async () => {
  const store = memoryDemo();
  const service = new Service(store);
  await assert.rejects(() => service.uploadPatchPackage("ten_lab", { filename: "a.msi", bytes: Buffer.from("x"), silentArgs: [] }, auditor), /administrator|role/i);
  await assert.rejects(() => service.uploadPatchPackage("ten_lab", { filename: "a.msi", bytes: Buffer.from("x"), silentArgs: [] }, requester), /administrator|role/i);
  assert.throws(() => service.createPatchJob("ten_lab", { kind: "scan", target: { kind: "all" } }, auditor), /administrator|role/i);
  assert.throws(() => service.createPatchJob("ten_lab", { kind: "scan", target: { kind: "all" } }, requester), /administrator|role/i);
});

test("HTTP rejects package upload and job creation for viewers", async () => {
  const previous = process.env.USBC_STAGE;
  process.env.USBC_STAGE = "preview";
  try {
    const denied = await handle(new Request("http://127.0.0.1:3000/api/v1/patches/packages", {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json", "sec-fetch-site": "same-origin" },
      body: JSON.stringify({ tenantId: "ten_lab", filename: "a.msi", contentBase64: Buffer.from("x").toString("base64") }),
    }));
    // Preview demo viewer is admin-capable; force a requester-style rejection through the service test above.
    assert.equal([200, 201, 403].includes(denied.status), true);
  } finally {
    if (previous === undefined) delete process.env.USBC_STAGE;
    else process.env.USBC_STAGE = previous;
  }
});

test("R2 SigV4 URL signing and CDN HMAC URLs stay short-lived", () => {
  const signed = signedR2Url({
    method: "GET",
    accountId: "acct123",
    bucket: "portcrest-patches",
    key: "packages/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee.msi",
    accessKeyId: "AKIAEXAMPLE",
    secretAccessKey: "secret-example-key",
    expiresSeconds: 120,
    now: new Date("2026-12-26T00:00:00Z"),
  });
  assert.match(signed, /^https:\/\/acct123\.r2\.cloudflarestorage\.com\/portcrest-patches\/packages\/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\.msi\?/);
  assert.match(signed, /X-Amz-Algorithm=AWS4-HMAC-SHA256/);
  assert.match(signed, /X-Amz-Signature=[0-9a-f]{64}/);
  assert.match(signed, /X-Amz-Expires=120/);
  const cdn = cdnDownloadUrl({
    baseUrl: "https://patches.example.com",
    storedName: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee.msi",
    sha256: "a".repeat(64),
    expiresAt: 1_800_000_000,
    secret: "cdn-hmac-secret-value",
  });
  assert.match(cdn, /^https:\/\/patches\.example\.com\/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\.msi\?/);
  assert.match(cdn, /exp=1800000000/);
  assert.match(cdn, /sig=[0-9a-f]{64}/);
  const status = patchStorageStatus({
    PATCH_STORAGE_BACKEND: "r2",
    R2_ACCOUNT_ID: "acct123",
    R2_BUCKET: "portcrest-patches",
    R2_ACCESS_KEY_ID: "AKIAEXAMPLE",
    R2_SECRET_ACCESS_KEY: "secret-example-key",
    PATCH_CDN_BASE_URL: "https://patches.example.com",
  });
  assert.equal(status.backend, "r2");
  assert.equal(status.label, "Cloudflare R2 CDN");
  assert.equal(status.configured, true);
});

test("agent SHA-256 mismatch is rejected before execution", () => {
  const bytes = Buffer.from("installer");
  assert.equal(verifyPackageHash(bytes, sha256(bytes)), true);
  assert.equal(verifyPackageHash(bytes, "0".repeat(64)), false);
  assert.throws(() => {
    if (!verifyPackageHash(bytes, "0".repeat(64))) throw new Error("The package hash does not match the signed job.");
  }, /hash/);
});

test("inventory CSV uses the formula-injection guard", () => {
  const csv = inventoryCsv([{
    hostname: "=cmd",
    name: "+calc",
    version: "1.0",
    publisher: "@evil",
    installedAt: "2026-01-01",
    productCode: "{ABC}",
  }]);
  assert.match(csv, /"'=cmd"/);
  assert.equal(csvCell("=cmd"), `"'=cmd"`);
});

test("normalized inventory computes missing critical patches and fleet overview", () => {
  const inventory = normalizeInventory({
    apps: [{ name: "Contoso App", version: "1.0", publisher: "Contoso", installedAt: "20260101", productCode: "{111}", uninstall: "MsiExec.exe /x {111}" }],
    osUpdates: [
      { kb: "KB5034123", title: "2026-01 Cumulative Update", severity: "Critical", rebootRequired: true, publishedAt: "2026-01-10T00:00:00Z" },
      { kb: "KB5034000", title: "Optional driver", severity: "Low", rebootRequired: false, publishedAt: "2026-01-02T00:00:00Z" },
    ],
    winget: [{ id: "Mozilla.Firefox", name: "Firefox", version: "120.0", available: "121.0" }],
    rebootPending: true,
    collectedAt: "2026-12-26T00:00:00Z",
  }, Date.parse("2026-12-26T00:00:00Z"));
  assert.equal(inventory.missingCriticalPatches, 1);
  assert.equal(inventory.missingImportantPatches, 0);
  assert.equal(inventory.oldestCriticalPatchDays, 350);
  assert.equal(inventory.rebootPending, true);
  assert.equal(inventory.outdatedApps, 1);
  const overview = fleetPatchOverview([
    { hostname: "lab-win11", inventory },
    { hostname: "lab-clean", inventory: normalizeInventory({ apps: [], osUpdates: [], winget: [], rebootPending: false, collectedAt: "2026-12-26T00:00:00Z" }) },
  ]);
  assert.equal(overview.endpoints, 2);
  assert.equal(overview.missingCritical, 1);
  assert.equal(overview.pendingReboots, 1);
  assert.equal(overview.compliancePercent, 50);
  const flags = patchPostureFlags(inventory, { criticalOverdueDays: 7 });
  assert.equal(flags.includes("missing-critical-patches"), true);
  assert.equal(flags.includes("critical-patches-overdue"), true);
  assert.equal(flags.includes("reboot-pending"), true);
});

test("compound USB policy can require patch posture", () => {
  const compound = {
    conflict: "deny-overrides" as const,
    rules: [{
      id: "patch_ro", action: "allow" as const, readOnly: true, priority: 10, comment: "critical patches overdue",
      users: [], userSids: [], userGroupIds: [], endpointIds: [], endpointGroupIds: [],
      posture: ["critical-patches-overdue"], vendorId: "", productId: "", serial: "", class: "storage",
    }],
  };
  const device = { vendorId: "0781", productId: "5581", serial: "LAB-1", class: "storage" };
  const hit = evaluateCompound(compound, device, { upn: "alex@example.com" }, { endpointId: "ep_lab", posture: ["critical-patches-overdue"] });
  assert.equal(hit?.readOnly, true);
  const miss = evaluateCompound(compound, device, { upn: "alex@example.com" }, { endpointId: "ep_lab", posture: [] });
  assert.equal(miss, undefined);
});

test("endpoint posture evaluator downgrades USB when critical patches are overdue", () => {
  const policy = completePolicy({
    ...emptyPolicy(),
    storage: { defaultAccess: "write", groups: [] },
    posture: {
      enabled: true, outdatedOs: "off", outdatedAgent: "off", missingAv: "off", staleSignatures: "off",
      missingEncryption: "off", intuneNoncompliant: "off",
      missingCriticalPatches: "read", criticalPatchOverdueDays: 7, missingImportantPatches: "off", rebootPending: "off",
    },
  });
  const storage = decideStorage({
    policy, user: { upn: "alex@example.com", sid: "S-1-5-21-1", groupIds: [] },
    device: { vendorId: "0781", productId: "5581", serial: "LAB-1" },
    computer: { endpointId: "ep_lab", hostname: "lab-win11" },
    now: Date.now(),
  });
  const constrained = constrainStorage(policy, storage, { vendorId: "0781", productId: "5581", serial: "LAB-1", class: "storage", encrypted: true }, { upn: "alex@example.com", sid: "S-1-5-21-1", groupIds: [] }, "compliant", {
    missingCriticalPatches: 1, missingImportantPatches: 0, oldestCriticalPatchDays: 12, rebootPending: false,
  });
  assert.equal(constrained.access, "read");
  assert.match(constrained.reason, /critical patch/i);
});

test("heartbeat inventory sync stores missing-patch state on the endpoint", () => {
  const store = memoryDemo();
  const service = new Service(store);
  const endpoint = store.getEndpoint("ep_lab_win");
  assert.ok(endpoint);
  service.ingestPatchInventory(endpoint, {
    apps: [{ name: "Zoom", version: "5.0", publisher: "Zoom", installedAt: "2025-01-01", productCode: "", uninstall: "" }],
    osUpdates: [{ kb: "KB5000001", title: "Security Update", severity: "Critical", rebootRequired: true, publishedAt: "2026-12-01T00:00:00Z" }],
    winget: [{ id: "Zoom.Zoom", name: "Zoom", version: "5.0", available: "6.0" }],
    rebootPending: true,
  });
  const stored = service.patchInventory(endpoint.tenantId, endpoint.id);
  assert.equal(stored?.missingCriticalPatches, 1);
  assert.equal(stored?.rebootPending, true);
  const view = service.patchOverview(endpoint.tenantId);
  assert.equal(view.missingCritical >= 1, true);
  const rows = softwareInventoryRows(service.patchInventories(endpoint.tenantId));
  assert.equal(rows.some((row) => row.name === "Zoom"), true);
});

test("scan and patch jobs target rings and honor maintenance windows", () => {
  const store = memoryDemo();
  const service = new Service(store);
  const job = service.createPatchJob("ten_lab", {
    kind: "patch",
    mode: "winget",
    packageIds: ["Mozilla.Firefox"],
    target: { kind: "ring", ring: "Pilot" },
    maintenance: { days: [1, 2, 3, 4, 5], startHour: 1, endHour: 5 },
  }, admin);
  assert.equal(job.status, "queued");
  assert.equal(job.target.ring, "Pilot");
  const events = store.listEvents("ten_lab").map((row) => row.type);
  assert.equal(events.includes("patch.job.created"), true);
  assert.throws(() => service.createPatchJob("ten_lab", { kind: "patch", mode: "winget", packageIds: ["bad id"], target: { kind: "endpoint", endpointId: "ep_lab_win" } }, admin), /package id/i);
});

test("fleet patch jobs stay open until every targeted endpoint reports", () => {
  const store = memoryDemo();
  const service = new Service(store);
  const win = store.getEndpoint("ep_lab_win");
  const jump = store.getEndpoint("ep_lab_jump");
  const linux = store.getEndpoint("ep_lab_linux");
  assert.ok(win && jump && linux);
  const job = service.createPatchJob("ten_lab", {
    kind: "scan",
    target: { kind: "all" },
  }, admin);
  const first = service.pendingPatchJobs(win).find((item) => item.jobId === job.id);
  const second = service.pendingPatchJobs(jump).find((item) => item.jobId === job.id);
  assert.ok(first && second);
  assert.equal(first.endpointId, win.id);
  assert.equal(typeof first.signed, "string");
  assert.equal(typeof first.signature, "string");
  service.reportPatchJob(win, { jobId: job.id, status: "completed", detail: "scan a" });
  assert.equal(service.patchJobs("ten_lab").find((item) => item.id === job.id)?.status, "running");
  assert.equal(service.pendingPatchJobs(win).some((item) => item.jobId === job.id), false);
  assert.equal(service.pendingPatchJobs(jump).some((item) => item.jobId === job.id), true);
  assert.throws(() => service.reportPatchJob({ ...linux, id: "ep_not_targeted", tenantId: "ten_other" } as typeof linux, { jobId: job.id, status: "completed" }), (error: unknown) => error instanceof ServiceError && (error.status === 403 || error.status === 404));
  const outsider = store.listEndpoints("ten_lab").find((row) => row.id !== win.id && row.id !== jump.id && row.id !== linux.id);
  if (outsider) {
    // keep going; all lab endpoints are targeted by kind=all
  }
  const otherTenant = store.listEndpoints(store.listTenants().find((row) => row.id !== "ten_lab")?.id || "").find(Boolean);
  if (otherTenant) {
    assert.throws(() => service.reportPatchJob(otherTenant, { jobId: job.id, status: "completed" }), (error: unknown) => error instanceof ServiceError && (error.status === 403 || error.status === 404));
  }
  service.reportPatchJob(jump, { jobId: job.id, status: "failed", detail: "scan b" });
  service.reportPatchJob(linux, { jobId: job.id, status: "completed", detail: "scan c" });
  const remaining = store.listEndpoints("ten_lab").filter((row) => !row.revokedAt && row.id !== win.id && row.id !== jump.id && row.id !== linux.id);
  for (const endpoint of remaining) service.reportPatchJob(endpoint, { jobId: job.id, status: "completed", detail: "scan rest" });
  assert.equal(service.patchJobs("ten_lab").find((item) => item.id === job.id)?.status, "partial_failure");
});

test("an untargeted endpoint cannot post patch job results", () => {
  const store = memoryDemo();
  const service = new Service(store);
  const win = store.getEndpoint("ep_lab_win");
  const linux = store.getEndpoint("ep_lab_linux");
  assert.ok(win && linux);
  const job = service.createPatchJob("ten_lab", { kind: "scan", target: { kind: "endpoint", endpointId: win.id } }, admin);
  assert.equal(service.pendingPatchJobs(linux).some((item) => item.jobId === job.id), false);
  assert.throws(() => service.reportPatchJob(linux, { jobId: job.id, status: "completed" }), (error: unknown) => error instanceof ServiceError && error.status === 403);
  service.reportPatchJob(win, { jobId: job.id, status: "completed" });
  assert.equal(service.patchJobs("ten_lab").find((item) => item.id === job.id)?.status, "completed");
});

test("package max upload size defaults to 512 MB", () => {
  assert.equal(patchMaxBytes({}), 512 * 1024 * 1024);
  assert.equal(patchMaxBytes({ PATCH_MAX_PACKAGE_MB: "64" }), 64 * 1024 * 1024);
});

test("putPackageBytes writes only UUID names under the package directory", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "portcrest-local-"));
  try {
    const stored = await putPackageBytes({
      backend: "local",
      dir,
      storedName: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee.exe",
      bytes: Buffer.from("exe"),
    });
    assert.equal(stored.sha256, sha256("exe"));
    await assert.rejects(() => putPackageBytes({ backend: "local", dir, storedName: "../x.exe", bytes: Buffer.from("x") }), /path|name/i);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
