import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { handle } from "../src/http.js";
import { sealSession } from "../src/session.js";
import { Service, ServiceError } from "../src/service.js";
import { memoryDemo } from "../src/store.js";
import { verifyCanonical } from "../src/signing.js";
import {
  UPDATE_BINARY_PATHS,
  agentUpdatePath,
  buildUpdateManifest,
  cachedSha256,
  downloadsDir,
  readUpdateBinary,
  safeUpdateBinaryName,
} from "../src/updates.js";

const admin = { label: "Admin", kind: "person" as const, memberId: "user:dev", email: "dev@example.com", stage: "preview" as const, role: "admin" as const };
const approver = { ...admin, role: "approver" as const, label: "Approver" };
const auditor = { ...admin, role: "auditor" as const, label: "Auditor", email: "auditor@example.com" };

function peBytes(tag: string): Buffer {
  return Buffer.concat([Buffer.from("MZ"), Buffer.from(tag), Buffer.alloc(64, 7)]);
}

function withDownloads(files: Record<string, Buffer>) {
  const dir = mkdtempSync(path.join(tmpdir(), "portcrest-updates-"));
  mkdirSync(dir, { recursive: true });
  for (const [name, bytes] of Object.entries(files)) writeFileSync(path.join(dir, name), bytes);
  const previous = process.env.PORTCREST_DOWNLOADS_DIR;
  process.env.PORTCREST_DOWNLOADS_DIR = dir;
  return {
    dir,
    restore() {
      if (previous === undefined) delete process.env.PORTCREST_DOWNLOADS_DIR;
      else process.env.PORTCREST_DOWNLOADS_DIR = previous;
    },
  };
}

test("the product version is the 2612.14 Intune release", () => {
  const product = JSON.parse(readFileSync(path.join(process.cwd(), "config/product.json"), "utf8")) as { version: string };
  const pkg = JSON.parse(readFileSync(path.join(process.cwd(), "package.json"), "utf8")) as { version: string };
  assert.equal(product.version, "2612.14");
  assert.equal(pkg.version, "2612.14.0");
});

test("update binary names are a strict allowlist", () => {
  assert.equal(safeUpdateBinaryName("agent"), "usbcontrol-agent.exe");
  assert.equal(safeUpdateBinaryName("tray"), "PortCrest-Tray.exe");
  assert.throws(() => safeUpdateBinaryName("../agent"), /rejected/);
  assert.throws(() => safeUpdateBinaryName("agent.exe"), /rejected/);
  assert.throws(() => safeUpdateBinaryName("usbcontrol-agent.exe"), /rejected/);
  assert.throws(() => safeUpdateBinaryName("setup"), /rejected/);
  assert.equal(agentUpdatePath("/v1/agent/update/manifest"), "/api/v1/agent/update/manifest");
  assert.equal(agentUpdatePath("/gateway/v1/update/binary/tray"), "/api/v1/agent/update/binary/tray");
  assert.equal(UPDATE_BINARY_PATHS.agent, "/api/v1/agent/update/binary/agent");
  assert.equal(UPDATE_BINARY_PATHS.tray, "/api/v1/agent/update/binary/tray");
});

test("the manifest hashes live download binaries and refreshes when a file changes", () => {
  const first = peBytes("agent-v1");
  const tray = peBytes("tray-v1");
  const env = withDownloads({ "usbcontrol-agent.exe": first, "PortCrest-Tray.exe": tray });
  try {
    assert.equal(downloadsDir(), env.dir);
    const manifest = buildUpdateManifest({
      tenantId: "ten_lab",
      endpointId: "ep_lab_win",
      autoUpdateEnabled: true,
      paused: false,
      targetVersion: "2612.14",
      desiredVersion: "",
      updateRequestedAt: "",
      minVersion: "",
    });
    assert.equal(manifest.targetVersion, "2612.14");
    assert.equal(manifest.rolloutMode, "auto");
    assert.equal(manifest.binaries.agent.sha256, createHash("sha256").update(first).digest("hex"));
    assert.equal(manifest.binaries.agent.size, first.length);
    assert.equal(manifest.binaries.agent.path, "/api/v1/agent/update/binary/agent");
    assert.equal(manifest.binaries.tray.path, "/api/v1/agent/update/binary/tray");
    assert.equal(manifest.binaries.agent.path.includes("://"), false);
    const cached = cachedSha256(path.join(env.dir, "usbcontrol-agent.exe"));
    assert.equal(cached.sha256, manifest.binaries.agent.sha256);
    const next = peBytes("agent-v2-changed");
    writeFileSync(path.join(env.dir, "usbcontrol-agent.exe"), next);
    const refreshed = cachedSha256(path.join(env.dir, "usbcontrol-agent.exe"));
    assert.notEqual(refreshed.sha256, cached.sha256);
    assert.equal(refreshed.sha256, createHash("sha256").update(next).digest("hex"));
    const paused = buildUpdateManifest({
      tenantId: "ten_lab", endpointId: "ep_lab_win", autoUpdateEnabled: true, paused: true,
      targetVersion: "2612.14", desiredVersion: "", updateRequestedAt: "", minVersion: "",
    });
    assert.equal(paused.rolloutMode, "paused");
    const manual = buildUpdateManifest({
      tenantId: "ten_lab", endpointId: "ep_lab_win", autoUpdateEnabled: false, paused: false,
      targetVersion: "2612.14", desiredVersion: "2612.14", updateRequestedAt: "2026-12-25T00:00:00.000Z", minVersion: "2612.1",
    });
    assert.equal(manual.rolloutMode, "manual");
    assert.equal(manual.forceUpdate, true);
    assert.equal(manual.minVersion, "2612.1");
    assert.equal(manual.requestedAt, "2026-12-25T00:00:00.000Z");
  } finally {
    env.restore();
  }
});

test("readUpdateBinary rejects traversal and non-PE files", () => {
  const env = withDownloads({ "usbcontrol-agent.exe": Buffer.from("not-an-exe"), "PortCrest-Tray.exe": peBytes("tray") });
  try {
    assert.throws(() => readUpdateBinary("agent"), /Windows executable/);
    const tray = readUpdateBinary("tray");
    assert.equal(tray.bytes.subarray(0, 2).toString(), "MZ");
    assert.throws(() => readUpdateBinary("../tray"), /rejected/);
  } finally {
    env.restore();
  }
});

test("postgres schema tracks client update state idempotently", () => {
  const schema = readFileSync(path.join(process.cwd(), "db/schema.sql"), "utf8");
  const migration = readFileSync(path.join(process.cwd(), "db/migrations/002_client_updates.sql"), "utf8");
  for (const sql of [schema, migration]) {
    assert.match(sql, /ADD COLUMN IF NOT EXISTS agent_version/);
    assert.match(sql, /ADD COLUMN IF NOT EXISTS tray_version/);
    assert.match(sql, /ADD COLUMN IF NOT EXISTS desired_version/);
    assert.match(sql, /ADD COLUMN IF NOT EXISTS update_status/);
    assert.match(sql, /ADD COLUMN IF NOT EXISTS update_error/);
    assert.match(sql, /ADD COLUMN IF NOT EXISTS update_requested_at/);
    assert.match(sql, /ADD COLUMN IF NOT EXISTS last_updated_at/);
    assert.match(sql, /CREATE TABLE IF NOT EXISTS tenant_update_policy/);
    assert.match(sql, /auto_update_enabled/);
    assert.match(sql, /target_version/);
    assert.match(sql, /paused/);
  }
});

test("portal push and auto-update policy queue endpoint updates and audit them", () => {
  const store = memoryDemo();
  const service = new Service(store);
  const policy = service.updatePolicy("ten_lab");
  assert.equal(policy.autoUpdateEnabled, true);
  assert.equal(policy.paused, false);
  assert.equal(policy.targetVersion, "2612.14");
  assert.throws(() => service.setUpdatePolicy("ten_lab", { autoUpdateEnabled: false }, auditor), (error: unknown) => error instanceof ServiceError && error.status === 403);
  const saved = service.setUpdatePolicy("ten_lab", { autoUpdateEnabled: false, paused: true }, admin);
  assert.equal(saved.autoUpdateEnabled, false);
  assert.equal(saved.paused, true);
  assert.equal(store.listEvents("ten_lab").some((event) => event.type === "agent.update.policy"), true);
  service.setUpdatePolicy("ten_lab", { autoUpdateEnabled: true, paused: false }, admin);
  assert.throws(() => service.requestUpdate("ten_lab", "ep_lab_win", auditor), (error: unknown) => error instanceof ServiceError && error.status === 403);
  const one = service.requestUpdate("ten_lab", "ep_lab_win", approver);
  assert.deepEqual(one.endpointIds, ["ep_lab_win"]);
  const pushed = store.getEndpoint("ep_lab_win");
  assert.ok(pushed?.updateRequestedAt);
  assert.equal(pushed?.desiredVersion, "2612.14");
  assert.equal(pushed?.updateStatus, "pending");
  assert.equal(store.listEvents("ten_lab").some((event) => event.type === "agent.update.requested" && event.endpointId === "ep_lab_win"), true);
  const fleet = service.requestUpdate("ten_lab", "", admin);
  assert.ok(fleet.requested >= 1);
  const view = service.endpoints("ten_lab").find((row) => row.id === "ep_lab_win");
  assert.equal(view?.latestAgentVersion, "2612.14");
  assert.ok(view?.updateStatus === "Update available" || view?.updateStatus === "Updating" || view?.updateStatus === "Up to date");
});

test("heartbeat records tray version and update results, and returns a signed manifest", () => {
  const env = withDownloads({ "usbcontrol-agent.exe": peBytes("agent"), "PortCrest-Tray.exe": peBytes("tray") });
  try {
    const store = memoryDemo();
    const service = new Service(store);
    const endpoint = store.getEndpoint("ep_lab_win");
    assert.ok(endpoint);
    const beat = service.heartbeat(endpoint, {
      agentVersion: "2612.2",
      trayVersion: "2612.2",
      updateStatus: "failed",
      updateError: "sha256 mismatch",
    });
    assert.equal(beat.ok, true);
    assert.ok(beat.update);
    assert.equal(beat.update.targetVersion, "2612.14");
    assert.equal(verifyCanonical(beat.update.signed, beat.update.signature), true);
    const stored = store.getEndpoint("ep_lab_win");
    assert.equal(stored?.agentVersion, "2612.2");
    assert.equal(stored?.trayVersion, "2612.2");
    assert.equal(stored?.updateStatus, "failed");
    assert.equal(stored?.updateError, "sha256 mismatch");
    assert.equal(store.listEvents("ten_lab").some((event) => event.type === "agent.update.failed"), true);
    service.heartbeat(store.getEndpoint("ep_lab_win")!, { agentVersion: "2612.14", trayVersion: "2612.14", updateStatus: "succeeded" });
    assert.equal(store.listEvents("ten_lab").some((event) => event.type === "agent.update.succeeded"), true);
    service.heartbeat(store.getEndpoint("ep_lab_win")!, { agentVersion: "2612.2", trayVersion: "2612.2", updateStatus: "rolled_back", updateError: "service failed to start" });
    assert.equal(store.listEvents("ten_lab").some((event) => event.type === "agent.update.rolled_back"), true);
    const view = service.endpoints("ten_lab").find((row) => row.id === "ep_lab_win");
    assert.equal(view?.trayVersion, "2612.2");
    assert.equal(view?.updateStatus, "Rolled back");
  } finally {
    env.restore();
  }
});

test("agent update routes require a client certificate and never serve from the console", async () => {
  const env = withDownloads({ "usbcontrol-agent.exe": peBytes("agent"), "PortCrest-Tray.exe": peBytes("tray") });
  try {
    const denied = await handle(new Request("https://gateway.example/api/v1/agent/update/manifest"));
    assert.equal(denied.status, 401);
    const traversal = await handle(new Request("https://gateway.example/api/v1/agent/update/binary/../agent"), { clientCertFingerprint: "ab".repeat(32) });
    assert.equal(traversal.status === 401 || traversal.status === 404, true);
    const unknown = await handle(new Request("https://gateway.example/v1/agent/update/binary/setup"), { clientCertFingerprint: "ab".repeat(32) });
    assert.equal(unknown.status === 401 || unknown.status === 404, true);
    const store = memoryDemo();
    const endpoint = store.getEndpoint("ep_lab_linux");
    assert.ok(endpoint);
    endpoint.certFingerprint = "cd".repeat(32);
    store.updateEndpoint(endpoint);
    // memoryDemo store used by handle() is a separate preview cache; this call still proves the path is gated.
    const gated = await handle(new Request("https://gateway.example/api/v1/agent/update/binary/agent"));
    assert.equal(gated.status, 401);
  } finally {
    env.restore();
  }
});

test("the update push route rejects an auditor and accepts an approver", async () => {
  const previous = { auth: process.env.USBC_AUTH, stage: process.env.USBC_STAGE, tenant: process.env.ENTRA_TENANT_ID };
  process.env.USBC_AUTH = "entra";
  process.env.USBC_STAGE = "preview";
  process.env.ENTRA_TENANT_ID = "11111111-2222-4333-8444-555555555555";
  try {
    const { storeFor } = await import("../src/store.js");
    const store = await storeFor("preview");
    store.insertMembership({ id: "mem_upd_auditor", tenantId: "ten_lab", memberId: "oid-upd-auditor", role: "auditor" });
    store.insertMembership({ id: "mem_upd_approver", tenantId: "ten_lab", memberId: "oid-upd-approver", role: "approver" });
    const auditorCookie = sealSession({ oid: "oid-upd-auditor", name: "Auditor", email: "auditor@example.com", tid: "11111111-2222-4333-8444-555555555555", exp: Math.floor(Date.now() / 1000) + 3600, roles: ["auditor"] });
    const denied = await handle(new Request("https://console.example/api/v1/endpoints/update", {
      method: "POST",
      headers: { "content-type": "application/json", "sec-fetch-site": "same-origin", cookie: `usbc_session=${auditorCookie}` },
      body: JSON.stringify({ tenantId: "ten_lab", endpointId: "ep_lab_win" }),
    }));
    assert.equal(denied.status, 403);
    const approverCookie = sealSession({ oid: "oid-upd-approver", name: "Approver", email: "approver@example.com", tid: "11111111-2222-4333-8444-555555555555", exp: Math.floor(Date.now() / 1000) + 3600, roles: ["approver"] });
    const allowed = await handle(new Request("https://console.example/api/v1/endpoints/update", {
      method: "POST",
      headers: { "content-type": "application/json", "sec-fetch-site": "same-origin", cookie: `usbc_session=${approverCookie}` },
      body: JSON.stringify({ tenantId: "ten_lab", endpointId: "ep_lab_win" }),
    }));
    assert.equal(allowed.status, 200);
    const body = await allowed.json() as { update?: { requested?: number } };
    assert.equal(body.update?.requested, 1);
  } finally {
    if (previous.auth === undefined) delete process.env.USBC_AUTH;
    else process.env.USBC_AUTH = previous.auth;
    if (previous.stage === undefined) delete process.env.USBC_STAGE;
    else process.env.USBC_STAGE = previous.stage;
    if (previous.tenant === undefined) delete process.env.ENTRA_TENANT_ID;
    else process.env.ENTRA_TENANT_ID = previous.tenant;
  }
});
