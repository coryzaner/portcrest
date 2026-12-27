import assert from "node:assert/strict";
import test from "node:test";
import { createLimiter, readLimited, SENSITIVE_BODY_LIMIT, bodyLimit } from "../src/limit.js";
import { handle } from "../src/http.js";
import { verifyCanonical } from "../src/signing.js";
import { Service } from "../src/service.js";
import { memoryDemo } from "../src/store.js";

const actor = { label: "Dev Viewer", kind: "person" as const, memberId: "sample-admin", stage: "production" as const, role: "admin" as const };

test("sensitive routes use the smaller body cap", () => {
  assert.equal(bodyLimit("/api/v1/enroll"), SENSITIVE_BODY_LIMIT);
  assert.equal(bodyLimit("/api/v1/agent/unlock"), SENSITIVE_BODY_LIMIT);
  assert.equal(bodyLimit("/api/v1/auth/entra/start"), SENSITIVE_BODY_LIMIT);
  assert.ok(bodyLimit("/api/v1/agent/events") > SENSITIVE_BODY_LIMIT);
  assert.equal(bodyLimit("/api/v1/agent/events"), 256 * 1024);
});

test("the gateway reader stops once the cap is passed", async () => {
  async function* chunks() {
    yield Buffer.alloc(20);
    yield Buffer.alloc(20);
  }
  await assert.rejects(readLimited(chunks(), 30), /too large/);
  const small = await readLimited((async function* () { yield Buffer.from("ok"); })(), 30);
  assert.equal(small.toString(), "ok");
});

test("enrollment and unlock attempts are rate limited", async () => {
  const enroll = createLimiter(2, 60_000);
  const auth = createLimiter(2, 60_000);
  const unlock = createLimiter(2, 60_000);
  const limited = { enroll, auth, unlock };
  const body = JSON.stringify({ hostname: "pc", os: "linux", osVersion: "", agentVersion: "", csrPem: "" });
  const call = () => handle(new Request("https://console.example/api/v1/enroll", { method: "POST", headers: { "content-type": "application/json" }, body }), { clientIp: "203.0.113.5", limiters: limited });
  assert.equal((await call()).status, 401);
  assert.equal((await call()).status, 401);
  assert.equal((await call()).status, 429);
  const oversized = await handle(new Request("https://console.example/api/v1/enroll", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: "x".repeat(SENSITIVE_BODY_LIMIT + 10),
  }), { clientIp: "203.0.113.9", limiters: { enroll: createLimiter(5, 60_000), auth, unlock } });
  assert.equal(oversized.status, 413);
});

test("an approver cannot approve or issue access for their own account", async () => {
  const store = memoryDemo();
  const service = new Service(store);
  const self = { ...actor, email: "finance@example.com", sid: "S-1-5-21-111-222-333-1101" };
  await assert.rejects(() => service.approve("ten_northwind", "gr_pending", 30, self, "production"), /own account/);
  await assert.rejects(() => service.issueGrant("ten_northwind", {
    endpointId: "ep_nw_fin", vendorId: "0b0d", productId: "5501", serial: "TEMP-9", className: "storage",
    subjectSid: "S-1-5-21-111-222-333-1101", reason: "Need a drive",
  }, self, "production"), /own account/);
  const granted = await service.issueGrant("ten_northwind", {
    endpointId: "ep_nw_fin", vendorId: "0b0d", productId: "5501", serial: "TEMP-8", className: "storage",
    subjectUpn: "plant@example.com", reason: "Need a drive",
  }, actor, "production");
  assert.equal(granted.status, "approved");
  assert.match(granted.code, /^v1\./);
});

test("an auditor cannot approve, deny, or issue access", async () => {
  const store = memoryDemo();
  const service = new Service(store);
  const auditor = { ...actor, role: "auditor" as const, email: "auditor@example.com" };
  await assert.rejects(() => service.approve("ten_northwind", "gr_pending", 30, auditor, "production"), /role|approvals:decide/);
  await assert.rejects(() => service.deny("ten_northwind", "gr_pending", auditor, "production"), /role|approvals:decide/);
  await assert.rejects(() => service.issueGrant("ten_northwind", {
    endpointId: "ep_nw_fin", vendorId: "0b0d", productId: "5501", serial: "TEMP-AUD", className: "storage",
    subjectUpn: "plant@example.com", reason: "Need a drive",
  }, auditor, "production"), /role/);
  assert.equal(store.getGrant("gr_pending")?.status, "pending");
});

test("offline unlock locks out after five failures", () => {
  const store = memoryDemo();
  const service = new Service(store);
  const endpoint = store.getEndpoint("ep_lab_win");
  assert.ok(endpoint);
  for (let attempt = 0; attempt < 5; attempt += 1) {
    assert.throws(() => service.reportUnlock(endpoint, { code: "v1.bad.bad", vendorId: "0b0d", productId: "5501", serial: "NO", className: "storage" }), /complete|match|used/);
  }
  assert.throws(() => service.reportUnlock(endpoint, { code: "v1.bad.bad", vendorId: "0b0d", productId: "5501", serial: "NO", className: "storage" }), /Too many unlock attempts/);
});

test("agent policy snapshots are signed and a changed snapshot is rejected", () => {
  const store = memoryDemo();
  const service = new Service(store);
  const endpoint = store.getEndpoint("ep_nw_fin");
  assert.ok(endpoint);
  const policy = service.agentPolicy(endpoint);
  assert.equal(verifyCanonical(policy.signed, policy.signature), true);
  assert.equal(policy.signed.includes("unlockKey"), false);
  const tampered = policy.signed.replace("block", "allow");
  assert.notEqual(tampered, policy.signed);
  assert.equal(verifyCanonical(tampered, policy.signature), false);
});
