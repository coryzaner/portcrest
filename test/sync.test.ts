import assert from "node:assert/strict";
import test from "node:test";
import { handle } from "../src/http.js";
import { sealSession } from "../src/session.js";
import { Service, ServiceError } from "../src/service.js";
import { memoryDemo, storeFor } from "../src/store.js";
import { verifyCanonical } from "../src/signing.js";

const admin = { label: "Admin", kind: "person" as const, memberId: "user:dev", email: "dev@example.com", stage: "preview" as const, role: "admin" as const };
const approver = { ...admin, role: "approver" as const, label: "Approver" };
const auditor = { ...admin, role: "auditor" as const, label: "Auditor", email: "auditor@example.com" };
const manager = { ...admin, role: "manager" as const, label: "Manager" };

test("policy sync bumps the generation, records an audit event, and rejects auditors", () => {
  const store = memoryDemo();
  const service = new Service(store);
  const before = store.getEndpoint("ep_lab_linux");
  assert.ok(before);
  const generation = before.syncGeneration || 0;
  assert.throws(() => service.requestSync("ten_lab", "ep_lab_linux", auditor), (error: unknown) => error instanceof ServiceError && error.status === 403);
  assert.equal(store.getEndpoint("ep_lab_linux")?.syncGeneration, generation);
  assert.throws(() => service.requestSync("ten_lab", "", manager), (error: unknown) => error instanceof ServiceError && error.status === 403);
  const one = service.requestSync("ten_lab", "ep_lab_linux", approver);
  assert.deepEqual(one.endpointIds, ["ep_lab_linux"]);
  assert.equal(store.getEndpoint("ep_lab_linux")?.syncGeneration, generation + 1);
  const events = store.listEvents("ten_lab").filter((event) => event.type === "endpoint.sync_requested" && event.endpointId === "ep_lab_linux");
  assert.equal(events.length, 1);
  const fleet = service.requestSync("ten_lab", "", admin);
  assert.ok(fleet.requested >= 1);
  assert.equal(store.listEvents("ten_lab").filter((event) => event.type === "endpoint.sync_requested").length, 1 + fleet.requested);
  assert.equal(store.getEndpoint("ep_lab_linux")?.syncGeneration, generation + 2);
});

test("a matching heartbeat clears sync pending and a mismatch stays stale", () => {
  const store = memoryDemo();
  const service = new Service(store);
  const endpoint = store.getEndpoint("ep_lab_jump");
  assert.ok(endpoint);
  assert.equal(service.endpoints("ten_lab").find((row) => row.id === "ep_lab_jump")?.syncStatus, "Sync Pending");
  const view = service.endpoints("ten_lab").find((row) => row.id === "ep_lab_linux");
  assert.ok(view);
  assert.equal(view.syncStatus, "Synced");
  service.requestSync("ten_lab", "ep_lab_linux", admin);
  assert.equal(service.endpoints("ten_lab").find((row) => row.id === "ep_lab_linux")?.syncStatus, "Sync Pending");
  const pending = store.getEndpoint("ep_lab_linux");
  assert.ok(pending);
  assert.throws(() => service.heartbeat(pending, { appliedPolicyHash: "not-the-policy", appliedPolicyVersion: 1, syncGeneration: pending.syncGeneration }), /hash does not match/);
  assert.equal(service.endpoints("ten_lab").find((row) => row.id === "ep_lab_linux")?.syncStatus, "Sync Pending");
  const expected = service.endpoints("ten_lab").find((row) => row.id === "ep_lab_linux");
  assert.ok(expected);
  service.heartbeat(store.getEndpoint("ep_lab_linux")!, { appliedPolicyHash: expected.expectedPolicyHash, appliedPolicyVersion: expected.expectedPolicyVersion, syncGeneration: expected.syncGeneration });
  const after = service.endpoints("ten_lab").find((row) => row.id === "ep_lab_linux");
  assert.equal(after?.syncStatus, "Synced");
  assert.equal(after?.updateStatus, "Up to date");
  const offline = service.endpoints("ten_northwind").find((row) => row.id === "ep_nw_fs");
  assert.equal(offline?.syncStatus, "Offline");
  assert.equal(offline?.state, "offline");
  const behind = service.endpoints("ten_northwind").find((row) => row.id === "ep_nw_plant");
  assert.equal(behind?.updateStatus, "Update available");
});

test("the signed snapshot carries the policy hash and still verifies", () => {
  const store = memoryDemo();
  const service = new Service(store);
  const endpoint = store.getEndpoint("ep_lab_linux");
  assert.ok(endpoint);
  const policy = service.agentPolicy(endpoint);
  assert.equal(verifyCanonical(policy.signed, policy.signature), true);
  assert.match(policy.policyHash, /^[a-f0-9]{64}$/);
  assert.equal(policy.signed.includes(policy.policyHash), true);
  assert.equal(policy.signed.includes("policyName"), true);
  assert.equal(policy.signed.includes("unlockKey"), false);
});

test("the sync route rejects an auditor session and accepts an approver", async () => {
  const previous = { auth: process.env.USBC_AUTH, stage: process.env.USBC_STAGE, tenant: process.env.ENTRA_TENANT_ID };
  process.env.USBC_AUTH = "entra";
  process.env.USBC_STAGE = "preview";
  process.env.ENTRA_TENANT_ID = "11111111-2222-4333-8444-555555555555";
  try {
    const store = await storeFor("preview");
    store.insertMembership({ id: "mem_sync_auditor", tenantId: "ten_lab", memberId: "oid-auditor", role: "auditor" });
    store.insertMembership({ id: "mem_sync_approver", tenantId: "ten_lab", memberId: "oid-approver", role: "approver" });
    const before = store.getEndpoint("ep_lab_linux")?.syncGeneration || 0;
    const auditorCookie = sealSession({ oid: "oid-auditor", name: "Auditor", email: "auditor@example.com", tid: "11111111-2222-4333-8444-555555555555", exp: Math.floor(Date.now() / 1000) + 3600, roles: ["auditor"] });
    const denied = await handle(new Request("https://console.example/api/v1/endpoints/sync", {
      method: "POST",
      headers: { "content-type": "application/json", "sec-fetch-site": "same-origin", cookie: `usbc_session=${auditorCookie}` },
      body: JSON.stringify({ tenantId: "ten_lab", endpointId: "ep_lab_linux" }),
    }));
    assert.equal(denied.status, 403);
    assert.equal(store.getEndpoint("ep_lab_linux")?.syncGeneration, before);
    const approverCookie = sealSession({ oid: "oid-approver", name: "Approver", email: "approver@example.com", tid: "11111111-2222-4333-8444-555555555555", exp: Math.floor(Date.now() / 1000) + 3600, roles: ["approver"] });
    const allowed = await handle(new Request("https://console.example/api/v1/endpoints/sync", {
      method: "POST",
      headers: { "content-type": "application/json", "sec-fetch-site": "same-origin", cookie: `usbc_session=${approverCookie}` },
      body: JSON.stringify({ tenantId: "ten_lab", endpointId: "ep_lab_linux" }),
    }));
    assert.equal(allowed.status, 200);
    const body = await allowed.json() as { sync?: { requested?: number } };
    assert.equal(body.sync?.requested, 1);
    assert.equal(store.getEndpoint("ep_lab_linux")?.syncGeneration, before + 1);
  } finally {
    if (previous.auth === undefined) delete process.env.USBC_AUTH;
    else process.env.USBC_AUTH = previous.auth;
    if (previous.stage === undefined) delete process.env.USBC_STAGE;
    else process.env.USBC_STAGE = previous.stage;
    if (previous.tenant === undefined) delete process.env.ENTRA_TENANT_ID;
    else process.env.ENTRA_TENANT_ID = previous.tenant;
  }
});
