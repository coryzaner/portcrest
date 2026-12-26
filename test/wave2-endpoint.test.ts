import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { handle } from "../src/http.js";
import { Service, ServiceError } from "../src/service.js";
import { memoryDemo, storeFor } from "../src/store.js";

const actor = { label: "Dev Viewer", kind: "person" as const, memberId: "user:dev", stage: "production" as const, role: "admin" as const };

test("endpoint can end its own active temporary grant", async () => {
  const store = memoryDemo();
  const service = new Service(store);
  const endpoint = store.getEndpoint("ep_lab_win");
  assert.ok(endpoint);
  const grant = service.requestAccess(endpoint, {
    vendorId: "0b0d", productId: "5501", serial: "END-OWN-1", className: "storage",
    reason: "Need the lab drive", subjectUpn: "lab@example.com", minutes: 30,
  });
  await service.approve("ten_lab", grant.id, 30, actor, "production", "Approved for the lab copy");
  const ended = service.endOwnGrant(endpoint, grant.id);
  assert.equal(ended.status, "expired");
  assert.equal(ended.code, "");
  assert.equal(store.getGrant(grant.id)?.status, "expired");
  const policy = service.agentPolicy(endpoint);
  assert.equal(policy.grants.some((row) => row.id === grant.id), false);
  const tracked = policy.accessRequests.find((row) => row.id === grant.id);
  assert.ok(tracked);
  assert.equal(tracked.status, "expired");
  assert.equal(tracked.decisionComment, "Approved for the lab copy");
  assert.ok(store.listEvents("ten_lab").some((event) => event.type === "jit.ended" && event.grantId === grant.id));
});

test("endpoint cannot end another endpoint or tenant grant", async () => {
  const store = memoryDemo();
  const service = new Service(store);
  const owner = store.getEndpoint("ep_nw_fin");
  const otherSameTenant = store.getEndpoint("ep_nw_plant");
  const otherTenant = store.getEndpoint("ep_lab_win");
  assert.ok(owner && otherSameTenant && otherTenant);
  const grant = service.requestAccess(owner, {
    vendorId: "1a2b", productId: "1001", serial: "END-CROSS-1", className: "storage",
    reason: "Need the archive drive", subjectUpn: "finance@example.com", minutes: 30,
  });
  await service.approve("ten_northwind", grant.id, 30, actor, "production", "ok");
  assert.throws(() => service.endOwnGrant(otherSameTenant, grant.id), (error: unknown) => error instanceof ServiceError && (error.status === 403 || error.status === 404));
  assert.throws(() => service.endOwnGrant(otherTenant, grant.id), (error: unknown) => error instanceof ServiceError && (error.status === 403 || error.status === 404));
  assert.equal(store.getGrant(grant.id)?.status, "approved");
});

test("agent policy lists this endpoint request status and admin comment", async () => {
  const store = memoryDemo();
  const service = new Service(store);
  const endpoint = store.getEndpoint("ep_lab_win");
  assert.ok(endpoint);
  const grant = service.requestAccess(endpoint, {
    vendorId: "0781", productId: "5581", serial: "TRACK-1", className: "storage",
    reason: "Copy a report", subjectUpn: "lab@example.com", minutes: 45,
  });
  await service.deny("ten_lab", grant.id, actor, "production", "Use the encrypted lab drive");
  const policy = service.agentPolicy(endpoint);
  const tracked = policy.accessRequests.find((row) => row.id === grant.id);
  assert.ok(tracked);
  assert.equal(tracked.status, "denied");
  assert.equal(tracked.decisionComment, "Use the encrypted lab drive");
  assert.equal(tracked.serial, "TRACK-1");
  const foreign = service.agentPolicy(store.getEndpoint("ep_nw_fin")!);
  assert.equal(foreign.accessRequests.some((row) => row.id === grant.id), false);
});

test("agent end-early HTTP route is scoped to the authenticated endpoint", async () => {
  const previous = process.env.USBC_STAGE;
  process.env.USBC_STAGE = "preview";
  try {
    const store = await storeFor("preview");
    const service = new Service(store);
    const endpoint = store.getEndpoint("ep_lab_win");
    const other = store.getEndpoint("ep_nw_fin");
    assert.ok(endpoint && other);
    const ownerToken = "agent-token-end-own";
    const otherToken = "agent-token-end-other";
    const ownerFp = "11".repeat(32);
    const otherFp = "22".repeat(32);
    endpoint.tokenHash = createHash("sha256").update(ownerToken).digest("hex");
    endpoint.tokenExpiresAt = new Date(Date.now() + 3600_000).toISOString();
    endpoint.certFingerprint = ownerFp;
    store.updateEndpoint(endpoint);
    other.tokenHash = createHash("sha256").update(otherToken).digest("hex");
    other.tokenExpiresAt = new Date(Date.now() + 3600_000).toISOString();
    other.certFingerprint = otherFp;
    store.updateEndpoint(other);
    const grant = service.requestAccess(endpoint, {
      vendorId: "0b0d", productId: "5501", serial: "HTTP-END-1", className: "storage",
      reason: "Need files", subjectUpn: "lab@example.com", minutes: 30,
    });
    await service.approve("ten_lab", grant.id, 30, actor, "preview");
    const denied = await handle(new Request("https://127.0.0.1:8443/api/v1/agent/access/end", {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${otherToken}` },
      body: JSON.stringify({ grantId: grant.id }),
    }), { clientCertFingerprint: otherFp });
    assert.equal(denied.status === 401 || denied.status === 403 || denied.status === 404, true);
    assert.equal(store.getGrant(grant.id)?.status, "approved");
    const ok = await handle(new Request("https://127.0.0.1:8443/api/v1/agent/access/end", {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${ownerToken}` },
      body: JSON.stringify({ grantId: grant.id }),
    }), { clientCertFingerprint: ownerFp });
    assert.equal(ok.status, 200);
    const body = await ok.json() as { status?: string };
    assert.equal(body.status, "expired");
  } finally {
    if (previous === undefined) delete process.env.USBC_STAGE;
    else process.env.USBC_STAGE = previous;
  }
});
