import assert from "node:assert/strict";
import test from "node:test";
import { handle } from "../src/http.js";
import { sealSession } from "../src/session.js";
import { Service, ServiceError } from "../src/service.js";
import { memoryDemo } from "../src/store.js";

const adminOutsideGroup = {
  label: "Tenant Admin",
  kind: "person" as const,
  memberId: "admin-not-in-approvers",
  email: "admin-not-in-approvers@example.com",
  stage: "production" as const,
  role: "admin" as const,
};

const approverOutsideGroup = {
  ...adminOutsideGroup,
  label: "Approver",
  memberId: "approver-not-in-group",
  email: "approver-not-in-group@example.com",
  role: "approver" as const,
};

test("an admin outside the approvers group can approve a USB request", async () => {
  const store = memoryDemo();
  const service = new Service(store);
  const grant = await service.approve("ten_northwind", "gr_pending", 30, adminOutsideGroup, "production", "Approved by tenant admin");
  assert.equal(grant.status, "approved");
  assert.equal(store.getGrant("gr_pending")?.status, "approved");
  assert.equal(store.listEvents("ten_northwind").some((event) => event.type === "jit.approved" && event.grantId === "gr_pending"), true);
});

test("an admin outside the approvers group can deny a USB request", async () => {
  const store = memoryDemo();
  const service = new Service(store);
  const grant = await service.deny("ten_northwind", "gr_pending", adminOutsideGroup, "production", "Denied by tenant admin");
  assert.equal(grant.status, "denied");
  assert.equal(store.listEvents("ten_northwind").some((event) => event.type === "jit.denied" && event.grantId === "gr_pending"), true);
});

test("an admin can revoke active temporary USB access", async () => {
  const store = memoryDemo();
  const service = new Service(store);
  const grant = await service.revokeGrant("ten_lab", "gr_approved", adminOutsideGroup, "Revoked after the visit");
  assert.equal(grant.status, "expired");
  assert.equal(store.getGrant("gr_approved")?.code, "");
  assert.equal(store.listEvents("ten_lab").some((event) => event.type === "jit.ended" && event.grantId === "gr_approved"), true);
});

test("an approver outside the approvers group still cannot approve", async () => {
  const store = memoryDemo();
  const service = new Service(store);
  await assert.rejects(
    () => service.approve("ten_northwind", "gr_pending", 30, approverOutsideGroup, "production"),
    (error: unknown) => error instanceof ServiceError && error.status === 403 && /approvers group/.test(error.message),
  );
  assert.equal(store.getGrant("gr_pending")?.status, "pending");
});

test("an admin can approve a manager-routed USB request", async () => {
  const store = memoryDemo();
  const service = new Service(store);
  const policy = store.getPolicy("pol_nw");
  assert.ok(policy);
  policy.document.jit.approval = "manager";
  store.updatePolicy(policy);
  const endpoint = store.getEndpoint("ep_nw_fin");
  assert.ok(endpoint);
  const grant = service.requestAccess(endpoint, {
    vendorId: "0b0d", productId: "5501", serial: "ADMIN-MGR-1", className: "storage",
    reason: "Need a drive today", subjectUpn: "finance@example.com", minutes: 30,
  });
  assert.equal(grant.approvalRoute, "manager");
  const approved = await service.approve("ten_northwind", grant.id, 30, adminOutsideGroup, "production");
  assert.equal(approved.status, "approved");
});

test("an admin still cannot approve their own USB request", async () => {
  const store = memoryDemo();
  const service = new Service(store);
  const self = { ...adminOutsideGroup, email: "finance@example.com", sid: "S-1-5-21-111-222-333-1101" };
  await assert.rejects(
    () => service.approve("ten_northwind", "gr_pending", 30, self, "production"),
    /own/,
  );
  assert.equal(store.getGrant("gr_pending")?.status, "pending");
});

test("HTTP lets an Entra admin approve without joining the approvers group", async () => {
  const previous = { auth: process.env.USBC_AUTH, stage: process.env.USBC_STAGE, tenant: process.env.ENTRA_TENANT_ID };
  process.env.USBC_AUTH = "entra";
  process.env.USBC_STAGE = "preview";
  process.env.ENTRA_TENANT_ID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
  try {
    const { storeFor } = await import("../src/store.js");
    const store = await storeFor("preview");
    store.insertMembership({ id: "mem_admin_approve", tenantId: "ten_northwind", memberId: "oid-admin-approve", role: "admin" });
    const cookie = sealSession({
      oid: "oid-admin-approve",
      name: "Northwind Admin",
      email: "nw-admin@example.com",
      tid: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
      exp: Math.floor(Date.now() / 1000) + 3600,
      roles: ["admin"],
    });
    const pending = store.getGrant("gr_pending");
    if (pending && pending.status !== "pending") {
      pending.status = "pending";
      pending.decidedAt = "";
      pending.expiresAt = "";
      pending.approver = "";
      pending.code = "";
      store.updateGrant(pending);
    }
    const response = await handle(new Request("https://console.example/api/v1/grants/approve", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json",
        "sec-fetch-site": "same-origin",
        cookie: `usbc_session=${cookie}; usbc_tenant=ten_northwind`,
      },
      body: JSON.stringify({ tenantId: "ten_northwind", grantId: "gr_pending", minutes: 30 }),
    }));
    assert.equal(response.status, 200);
    const body = await response.json() as { grant?: { status?: string } };
    assert.equal(body.grant?.status, "approved");
  } finally {
    if (previous.auth === undefined) delete process.env.USBC_AUTH; else process.env.USBC_AUTH = previous.auth;
    if (previous.stage === undefined) delete process.env.USBC_STAGE; else process.env.USBC_STAGE = previous.stage;
    if (previous.tenant === undefined) delete process.env.ENTRA_TENANT_ID; else process.env.ENTRA_TENANT_ID = previous.tenant;
  }
});
