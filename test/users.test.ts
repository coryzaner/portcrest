import assert from "node:assert/strict";
import test from "node:test";
import { handle } from "../src/http.js";
import { visibleNav } from "../components/ops/nav.js";
import { sealSession } from "../src/session.js";
import { Service, ServiceError } from "../src/service.js";
import { memoryDemo } from "../src/store.js";

const admin = { label: "Dev Viewer", kind: "person" as const, memberId: "user:dev", email: "admin@example.com", stage: "preview" as const, role: "admin" as const };
const viewer = { ...admin, role: "viewer" as const, memberId: "user:viewer", label: "Viewer" };

test("admin navigation includes a Users section", () => {
  const items = visibleNav("admin").flatMap((group) => group.items.map((item) => item.href));
  assert.equal(items.includes("/users"), true);
  assert.equal(visibleNav("viewer").flatMap((group) => group.items.map((item) => item.href)).includes("/users"), false);
});

test("the Users list includes directory people, memberships, and approval capability", () => {
  const store = memoryDemo();
  const service = new Service(store);
  const pack = service.listConsoleUsers("ten_northwind", admin);
  const finance = pack.users.find((row) => row.upn === "finance@example.com" || row.email === "finance@example.com");
  assert.ok(finance);
  assert.equal(finance?.name.includes("Finance") || finance?.name === "Finance user", true);
  assert.match(finance?.source || "", /Entra|Directory|Sample/i);
  const signedIn = pack.users.find((row) => row.memberId === "user:dev");
  assert.ok(signedIn);
  assert.equal(signedIn?.role, "admin");
  assert.equal(signedIn?.canApprove, true);
  assert.equal(pack.localAuth, false);
});

test("admins can grant and revoke console roles and the change is audited", () => {
  const store = memoryDemo();
  const service = new Service(store);
  const saved = service.saveConsoleUserRole("ten_lab", { memberId: "usr_lab", email: "lab@example.com", role: "approver" }, admin);
  assert.equal(saved.role, "approver");
  assert.equal(saved.canApprove, true);
  assert.equal(store.membership("ten_lab", "usr_lab")?.role, "approver");
  assert.equal(store.listEvents("ten_lab").some((event) => event.type === "rbac.assigned" && event.detail.includes("usr_lab") || event.detail.includes("lab@example.com")), true);
  const revoked = service.saveConsoleUserRole("ten_lab", { memberId: "usr_lab", email: "lab@example.com", role: "viewer" }, admin);
  assert.equal(revoked.role, "viewer");
  assert.equal(revoked.canApprove, false);
});

test("viewers cannot list or change console users", () => {
  const store = memoryDemo();
  store.insertMembership({ id: "mem_view_users", tenantId: "ten_lab", memberId: "user:viewer", role: "viewer" });
  const service = new Service(store);
  assert.throws(() => service.listConsoleUsers("ten_lab", viewer), (error: unknown) => error instanceof ServiceError && error.status === 403);
  assert.throws(() => service.saveConsoleUserRole("ten_lab", { memberId: "usr_lab", role: "admin" }, viewer), (error: unknown) => error instanceof ServiceError && error.status === 403);
});

test("the last administrator cannot be demoted", () => {
  const store = memoryDemo();
  const service = new Service(store);
  assert.throws(
    () => service.saveConsoleUserRole("ten_lab", { memberId: "user:dev", email: "admin@example.com", role: "viewer" }, admin),
    /at least one administrator/,
  );
  assert.equal(store.membership("ten_lab", "user:dev")?.role, "admin");
});

test("Users API stays tenant scoped and admin only", async () => {
  const previous = { auth: process.env.USBC_AUTH, stage: process.env.USBC_STAGE, tenant: process.env.ENTRA_TENANT_ID };
  process.env.USBC_AUTH = "entra";
  process.env.USBC_STAGE = "preview";
  process.env.ENTRA_TENANT_ID = "11111111-2222-4333-8444-555555555555";
  try {
    const { storeFor } = await import("../src/store.js");
    const store = await storeFor("preview");
    store.insertMembership({ id: "mem_users_admin", tenantId: "ten_lab", memberId: "oid-users-admin", role: "admin" });
    store.insertMembership({ id: "mem_users_view", tenantId: "ten_lab", memberId: "oid-users-view", role: "viewer" });
    const adminCookie = sealSession({ oid: "oid-users-admin", name: "Admin", email: "admin@example.com", tid: "11111111-2222-4333-8444-555555555555", exp: Math.floor(Date.now() / 1000) + 3600, roles: ["admin"] });
    const viewerCookie = sealSession({ oid: "oid-users-view", name: "Viewer", email: "viewer@example.com", tid: "11111111-2222-4333-8444-555555555555", exp: Math.floor(Date.now() / 1000) + 3600, roles: ["viewer"] });
    const listed = await handle(new Request("https://console.example/api/v1/users?tenant=ten_lab", {
      headers: { accept: "application/json", cookie: `usbc_session=${adminCookie}` },
    }));
    assert.equal(listed.status, 200);
    const body = await listed.json() as { users?: { memberId: string }[] };
    assert.equal(Array.isArray(body.users), true);
    const denied = await handle(new Request("https://console.example/api/v1/users?tenant=ten_lab", {
      headers: { accept: "application/json", cookie: `usbc_session=${viewerCookie}` },
    }));
    assert.equal(denied.status, 403);
    const cross = await handle(new Request("https://console.example/api/v1/users?tenant=ten_northwind", {
      headers: { accept: "application/json", cookie: `usbc_session=${adminCookie}` },
    }));
    assert.equal(cross.status, 403);
    const mutate = await handle(new Request("https://console.example/api/v1/users/role", {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json", "sec-fetch-site": "same-origin", cookie: `usbc_session=${viewerCookie}` },
      body: JSON.stringify({ tenantId: "ten_lab", memberId: "usr_lab", role: "admin" }),
    }));
    assert.equal(mutate.status, 403);
  } finally {
    if (previous.auth === undefined) delete process.env.USBC_AUTH; else process.env.USBC_AUTH = previous.auth;
    if (previous.stage === undefined) delete process.env.USBC_STAGE; else process.env.USBC_STAGE = previous.stage;
    if (previous.tenant === undefined) delete process.env.ENTRA_TENANT_ID; else process.env.ENTRA_TENANT_ID = previous.tenant;
  }
});
