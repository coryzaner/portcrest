import assert from "node:assert/strict";
import test from "node:test";
import { cloudflareAccessRole, primaryRole, roleAllows, rolesFromClaim, sameOriginWrite, tenantAllowed } from "../src/auth.js";
import { graphNextLink } from "../src/graph.js";
import { organizationFor } from "../src/http.js";
import { openSession, sealSession } from "../src/session.js";
import { Service } from "../src/service.js";
import { MemoryStore, type Tenant } from "../src/store.js";

const tenant = (id: string, name: string): Tenant => ({ id, name, createdAt: "", entraTenantId: "", adBaseDn: "", setupDismissed: false });

test("tenant allowlist is the configured directory plus any extras", () => {
  const env = { ENTRA_TENANT_ID: "aaa", ENTRA_TENANT_ALLOWLIST: "bbb, aaa" } as NodeJS.ProcessEnv;
  assert.equal(tenantAllowed("aaa", env), true);
  assert.equal(tenantAllowed("bbb", env), true);
  assert.equal(tenantAllowed("ccc", env), false);
  assert.equal(tenantAllowed("aaa", {} as NodeJS.ProcessEnv), false);
});

test("console roles come from the app role claim", () => {
  assert.deepEqual(rolesFromClaim(["USBControl.Admin"]), ["admin"]);
  assert.deepEqual(rolesFromClaim("USBControl.Approver"), ["approver"]);
  assert.deepEqual(rolesFromClaim(["USBControl.Auditor"]), ["auditor"]);
  assert.deepEqual(rolesFromClaim(["USBControl.Manager"]), ["manager"]);
  assert.deepEqual(rolesFromClaim(["User.Read"]), []);
  assert.equal(primaryRole(["auditor", "approver"]), "approver");
  assert.equal(primaryRole(["auditor", "manager"]), "manager");
  assert.equal(primaryRole(["auditor"]), "auditor");
  assert.equal(primaryRole(["requester"]), "requester");
  assert.equal(primaryRole(["requester", "auditor"]), "auditor");
  assert.equal(primaryRole([]), "requester");
  assert.equal(roleAllows("admin", "admin"), true);
  assert.equal(roleAllows("approver", "approver"), true);
  assert.equal(roleAllows("approver", "admin"), false);
  assert.equal(roleAllows("auditor", "admin"), false);
  assert.equal(roleAllows("auditor", "approver"), false);
  assert.equal(roleAllows("manager", "admin"), false);
  assert.equal(roleAllows("manager", "approver"), false);
});

test("Cloudflare Access roles fail closed to requester unless the verified email is listed", () => {
  const env = {
    USBC_CF_ADMIN_EMAILS: "admin@example.com, Owner@Example.com",
    USBC_CF_OPERATOR_EMAILS: "ops@example.com, admin@example.com",
  } as NodeJS.ProcessEnv;
  assert.equal(cloudflareAccessRole("admin@example.com", env), "admin");
  assert.equal(cloudflareAccessRole("OWNER@example.com", env), "admin");
  assert.equal(cloudflareAccessRole("ops@example.com", env), "approver");
  assert.equal(cloudflareAccessRole("user@example.com", env), "requester");
  assert.equal(cloudflareAccessRole("", env), "requester");
  assert.equal(cloudflareAccessRole("admin@example.com", {} as NodeJS.ProcessEnv), "requester");
});

test("a missing Sec-Fetch-Site only trusts the configured origin or loopback", () => {
  const previous = process.env.USBC_PUBLIC_ORIGIN;
  delete process.env.USBC_PUBLIC_ORIGIN;
  const post = (origin: string, site?: string) => sameOriginWrite(new Request("http://127.0.0.1/api", {
    method: "POST",
    headers: site ? { origin, "sec-fetch-site": site } : { origin },
  }));
  try {
    assert.equal(post("http://127.0.0.1:3000"), true);
    assert.equal(post("https://evil.example"), false);
    assert.equal(post("https://console.example", "cross-site"), false);
    process.env.USBC_PUBLIC_ORIGIN = "https://console.example";
    assert.equal(post("https://console.example"), true);
    assert.equal(post("http://127.0.0.1:3000"), false);
  } finally {
    if (previous === undefined) delete process.env.USBC_PUBLIC_ORIGIN;
    else process.env.USBC_PUBLIC_ORIGIN = previous;
  }
});

test("graph next links stay on graph.microsoft.com", () => {
  assert.equal(graphNextLink(undefined), undefined);
  assert.equal(graphNextLink("https://graph.microsoft.com/v1.0/groups?$skiptoken=1")?.startsWith("https://graph.microsoft.com/"), true);
  assert.throws(() => graphNextLink("https://evil.example/steal"), /will not follow/);
  assert.throws(() => graphNextLink("http://graph.microsoft.com/v1.0/groups"), /will not follow/);
});

test("the organization cookie cannot select an organization the user is not in", () => {
  const store = new MemoryStore(false);
  store.insertTenant(tenant("ten_a", "A"));
  store.insertTenant(tenant("ten_b", "B"));
  store.insertMembership({ id: "m1", tenantId: "ten_a", memberId: "oid-1", role: "admin" });
  const viewer = {
    label: "A", kind: "person" as const, stage: "production" as const, simulated: false,
    mode: "entra" as const, memberId: "oid-1", email: "a@example.com", role: "admin" as const,
  };
  assert.throws(() => organizationFor(store, viewer, "ten_b"), /not a member|organization/);
  assert.equal(organizationFor(store, viewer, "ten_a"), "ten_a");
  assert.equal(store.membership("ten_b", "oid-1"), undefined);
});

test("allow-all binds a user only to the matching Entra tenant", () => {
  const store = new MemoryStore(false);
  store.insertTenant({ ...tenant("ten_a", "A"), entraTenantId: "tid-a" });
  store.insertTenant({ ...tenant("ten_b", "B"), entraTenantId: "tid-b" });
  const viewer = {
    label: "A", kind: "person" as const, stage: "production" as const, simulated: false,
    mode: "entra" as const, memberId: "oid-1", email: "a@example.com", role: "auditor" as const, tid: "tid-a",
  };
  assert.throws(() => organizationFor(store, viewer, "ten_b", { ENTRA_ALLOW_ALL_TENANT_USERS: "1" }), /not a member|organization/);
  assert.equal(store.membership("ten_a", "oid-1")?.role, "auditor");
  assert.equal(store.membership("ten_b", "oid-1"), undefined);
  const outsider = { ...viewer, tid: "tid-c", memberId: "oid-2" };
  assert.throws(() => organizationFor(store, outsider, "", { ENTRA_ALLOW_ALL_TENANT_USERS: "true" }), /No organization/);
  assert.equal(store.listMemberships("oid-2").length, 0);
});

test("allow-all keeps a manager read-limited and off other directories", () => {
  const store = new MemoryStore(false);
  store.insertTenant({ ...tenant("ten_a", "A"), entraTenantId: "tid-a" });
  store.insertTenant({ ...tenant("ten_b", "B"), entraTenantId: "tid-b" });
  const viewer = {
    label: "Manager", kind: "person" as const, stage: "production" as const, simulated: false,
    mode: "entra" as const, memberId: "oid-m", email: "manager@example.com", role: "manager" as const, tid: "tid-a",
  };
  assert.throws(() => organizationFor(store, viewer, "ten_b", { ENTRA_ALLOW_ALL_TENANT_USERS: "1" }), /not a member|organization/);
  assert.equal(store.membership("ten_a", "oid-m")?.role, "manager");
  assert.equal(store.membership("ten_b", "oid-m"), undefined);
  const stranger = { ...viewer, memberId: "oid-z", tid: "tid-z" };
  assert.throws(() => organizationFor(store, stranger, "", { ENTRA_ALLOW_ALL_TENANT_USERS: "1" }), /No organization/);
  assert.equal(store.listMemberships("oid-z").length, 0);
});

test("a demo sign-in does not join every tenant", () => {
  const store = new MemoryStore(false);
  store.insertTenant(tenant("ten_a", "A"));
  store.insertTenant(tenant("ten_b", "B"));
  store.insertMembership({ id: "m1", tenantId: "ten_a", memberId: "user:dev", role: "admin" });
  const viewer = {
    label: "Dev", kind: "person" as const, stage: "preview" as const, simulated: true,
    mode: "demo" as const, memberId: "user:dev", email: "dev@example.com", role: "admin" as const,
  };
  assert.throws(() => organizationFor(store, viewer, "ten_b", {}), /not a member|organization/);
  assert.equal(store.membership("ten_b", "user:dev"), undefined);
});

test("an enrollment token can be redeemed once", () => {
  const store = new MemoryStore(false);
  store.insertTenant(tenant("ten_a", "A"));
  const service = new Service(store);
  const created = service.createToken("ten_a", "once");
  const first = service.enroll(created.token, { hostname: "one", os: "linux", osVersion: "", agentVersion: "", csrPem: "x" });
  assert.equal(first.endpoint.tenantId, "ten_a");
  assert.ok(first.endpoint.tokenExpiresAt);
  assert.throws(() => service.enroll(created.token, { hostname: "two", os: "linux", osVersion: "", agentVersion: "", csrPem: "x" }), /not valid/);
});

test("a session without an app role does not open", () => {
  const token = sealSession({ oid: "1", name: "n", email: "e@example.com", tid: "t", exp: Math.floor(Date.now() / 1000) + 3600, roles: [] });
  assert.equal(openSession(token), undefined);
  const allowed = sealSession({ oid: "1", name: "n", email: "e@example.com", tid: "t", exp: Math.floor(Date.now() / 1000) + 3600, roles: ["admin"] });
  assert.equal(openSession(allowed)?.roles[0], "admin");
  const auditor = sealSession({ oid: "1", name: "n", email: "e@example.com", tid: "t", exp: Math.floor(Date.now() / 1000) + 3600, roles: ["auditor"] });
  assert.equal(openSession(auditor)?.roles[0], "auditor");
  const requester = sealSession({ oid: "1", name: "n", email: "e@example.com", tid: "t", exp: Math.floor(Date.now() / 1000) + 3600, roles: ["requester"] });
  assert.equal(openSession(requester)?.roles[0], "requester");
});

test("allow-all maps a no-app-role user to requester membership", () => {
  const store = new MemoryStore(false);
  store.insertTenant({ ...tenant("ten_a", "A"), entraTenantId: "tid-a" });
  const viewer = {
    label: "Requester", kind: "person" as const, stage: "production" as const, simulated: false,
    mode: "entra" as const, memberId: "oid-r", email: "requester@example.com", role: "requester" as const, tid: "tid-a",
  };
  assert.equal(organizationFor(store, viewer, "", { ENTRA_ALLOW_ALL_TENANT_USERS: "1" }), "ten_a");
  assert.equal(store.membership("ten_a", "oid-r")?.role, "requester");
});

test("directory sync cannot be pointed at an arbitrary tenant", () => {
  const store = new MemoryStore(false);
  store.insertTenant(tenant("ten_a", "A"));
  const service = new Service(store);
  const previous = process.env.ENTRA_TENANT_ID;
  process.env.ENTRA_TENANT_ID = "11111111-2222-4333-8444-555555555555";
  try {
    assert.throws(() => service.updateTenant("ten_a", { entraTenantId: "99999999-9999-4999-8999-999999999999" }), /configured/);
    service.updateTenant("ten_a", { entraTenantId: "11111111-2222-4333-8444-555555555555" });
    assert.equal(store.getTenant("ten_a")?.entraTenantId, "11111111-2222-4333-8444-555555555555");
  } finally {
    if (previous === undefined) delete process.env.ENTRA_TENANT_ID;
    else process.env.ENTRA_TENANT_ID = previous;
  }
});
