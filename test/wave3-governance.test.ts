import assert from "node:assert/strict";
import test from "node:test";
import { handle } from "../src/http.js";
import { diffPolicies } from "../src/policy-history.js";
import { permissionsForRole, resolveAccess } from "../src/rbac.js";
import { formatChannelPayload, publicChannel, signWebhook, verifyWebhookSignature } from "../src/notifications.js";
import { Service, setNotifyTransport } from "../src/service.js";
import { sealSession } from "../src/session.js";
import { memoryDemo } from "../src/store.js";
import { isBlockedWebhookAddress, validateWebhookUrl } from "../src/webhook-guard.js";
import { emptyPolicy } from "../src/policy.js";

const admin = { label: "Admin", kind: "person" as const, memberId: "user:dev", email: "admin@example.com", stage: "preview" as const, role: "admin" as const };
const viewer = { ...admin, role: "viewer" as const, memberId: "user:viewer", label: "Viewer" };
const operator = { ...admin, role: "operator" as const, memberId: "user:operator", label: "Operator" };

test("policy versions snapshot, diff, and rollback without losing history", () => {
  const store = memoryDemo();
  const service = new Service(store);
  const created = service.createPolicy("ten_lab", "Wave 3 policy", admin);
  const first = service.listPolicyVersions("ten_lab", created.id);
  assert.equal(first[0]?.version, 1);
  const document = emptyPolicy();
  document.storage.defaultAccess = "read";
  document.usb.rules = [{ id: "rule_wave3", action: "allow", vendorId: "abcd", productId: "0001", serial: "", class: "hid", comment: "Wave 3 key" }];
  const saved = service.savePolicy("ten_lab", created.id, { document }, admin);
  assert.equal(saved.version, 2);
  const versions = service.listPolicyVersions("ten_lab", created.id);
  assert.equal(versions.length, 2);
  const diff = service.comparePolicyVersions("ten_lab", created.id, 1, 2);
  assert.equal(diff.fields.changed.some((row) => row.path === "storage.defaultAccess"), true);
  assert.equal(diff.rules.added.some((row) => row.id === "rule_wave3"), true);
  const rolled = service.rollbackPolicy("ten_lab", created.id, 1, admin, "restore baseline");
  assert.equal(rolled.version, 3);
  assert.equal(rolled.document.storage.defaultAccess, created.document.storage.defaultAccess);
  const after = service.listPolicyVersions("ten_lab", created.id);
  assert.deepEqual(after.map((row) => row.version), [3, 2, 1]);
  assert.equal(store.listEvents("ten_lab").some((event) => event.type === "policy.rolled_back"), true);
});

test("existing policies receive a lazy version 1 snapshot", () => {
  const store = memoryDemo();
  const service = new Service(store);
  const versions = service.listPolicyVersions("ten_lab", "pol_lab");
  assert.equal(versions[0]?.version, 1);
  assert.equal(versions[0]?.changeSummary, "Initial policy snapshot");
});

test("saving an existing policy keeps the prior snapshot for rollback", () => {
  const store = memoryDemo();
  const service = new Service(store);
  service.savePolicy("ten_lab", "pol_lab", { name: "Office baseline updated" }, admin);
  const versions = service.listPolicyVersions("ten_lab", "pol_lab");
  assert.deepEqual(versions.map((row) => row.version), [2, 1]);
  const rolled = service.rollbackPolicy("ten_lab", "pol_lab", 1, admin, "restore");
  assert.equal(rolled.version, 3);
  assert.equal(rolled.name, "Office baseline");
});

test("structured diff reports added removed and changed fields", () => {
  const left = { id: "pol", tenantId: "ten", name: "A", priority: 10, version: 1, updatedAt: "", document: emptyPolicy() };
  const right = { ...left, name: "B", version: 2, document: emptyPolicy() };
  right.document.usb.rules = [{ id: "r1", action: "block", vendorId: "1111", productId: "2222", serial: "", class: "", comment: "x" }];
  const diff = diffPolicies(left, right, 1, 2);
  assert.equal(diff.fields.changed.some((row) => row.path === "name"), true);
  assert.equal(diff.rules.added.length, 1);
});

test("RBAC maps built-in roles and bootstraps existing admins", () => {
  assert.deepEqual(permissionsForRole("viewer"), ["policy:read", "audit:read"]);
  assert.equal(permissionsForRole("admin").includes("rbac:manage"), true);
  assert.equal(permissionsForRole("operator").includes("policy:write"), true);
  assert.equal(permissionsForRole("approver").includes("approvals:decide"), true);
  const store = memoryDemo();
  const access = resolveAccess(store, { memberId: "user:dev", role: "admin" }, "ten_lab");
  assert.equal(access.bootstrapAdmin, true);
  assert.equal(access.permissions.includes("rbac:manage"), true);
});

test("RBAC API returns 403 with the missing permission and isolates tenants", async () => {
  const previous = { auth: process.env.USBC_AUTH, stage: process.env.USBC_STAGE, tenant: process.env.ENTRA_TENANT_ID };
  process.env.USBC_AUTH = "entra";
  process.env.USBC_STAGE = "preview";
  process.env.ENTRA_TENANT_ID = "11111111-2222-4333-8444-555555555555";
  try {
    const { storeFor } = await import("../src/store.js");
    const store = await storeFor("preview");
    store.insertMembership({ id: "mem_wave3_admin", tenantId: "ten_lab", memberId: "oid-wave3-admin", role: "admin" });
    store.insertMembership({ id: "mem_wave3_viewer", tenantId: "ten_lab", memberId: "oid-wave3-viewer", role: "viewer" });
    store.insertMembership({ id: "mem_wave3_other", tenantId: "ten_northwind", memberId: "oid-wave3-admin", role: "admin" });
    const viewerCookie = sealSession({ oid: "oid-wave3-viewer", name: "Viewer", email: "viewer@example.com", tid: "11111111-2222-4333-8444-555555555555", exp: Math.floor(Date.now() / 1000) + 3600, roles: ["viewer"] });
    const denied = await handle(new Request("https://console.example/api/v1/policies/save", {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json", "sec-fetch-site": "same-origin", cookie: `usbc_session=${viewerCookie}` },
      body: JSON.stringify({ tenantId: "ten_lab", policyId: "pol_lab", name: "Nope" }),
    }));
    assert.equal(denied.status, 403);
    const deniedBody = await denied.json() as { error?: string };
    assert.equal(deniedBody.error, "Missing permission: policy:write");
    const adminCookie = sealSession({ oid: "oid-wave3-admin", name: "Admin", email: "admin@example.com", tid: "11111111-2222-4333-8444-555555555555", exp: Math.floor(Date.now() / 1000) + 3600, roles: ["admin"] });
    const allowed = await handle(new Request("https://console.example/api/v1/policies/versions?tenant=ten_lab&policyId=pol_lab", {
      headers: { accept: "application/json", cookie: `usbc_session=${adminCookie}` },
    }));
    assert.equal(allowed.status, 200);
    const cross = await handle(new Request("https://console.example/api/v1/policies/versions?tenant=ten_northwind&policyId=pol_lab", {
      headers: { accept: "application/json", cookie: `usbc_session=${viewerCookie}` },
    }));
    assert.equal(cross.status, 403);
  } finally {
    if (previous.auth === undefined) delete process.env.USBC_AUTH; else process.env.USBC_AUTH = previous.auth;
    if (previous.stage === undefined) delete process.env.USBC_STAGE; else process.env.USBC_STAGE = previous.stage;
    if (previous.tenant === undefined) delete process.env.ENTRA_TENANT_ID; else process.env.ENTRA_TENANT_ID = previous.tenant;
  }
});

test("operator can write a policy and viewer cannot roll back", () => {
  const store = memoryDemo();
  store.insertMembership({ id: "mem_op", tenantId: "ten_lab", memberId: "user:operator", role: "operator" });
  store.insertMembership({ id: "mem_view", tenantId: "ten_lab", memberId: "user:viewer", role: "viewer" });
  const service = new Service(store);
  const saved = service.savePolicy("ten_lab", "pol_lab", { name: "Office baseline" }, operator);
  assert.equal(saved.name, "Office baseline");
  assert.throws(() => service.rollbackPolicy("ten_lab", "pol_lab", 1, viewer), (error: unknown) => error instanceof Error && /policy:write|role/.test(error.message));
});

test("webhook SSRF blocks private IPv4 IPv6 and mapped addresses", () => {
  assert.throws(() => validateWebhookUrl("http://hooks.example/x"), /HTTPS/);
  assert.throws(() => validateWebhookUrl("https://127.0.0.1/x"), /not allowed/);
  assert.throws(() => validateWebhookUrl("https://10.0.0.8/x"), /not allowed/);
  assert.throws(() => validateWebhookUrl("https://192.168.1.9/x"), /not allowed/);
  assert.throws(() => validateWebhookUrl("https://169.254.169.254/x"), /not allowed/);
  assert.throws(() => validateWebhookUrl("https://100.64.0.1/x"), /not allowed/);
  assert.throws(() => validateWebhookUrl("https://[::1]/x"), /not allowed/);
  assert.equal(isBlockedWebhookAddress("172.16.0.4"), true);
  assert.equal(isBlockedWebhookAddress("fc00::1"), true);
  assert.equal(isBlockedWebhookAddress("fe80::1"), true);
  assert.equal(isBlockedWebhookAddress("::ffff:127.0.0.1"), true);
  assert.equal(isBlockedWebhookAddress("8.8.8.8"), false);
});

test("notification secrets stay masked and HMAC signatures verify", async () => {
  const store = memoryDemo();
  const service = new Service(store);
  const saved = service.saveNotifyChannel("ten_lab", {
    name: "SOC",
    kind: "webhook",
    url: "https://hooks.example/portcrest",
    secret: "super-secret",
    enabled: false,
  }, admin);
  assert.equal(saved.urlSet, true);
  assert.equal(saved.secretSet, true);
  assert.equal(JSON.stringify(saved).includes("super-secret"), false);
  assert.equal(JSON.stringify(saved).includes("https://hooks.example/portcrest"), false);
  const listed = service.listNotifyChannels("ten_lab")[0];
  assert.equal(listed?.urlMasked.includes("hooks.example"), true);
  const kept = service.saveNotifyChannel("ten_lab", { id: saved.id, name: "SOC", kind: "webhook", url: "", secret: "", enabled: false }, admin);
  assert.equal(kept.secretSet, true);
  const body = JSON.stringify(formatChannelPayload("webhook", { event: "policy.updated", tenantId: "ten_lab", occurredAt: "now", summary: "Updated", data: {} }));
  const signature = signWebhook("super-secret", "1", body);
  assert.equal(verifyWebhookSignature("super-secret", "1", body, signature), true);
  assert.equal(formatChannelPayload("teams", { event: "exception.requested", tenantId: "ten_lab", occurredAt: "now", summary: "Need access", data: {} }).attachments !== undefined, true);
  assert.equal(Array.isArray((formatChannelPayload("slack", { event: "exception.approved", tenantId: "ten_lab", occurredAt: "now", summary: "Approved", data: {} }) as { blocks: unknown[] }).blocks), true);
  assert.throws(() => service.saveNotifyChannel("ten_lab", { name: "Bad", kind: "webhook", url: "https://127.0.0.1/hook", enabled: true }, admin), /not allowed|HTTPS|webhook/);
  assert.throws(() => service.saveNotifyChannel("ten_lab", { name: "Nope", kind: "webhook", url: "https://hooks.example/x" }, viewer), /webhooks:manage|role/);
});

test("enabled channels deliver asynchronously and redirects are refused", async () => {
  const store = memoryDemo();
  const service = new Service(store);
  const saved = service.saveNotifyChannel("ten_lab", {
    name: "Hook",
    kind: "webhook",
    url: "https://hooks.example/portcrest",
    secret: "abc",
    enabled: true,
  }, admin);
  const calls: Array<{ url: string; redirect?: string; signature?: string }> = [];
  setNotifyTransport({
    lookup: async () => [{ address: "8.8.8.8" }],
    fetch: (async (url, init) => {
      calls.push({ url: String(url), redirect: init?.redirect, signature: String((init?.headers as Record<string, string>)["x-portcrest-signature-256"] || "") });
      return new Response("no", { status: 302, headers: { location: "https://127.0.0.1/steal" } });
    }) as typeof fetch,
  });
  try {
    const result = await service.testNotifyChannel("ten_lab", saved.id, admin);
    assert.equal(calls[0]?.redirect, "error");
    assert.match(calls[0]?.signature || "", /^sha256=/);
    assert.equal(result.ok, false);
    const history = service.listNotifyDeliveries("ten_lab");
    assert.equal(history[0]?.eventType, "notification.test");
    assert.equal(JSON.stringify(history).includes("https://hooks.example/portcrest"), false);
  } finally {
    setNotifyTransport(null);
  }
});

test("public channel view never echoes the raw webhook URL", () => {
  const view = publicChannel({
    id: "nch", tenantId: "ten_lab", name: "Hook", kind: "webhook", enabled: false, events: ["policy.updated"],
    url: "https://hooks.example/secret-path", secret: "token", emailTo: "", smtpHost: "", smtpPort: 587, smtpUser: "", smtpPass: "pw", smtpFrom: "", updatedAt: "",
  });
  assert.equal(JSON.stringify(view).includes("secret-path"), false);
  assert.equal(JSON.stringify(view).includes("token"), false);
  assert.equal(JSON.stringify(view).includes("pw"), false);
});
