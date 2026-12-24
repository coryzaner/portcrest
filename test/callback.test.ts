import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { handle } from "../src/http.js";
import { completePolicy } from "../src/policy.js";
import { sealSession } from "../src/session.js";
import { Service, ServiceError, type Actor } from "../src/service.js";
import { memoryDemo, openSqlite, type Endpoint, type Store } from "../src/store.js";

const manager: Actor = { label: "People manager", kind: "person", memberId: "usr_manager", email: "manager@example.com", stage: "production", role: "manager" };
const requester: Actor = { label: "Finance user", kind: "person", memberId: "usr_finance", email: "finance@example.com", stage: "production", role: "manager" };

function withPolicy(store: Store, approval: "security" | "manager" | "manager-then-security") {
  const policy = store.getPolicy("pol_nw");
  assert.ok(policy);
  const document = completePolicy(policy.document);
  policy.document = completePolicy({ ...policy.document, jit: { ...document.jit, approval } });
  store.updatePolicy(policy);
  return store.getEndpoint("ep_nw_fin");
}

function ask(service: Service, endpoint: Endpoint, serial: string, subjectUpn = "finance@example.com") {
  return service.requestAccess(endpoint, {
    vendorId: "0b0d", productId: "5501", serial, className: "storage", reason: "Need a drive today", subjectUpn, minutes: 30,
  });
}

function noticeToken(store: Store, grantId: string): string {
  const notices = store.listRecords("ten_northwind", "approval-notify").map((row) => row.json as { notice?: { grantId?: string; token?: string } });
  return notices.find((item) => item.notice?.grantId === grantId)?.notice?.token || "";
}

test("an unauthenticated callback is rejected", async () => {
  const previous = { auth: process.env.USBC_AUTH, stage: process.env.USBC_STAGE, tenant: process.env.ENTRA_TENANT_ID };
  process.env.USBC_AUTH = "entra";
  process.env.USBC_STAGE = "preview";
  process.env.ENTRA_TENANT_ID = "tid-test";
  try {
    const response = await handle(new Request("https://console.example/api/v1/approvals/callback", {
      method: "POST",
      headers: { "content-type": "application/json", "sec-fetch-site": "same-origin" },
      body: JSON.stringify({ token: "missing", action: "approve" }),
    }));
    assert.equal(response.status, 401);
  } finally {
    restore(previous);
  }
});

test("the requester's callback is refused and the token is spent", async () => {
  const store = memoryDemo();
  const service = new Service(store);
  const endpoint = withPolicy(store, "manager");
  assert.ok(endpoint);
  const grant = ask(service, endpoint, "REQ-1");
  const token = noticeToken(store, grant.id);
  assert.ok(token);
  await assert.rejects(() => service.approvalCallback(token, "approve", "", requester), (error: unknown) => error instanceof ServiceError && error.status === 403 && /own request/.test(error.message));
  assert.equal(store.getGrant(grant.id)?.status, "pending");
  assert.equal(store.getGrant(grant.id)?.approvalTokenHash, "");
  assert.equal(store.getGrant(grant.id)?.code || "", "");
  await assert.rejects(() => service.approvalCallback(token, "approve", "", manager), /already been used/);
});

test("concurrent callbacks cannot both spend one token", async () => {
  const store = memoryDemo();
  const service = new Service(store);
  const endpoint = withPolicy(store, "manager");
  assert.ok(endpoint);
  const grant = ask(service, endpoint, "RACE-1");
  const token = noticeToken(store, grant.id);
  const settled = await Promise.allSettled([
    service.approvalCallback(token, "approve", "", manager),
    service.approvalCallback(token, "approve", "", manager),
  ]);
  const approved = settled.filter((item) => item.status === "fulfilled");
  const refused = settled.filter((item) => item.status === "rejected");
  assert.equal(approved.length, 1);
  assert.equal(refused.length, 1);
  assert.equal(approved[0].status === "fulfilled" && approved[0].value.status, "approved");
  assert.equal(approved[0].status === "fulfilled" && approved[0].value.code, "");
  assert.match(String((refused[0] as PromiseRejectedResult).reason), /already been used/);
  assert.equal(store.getGrant(grant.id)?.status, "approved");
  assert.equal(store.getGrant(grant.id)?.approvalTokenHash, "");
  assert.match(store.getGrant(grant.id)?.code || "", /^v1\./);
  assert.equal(JSON.stringify(approved[0].status === "fulfilled" ? approved[0].value : {}).includes(store.getGrant(grant.id)?.code || "missing-code"), false);
});

test("a manager-then-security callback does not activate the grant", async () => {
  const store = memoryDemo();
  const service = new Service(store);
  const endpoint = withPolicy(store, "manager-then-security");
  assert.ok(endpoint);
  const grant = ask(service, endpoint, "MTS-1");
  assert.equal(grant.approvalRoute, "manager");
  const token = noticeToken(store, grant.id);
  assert.ok(token);
  const result = await service.approvalCallback(token, "approve", "manager ok", manager);
  assert.equal(result.status, "pending");
  assert.equal(result.approvalRoute, "security");
  assert.equal(result.code, "");
  const stored = store.getGrant(grant.id);
  assert.equal(stored?.status, "pending");
  assert.equal(stored?.approvalRoute, "security");
  assert.equal(stored?.approvalTokenHash, "");
  assert.equal(stored?.code || "", "");
  await assert.rejects(() => service.approvalCallback(token, "approve", "", manager), /already been used/);
});

test("a security-routed request has no callback token and rejects the callback", async () => {
  const store = memoryDemo();
  const service = new Service(store);
  const endpoint = withPolicy(store, "security");
  assert.ok(endpoint);
  const grant = ask(service, endpoint, "SEC-1");
  const stored = store.getGrant(grant.id);
  assert.ok(stored);
  assert.equal(stored.approvalRoute, "security");
  assert.equal(stored.approvalTokenHash || "", "");
  assert.equal(noticeToken(store, grant.id), "");
  await assert.rejects(() => service.approvalCallback("usbc_appr_not_minted", "approve", "", manager), (error: unknown) => error instanceof ServiceError && error.status === 403);
  stored.approvalTokenHash = createHash("sha256").update("usbc_appr_planted").digest("hex");
  stored.approvalRoute = "security";
  store.updateGrant(stored);
  await assert.rejects(() => service.approvalCallback("usbc_appr_planted", "approve", "", manager), (error: unknown) => error instanceof ServiceError && error.status === 403 && /cannot approve/.test(error.message));
  assert.equal(store.getGrant(grant.id)?.status, "pending");
  assert.equal(store.getGrant(grant.id)?.code || "", "");
  assert.equal(store.getGrant(grant.id)?.approvalTokenHash, "");
});

test("an Entra display name that matches the manager does not approve", async () => {
  const store = memoryDemo();
  const service = new Service(store);
  const endpoint = withPolicy(store, "manager");
  assert.ok(endpoint);
  const grant = ask(service, endpoint, "NAME-1");
  const token = noticeToken(store, grant.id);
  const hash = store.getGrant(grant.id)?.approvalTokenHash;
  const imposter: Actor = { label: "manager@example.com", kind: "person", memberId: "usr_other", email: "other@example.com", stage: "production", role: "manager" };
  await assert.rejects(() => service.approvalCallback(token, "approve", "", imposter), (error: unknown) => error instanceof ServiceError && error.status === 403);
  assert.equal(store.getGrant(grant.id)?.status, "pending");
  assert.equal(store.getGrant(grant.id)?.approvalTokenHash, hash);
  const approved = await service.approvalCallback(token, "approve", "", manager);
  assert.equal(approved.status, "approved");
  assert.equal(approved.code, "");
  assert.match(store.getGrant(grant.id)?.code || "", /^v1\./);
});

test("the callback JSON omits the offline unlock code", async () => {
  const previous = { auth: process.env.USBC_AUTH, stage: process.env.USBC_STAGE, tenant: process.env.ENTRA_TENANT_ID };
  process.env.USBC_AUTH = "entra";
  process.env.USBC_STAGE = "preview";
  process.env.ENTRA_TENANT_ID = "tid-test";
  try {
    const { storeFor } = await import("../src/store.js");
    const store = await storeFor("preview");
    const service = new Service(store);
    const endpoint = withPolicy(store, "manager");
    assert.ok(endpoint);
    const grant = ask(service, endpoint, `HTTP-${Date.now()}`);
    const token = noticeToken(store, grant.id);
    const cookie = sealSession({ oid: "usr_manager", name: "People manager", email: "manager@example.com", tid: "tid-test", exp: Math.floor(Date.now() / 1000) + 3600, roles: ["manager"] });
    const response = await handle(new Request("https://console.example/api/v1/approvals/callback", {
      method: "POST",
      headers: { "content-type": "application/json", "sec-fetch-site": "same-origin", cookie: `usbc_session=${cookie}` },
      body: JSON.stringify({ token, action: "approve" }),
    }));
    assert.equal(response.status, 200);
    const body = await response.json() as { status?: string; code?: string };
    const storedCode = store.getGrant(grant.id)?.code || "";
    assert.match(storedCode, /^v1\./);
    assert.equal(body.status, "approved");
    assert.equal(body.code, "");
    assert.equal(JSON.stringify(body).includes(storedCode), false);
  } finally {
    restore(previous);
  }
});

test("an auditor session cannot use a callback token", async () => {
  const store = memoryDemo();
  const service = new Service(store);
  const endpoint = withPolicy(store, "manager");
  assert.ok(endpoint);
  const grant = ask(service, endpoint, "AUD-1");
  const token = noticeToken(store, grant.id);
  const hash = store.getGrant(grant.id)?.approvalTokenHash;
  const auditor: Actor = { ...manager, role: "auditor" };
  await assert.rejects(() => service.approvalCallback(token, "approve", "", auditor), /role/);
  assert.equal(store.getGrant(grant.id)?.status, "pending");
  assert.equal(store.getGrant(grant.id)?.approvalTokenHash, hash);
});

test("sqlite spends an approval token once", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "usbc-callback-"));
  try {
    const store = await openSqlite(dir);
    const grant = store.getGrant("gr_pending");
    assert.ok(grant);
    const token = "usbc_appr_sqlite";
    grant.approvalTokenHash = createHash("sha256").update(token).digest("hex");
    grant.status = "pending";
    store.updateGrant(grant);
    const first = store.consumeApprovalToken(grant.approvalTokenHash);
    const second = store.consumeApprovalToken(grant.approvalTokenHash);
    assert.equal(first?.id, "gr_pending");
    assert.equal(first?.approvalTokenHash, "");
    assert.equal(second, undefined);
    assert.equal(store.getGrant("gr_pending")?.approvalTokenHash, "");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

function restore(previous: { auth?: string; stage?: string; tenant?: string }) {
  if (previous.auth === undefined) delete process.env.USBC_AUTH;
  else process.env.USBC_AUTH = previous.auth;
  if (previous.stage === undefined) delete process.env.USBC_STAGE;
  else process.env.USBC_STAGE = previous.stage;
  if (previous.tenant === undefined) delete process.env.ENTRA_TENANT_ID;
  else process.env.ENTRA_TENANT_ID = previous.tenant;
}
