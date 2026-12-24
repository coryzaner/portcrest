import assert from "node:assert/strict";
import test from "node:test";
import { CONSENT_PERMISSIONS } from "../src/entra-consent.js";
import { handle } from "../src/http.js";
import { completePolicy, emptyPolicy, validateDocument } from "../src/policy.js";
import {
  PURVIEW_GRAPH_PERMISSION,
  interpretPurviewLabels,
  parseSensitivityLabels,
  samplePurviewLabels,
} from "../src/purview.js";
import { Service, ServiceError } from "../src/service.js";
import { sealSession } from "../src/session.js";
import { memoryDemo, storeFor } from "../src/store.js";

const actor = { label: "Dev Viewer", kind: "person" as const, memberId: "user:dev", stage: "preview" as const, role: "admin" as const };
const auditor = { ...actor, role: "auditor" as const, label: "Auditor" };

const graphPayload = {
  value: [
    {
      id: "11111111-2222-4333-8444-555555555555",
      name: "Confidential",
      description: "Internal only",
      color: "#c43e1c",
      sensitivity: 2,
      isActive: true,
      parent: { id: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", name: "Internal" },
    },
    {
      id: "99999999-8888-4777-8666-555555555555",
      name: "Public",
      description: "",
      isActive: false,
      parent: null,
    },
    { name: "Missing id" },
  ],
};

test("Graph sensitivity labels parse GUID, name, parent, activity, color, and priority", () => {
  const labels = parseSensitivityLabels(graphPayload, "2026-12-23T00:00:00.000Z");
  assert.equal(labels.length, 2);
  const confidential = labels.find((label) => label.id === "11111111-2222-4333-8444-555555555555");
  const published = labels.find((label) => label.id === "99999999-8888-4777-8666-555555555555");
  assert.ok(confidential);
  assert.equal(confidential?.name, "Confidential");
  assert.equal(confidential?.description, "Internal only");
  assert.equal(confidential?.parentId, "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee");
  assert.equal(confidential?.isActive, true);
  assert.equal(confidential?.color, "#c43e1c");
  assert.equal(confidential?.priority, 2);
  assert.equal(confidential?.syncedAt, "2026-12-23T00:00:00.000Z");
  assert.equal(confidential?.source, "graph");
  assert.equal(published?.isActive, false);
  assert.equal(published?.parentId, "");
});

test("missing Graph permission returns a diagnostic instead of an empty silent success", () => {
  const denied = interpretPurviewLabels(403, { error: { code: "Authorization_RequestDenied", message: "Insufficient privileges" } });
  assert.equal(denied.labels.length, 0);
  assert.match(denied.warning, /InformationProtectionPolicy\.Read\.All/);
  assert.equal(denied.permission, PURVIEW_GRAPH_PERMISSION);
  const missing = interpretPurviewLabels(401, {});
  assert.match(missing.warning, /InformationProtectionPolicy\.Read\.All|admin consent/i);
  const ok = interpretPurviewLabels(200, graphPayload, "2026-12-23T00:00:00.000Z");
  assert.equal(ok.warning, "");
  assert.equal(ok.labels.length, 2);
});

test("admin consent includes the Purview Graph application permission", () => {
  assert.equal(PURVIEW_GRAPH_PERMISSION, "InformationProtectionPolicy.Read.All");
  assert.ok(CONSENT_PERMISSIONS.includes("InformationProtectionPolicy.Read.All"));
});

test("preview Purview sync stores sample labels and custom labels survive a later sync", async () => {
  const service = new Service(memoryDemo());
  const synced = await service.syncPurview("ten_lab", "preview", actor);
  assert.ok(synced.labels.length >= 2);
  assert.equal(synced.source, "sample");
  assert.ok(synced.syncedAt);
  const listed = service.purviewLabels("ten_lab");
  assert.equal(listed.labels.length, synced.labels.length);
  const custom = service.addCustomPurviewLabel("ten_lab", {
    id: "12345678-1234-4234-8234-1234567890ab",
    name: "Airgap Secret",
    description: "Offline tenant",
  }, actor);
  assert.equal(custom.source, "custom");
  await service.syncPurview("ten_lab", "preview", actor);
  const after = service.purviewLabels("ten_lab");
  assert.ok(after.labels.some((label) => label.id === "12345678-1234-4234-8234-1234567890ab" && label.source === "custom"));
  service.removeCustomPurviewLabel("ten_lab", "12345678-1234-4234-8234-1234567890ab", actor);
  assert.equal(service.purviewLabels("ten_lab").labels.some((label) => label.source === "custom"), false);
});

test("auditor cannot sync Purview labels or add custom definitions", async () => {
  const service = new Service(memoryDemo());
  await assert.rejects(() => service.syncPurview("ten_lab", "preview", auditor), (error: unknown) => error instanceof ServiceError && error.status === 403);
  assert.throws(() => service.addCustomPurviewLabel("ten_lab", { id: "12345678-1234-4234-8234-1234567890ab", name: "Nope" }, auditor), (error: unknown) => error instanceof ServiceError && error.status === 403);
});

test("Purview list is authenticated and sync mutations require admin", async () => {
  const previous = {
    auth: process.env.USBC_AUTH, stage: process.env.USBC_STAGE, tenant: process.env.ENTRA_TENANT_ID, secret: process.env.USBC_SESSION_SECRET,
  };
  process.env.USBC_AUTH = "entra";
  process.env.USBC_STAGE = "preview";
  process.env.ENTRA_TENANT_ID = "11111111-2222-4333-8444-555555555555";
  process.env.USBC_SESSION_SECRET = "purview-test-secret";
  try {
    const signedOut = await handle(new Request("https://console.example/api/v1/purview/labels?tenant=ten_lab"));
    assert.equal(signedOut.status, 401);
    const store = await storeFor("preview");
    store.insertMembership({ id: "mem_purview_admin", tenantId: "ten_lab", memberId: "oid-purview-admin", role: "admin" });
    store.insertMembership({ id: "mem_purview_auditor", tenantId: "ten_lab", memberId: "oid-purview-auditor", role: "auditor" });
    const admin = sealSession({ oid: "oid-purview-admin", name: "Admin", email: "admin@example.com", tid: "11111111-2222-4333-8444-555555555555", exp: Math.floor(Date.now() / 1000) + 3600, roles: ["admin"] });
    const auditorSession = sealSession({ oid: "oid-purview-auditor", name: "Auditor", email: "auditor@example.com", tid: "11111111-2222-4333-8444-555555555555", exp: Math.floor(Date.now() / 1000) + 3600, roles: ["auditor"] });
    const listed = await handle(new Request("https://console.example/api/v1/purview/labels?tenant=ten_lab", { headers: { cookie: `usbc_session=${admin}` } }));
    assert.equal(listed.status, 200);
    const body = await listed.json() as { labels: unknown[]; permission: string };
    assert.equal(body.permission, "InformationProtectionPolicy.Read.All");
    const denied = await handle(new Request("https://console.example/api/v1/purview/sync", {
      method: "POST",
      headers: { cookie: `usbc_session=${auditorSession}`, "content-type": "application/json", origin: "https://console.example", "sec-fetch-site": "same-origin" },
      body: JSON.stringify({ tenantId: "ten_lab" }),
    }));
    assert.equal(denied.status, 403);
    const synced = await handle(new Request("https://console.example/api/v1/purview/sync", {
      method: "POST",
      headers: { cookie: `usbc_session=${admin}`, "content-type": "application/json", origin: "https://console.example", "sec-fetch-site": "same-origin" },
      body: JSON.stringify({ tenantId: "ten_lab" }),
    }));
    assert.equal(synced.status, 200);
    const payload = await synced.text();
    assert.equal(payload.toLowerCase().includes("access_token"), false);
    assert.equal(payload.toLowerCase().includes("client_secret"), false);
  } finally {
    if (previous.auth === undefined) delete process.env.USBC_AUTH; else process.env.USBC_AUTH = previous.auth;
    if (previous.stage === undefined) delete process.env.USBC_STAGE; else process.env.USBC_STAGE = previous.stage;
    if (previous.tenant === undefined) delete process.env.ENTRA_TENANT_ID; else process.env.ENTRA_TENANT_ID = previous.tenant;
    if (previous.secret === undefined) delete process.env.USBC_SESSION_SECRET; else process.env.USBC_SESSION_SECRET = previous.secret;
  }
});

test("DLP settings keep encrypted-container action and label GUID", () => {
  const document = emptyPolicy();
  document.dlp.enabled = true;
  document.dlp.encryptedContainers = "block";
  document.dlp.rules[0].labelGuid = "11111111-2222-4333-8444-555555555555";
  const complete = completePolicy(document);
  assert.equal(complete.dlp.encryptedContainers, "block");
  assert.equal(complete.dlp.rules[0].labelGuid, "11111111-2222-4333-8444-555555555555");
  assert.equal(validateDocument(complete), null);
  const fallback = completePolicy({ ...emptyPolicy(), dlp: { enabled: true, rules: emptyPolicy().dlp.rules } });
  assert.equal(fallback.dlp.encryptedContainers, "audit");
});

test("a sample tenant keeps labels when Graph is not configured", async () => {
  const { purviewMode } = await import("../src/purview.js");
  assert.equal(purviewMode("production", "11111111-2222-4333-8444-555555555555"), "sample");
  const service = new Service(memoryDemo());
  const before = service.purviewLabels("ten_lab");
  assert.ok(before.labels.length >= 2);
  const synced = await service.syncPurview("ten_lab", "production", actor);
  assert.ok(synced.labels.length >= 2);
  assert.equal(service.purviewLabels("ten_lab").labels.length >= 2, true);
});

test("sample Purview labels include the default Confidential names", () => {
  const labels = samplePurviewLabels("2026-12-23T00:00:00.000Z");
  assert.ok(labels.some((label) => label.name === "Confidential"));
  assert.ok(labels.some((label) => label.name === "Highly Confidential"));
  assert.ok(labels.every((label) => /^[0-9a-f-]{36}$/.test(label.id)));
});
