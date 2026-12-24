import assert from "node:assert/strict";
import test from "node:test";
import { handle } from "../src/http.js";
import { maskSecret, publicDestination } from "../src/siem.js";
import { Service, ServiceError } from "../src/service.js";
import { memoryDemo } from "../src/store.js";
import { sealSession } from "../src/session.js";
import { storeFor } from "../src/store.js";

const actor = { label: "Dev Viewer", kind: "person" as const, memberId: "user:dev", stage: "production" as const, role: "admin" as const };
const auditor = { ...actor, role: "auditor" as const, label: "Auditor" };

test("destination secrets are masked and unsafe URLs are refused", () => {
  const service = new Service(memoryDemo());
  const saved = service.saveDestination("ten_lab", { name: "SOC", kind: "webhook", url: "https://siem.example/hooks/usb", token: "super-secret-token", enabled: true }, actor);
  assert.equal(saved.tokenSet, true);
  assert.equal(saved.tokenMasked, maskSecret("super-secret-token"));
  assert.equal(JSON.stringify(saved).includes("super-secret-token"), false);
  const listed = service.listDestinations("ten_lab");
  assert.equal(listed[0]?.tokenMasked, "••••••••");
  assert.equal(JSON.stringify(listed).includes("super-secret-token"), false);
  assert.throws(() => service.saveDestination("ten_lab", { name: "Bad", kind: "webhook", url: "https://127.0.0.1/hook", token: "x" }, actor), (error: unknown) => error instanceof ServiceError && error.status === 400);
  assert.throws(() => service.saveDestination("ten_lab", { name: "Meta", kind: "splunk", url: "https://169.254.169.254/hec", token: "x" }, actor), (error: unknown) => error instanceof ServiceError);
  assert.throws(() => service.saveDestination("ten_lab", { name: "Nope", kind: "webhook", url: "https://siem.example/hooks", token: "x" }, auditor), (error: unknown) => error instanceof ServiceError && error.status === 403);
  const kept = service.saveDestination("ten_lab", { id: saved.id, name: "SOC", kind: "webhook", url: "https://siem.example/hooks/usb", token: "", enabled: false }, actor);
  assert.equal(kept.enabled, false);
  assert.equal(kept.tokenSet, true);
  service.deleteDestination("ten_lab", saved.id, actor);
  assert.equal(service.listDestinations("ten_lab").length, 0);
});

test("a test event reports destination delivery and the public view never includes the token", async () => {
  const store = memoryDemo();
  const service = new Service(store);
  service.saveDestination("ten_lab", { name: "SOC", kind: "splunk", url: "https://siem.example/services/collector", token: "hec-secret", enabled: true }, actor);
  const bodies: string[] = [];
  const result = await service.testSiem("ten_lab", actor, {
    syslog: async () => true,
    webhook: async (_url, token, body) => { bodies.push(`${token}:${body}`); return true; },
    sentinel: async () => true,
    token: async () => "",
  });
  assert.equal(result.queued, true);
  assert.match(bodies[0] || "", /hec-secret|Splunk hec-secret/);
  assert.equal(JSON.stringify(service.siemStatus("ten_lab")).includes("hec-secret"), false);
  assert.equal(publicDestination({ id: "d", tenantId: "ten_lab", name: "n", kind: "webhook", enabled: true, url: "https://siem.example", token: "abc", host: "", port: 6514, sentinelRuleId: "", sentinelStream: "", useManagedIdentity: false, lastError: "", lastSuccessAt: "", updatedAt: "" }).tokenMasked, "••••••••");
});

test("destination API requires admin and returns masked secrets", async () => {
  const previous = { auth: process.env.USBC_AUTH, stage: process.env.USBC_STAGE, tenant: process.env.ENTRA_TENANT_ID };
  process.env.USBC_AUTH = "entra";
  process.env.USBC_STAGE = "preview";
  process.env.ENTRA_TENANT_ID = "11111111-2222-4333-8444-555555555555";
  try {
    const store = await storeFor("preview");
    store.insertMembership({ id: "mem_siem_admin", tenantId: "ten_lab", memberId: "oid-siem-admin", role: "admin" });
    store.insertMembership({ id: "mem_siem_auditor", tenantId: "ten_lab", memberId: "oid-siem-auditor", role: "auditor" });
    const auditorCookie = sealSession({ oid: "oid-siem-auditor", name: "Auditor", email: "auditor@example.com", tid: "11111111-2222-4333-8444-555555555555", exp: Math.floor(Date.now() / 1000) + 3600, roles: ["auditor"] });
    const denied = await handle(new Request("https://console.example/api/v1/siem/destinations", {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json", "sec-fetch-site": "same-origin", cookie: `usbc_session=${auditorCookie}` },
      body: JSON.stringify({ tenantId: "ten_lab", name: "SOC", kind: "webhook", url: "https://siem.example/hook", token: "secret" }),
    }));
    assert.equal(denied.status, 403);
    const adminCookie = sealSession({ oid: "oid-siem-admin", name: "Admin", email: "admin@example.com", tid: "11111111-2222-4333-8444-555555555555", exp: Math.floor(Date.now() / 1000) + 3600, roles: ["admin"] });
    const saved = await handle(new Request("https://console.example/api/v1/siem/destinations", {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json", "sec-fetch-site": "same-origin", cookie: `usbc_session=${adminCookie}` },
      body: JSON.stringify({ tenantId: "ten_lab", name: "SOC", kind: "webhook", url: "https://siem.example/hook", token: "secret-token", enabled: true }),
    }));
    assert.equal(saved.status, 200);
    const body = await saved.json() as { destination?: { tokenMasked?: string; token?: string } };
    assert.equal(body.destination?.tokenMasked, "••••••••");
    assert.equal(JSON.stringify(body).includes("secret-token"), false);
  } finally {
    if (previous.auth === undefined) delete process.env.USBC_AUTH; else process.env.USBC_AUTH = previous.auth;
    if (previous.stage === undefined) delete process.env.USBC_STAGE; else process.env.USBC_STAGE = previous.stage;
    if (previous.tenant === undefined) delete process.env.ENTRA_TENANT_ID; else process.env.ENTRA_TENANT_ID = previous.tenant;
  }
});
