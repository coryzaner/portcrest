import assert from "node:assert/strict";
import test from "node:test";
import { safeGatewayUrl } from "../src/agent-push.js";
import { coverageCsv } from "../src/coverage.js";
import { deviceTypeCsv } from "../src/device-types.js";
import { handle, organizationFor } from "../src/http.js";
import { applyPatch } from "../src/scim.js";
import { Service, ServiceError } from "../src/service.js";
import { memoryDemo, storeFor } from "../src/store.js";
import { discoverOidc } from "../src/sso.js";

const actor = { label: "Dev Viewer", kind: "person" as const, memberId: "user:dev", stage: "preview" as const, role: "admin" as const };

test("spoofed machine id cannot take over an enrolled endpoint", () => {
  const store = memoryDemo();
  const service = new Service(store);
  const firstToken = service.createToken("ten_lab", "Victim", 3600_000, actor);
  const victim = service.enroll(firstToken.token, { hostname: "victim-pc", os: "windows", osVersion: "11", agentVersion: "2612.5", csrPem: "csr", machineId: "hw-victim" });
  service.finishEnroll(victim.endpoint.id, "victim-cert");
  const before = store.getEndpoint(victim.endpoint.id);
  assert.ok(before);
  const spoofToken = service.createToken("ten_lab", "Spoof", 3600_000, actor);
  assert.throws(
    () => service.enroll(spoofToken.token, { hostname: "attacker-pc", os: "windows", osVersion: "11", agentVersion: "2612.5", csrPem: "csr", machineId: "hw-victim" }),
    (error: unknown) => error instanceof ServiceError && error.status === 409,
  );
  const after = store.getEndpoint(victim.endpoint.id);
  assert.equal(after?.tokenHash, before.tokenHash);
  assert.equal(after?.certFingerprint, "victim-cert");
  assert.equal(after?.hostname, "victim-pc");
  assert.ok(store.listEvents("ten_lab").some((event) => event.type === "endpoint.enroll.conflict"));
});

test("revoked endpoint cannot un-revoke itself by enrolling the same machine id", () => {
  const store = memoryDemo();
  const service = new Service(store);
  const token = service.createToken("ten_lab", "Revoked", 3600_000, actor);
  const enrolled = service.enroll(token.token, { hostname: "revoked-pc", os: "windows", osVersion: "11", agentVersion: "2612.5", csrPem: "csr", machineId: "hw-revoked" });
  service.revokeEndpoint("ten_lab", enrolled.endpoint.id, actor);
  const again = service.createToken("ten_lab", "Revoked again", 3600_000, actor);
  assert.throws(
    () => service.enroll(again.token, { hostname: "revoked-pc", os: "windows", osVersion: "11", agentVersion: "2612.5", csrPem: "csr", machineId: "hw-revoked", agentToken: enrolled.plainToken }),
    (error: unknown) => error instanceof ServiceError && error.status === 409,
  );
  assert.ok(store.getEndpoint(enrolled.endpoint.id)?.revokedAt);
  assert.ok(store.listEvents("ten_lab").some((event) => event.type === "endpoint.enroll.revoked_rejected"));
});

test("heartbeat cannot overwrite or claim another endpoint machine id", () => {
  const store = memoryDemo();
  const service = new Service(store);
  const first = service.enroll(service.createToken("ten_lab", "One", 3600_000, actor).token, { hostname: "one", os: "linux", osVersion: "test", agentVersion: "2612.5", csrPem: "csr", machineId: "hw-one" });
  const second = service.enroll(service.createToken("ten_lab", "Two", 3600_000, actor).token, { hostname: "two", os: "linux", osVersion: "test", agentVersion: "2612.5", csrPem: "csr" });
  const one = service.agentFromToken(first.plainToken);
  const two = service.agentFromToken(second.plainToken);
  assert.throws(() => service.heartbeat(one, { machineId: "hw-other" }), (error: unknown) => error instanceof ServiceError && error.status === 409);
  assert.equal(store.getEndpoint(one.id)?.machineId, "hw-one");
  assert.throws(() => service.heartbeat(two, { machineId: "hw-one" }), (error: unknown) => error instanceof ServiceError && error.status === 409);
  assert.equal(store.getEndpoint(two.id)?.machineId || "", "");
});

test("inactive SCIM user loses tenant membership", () => {
  const store = memoryDemo();
  const service = new Service(store);
  const user = service.saveScimUser("ten_lab", { userName: "alex@example.com", displayName: "Alex", active: true });
  assert.ok(store.membership("ten_lab", "alex@example.com"));
  service.patchScimUser("ten_lab", user.id, { Operations: [{ op: "replace", path: "active", value: false }] });
  assert.equal(store.membership("ten_lab", "alex@example.com"), undefined);
  assert.throws(() => organizationFor(store, { label: "Alex", kind: "person", memberId: "alex@example.com", email: "alex@example.com", stage: "preview", role: "requester", mode: "entra", simulated: false }, "ten_lab"), /not a member|No organization/);
});

test("OIDC discovery rejects loopback and metadata addresses", async () => {
  await assert.rejects(() => discoverOidc("https://127.0.0.1/realms/portcrest"), /not allowed|https/);
  await assert.rejects(() => discoverOidc("https://169.254.169.254/latest"), /not allowed/);
});

test("SCIM patch rejects prototype path segments", () => {
  assert.throws(() => applyPatch({ active: true }, { Operations: [{ op: "replace", path: "__proto__.polluted", value: true }] }), /not allowed/);
  assert.throws(() => applyPatch({ active: true }, { Operations: [{ op: "add", path: "constructor", value: {} }] }), /not allowed/);
  assert.throws(() => applyPatch({ active: true }, { Operations: [{ op: "replace", value: { prototype: { admin: true } } }] }), /not allowed/);
});

test("coverage and device type CSV exports guard formula cells", () => {
  const coverage = coverageCsv({
    rows: [{ hostname: "=cmd|'/c calc'!A0", os: "windows", source: "entra", lastSeen: "now", enrolled: true, endpointId: "ep_1" }],
    missingRows: [],
    directoryDevices: 1,
    enrolled: 1,
    missing: 0,
    coveragePct: 100,
  });
  assert.match(coverage, /"'=cmd/);
  const devices = deviceTypeCsv([{ key: "k", classLabel: "storage", friendlyName: "+SUM(1,1)", vendorId: "1234", productId: "5678", serial: "serial", serialLabel: "serial", endpointCount: 1, mounts: 1, blocks: 0, lastSeen: "now" }]);
  assert.match(devices, /"'\+SUM/);
});

test("push scripts reject unsafe gateway URLs", () => {
  const service = new Service(memoryDemo());
  assert.equal(safeGatewayUrl("https://console.example:8443"), "https://console.example:8443");
  assert.throws(() => service.pushAgentBundle("ten_lab", ["pc1"], "https://console.example/\" & calc"), /not allowed|no extra/);
});

test("HTTP enrollment returns conflict for a spoofed machine id", async () => {
  const previous = process.env.USBC_STAGE;
  process.env.USBC_STAGE = "preview";
  try {
    const store = await storeFor("preview");
    const service = new Service(store);
    const token = service.createToken("ten_lab", "HTTP victim", 3600_000, actor);
    service.enroll(token.token, { hostname: "http-victim", os: "linux", osVersion: "test", agentVersion: "2612.5", csrPem: "csr", machineId: "hw-http" });
    const spoof = service.createToken("ten_lab", "HTTP spoof", 3600_000, actor);
    const response = await handle(new Request("https://console.example/api/v1/enroll", {
      method: "POST",
      headers: { authorization: `Bearer ${spoof.token}`, "content-type": "application/json" },
      body: JSON.stringify({ hostname: "http-attacker", os: "linux", osVersion: "test", agentVersion: "2612.5", csrPem: "csr", machineId: "hw-http" }),
    }));
    assert.equal(response.status, 409);
  } finally {
    if (previous === undefined) delete process.env.USBC_STAGE;
    else process.env.USBC_STAGE = previous;
  }
});
