import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import test from "node:test";
import { issueBreakGlass, verifyBreakGlass } from "../src/breakglass.js";
import { deviceSigningPayload, resetDeviceNonces, verifyDeviceSignature } from "../src/device-key.js";
import { hashPin, publicPinState, verifyPin } from "../src/pin.js";
import { publicKeyRaw } from "../src/signing.js";
import { handle, organizationFor } from "../src/http.js";
import { decideStorage } from "../src/access.js";
import { storeFor } from "../src/store.js";
import { MemoryStore } from "../src/store.js";
import { Service } from "../src/service.js";
import { csvCell } from "../src/csv.js";
import { completePolicy, emptyPolicy } from "../src/policy.js";

test("uninstall PIN is stored as a hash and compared in constant time", () => {
  const stored = hashPin("correct-horse");
  assert.equal(stored.startsWith("pbkdf2$sha256$"), true);
  assert.equal(stored.includes("correct-horse"), false);
  assert.equal(verifyPin("correct-horse", stored), true);
  assert.equal(verifyPin("wrong-horse", stored), false);
  assert.deepEqual(publicPinState(stored), { pinSet: true });
});

test("break-glass codes are endpoint scoped, time boxed, and signed", () => {
  const issued = issueBreakGlass({ endpointId: "ep_lab", minutes: 15, reason: "lost network", ticket: "INC-100", now: 1_800_000_000, nonce: "n1" });
  const ok = verifyBreakGlass(publicKeyRaw(), "ep_lab", issued.token, 1_800_000_000);
  assert.equal(ok.ok, true);
  assert.equal(verifyBreakGlass(publicKeyRaw(), "ep_other", issued.token, 1_800_000_000).ok, false);
  assert.equal(verifyBreakGlass(publicKeyRaw(), "ep_lab", issued.token, 1_800_000_000 + 16 * 60).ok, false);
});

test("device-key signatures reject replay and stale timestamps", () => {
  resetDeviceNonces();
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const raw = publicKey.export({ format: "der", type: "spki" }).subarray(-32);
  const timestamp = String(Date.now());
  const nonce = "nonce-26125a";
  const body = Buffer.from("{}");
  const payload = deviceSigningPayload("POST", "/api/v1/agent/heartbeat", "", timestamp, nonce, body);
  const signature = sign(null, payload, privateKey).toString("base64url");
  const input = { publicKey: raw.toString("base64"), method: "POST", path: "/api/v1/agent/heartbeat", query: "", timestamp, nonce, signature, body };
  assert.equal(verifyDeviceSignature(input).ok, true);
  assert.equal(verifyDeviceSignature(input).ok, false);
  resetDeviceNonces();
  assert.equal(verifyDeviceSignature({ ...input, timestamp: String(Date.now() - 10 * 60_000) }).ok, false);
});

test("inactive SCIM users cannot open the console even with allow-all", () => {
  const store = new MemoryStore(false);
  store.insertTenant({ id: "ten_a", name: "A", createdAt: "", entraTenantId: "tid-a", adBaseDn: "", setupDismissed: false });
  store.putRecord({
    id: "usr_1", tenantId: "ten_a", kind: "scim-user",
    json: { id: "usr_1", userName: "alex@example.com", displayName: "Alex", active: false, emails: [{ value: "alex@example.com" }], groups: [], externalId: "oid-alex", meta: { resourceType: "User", created: "", lastModified: "" } },
  });
  const viewer = { label: "Alex", kind: "person" as const, stage: "production" as const, simulated: false, mode: "entra" as const, memberId: "oid-alex", email: "alex@example.com", role: "requester" as const, tid: "tid-a" };
  assert.throws(() => organizationFor(store, viewer, "", { ENTRA_ALLOW_ALL_TENANT_USERS: "1" }), /not allowed/);
});

test("file forensics CSV uses the formula-injection guard", () => {
  const service = new Service(new MemoryStore(true));
  const csv = service.forensicsCsv("ten_lab");
  assert.match(csv, /sha256/);
  assert.equal(csvCell("=cmd"), `"'=cmd"`);
});

test("an offline break-glass grant unlocks blocked removable storage until expiry", () => {
  const now = Date.parse("2026-12-25T12:00:00Z");
  const policy = completePolicy({ ...emptyPolicy(), storage: { defaultAccess: "block", groups: [] } });
  const user = { upn: "alex@example.com", sid: "S-1-5-21-1", groupIds: [] as string[] };
  const device = { vendorId: "0781", productId: "5581", serial: "LAB-1" };
  const computer = { endpointId: "ep_lab", hostname: "lab-win11" };
  const blocked = decideStorage({ policy, user, device, computer, now });
  assert.equal(blocked.access, "block");
  const grant = { id: "break-glass", breakGlass: true, upn: "*", expiresAt: "2026-12-25T12:15:00Z", access: "write" };
  const allowed = decideStorage({ policy, user, device, computer, grants: [grant], now });
  assert.equal(allowed.access, "write");
  const expired = decideStorage({ policy, user, device, computer, grants: [grant], now: Date.parse("2026-12-25T12:16:00Z") });
  assert.equal(expired.access, "block");
});

test("mTLS agent ports reject a device-key header without a client certificate", async () => {
  const previous = process.env.USBC_STAGE;
  process.env.USBC_STAGE = "preview";
  try {
    const store = await storeFor("preview");
    const endpoint = store.getEndpoint("ep_lab_linux");
    assert.ok(endpoint);
    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    endpoint.devicePublicKey = publicKey.export({ format: "der", type: "spki" }).subarray(-32).toString("base64");
    store.updateEndpoint(endpoint);
    const body = Buffer.from("{}");
    const timestamp = String(Date.now());
    const nonce = "nonce-mtls-bypass";
    const payload = deviceSigningPayload("POST", "/api/v1/agent/heartbeat", "", timestamp, nonce, body);
    const signature = sign(null, payload, privateKey).toString("base64url");
    const request = new Request("https://127.0.0.1:8443/api/v1/agent/heartbeat", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-portcrest-endpoint-id": endpoint.id,
        "x-portcrest-timestamp": timestamp,
        "x-portcrest-nonce": nonce,
        "x-portcrest-signature": signature,
      },
      body,
    });
    const denied = await handle(request, { mtls: true });
    assert.equal(denied.status, 401);
    const text = await denied.text();
    assert.match(text, /client certificate/i);
  } finally {
    if (previous === undefined) delete process.env.USBC_STAGE;
    else process.env.USBC_STAGE = previous;
  }
});

test("completePolicy keeps compound, DLP packs, encryption, and forensics defaults", () => {
  const doc = completePolicy(emptyPolicy());
  assert.equal(doc.compound.conflict, "deny-overrides");
  assert.equal(doc.dlp.secretsPack, true);
  assert.equal(doc.dlp.piiPack, true);
  assert.equal(doc.forensics.retentionFiles, 200);
});
