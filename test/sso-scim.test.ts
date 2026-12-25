import assert from "node:assert/strict";
import test from "node:test";
import { handle } from "../src/http.js";
import { Service } from "../src/service.js";
import { memoryDemo } from "../src/store.js";
import { hashScimToken, publicOidc } from "../src/sso.js";

const actor = { label: "Dev Viewer", kind: "person" as const, memberId: "user:dev", stage: "preview" as const, role: "admin" as const };

test("OIDC and SAML settings persist and never return client secrets", async () => {
  const service = new Service(memoryDemo());
  const oidc = service.saveOidc("ten_lab", {
    enabled: true,
    issuer: "https://idp.example.com",
    clientId: "portcrest-console",
    clientSecret: "super-secret-oidc",
    groupClaim: "groups",
    roleMaps: [{ group: "PortCrest-Admins", role: "admin" }],
  }, actor, "https://console.example");
  assert.equal(oidc.clientSecretSet, true);
  assert.equal(JSON.stringify(oidc).includes("super-secret-oidc"), false);
  assert.equal(oidc.redirectUri, "https://console.example/api/v1/auth/oidc/callback");
  const saml = service.saveSaml("ten_lab", {
    enabled: true,
    metadataUrl: "https://idp.example.com/metadata",
    certificate: "-----BEGIN CERTIFICATE-----TEST-----END CERTIFICATE-----",
    emailAttribute: "email",
    groupAttribute: "groups",
  }, actor, "https://console.example");
  assert.equal(saml.acsUrl, "https://console.example/api/v1/auth/saml/acs");
  const listed = await handle(new Request("https://console.example/api/v1/settings/sso?tenant=ten_lab"));
  assert.equal(listed.status, 200);
  const body = await listed.text();
  assert.equal(body.includes("super-secret-oidc"), false);
  assert.match(body, /clientSecretMasked/);
});

test("SCIM bearer auth supports user and group CRUD and deprovisioning", async () => {
  const previous = { stage: process.env.USBC_STAGE, auth: process.env.USBC_AUTH };
  process.env.USBC_STAGE = "preview";
  delete process.env.USBC_AUTH;
  try {
    const rotated = await handle(new Request("https://console.example/api/v1/settings/scim/token", {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json", origin: "https://console.example", "sec-fetch-site": "same-origin" },
      body: JSON.stringify({ tenantId: "ten_lab" }),
    }));
    assert.equal(rotated.status, 200);
    const issued = await rotated.json() as { token: string };
    assert.ok(issued.token.startsWith("scim_"));
    const denied = await handle(new Request("https://console.example/api/scim/v2/Users"));
    assert.equal(denied.status, 401);
    const created = await handle(new Request("https://console.example/api/scim/v2/Users", {
      method: "POST",
      headers: { authorization: `Bearer ${issued.token}`, "content-type": "application/scim+json" },
      body: JSON.stringify({ userName: "alex@example.com", displayName: "Alex", active: true }),
    }));
    assert.equal(created.status, 201);
    const user = await created.json() as { id: string; active: boolean };
    const group = await handle(new Request("https://console.example/api/scim/v2/Groups", {
      method: "POST",
      headers: { authorization: `Bearer ${issued.token}`, "content-type": "application/scim+json" },
      body: JSON.stringify({ displayName: "PortCrest-Admins", members: [{ value: user.id }] }),
    }));
    assert.equal(group.status, 201);
    const patched = await handle(new Request(`https://console.example/api/scim/v2/Users/${user.id}`, {
      method: "PATCH",
      headers: { authorization: `Bearer ${issued.token}`, "content-type": "application/scim+json" },
      body: JSON.stringify({ Operations: [{ op: "replace", path: "active", value: false }] }),
    }));
    assert.equal(patched.status, 200);
    const after = await patched.json() as { active: boolean };
    assert.equal(after.active, false);
    const listed = await handle(new Request("https://console.example/api/scim/v2/Users", { headers: { authorization: `Bearer ${issued.token}` } }));
    assert.equal(listed.status, 200);
    const config = await handle(new Request("https://console.example/api/scim/v2/ServiceProviderConfig", { headers: { authorization: `Bearer ${issued.token}` } }));
    assert.equal(config.status, 200);
    assert.equal(hashScimToken(issued.token).length, 64);
    assert.equal(publicOidc({ enabled: false, issuer: "", clientId: "", clientSecret: "hidden", groupClaim: "groups", roleMaps: [], updatedAt: "" }, "https://console.example").clientSecretMasked, "••••••••");
  } finally {
    if (previous.stage === undefined) delete process.env.USBC_STAGE; else process.env.USBC_STAGE = previous.stage;
    if (previous.auth === undefined) delete process.env.USBC_AUTH; else process.env.USBC_AUTH = previous.auth;
  }
});
