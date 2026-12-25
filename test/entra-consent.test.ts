import assert from "node:assert/strict";
import test from "node:test";
import { buildAdminConsentUrl, parseConsentCallback, readConsentState, signConsentState } from "../src/entra-consent.js";
import { handle } from "../src/http.js";
import { sealSession } from "../src/session.js";
import { storeFor } from "../src/store.js";

test("admin consent URL uses Microsoft's adminconsent endpoint and a bound state", () => {
  const previous = { id: process.env.ENTRA_CLIENT_ID, redirect: process.env.ENTRA_REDIRECT_URI, tenant: process.env.ENTRA_TENANT_ID, secret: process.env.USBC_SESSION_SECRET };
  process.env.ENTRA_CLIENT_ID = "app-client-id";
  process.env.ENTRA_REDIRECT_URI = "https://console.example/api/v1/auth/entra/callback";
  process.env.ENTRA_TENANT_ID = "";
  process.env.USBC_SESSION_SECRET = "consent-test-secret";
  try {
    const started = buildAdminConsentUrl({ orgId: "ten_lab", memberId: "user:dev" });
    const url = new URL(started.url);
    assert.equal(url.origin + url.pathname, "https://login.microsoftonline.com/organizations/adminconsent");
    assert.equal(url.searchParams.get("client_id"), "app-client-id");
    assert.equal(url.searchParams.get("redirect_uri"), "https://console.example/api/v1/auth/entra/consent/callback");
    assert.equal(url.searchParams.get("state"), started.state);
    const parsed = readConsentState(started.state, "user:dev");
    assert.equal(parsed.orgId, "ten_lab");
    assert.throws(() => readConsentState(started.state, "someone-else"), /another admin|session/);
    assert.throws(() => readConsentState(started.state.slice(0, -2) + "xx", "user:dev"), /session/);
  } finally {
    if (previous.id === undefined) delete process.env.ENTRA_CLIENT_ID; else process.env.ENTRA_CLIENT_ID = previous.id;
    if (previous.redirect === undefined) delete process.env.ENTRA_REDIRECT_URI; else process.env.ENTRA_REDIRECT_URI = previous.redirect;
    if (previous.tenant === undefined) delete process.env.ENTRA_TENANT_ID; else process.env.ENTRA_TENANT_ID = previous.tenant;
    if (previous.secret === undefined) delete process.env.USBC_SESSION_SECRET; else process.env.USBC_SESSION_SECRET = previous.secret;
  }
});

test("consent callback parsing distinguishes success from Microsoft errors", () => {
  const ok = parseConsentCallback(new URLSearchParams({ admin_consent: "True", tenant: "12345678-1234-4234-8234-1234567890ab", state: "abc" }));
  assert.equal(ok.ok, true);
  if (ok.ok) assert.equal(ok.tenant, "12345678-1234-4234-8234-1234567890ab");
  const denied = parseConsentCallback(new URLSearchParams({ error: "access_denied", error_description: "Admin declined", state: "abc" }));
  assert.equal(denied.ok, false);
  if (!denied.ok) assert.match(denied.error, /declined/);
});

test("consent callback requires a signed-in admin and saves the returned tenant", async () => {
  const previous = {
    auth: process.env.USBC_AUTH, stage: process.env.USBC_STAGE, tenant: process.env.ENTRA_TENANT_ID,
    secret: process.env.USBC_SESSION_SECRET, id: process.env.ENTRA_CLIENT_ID,
  };
  process.env.USBC_AUTH = "entra";
  process.env.USBC_STAGE = "preview";
  process.env.ENTRA_TENANT_ID = "11111111-2222-4333-8444-555555555555";
  process.env.USBC_SESSION_SECRET = "consent-test-secret";
  process.env.ENTRA_CLIENT_ID = "app-client-id";
  try {
    const signedOut = await handle(new Request("https://console.example/api/v1/auth/entra/consent/callback?admin_consent=True&tenant=11111111-2222-4333-8444-555555555555&state=x"));
    assert.equal(signedOut.status, 401);
    const store = await storeFor("preview");
    store.insertMembership({ id: "mem_consent_admin", tenantId: "ten_lab", memberId: "oid-consent", role: "admin" });
    const admin = sealSession({ oid: "oid-consent", name: "Admin", email: "admin@example.com", tid: "11111111-2222-4333-8444-555555555555", exp: Math.floor(Date.now() / 1000) + 3600, roles: ["admin"] });
    const state = signConsentState("ten_lab", "oid-consent");
    const bad = await handle(new Request(`https://console.example/api/v1/auth/entra/consent/callback?admin_consent=True&tenant=11111111-2222-4333-8444-555555555555&state=${encodeURIComponent(state)}`, {
      headers: { cookie: `usbc_session=${admin}; usbc_entra_consent=other` },
    }));
    assert.equal(bad.status, 303);
    assert.match(bad.headers.get("location") || "", /\/connectors\?consent=error/);
    const ok = await handle(new Request(`https://console.example/api/v1/auth/entra/consent/callback?admin_consent=True&tenant=11111111-2222-4333-8444-555555555555&state=${encodeURIComponent(state)}`, {
      headers: { cookie: `usbc_session=${admin}; usbc_entra_consent=${encodeURIComponent(state)}` },
    }));
    assert.equal(ok.status, 303);
    assert.match(ok.headers.get("location") || "", /\/connectors\?consent=ok/);
    assert.equal(store.getTenant("ten_lab")?.entraTenantId, "11111111-2222-4333-8444-555555555555");
  } finally {
    if (previous.auth === undefined) delete process.env.USBC_AUTH; else process.env.USBC_AUTH = previous.auth;
    if (previous.stage === undefined) delete process.env.USBC_STAGE; else process.env.USBC_STAGE = previous.stage;
    if (previous.tenant === undefined) delete process.env.ENTRA_TENANT_ID; else process.env.ENTRA_TENANT_ID = previous.tenant;
    if (previous.secret === undefined) delete process.env.USBC_SESSION_SECRET; else process.env.USBC_SESSION_SECRET = previous.secret;
    if (previous.id === undefined) delete process.env.ENTRA_CLIENT_ID; else process.env.ENTRA_CLIENT_ID = previous.id;
  }
});
