import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { handle } from "../src/http.js";
import { toCef, toLeef, toSiem } from "../src/siem.js";
import { Service, ServiceError } from "../src/service.js";
import { sealSession } from "../src/session.js";
import { memoryDemo, storeFor } from "../src/store.js";
import { visibleNav } from "../components/ops/nav.js";

const actor = { label: "Dev Viewer", kind: "person" as const, memberId: "user:dev", stage: "preview" as const, role: "admin" as const };
const auditor = { ...actor, role: "auditor" as const, label: "Auditor" };

test("connectors navigation is a top-level console item", () => {
  const hrefs = visibleNav("admin").flatMap((group) => group.items.map((item) => item.href));
  assert.equal(hrefs.includes("/connectors"), true);
  assert.equal(hrefs.includes("/integrations"), false);
});

test("connectors page source includes inline SVG icons and one Microsoft consent button", () => {
  const page = readFileSync(new URL("../app/connectors/page.tsx", import.meta.url), "utf8");
  const board = readFileSync(new URL("../components/ops/connectors-board.tsx", import.meta.url), "utf8");
  const icons = readFileSync(new URL("../components/ops/connector-icons.tsx", import.meta.url), "utf8");
  assert.match(page, /ConnectorsBoard/);
  assert.match(board, /Grant Microsoft Admin Consent/);
  assert.match(board, /Copy redirect URI|CopyButton/);
  assert.equal((board.match(/Grant Microsoft Admin Consent/g) || []).length, 1);
  assert.match(icons, /<svg /);
  assert.equal(icons.includes("cdn."), false);
  assert.equal(icons.includes("https://"), false);
  for (const name of ["MicrosoftIcon", "PurviewIcon", "SiemIcon", "ActiveDirectoryIcon", "ClamavIcon", "IntuneIcon", "DefenderIcon"]) {
    assert.match(board, new RegExp(name));
  }
});

test("feature pages no longer host a second Microsoft consent button", () => {
  for (const file of ["../app/directory/page.tsx", "../app/dlp/page.tsx", "../components/ops/purview-labels.tsx", "../components/ops/dlp-board.tsx", "../app/endpoints/screen.tsx", "../components/ops/scans-board.tsx"]) {
    const source = readFileSync(new URL(file, import.meta.url), "utf8");
    assert.equal(source.includes("Grant Microsoft Admin Consent"), false, file);
    assert.equal(source.includes("Open Entra consent"), false, file);
    assert.equal(/Connect Microsoft Entra/.test(source), false, file);
  }
});

test("connector status is tenant scoped and never returns bind passwords", async () => {
  const service = new Service(memoryDemo());
  const saved = service.saveAdConnector("ten_lab", {
    url: "ldaps://dc.example:636",
    bindDn: "CN=usb-reader,DC=example,DC=com",
    password: "super-secret-bind",
    baseDn: "DC=example,DC=com",
  }, actor);
  assert.equal(saved.passwordSet, true);
  assert.equal(saved.passwordMasked, "••••••••");
  assert.equal(JSON.stringify(saved).includes("super-secret-bind"), false);
  const view = service.connectorsView("ten_lab", "preview");
  assert.equal(JSON.stringify(view).includes("super-secret-bind"), false);
  assert.equal("password" in view.ad, false);
  assert.throws(() => service.saveAdConnector("ten_lab", { url: "ldap://dc.example:389", bindDn: "CN=x", password: "x" }, actor), (error: unknown) => error instanceof ServiceError && error.status === 400);
  assert.throws(() => service.saveAdConnector("ten_lab", { url: "ldaps://dc.example:636" }, auditor), (error: unknown) => error instanceof ServiceError && error.status === 403);
});

test("SIEM CEF and LEEF formatters stay available for connector destinations", () => {
  const event = toSiem({
    recordedAt: "2026-12-25T00:00:00.000Z", tenantId: "ten_lab", actor: "admin@example.com", type: "device.blocked", decision: "block",
    vendorId: "abcd", productId: "1234", serial: "S1", class: "storage", detail: "blocked", source: "agent", seq: 1, hash: "abc",
  });
  assert.match(toCef(event), /^CEF:0\|USB Control\|/);
  assert.match(toLeef(event), /^LEEF:2.0\|USB Control\|/);
});

test("connectors API and unified consent start require admin for writes and redirect to /connectors", async () => {
  const previous = {
    auth: process.env.USBC_AUTH, stage: process.env.USBC_STAGE, tenant: process.env.ENTRA_TENANT_ID,
    secret: process.env.USBC_SESSION_SECRET, id: process.env.ENTRA_CLIENT_ID, redirect: process.env.ENTRA_REDIRECT_URI,
  };
  process.env.USBC_AUTH = "entra";
  process.env.USBC_STAGE = "preview";
  process.env.ENTRA_TENANT_ID = "11111111-2222-4333-8444-555555555555";
  process.env.USBC_SESSION_SECRET = "connectors-test-secret";
  process.env.ENTRA_CLIENT_ID = "app-client-id";
  process.env.ENTRA_REDIRECT_URI = "https://console.example/api/v1/auth/entra/callback";
  try {
    const signedOut = await handle(new Request("https://console.example/api/v1/connectors?tenant=ten_lab"));
    assert.equal(signedOut.status, 401);
    const store = await storeFor("preview");
    store.insertMembership({ id: "mem_conn_admin", tenantId: "ten_lab", memberId: "oid-conn-admin", role: "admin" });
    store.insertMembership({ id: "mem_conn_auditor", tenantId: "ten_lab", memberId: "oid-conn-auditor", role: "auditor" });
    store.insertMembership({ id: "mem_conn_requester", tenantId: "ten_lab", memberId: "oid-conn-requester", role: "requester" });
    const admin = sealSession({ oid: "oid-conn-admin", name: "Admin", email: "admin@example.com", tid: "11111111-2222-4333-8444-555555555555", exp: Math.floor(Date.now() / 1000) + 3600, roles: ["admin"] });
    const auditorSession = sealSession({ oid: "oid-conn-auditor", name: "Auditor", email: "auditor@example.com", tid: "11111111-2222-4333-8444-555555555555", exp: Math.floor(Date.now() / 1000) + 3600, roles: ["auditor"] });
    const requester = sealSession({ oid: "oid-conn-requester", name: "Requester", email: "user@example.com", tid: "11111111-2222-4333-8444-555555555555", exp: Math.floor(Date.now() / 1000) + 3600, roles: ["requester"] });
    const listed = await handle(new Request("https://console.example/api/v1/connectors?tenant=ten_lab", { headers: { cookie: `usbc_session=${admin}` } }));
    assert.equal(listed.status, 200);
    const body = await listed.json() as { microsoft: { badge: string }; ad: { password?: string } };
    assert.ok(body.microsoft.badge);
    assert.equal(body.ad.password, undefined);
    const deniedRead = await handle(new Request("https://console.example/api/v1/connectors?tenant=ten_lab", { headers: { cookie: `usbc_session=${requester}` } }));
    assert.equal(deniedRead.status, 403);
    const deniedWrite = await handle(new Request("https://console.example/api/v1/connectors/ad", {
      method: "POST",
      headers: { cookie: `usbc_session=${auditorSession}`, "content-type": "application/json", origin: "https://console.example", "sec-fetch-site": "same-origin" },
      body: JSON.stringify({ tenantId: "ten_lab", url: "ldaps://dc.example:636", bindDn: "CN=reader,DC=example,DC=com", password: "nope", baseDn: "DC=example,DC=com" }),
    }));
    assert.equal(deniedWrite.status, 403);
    const started = await handle(new Request("https://console.example/api/v1/auth/entra/consent?tenant=ten_lab", { headers: { cookie: `usbc_session=${admin}` } }));
    assert.equal(started.status, 302);
    assert.match(started.headers.get("location") || "", /login.microsoftonline.com/);
    const auditorConsent = await handle(new Request("https://console.example/api/v1/directory/entra/consent?tenant=ten_lab", { headers: { cookie: `usbc_session=${auditorSession}` } }));
    assert.equal(auditorConsent.status, 403);
  } finally {
    if (previous.auth === undefined) delete process.env.USBC_AUTH; else process.env.USBC_AUTH = previous.auth;
    if (previous.stage === undefined) delete process.env.USBC_STAGE; else process.env.USBC_STAGE = previous.stage;
    if (previous.tenant === undefined) delete process.env.ENTRA_TENANT_ID; else process.env.ENTRA_TENANT_ID = previous.tenant;
    if (previous.secret === undefined) delete process.env.USBC_SESSION_SECRET; else process.env.USBC_SESSION_SECRET = previous.secret;
    if (previous.id === undefined) delete process.env.ENTRA_CLIENT_ID; else process.env.ENTRA_CLIENT_ID = previous.id;
    if (previous.redirect === undefined) delete process.env.ENTRA_REDIRECT_URI; else process.env.ENTRA_REDIRECT_URI = previous.redirect;
  }
});
