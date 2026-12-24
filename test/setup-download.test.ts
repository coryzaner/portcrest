import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { handle } from "../src/http.js";
import { parseSetupPayload, stampSetupBinary } from "../src/setup-payload.js";
import { sealSession } from "../src/session.js";
import { storeFor } from "../src/store.js";

test("setup payload stamps and parses without rewriting the base binary", () => {
  const base = Buffer.from("MZ-portcrest-setup");
  const stamped = stampSetupBinary(base, { v: 1, token: "usbc_enroll_abc", expiresAt: new Date(Date.now() + 3600_000).toISOString(), gateway: "https://gw.example:8444" });
  assert.equal(stamped.subarray(0, base.length).equals(base), true);
  const parsed = parseSetupPayload(stamped);
  assert.equal(parsed?.token, "usbc_enroll_abc");
  assert.equal(parseSetupPayload(base), null);
  assert.throws(() => stampSetupBinary(base, { v: 1, token: "-----BEGIN PRIVATE KEY-----", expiresAt: "" }), /private key/);
});

test("tokenized setup download requires a signed-in admin and leaves the base binary unchanged", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "portcrest-setup-"));
  const exe = path.join(dir, "PortCrest-Setup.exe");
  const base = Buffer.concat([Buffer.from("MZ"), Buffer.alloc(80, 7)]);
  writeFileSync(exe, base);
  const previous = {
    exe: process.env.PORTCREST_SETUP_EXE,
    auth: process.env.USBC_AUTH,
    stage: process.env.USBC_STAGE,
    tenant: process.env.ENTRA_TENANT_ID,
    app: process.env.CURSOR_APP_ID,
  };
  process.env.PORTCREST_SETUP_EXE = exe;
  process.env.USBC_AUTH = "entra";
  process.env.USBC_STAGE = "preview";
  process.env.ENTRA_TENANT_ID = "11111111-2222-4333-8444-555555555555";
  try {
    const signedOut = await handle(new Request("https://console.example/api/v1/setup/download", { method: "POST", headers: { "sec-fetch-site": "same-origin" } }));
    assert.equal(signedOut.status, 401);
    const getDenied = await handle(new Request("https://console.example/api/v1/setup/download"));
    assert.equal(getDenied.status, 401);
    const store = await storeFor("preview");
    store.insertMembership({ id: "mem_dl_admin", tenantId: "ten_lab", memberId: "oid-admin", role: "admin" });
    store.insertMembership({ id: "mem_dl_auditor", tenantId: "ten_lab", memberId: "oid-auditor", role: "auditor" });
    const auditor = sealSession({ oid: "oid-auditor", name: "Auditor", email: "auditor@example.com", tid: "11111111-2222-4333-8444-555555555555", exp: Math.floor(Date.now() / 1000) + 3600, roles: ["auditor"] });
    const denied = await handle(new Request("https://console.example/api/v1/setup/download", { method: "POST", headers: { cookie: `usbc_session=${auditor}`, "content-type": "application/json", "sec-fetch-site": "same-origin" }, body: JSON.stringify({ tenantId: "ten_lab" }) }));
    assert.equal(denied.status, 403);
    const admin = sealSession({ oid: "oid-admin", name: "Admin", email: "admin@example.com", tid: "11111111-2222-4333-8444-555555555555", exp: Math.floor(Date.now() / 1000) + 3600, roles: ["admin"] });
    const downloaded = await handle(new Request("https://console.example/api/v1/setup/download", { method: "POST", headers: { cookie: `usbc_session=${admin}`, "content-type": "application/json", "sec-fetch-site": "same-origin" }, body: JSON.stringify({ tenantId: "ten_lab" }) }));
    assert.equal(downloaded.status, 200);
    const body = Buffer.from(await downloaded.arrayBuffer());
    const payload = parseSetupPayload(body);
    assert.ok(payload?.token.startsWith("usbc_enroll_"));
    assert.ok(payload?.expiresAt);
    assert.equal(readFileSync(exe).equals(base), true);
    assert.equal(body.includes(Buffer.from("PRIVATE KEY")), false);
    const tokens = store.listTokens("ten_lab");
    assert.equal(tokens.some((row) => row.label === "Setup download" && Date.parse(row.expiresAt) - Date.parse(row.createdAt) <= 24 * 3600_000 + 1000), true);
  } finally {
    if (previous.exe === undefined) delete process.env.PORTCREST_SETUP_EXE; else process.env.PORTCREST_SETUP_EXE = previous.exe;
    if (previous.auth === undefined) delete process.env.USBC_AUTH; else process.env.USBC_AUTH = previous.auth;
    if (previous.stage === undefined) delete process.env.USBC_STAGE; else process.env.USBC_STAGE = previous.stage;
    if (previous.tenant === undefined) delete process.env.ENTRA_TENANT_ID; else process.env.ENTRA_TENANT_ID = previous.tenant;
    if (previous.app === undefined) delete process.env.CURSOR_APP_ID; else process.env.CURSOR_APP_ID = previous.app;
  }
});
