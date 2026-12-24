import assert from "node:assert/strict";
import test from "node:test";
import { handle } from "../src/http.js";
import { primaryRole, resolveViewer } from "../src/auth.js";
import { sealSession } from "../src/session.js";
import { Service, ServiceError } from "../src/service.js";
import { memoryDemo } from "../src/store.js";
import { storeFor } from "../src/store.js";

const actor = { label: "Admin", kind: "person" as const, memberId: "user:dev", email: "dev@example.com", stage: "preview" as const, role: "admin" as const };

test("a no-app-role OIDC session resolves to requester", async () => {
  const previous = {
    auth: process.env.USBC_AUTH,
    stage: process.env.USBC_STAGE,
    tenant: process.env.ENTRA_TENANT_ID,
    secret: process.env.USBC_SESSION_SECRET,
    app: process.env.CURSOR_APP_ID,
  };
  process.env.USBC_AUTH = "entra";
  process.env.USBC_STAGE = "preview";
  process.env.ENTRA_TENANT_ID = "11111111-2222-4333-8444-555555555555";
  process.env.USBC_SESSION_SECRET = "requester-test-secret";
  delete process.env.CURSOR_APP_ID;
  try {
    assert.equal(primaryRole(["requester"]), "requester");
    const cookie = sealSession({
      oid: "oid-requester",
      name: "Lab User",
      email: "lab@example.com",
      tid: "11111111-2222-4333-8444-555555555555",
      exp: Math.floor(Date.now() / 1000) + 3600,
      roles: ["requester"],
    });
    const viewer = await resolveViewer(new Request("https://console.example/", { headers: { cookie: `usbc_session=${cookie}` } }));
    assert.equal("error" in viewer, false);
    if ("error" in viewer) return;
    assert.equal(viewer.role, "requester");
  } finally {
    if (previous.auth === undefined) delete process.env.USBC_AUTH; else process.env.USBC_AUTH = previous.auth;
    if (previous.stage === undefined) delete process.env.USBC_STAGE; else process.env.USBC_STAGE = previous.stage;
    if (previous.tenant === undefined) delete process.env.ENTRA_TENANT_ID; else process.env.ENTRA_TENANT_ID = previous.tenant;
    if (previous.secret === undefined) delete process.env.USBC_SESSION_SECRET; else process.env.USBC_SESSION_SECRET = previous.secret;
    if (previous.app === undefined) delete process.env.CURSOR_APP_ID; else process.env.CURSOR_APP_ID = previous.app;
  }
});

test("a requester can read their own access requests and cannot take operator actions", async () => {
  const store = memoryDemo();
  const service = new Service(store);
  const requester = { ...actor, role: "requester" as const, label: "Lab User", email: "lab@example.com", memberId: "oid-requester" };
  const mine = service.myAccess("ten_lab", requester);
  assert.equal(mine.some((row) => row.id === "gr_approved"), true);
  await assert.rejects(() => service.approve("ten_northwind", "gr_pending", 30, requester, "preview"), (error: unknown) => error instanceof ServiceError && error.status === 403);
  await assert.rejects(() => service.deny("ten_northwind", "gr_pending", requester, "preview"), (error: unknown) => error instanceof ServiceError && error.status === 403);
  assert.throws(() => service.quickDeviceAction("ten_lab", { vendorId: "0b0d", productId: "5501", serial: "REQ-1", className: "storage", action: "allow" }, requester), (error: unknown) => error instanceof ServiceError && error.status === 403);
});

test("a requester HTTP session can open my-access and is refused on auditor APIs and exports", async () => {
  const previous = {
    auth: process.env.USBC_AUTH,
    stage: process.env.USBC_STAGE,
    tenant: process.env.ENTRA_TENANT_ID,
    secret: process.env.USBC_SESSION_SECRET,
    app: process.env.CURSOR_APP_ID,
  };
  process.env.USBC_AUTH = "entra";
  process.env.USBC_STAGE = "preview";
  process.env.ENTRA_TENANT_ID = "11111111-2222-4333-8444-555555555555";
  process.env.USBC_SESSION_SECRET = "requester-test-secret";
  delete process.env.CURSOR_APP_ID;
  try {
    const store = await storeFor("preview");
    store.insertMembership({ id: "mem_req_lab", tenantId: "ten_lab", memberId: "oid-requester-http", role: "requester" });
    store.insertMembership({ id: "mem_aud_lab", tenantId: "ten_lab", memberId: "oid-auditor-http", role: "auditor" });
    const requester = sealSession({
      oid: "oid-requester-http",
      name: "Lab User",
      email: "lab@example.com",
      tid: "11111111-2222-4333-8444-555555555555",
      exp: Math.floor(Date.now() / 1000) + 3600,
      roles: ["requester"],
    });
    const auditor = sealSession({
      oid: "oid-auditor-http",
      name: "Auditor",
      email: "auditor@example.com",
      tid: "11111111-2222-4333-8444-555555555555",
      exp: Math.floor(Date.now() / 1000) + 3600,
      roles: ["auditor"],
    });
    const cookie = (value: string) => ({ cookie: `usbc_session=${value}` });
    const mine = await handle(new Request("https://console.example/api/v1/my-access?tenant=ten_lab", { headers: cookie(requester) }));
    assert.equal(mine.status, 200);
    const rows = await mine.json() as { id: string }[];
    assert.equal(rows.some((row) => row.id === "gr_approved"), true);

    const denied = [
      "/api/v1/evidence.csv?tenant=ten_lab",
      "/api/v1/evidence.pdf?tenant=ten_lab",
      "/api/v1/reports.csv?tenant=ten_lab",
      "/api/v1/reports.pdf?tenant=ten_lab",
      "/api/v1/usage.csv?tenant=ten_lab",
      "/api/v1/review.csv?tenant=ten_lab",
      "/api/v1/investigations?tenant=ten_lab",
      "/api/v1/scans?tenant=ten_lab",
      "/api/v1/insights?tenant=ten_lab",
      "/api/v1/dlp?tenant=ten_lab",
      "/api/v1/executive/summary?tenant=ten_lab",
      "/api/v1/approvals/mine?tenant=ten_lab",
      "/api/v1/av/signatures?tenant=ten_lab",
    ];
    for (const path of denied) {
      const response = await handle(new Request(`https://console.example${path}`, { headers: cookie(requester) }));
      assert.equal(response.status, 403, path);
    }

    const approve = await handle(new Request("https://console.example/api/v1/grants/approve", {
      method: "POST",
      headers: { ...cookie(requester), "content-type": "application/json", origin: "https://console.example", "sec-fetch-site": "same-origin" },
      body: JSON.stringify({ tenantId: "ten_lab", grantId: "gr_approved" }),
    }));
    assert.equal(approve.status, 403);

    const auditorExport = await handle(new Request("https://console.example/api/v1/evidence.csv?tenant=ten_lab", { headers: cookie(auditor) }));
    assert.equal(auditorExport.status, 200);
  } finally {
    if (previous.auth === undefined) delete process.env.USBC_AUTH; else process.env.USBC_AUTH = previous.auth;
    if (previous.stage === undefined) delete process.env.USBC_STAGE; else process.env.USBC_STAGE = previous.stage;
    if (previous.tenant === undefined) delete process.env.ENTRA_TENANT_ID; else process.env.ENTRA_TENANT_ID = previous.tenant;
    if (previous.secret === undefined) delete process.env.USBC_SESSION_SECRET; else process.env.USBC_SESSION_SECRET = previous.secret;
    if (previous.app === undefined) delete process.env.CURSOR_APP_ID; else process.env.CURSOR_APP_ID = previous.app;
  }
});
