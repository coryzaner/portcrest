import assert from "node:assert/strict";
import test from "node:test";
import { handle } from "../src/http.js";
import { Service } from "../src/service.js";
import { memoryDemo } from "../src/store.js";
import { sealSession } from "../src/session.js";
import { storeFor } from "../src/store.js";

const actor = { label: "Dev Viewer", kind: "person" as const, memberId: "user:dev", stage: "production" as const, role: "admin" as const };

test("an admin can assign a policy directly to one endpoint", () => {
  const service = new Service(memoryDemo());
  const created = service.createPolicy("ten_lab", "Kiosk block", actor);
  const before = service.endpoints("ten_lab").find((row) => row.id === "ep_lab_win");
  assert.ok(before);
  const assigned = service.assignEndpointPolicy("ten_lab", "ep_lab_win", created.id, actor);
  assert.equal(assigned.assignedPolicyId, created.id);
  assert.equal(assigned.expectedPolicyId, created.id);
  const after = service.endpoints("ten_lab").find((row) => row.id === "ep_lab_win");
  assert.equal(after?.assignedPolicyId, created.id);
  assert.equal(after?.expectedPolicyId, created.id);
  const cleared = service.assignEndpointPolicy("ten_lab", "ep_lab_win", "", actor);
  assert.equal(cleared.assignedPolicyId, "");
});

test("the endpoint policy route persists the assignment", async () => {
  const previous = { auth: process.env.USBC_AUTH, stage: process.env.USBC_STAGE, tenant: process.env.ENTRA_TENANT_ID };
  process.env.USBC_AUTH = "entra";
  process.env.USBC_STAGE = "preview";
  process.env.ENTRA_TENANT_ID = "11111111-2222-4333-8444-555555555555";
  try {
    const store = await storeFor("preview");
    store.insertMembership({ id: "mem_pol_admin", tenantId: "ten_lab", memberId: "oid-pol-admin", role: "admin" });
    const admin = sealSession({ oid: "oid-pol-admin", name: "Admin", email: "admin@example.com", tid: "11111111-2222-4333-8444-555555555555", exp: Math.floor(Date.now() / 1000) + 3600, roles: ["admin"] });
    const response = await handle(new Request("https://console.example/api/v1/endpoints/policy", {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json", "sec-fetch-site": "same-origin", cookie: `usbc_session=${admin}` },
      body: JSON.stringify({ tenantId: "ten_lab", endpointId: "ep_lab_linux", policyId: "pol_lab" }),
    }));
    assert.equal(response.status, 200);
    assert.equal(store.getEndpoint("ep_lab_linux")?.assignedPolicyId, "pol_lab");
  } finally {
    if (previous.auth === undefined) delete process.env.USBC_AUTH; else process.env.USBC_AUTH = previous.auth;
    if (previous.stage === undefined) delete process.env.USBC_STAGE; else process.env.USBC_STAGE = previous.stage;
    if (previous.tenant === undefined) delete process.env.ENTRA_TENANT_ID; else process.env.ENTRA_TENANT_ID = previous.tenant;
  }
});
