import assert from "node:assert/strict";
import test from "node:test";
import { decideStorage } from "../src/access.js";
import { completePolicy, emptyPolicy } from "../src/policy.js";
import { memoryDemo } from "../src/store.js";
import { Service } from "../src/service.js";
import { loadProduct } from "../src/product.js";

test("the product version is the 2612.12 query-performance release", () => {
  assert.equal(loadProduct().version, "2612.12");
});

test("only breakGlass true grants match every signed-in user", () => {
  const now = Date.parse("2026-12-26T12:00:00Z");
  const policy = completePolicy({ ...emptyPolicy(), storage: { defaultAccess: "block", groups: [] } });
  const user = { upn: "alex@example.com", sid: "S-1-5-21-1", groupIds: [] as string[] };
  const device = { vendorId: "0781", productId: "5581", serial: "LAB-1" };
  const computer = { endpointId: "ep_lab", hostname: "lab-win11" };
  const star = decideStorage({
    policy, user, device, computer, now,
    grants: [{ id: "gr_star", upn: "*", expiresAt: "2026-12-26T13:00:00Z", access: "write" }],
  });
  assert.equal(star.access, "block");
  const named = decideStorage({
    policy, user, device, computer, now,
    grants: [{ id: "break-glass", upn: "*", expiresAt: "2026-12-26T13:00:00Z", access: "write" }],
  });
  assert.equal(named.access, "block");
  const glass = decideStorage({
    policy, user, device, computer, now,
    grants: [{ id: "break-glass", breakGlass: true, upn: "*", expiresAt: "2026-12-26T13:00:00Z", access: "write" }],
  });
  assert.equal(glass.access, "write");
});

test("a star grant subject is rejected when issuing temporary access", async () => {
  const store = memoryDemo();
  const service = new Service(store);
  const actor = { label: "Admin", kind: "person" as const, memberId: "admin", stage: "preview" as const, role: "admin" as const };
  await assert.rejects(() => service.issueGrant("ten_lab", {
    endpointId: "ep_lab_win", vendorId: "0781", productId: "5581", serial: "LAB-1", className: "storage",
    reason: "Need the drive", minutes: 30, subjectUpn: "*", access: "write",
  }, actor, "preview"), /subject|\*/i);
  const endpoint = store.getEndpoint("ep_lab_win");
  assert.ok(endpoint);
  assert.throws(() => service.requestAccess(endpoint, {
    vendorId: "0781", productId: "5581", serial: "LAB-1", className: "storage",
    reason: "Need the drive", subjectUpn: "*",
  }), /subject|\*/i);
});
