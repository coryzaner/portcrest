import assert from "node:assert/strict";
import test from "node:test";
import { isCurrent, managerMayOpen, requesterMayOpen, visibleNav } from "../components/ops/nav.js";

test("sidebar active state follows the current route", () => {
  assert.equal(isCurrent("/connectors", "/connectors"), true);
  assert.equal(isCurrent("/integrations", "/connectors"), true);
  assert.equal(isCurrent("/connectors", "/directory"), false);
  assert.equal(isCurrent("/directory", "/directory"), true);
  assert.equal(isCurrent("/directory", "/connectors"), false);
  assert.equal(isCurrent("/scans", "/scans"), true);
  assert.equal(isCurrent("/av-scans", "/scans"), true);
  assert.equal(isCurrent("/endpoints/ep_lab_win", "/endpoints"), true);
  assert.equal(isCurrent("/sync", "/endpoints"), true);
  assert.equal(isCurrent("/insights", "/usage"), true);
  assert.equal(isCurrent("/policies/pol_lab", "/policies"), true);
  assert.equal(isCurrent("/policy/simulate", "/policies"), false);
  assert.equal(isCurrent("/policy/simulate", "/policy/simulate"), true);
  assert.equal(isCurrent("/policy", "/policies"), true);
});

test("requester navigation stays on My Access", () => {
  const items = visibleNav("requester").flatMap((group) => group.items.map((item) => item.href));
  assert.deepEqual(items, ["/my-access"]);
  assert.equal(requesterMayOpen("/my-access"), true);
  assert.equal(requesterMayOpen("/"), false);
  assert.equal(requesterMayOpen("/investigations"), false);
  assert.equal(requesterMayOpen("/reports"), false);
  assert.equal(requesterMayOpen("/directory"), false);
  assert.equal(managerMayOpen("/approvals"), true);
});

test("admin navigation includes Users and hides it from viewers", () => {
  const admin = visibleNav("admin").flatMap((group) => group.items.map((item) => item.href));
  const viewer = visibleNav("viewer").flatMap((group) => group.items.map((item) => item.href));
  assert.equal(admin.includes("/users"), true);
  assert.equal(viewer.includes("/users"), false);
  assert.equal(isCurrent("/users", "/users"), true);
});
