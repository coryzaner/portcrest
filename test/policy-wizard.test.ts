import assert from "node:assert/strict";
import test from "node:test";
import { clampWizardStep, POLICY_WIZARD_STEPS, wizardStepTitle } from "../src/policy-wizard.js";
import { Service, ServiceError } from "../src/service.js";
import { memoryDemo } from "../src/store.js";

const actor = { label: "Dev Viewer", kind: "person" as const, memberId: "user:dev", stage: "preview" as const, role: "admin" as const };

test("policy wizard exposes the four guided steps", () => {
  assert.equal(POLICY_WIZARD_STEPS.length, 4);
  assert.equal(wizardStepTitle(1), "Name and default action");
  assert.equal(wizardStepTitle(3), "AV scan and DLP");
  assert.equal(wizardStepTitle(4), "Assign endpoints and save");
  assert.equal(clampWizardStep(0), 1);
  assert.equal(clampWizardStep(9), 4);
});

test("assign endpoints hides revoked computers", () => {
  const store = memoryDemo();
  const service = new Service(store);
  const target = store.getEndpoint("ep_lab_win")!;
  target.revokedAt = new Date().toISOString();
  store.updateEndpoint(target);
  const rows = service.endpoints("ten_lab");
  assert.equal(rows.find((row) => row.id === "ep_lab_win")?.revoked, true);
  const assignable = rows.filter((row) => !row.revoked).map((row) => row.id);
  assert.equal(assignable.includes("ep_lab_win"), false);
  assert.equal(assignable.includes("ep_lab_linux"), true);
});

test("one-click allow and block update a device rule and an endpoint policy", () => {
  const service = new Service(memoryDemo());
  const blocked = service.quickDeviceAction("ten_lab", { vendorId: "0b0d", productId: "5501", serial: "LAB-QUICK", className: "storage", name: "Quick drive", action: "block" }, actor);
  assert.equal(blocked.action, "block");
  const allowed = service.quickDeviceAction("ten_lab", { vendorId: "0b0d", productId: "5501", serial: "LAB-QUICK", className: "storage", name: "Quick drive", action: "allow" }, actor);
  assert.equal(allowed.action, "allow");
  const endpoint = service.quickEndpointAccess("ten_lab", "ep_lab_linux", "block", actor);
  assert.ok(endpoint.assignedPolicyId);
  const policy = service.quickPolicyAccess("ten_lab", "pol_lab", "allow", actor);
  assert.equal(policy.document.storage.defaultAccess, "write");
});

test("peripheral quick Allow undoes Block and Block undoes Allow", () => {
  const store = memoryDemo();
  const service = new Service(store);
  const device = { vendorId: "1a2b", productId: "1001", serial: "HID-TOGGLE", className: "hid", name: "Lab key" };
  service.quickDeviceAction("ten_lab", { ...device, action: "block" }, actor);
  let rules = store.getPolicy("pol_lab")!.document.usb.rules.filter((rule) => rule.serial === "HID-TOGGLE");
  assert.equal(rules.length, 1);
  assert.equal(rules[0].action, "block");
  service.quickDeviceAction("ten_lab", { ...device, action: "allow" }, actor);
  rules = store.getPolicy("pol_lab")!.document.usb.rules.filter((rule) => rule.serial === "HID-TOGGLE");
  assert.equal(rules.length, 1);
  assert.equal(rules[0].action, "allow");
  service.quickDeviceAction("ten_lab", { ...device, action: "block" }, actor);
  rules = store.getPolicy("pol_lab")!.document.usb.rules.filter((rule) => rule.serial === "HID-TOGGLE");
  assert.equal(rules.length, 1);
  assert.equal(rules[0].action, "block");
});

test("endpoint quick actions reject unknown verbs and stay assignment-only", () => {
  const store = memoryDemo();
  const service = new Service(store);
  assert.throws(() => service.quickEndpointAccess("ten_lab", "ep_lab_linux", "", actor), (error: unknown) => error instanceof ServiceError && error.status === 400);
  assert.throws(() => service.quickDeviceAction("ten_lab", { vendorId: "1a2b", productId: "1001", serial: "X", className: "hid", action: "audit" }, actor), (error: unknown) => error instanceof ServiceError && error.status === 400);
  const assigned = service.quickEndpointAccess("ten_lab", "ep_lab_linux", "block", actor);
  const policy = store.getPolicy(assigned.assignedPolicyId)!;
  assert.equal(policy.document.scope.kind, "groups");
  assert.deepEqual(policy.document.scope.groupIds, ["__portcrest_assigned_only__"]);
  const other = store.getEndpoint("ep_lab_win")!;
  assert.notEqual(other.assignedPolicyId, policy.id);
  const listed = service.endpoints("ten_lab").find((row) => row.id === "ep_lab_win");
  assert.notEqual(listed?.expectedPolicyId, policy.id);
  const reused = service.quickEndpointAccess("ten_lab", "ep_lab_win", "block", actor);
  assert.equal(reused.assignedPolicyId, policy.id);
});
