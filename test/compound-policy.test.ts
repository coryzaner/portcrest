import assert from "node:assert/strict";
import test from "node:test";
import { evaluateCompound } from "../src/compound.js";
import { emptyPolicy, evaluate } from "../src/policy.js";

const device = { vendorId: "0b0d", productId: "5501", serial: "LAB-1", class: "storage" };

test("compound rules require user, endpoint, and device clauses together", () => {
  const compound = {
    conflict: "deny-overrides" as const,
    rules: [{
      id: "cmp_1", action: "allow" as const, priority: 10, comment: "",
      users: ["alex@example.com"], userSids: [], userGroupIds: [],
      endpointIds: ["ep_lab"], endpointGroupIds: [], posture: [],
      vendorId: "0b0d", productId: "5501", serial: "LAB-1", class: "storage",
    }],
  };
  assert.equal(evaluateCompound(compound, device, { upn: "alex@example.com" }, { endpointId: "ep_lab" })?.action, "allow");
  assert.equal(evaluateCompound(compound, device, { upn: "other@example.com" }, { endpointId: "ep_lab" }), undefined);
  assert.equal(evaluateCompound(compound, device, { upn: "alex@example.com" }, { endpointId: "ep_other" }), undefined);
  assert.equal(evaluateCompound(compound, { ...device, serial: "OTHER" }, { upn: "alex@example.com" }, { endpointId: "ep_lab" }), undefined);
});

test("deny-overrides prefers a matching block over a matching allow", () => {
  const compound = {
    conflict: "deny-overrides" as const,
    rules: [
      { id: "allow", action: "allow" as const, priority: 1, comment: "", users: ["alex@example.com"], userSids: [], userGroupIds: [], endpointIds: [], endpointGroupIds: [], posture: [], vendorId: "", productId: "", serial: "LAB-1", class: "storage" },
      { id: "block", action: "block" as const, priority: 50, comment: "", users: [], userSids: [], userGroupIds: ["grp_contractors"], endpointIds: ["ep_lab"], endpointGroupIds: [], posture: [], vendorId: "", productId: "", serial: "", class: "storage" },
    ],
  };
  const decision = evaluateCompound(compound, device, { upn: "alex@example.com", groupIds: ["grp_contractors"] }, { endpointId: "ep_lab" });
  assert.equal(decision?.action, "block");
  assert.equal(decision?.ruleId, "block");
});

test("priority mode uses the lowest priority number", () => {
  const compound = {
    conflict: "priority" as const,
    rules: [
      { id: "later", action: "block" as const, priority: 20, comment: "", users: ["alex@example.com"], userSids: [], userGroupIds: [], endpointIds: [], endpointGroupIds: [], posture: [], vendorId: "", productId: "", serial: "", class: "storage" },
      { id: "first", action: "allow" as const, priority: 5, comment: "", users: ["alex@example.com"], userSids: [], userGroupIds: [], endpointIds: [], endpointGroupIds: [], posture: [], vendorId: "", productId: "", serial: "", class: "storage" },
    ],
  };
  assert.equal(evaluateCompound(compound, device, { upn: "alex@example.com" }, { endpointId: "ep_lab" })?.ruleId, "first");
});

test("evaluate applies a matching compound rule after USB defaults", () => {
  const policy = emptyPolicy();
  policy.compound = {
    conflict: "deny-overrides",
    rules: [{ id: "cmp_allow", action: "allow", priority: 10, comment: "", users: ["alex@example.com"], userSids: [], userGroupIds: [], endpointIds: ["ep_lab"], endpointGroupIds: [], posture: [], vendorId: "", productId: "", serial: "LAB-1", class: "storage" }],
  };
  const blocked = evaluate(policy, device);
  assert.equal(blocked.action, "block");
  const allowed = evaluate(policy, device, { user: { upn: "alex@example.com" }, endpoint: { endpointId: "ep_lab" } });
  assert.equal(allowed.action, "allow");
  assert.equal(allowed.reason, "compound rule");
});
