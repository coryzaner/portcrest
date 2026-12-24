import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { applyGrant, emptyPolicy, evaluate, resolvePolicy, scopeMatches, templateById, templates } from "../src/policy.js";
import type { Device, PolicyDocument, StoredPolicy } from "../src/types.js";

type Case = { name: string; policy: PolicyDocument; device: Device; want: { action: string; ruleId: string; readOnly: boolean; noExec: boolean; reason: string } };

const cases = JSON.parse(readFileSync(new URL("../testdata/decisions.json", import.meta.url), "utf8")) as Case[];

test("shared decisions match the agent", () => {
  for (const item of cases) {
    const got = evaluate(item.policy, item.device);
    assert.deepEqual({ action: got.action, ruleId: got.ruleId, readOnly: got.readOnly, noExec: got.noExec, reason: got.reason }, item.want, item.name);
  }
});

test("templates are the three starting points", () => {
  const names = templates().map((item) => item.name);
  assert.deepEqual(names, ["USB storage blocked", "Read-only for everyone", "Learning mode"]);
  const learning = templateById("learning");
  assert.equal(learning?.document.storage.defaultAccess, "audit");
  assert.equal(learning?.document.removable.readOnly, true);
  assert.equal(templateById("read-only")?.document.storage.defaultAccess, "read");
  assert.equal(templateById("read-only")?.document.removable.readOnly, true);
  assert.equal(templateById("block-except-approved")?.document.storage.defaultAccess, "block");
});

test("group policy wins over the policy for everyone", () => {
  const everyone = policy("all", 100, "all");
  const plant = policy("groups", 10, "groups", ["plant"]);
  const chosen = resolvePolicy([everyone, plant], { groupIds: ["plant"], intune: "noncompliant" });
  assert.equal(chosen?.id, "groups");
  assert.equal(resolvePolicy([everyone, plant], { groupIds: ["finance"], intune: "compliant" })?.id, "all");
});

test("intune scope", () => {
  const enrolled = policy("enrolled", 20, "intune-enrolled");
  const compliant = policy("compliant", 10, "intune-compliant");
  const everyone = policy("all", 100, "all");
  assert.equal(scopeMatches(compliant.document, { groupIds: [], intune: "compliant" }), true);
  assert.equal(scopeMatches(compliant.document, { groupIds: [], intune: "noncompliant" }), false);
  assert.equal(scopeMatches(enrolled.document, { groupIds: [], intune: "noncompliant" }), true);
  assert.equal(scopeMatches(enrolled.document, { groupIds: [], intune: "not_enrolled" }), false);
  assert.equal(scopeMatches(enrolled.document, { groupIds: [], intune: "unknown" }), false);
  const unmanaged = policy("unmanaged", 15, "not-intune");
  assert.equal(scopeMatches(unmanaged.document, { groupIds: [], intune: "not_enrolled" }), true);
  assert.equal(scopeMatches(unmanaged.document, { groupIds: [], intune: "compliant" }), false);
  assert.equal(resolvePolicy([everyone, enrolled, compliant], { groupIds: [], intune: "compliant" })?.id, "compliant");
  assert.equal(resolvePolicy([everyone, enrolled, compliant], { groupIds: [], intune: "unknown" })?.id, "all");
  assert.equal(resolvePolicy([everyone, unmanaged], { groupIds: [], intune: "not_enrolled" })?.id, "unmanaged");
});

test("temporary access lifts a block and keeps programs blocked", () => {
  const decision = evaluate({ usb: { defaultAction: "block", rules: [] }, removable: { blockExecution: true, readOnly: true, requireEncryption: false } }, { vendorId: "0b0d", productId: "5501", serial: "TEMP", class: "storage" });
  assert.equal(decision.action, "block");
  const lifted = applyGrant(decision, [{ id: "gr1", vendorId: "0b0d", productId: "5501", serial: "TEMP", class: "storage", expiresAt: new Date(Date.now() + 60_000).toISOString() }], { vendorId: "0b0d", productId: "5501", serial: "TEMP", class: "storage" }, Date.now());
  assert.equal(lifted.action, "allow");
  assert.equal(lifted.readOnly, false);
  assert.equal(lifted.noExec, true);
  assert.equal(lifted.reason, "temporary access");
  const expired = applyGrant(decision, [{ id: "gr1", vendorId: "0b0d", productId: "5501", serial: "TEMP", class: "storage", expiresAt: new Date(Date.now() - 1000).toISOString() }], { vendorId: "0b0d", productId: "5501", serial: "TEMP", class: "storage" }, Date.now());
  assert.equal(expired.action, "block");
});

function policy(id: string, priority: number, kind: PolicyDocument["scope"]["kind"], groupIds: string[] = []): StoredPolicy {
  const document = emptyPolicy();
  document.scope = { kind, groupIds };
  document.jit.maxMinutes = 60;
  return { id, tenantId: "t", name: id, priority, version: 1, updatedAt: "", document };
}
