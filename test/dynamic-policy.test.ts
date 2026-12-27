import assert from "node:assert/strict";
import test from "node:test";
import { globMatch, globPatternError } from "../src/glob.js";
import { cidrError, ipInCidr, parseCidr } from "../src/cidr.js";
import { dynamicTargetMatches, evaluateDynamicRules, resolvePolicyDetailed } from "../src/dynamic-policy.js";
import { completePolicy, emptyPolicy, evaluate, resolvePolicy } from "../src/policy.js";
import type { StoredPolicy } from "../src/types.js";

test("glob matches wildcards without treating input as a regular expression", () => {
  assert.equal(globMatch("ENG-*", "eng-laptop-01"), true);
  assert.equal(globMatch("LAB-??", "lab-01"), true);
  assert.equal(globMatch("LAB-??", "lab-1"), false);
  assert.equal(globMatch("a+b", "a+b"), true);
  assert.equal(globMatch("a+b", "ab"), false);
  assert.equal(globMatch("*", "anything"), true);
  assert.equal(globPatternError(""), "Enter a pattern.");
});

test("CIDR parser accepts IPv4 IPv6 and rejects junk", () => {
  assert.equal(ipInCidr("192.168.68.10", "192.168.68.0/24"), true);
  assert.equal(ipInCidr("192.168.69.10", "192.168.68.0/24"), false);
  assert.equal(ipInCidr("192.168.68.10", "192.168.68.10"), true);
  assert.equal(ipInCidr("2001:db8::1", "2001:db8::/32"), true);
  assert.equal(ipInCidr("2001:db9::1", "2001:db8::/32"), false);
  assert.equal(parseCidr("192.168.68.0/33"), null);
  assert.equal(cidrError("not-an-ip"), "Enter an IPv4 or IPv6 address or CIDR block.");
  assert.equal(parseCidr("010.0.0.1"), null);
});

function policy(id: string, priority: number, patch: Partial<StoredPolicy["document"]> = {}): StoredPolicy {
  return { id, tenantId: "ten", name: id, priority, version: 1, updatedAt: "", document: completePolicy({ ...emptyPolicy(), scope: { kind: "all", groupIds: [] }, ...patch }) };
}

test("dynamic targeting respects all/any, priority, and manual override", () => {
  const office = policy("office", 20, { dynamicTarget: { enabled: true, matchMode: "all", hostnamePatterns: ["ENG-*"], ipCidrs: ["192.168.68.0/24"], osPatterns: [], domainPatterns: [], tags: [], groupIds: [] } });
  const lab = policy("lab", 10, { dynamicTarget: { enabled: true, matchMode: "any", hostnamePatterns: ["LAB-*"], ipCidrs: ["10.0.0.0/8"], osPatterns: [], domainPatterns: [], tags: [], groupIds: [] } });
  const everyone = policy("all", 100);
  const facts = { groupIds: [], intune: "unknown" as const, hostname: "LAB-01", ipAddresses: ["10.1.2.3"] };
  assert.equal(resolvePolicy([everyone, office, lab], facts)?.id, "lab");
  assert.equal(resolvePolicyDetailed([everyone, office, lab], facts, "office").policy?.id, "office");
  assert.equal(resolvePolicyDetailed([everyone, office, lab], facts, "office").source, "manual");
  assert.equal(dynamicTargetMatches(office.document.dynamicTarget, { groupIds: [], intune: "unknown", hostname: "ENG-1", ipAddresses: ["192.168.68.9"] }).ok, true);
  assert.equal(dynamicTargetMatches(office.document.dynamicTarget, { groupIds: [], intune: "unknown", hostname: "ENG-1", ipAddresses: ["10.0.0.1"] }).ok, false);
});

test("dynamic device rules honor type, subnet, and explicit deny wins", () => {
  const rules = [
    { id: "allow-office", name: "Office read-only", priority: 20, action: "read_only" as const, enabled: true, deviceType: "mass_storage" as const, namePattern: "", vendorPattern: "", productPattern: "", serialPattern: "", userPatterns: [], groupIds: [], hostnamePatterns: [], ipCidrs: ["192.168.68.0/24"], tags: [] },
    { id: "deny-storage", name: "Block mass storage", priority: 50, action: "block" as const, enabled: true, deviceType: "mass_storage" as const, namePattern: "", vendorPattern: "", productPattern: "", serialPattern: "", userPatterns: [], groupIds: [], hostnamePatterns: [], ipCidrs: [], tags: [] },
  ];
  const device = { vendorId: "0951", productId: "1666", serial: "ABC", class: "storage", name: "Kingston" };
  const blocked = evaluateDynamicRules(rules, device, { ipAddresses: ["192.168.68.10"] });
  assert.equal(blocked?.action, "block");
  assert.equal(blocked?.ruleId, "deny-storage");
  const doc = completePolicy({ ...emptyPolicy(), dynamicRules: [rules[0]] });
  const allowed = evaluate(doc, device, { endpoint: { hostname: "pc", ipAddresses: ["192.168.68.10"] } });
  assert.equal(allowed.action, "allow");
  assert.equal(allowed.readOnly, true);
  const bluetooth = evaluateDynamicRules(rules, { ...device, class: "bluetooth", name: "CSR" }, {});
  assert.equal(bluetooth, null);
});

test("static USB block beats a dynamic allow or read-only rule", () => {
  const doc = completePolicy({
    ...emptyPolicy(),
    usb: { defaultAction: "allow", rules: [{ id: "block-abc", action: "block", vendorId: "", productId: "", serial: "ABC", class: "", comment: "Block ABC" }] },
    dynamicRules: [{ id: "allow-storage", name: "Allow storage", priority: 10, action: "allow", enabled: true, deviceType: "mass_storage", namePattern: "", vendorPattern: "", productPattern: "", serialPattern: "", userPatterns: [], groupIds: [], hostnamePatterns: [], ipCidrs: [], tags: [] }],
  });
  const decision = evaluate(doc, { vendorId: "0951", productId: "1666", serial: "ABC", class: "storage", name: "Kingston" });
  assert.equal(decision.action, "block");
  assert.equal(decision.ruleId, "block-abc");
});

test("IPv4-mapped IPv6 matches the IPv4 address", () => {
  assert.equal(ipInCidr("::ffff:192.168.68.10", "192.168.68.0/24"), true);
  assert.equal(ipInCidr("::ffff:192.168.69.10", "192.168.68.0/24"), false);
});

test("USB class wins over a flash keyword in the device name", async () => {
  const { deviceTypeOf } = await import("../src/dynamic-policy.js");
  assert.equal(deviceTypeOf({ class: "bluetooth", name: "Flash Radio" }), "bluetooth");
  assert.equal(deviceTypeOf({ class: "", name: "Flash Drive" }), "mass_storage");
});
