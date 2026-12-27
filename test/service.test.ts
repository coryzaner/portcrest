import assert from "node:assert/strict";
import test from "node:test";
import { adMode, expandGroupMembers, ldapFilterEscape, sidToString } from "../src/ad.js";
import { graphMode } from "../src/graph.js";
import { GROUP_AD_APPROVERS, GROUP_AD_SHOP } from "../src/seed.js";
import { Service } from "../src/service.js";
import { memoryDemo } from "../src/store.js";
import { publicKeyRaw } from "../src/signing.js";
import { verifyToken } from "../src/unlock.js";

const actor = { label: "Dev Viewer", kind: "person" as const, memberId: "sample-admin", stage: "production" as const, role: "admin" as const };

test("demo directory sync does not call Microsoft", async () => {
  const store = memoryDemo();
  const service = new Service(store);
  assert.equal(graphMode("preview", "11111111-2222-4333-8444-555555555555"), "sample");
  assert.equal(graphMode("production", "11111111-2222-4333-8444-555555555555"), "sample");
  assert.equal(graphMode("production", "99999999-9999-4999-8999-999999999999"), "sample");
  const snapshot = await service.sync("ten_northwind", "production", actor);
  assert.equal(snapshot.source, "sample");
  assert.ok(snapshot.groups.some((group) => group.name === "Access approvers"));
  assert.ok(snapshot.intuneDevices.some((device) => device.name === "finance-01" && device.compliance === "compliant"));
});

test("sample directory includes Active Directory groups and agent-managed computers", async () => {
  const store = memoryDemo();
  const service = new Service(store);
  assert.equal(service.endpoints("ten_lab").some((row) => row.os === "darwin"), false);
  const jump = service.endpoints("ten_lab").find((row) => row.hostname === "lab-jump");
  assert.equal(jump?.management, "agent");
  assert.equal(jump?.intune, "not_enrolled");
  const snapshot = await service.sync("ten_northwind", "production", actor);
  const shop = snapshot.groups.find((group) => group.id === GROUP_AD_SHOP);
  assert.equal(shop?.source, "ad");
  assert.ok(shop?.memberIds.includes("plant-floor"));
  assert.equal(snapshot.groups.find((group) => group.name === "Finance USB exceptions")?.source, "entra");
  const rows = service.endpoints("ten_northwind");
  assert.equal(rows.find((row) => row.hostname === "fileserver")?.management, "agent");
  assert.equal(rows.find((row) => row.hostname === "finance-01")?.management, "intune");
  assert.ok(rows.find((row) => row.hostname === "plant-floor")?.groupIds.includes(GROUP_AD_SHOP));
  const nested = expandGroupMembers([
    { id: "child", memberIds: ["plant-floor"] },
    { id: "parent", memberIds: ["child"] },
  ]);
  assert.deepEqual(nested.find((group) => group.id === "parent")?.memberIds, ["plant-floor"]);
});

test("an Active Directory approver group can allow temporary access", async () => {
  const store = memoryDemo();
  const service = new Service(store);
  const policy = store.getPolicy("pol_nw");
  assert.ok(policy);
  policy.document.jit.approverGroupId = GROUP_AD_APPROVERS;
  store.updatePolicy(policy);
  await assert.rejects(() => service.approve("ten_northwind", "gr_pending", 30, { ...actor, memberId: "stranger", role: "approver" }, "production"), /approvers group/);
  const grant = await service.approve("ten_northwind", "gr_pending", 30, actor, "production");
  assert.equal(grant.status, "approved");
});

test("sample base DNs do not open LDAPS", () => {
  const previous = {
    url: process.env.AD_LDAPS_URL,
    dn: process.env.AD_BIND_DN,
    password: process.env.AD_BIND_PASSWORD,
  };
  process.env.AD_LDAPS_URL = "ldaps://dc.example:636";
  process.env.AD_BIND_DN = "CN=reader,DC=example,DC=com";
  process.env.AD_BIND_PASSWORD = "present";
  try {
    assert.equal(adMode("production", "DC=demo,DC=lab"), "sample");
    assert.equal(adMode("preview", "DC=contoso,DC=com"), "sample");
    assert.equal(adMode("production", "DC=contoso,DC=com"), "live");
    assert.equal(ldapFilterEscape("a*b(c)"), "a\\2ab\\28c\\29");
    const sid = Buffer.from([1, 1, 0, 0, 0, 0, 0, 5, 0x20, 0, 0, 0]);
    assert.equal(sidToString(sid), "S-1-5-32");
  } finally {
    if (previous.url === undefined) delete process.env.AD_LDAPS_URL; else process.env.AD_LDAPS_URL = previous.url;
    if (previous.dn === undefined) delete process.env.AD_BIND_DN; else process.env.AD_BIND_DN = previous.dn;
    if (previous.password === undefined) delete process.env.AD_BIND_PASSWORD; else process.env.AD_BIND_PASSWORD = previous.password;
  }
});

test("adding the same device twice does not duplicate the approved list", () => {
  const store = memoryDemo();
  const service = new Service(store);
  const first = service.addRule("ten_lab", "pol_lab", { vendorId: "0b0d", productId: "5501", serial: "ONCE", className: "storage", comment: "Once", action: "allow" }, actor);
  const second = service.addRule("ten_lab", "pol_lab", { vendorId: "0B0D", productId: "5501", serial: "ONCE", className: "storage", comment: "Once", action: "allow" }, actor);
  assert.equal(first.already, false);
  assert.equal(second.already, true);
  assert.equal(store.getPolicy("pol_lab")?.document.exceptions.filter((item) => item.serial === "ONCE").length, 1);
  assert.equal(store.getPolicy("pol_lab")?.document.usb.rules.filter((rule) => rule.serial === "ONCE").length, 0);
  assert.ok(store.getPolicy("pol_lab")?.document.exceptions.find((item) => item.serial === "ONCE")?.expiresAt);
  const covered = service.addRule("ten_lab", "pol_lab", { vendorId: "1f90", productId: "2201", serial: "LAB-KEY-1", className: "hid", comment: "Lab security key", action: "allow" }, actor);
  assert.equal(covered.already, true);
  assert.equal(store.getPolicy("pol_lab")?.document.usb.rules.filter((rule) => rule.vendorId === "1f90").length, 1);
});

test("a template keeps the approved list", () => {
  const store = memoryDemo();
  const service = new Service(store);
  const before = store.getPolicy("pol_lab")?.document.usb.rules.length || 0;
  const exceptions = store.getPolicy("pol_lab")?.document.exceptions.length || 0;
  service.applyTemplate("ten_lab", "pol_lab", "read-only", actor);
  const policy = store.getPolicy("pol_lab");
  assert.ok(policy);
  assert.equal(policy.document.usb.rules.length, before);
  assert.equal(policy.document.exceptions.length, exceptions);
  assert.equal(policy.document.storage.defaultAccess, "read");
  assert.equal(policy.document.removable.readOnly, true);
  assert.equal(policy.document.removable.blockExecution, true);
  assert.equal(service.verify("ten_lab").intact, true);
});

test("approving a request writes the chain and an offline code", async () => {
  const store = memoryDemo();
  const service = new Service(store);
  const before = store.listEvents("ten_northwind").length;
  const grant = await service.approve("ten_northwind", "gr_pending", 60, actor, "production");
  assert.equal(grant.status, "approved");
  assert.match(grant.code, /^v1\./);
  const endpoint = store.getEndpoint("ep_nw_fin");
  assert.ok(endpoint);
  assert.equal(endpoint.unlockKey, "");
  const checked = verifyToken(publicKeyRaw(), {
    endpointId: endpoint.id, subjectUpn: "finance@example.com", subjectSid: "S-1-5-21-111-222-333-1101",
    vendorId: "22aa", productId: "0101", serial: "PHONE-9", className: "mtp",
  }, grant.code, Math.floor(Date.now() / 1000));
  assert.equal(checked.ok, true);
  const events = store.listEvents("ten_northwind");
  assert.equal(events.length, before + 1);
  assert.equal(events.at(-1)?.type, "jit.approved");
  assert.equal(events.at(-1)?.detail.includes(grant.code), false);
  assert.equal(service.verify("ten_northwind").intact, true);
  const denied = await service.deny("ten_lab", "gr_pending", actor, "production").catch((error: Error) => error.message);
  assert.match(String(denied), /not found/);
});

test("a person outside the approvers group cannot approve", async () => {
  const store = memoryDemo();
  const service = new Service(store);
  await assert.rejects(() => service.approve("ten_northwind", "gr_pending", 30, { ...actor, memberId: "stranger", role: "approver" }, "production"), /approvers group/);
});

test("expired access is recorded once", async () => {
  const store = memoryDemo();
  const service = new Service(store);
  const grant = store.getGrant("gr_approved");
  assert.ok(grant);
  grant.expiresAt = new Date(Date.now() - 1000).toISOString();
  store.updateGrant(grant);
  await service.maintain();
  await service.maintain();
  const expired = store.listEvents("ten_lab").filter((event) => event.type === "jit.expired" && event.grantId === "gr_approved");
  assert.equal(expired.length, 1);
  assert.equal(store.getGrant("gr_approved")?.code, "");
});

test("enrollment token works once and the agent is isolated to its organization", () => {
  const store = memoryDemo();
  const service = new Service(store);
  const created = service.createToken("ten_lab", "CI");
  const enrolled = service.enroll(created.token, { hostname: "ci-linux", os: "linux", osVersion: "test", agentVersion: "0.1.0", csrPem: "pending" });
  assert.equal(enrolled.endpoint.tenantId, "ten_lab");
  assert.throws(() => service.enroll(created.token, { hostname: "again", os: "linux", osVersion: "", agentVersion: "", csrPem: "" }), /not valid/);
  const policy = service.agentPolicy(enrolled.endpoint);
  assert.equal(policy.policy.usb.defaultAction, "block");
  const accepted = service.ingest(enrolled.endpoint, [{ clientEventId: "e1", type: "device.blocked", decision: "block", detail: "default for removable storage", device: { vendorId: "0b0d", productId: "5501", serial: "NEW", class: "storage", name: "Stick" } }]);
  assert.equal(accepted.accepted.length, 1);
  service.ingest(enrolled.endpoint, [{ clientEventId: "e1", type: "device.blocked", decision: "block", device: { vendorId: "0b0d", productId: "5501", serial: "NEW", class: "storage" } }]);
  assert.equal(store.listEvents("ten_lab").filter((event) => event.clientEventId === "e1").length, 1);
  assert.equal(store.listEvents("ten_northwind").some((event) => event.endpointId === enrolled.endpoint.id), false);
});
