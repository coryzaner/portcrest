import assert from "node:assert/strict";
import test from "node:test";
import { decideStorage } from "../src/access.js";
import { sidFromText } from "../src/ad.js";
import { groupsForIdentity, objectIdFromEntraSid } from "../src/identity.js";
import { peopleWithAccess, planRevocation, reviewClock } from "../src/review.js";
import { summarize } from "../src/reports.js";
import { backoffMs, deliveryState, managedIdentityResource, redact, sentinelRequest, toCef, toHec, toSiem } from "../src/siem.js";
import { GROUP_USB_READ, GROUP_USB_WRITE, sampleSnapshot, SAMPLE_ENTRA_NORTHWIND } from "../src/seed.js";
import { Service } from "../src/service.js";
import { memoryDemo } from "../src/store.js";
import { filterUsage, topUsers, usageCsv } from "../src/usage.js";
import { emptyPolicy } from "../src/policy.js";

const actor = { label: "Dev Viewer", kind: "person" as const, memberId: "sample-admin", stage: "production" as const, role: "admin" as const };

test("directory groups ignore anything the agent claims", () => {
  const snapshot = sampleSnapshot(SAMPLE_ENTRA_NORTHWIND);
  assert.deepEqual(groupsForIdentity(snapshot, { upn: "finance@example.com" }), [GROUP_USB_WRITE]);
  assert.deepEqual(groupsForIdentity(snapshot, { upn: "finance" }), [GROUP_USB_WRITE]);
  assert.deepEqual(groupsForIdentity(snapshot, { sid: "S-1-5-21-111-222-333-1102" }), [GROUP_USB_READ]);
  assert.deepEqual(groupsForIdentity(snapshot, { name: "Finance user" }), [GROUP_USB_WRITE]);
  assert.deepEqual(groupsForIdentity(snapshot, { upn: "stranger@example.com" }), []);
  const ambiguous = structuredClone(snapshot);
  ambiguous.users = [...(ambiguous.users || []), { id: "other", upn: "finance@other.com", sid: "S-1-5-21-9", name: "Other finance" }];
  assert.deepEqual(groupsForIdentity(ambiguous, { upn: "finance" }), []);
  const sid = Buffer.alloc(12);
  sid[0] = 1;
  sid[1] = 1;
  sid[7] = 5;
  sid.writeUInt32LE(18, 8);
  assert.equal(sidFromText(sid.toString("base64")), "S-1-5-18");
  const guid = Buffer.from("33221100554477668899aabbccddeeff", "hex");
  const words = [0, 1, 2, 3].map((index) => guid.readUInt32LE(index * 4));
  assert.equal(objectIdFromEntraSid(`S-1-12-1-${words.join("-")}`), "00112233-4455-6677-8899-aabbccddeeff");
  snapshot.users = [
    ...(snapshot.users || []),
    { id: "other", upn: "other@example.com", sid: "S-1-5-21-9", name: "Finance user" },
  ];
  assert.deepEqual(groupsForIdentity(snapshot, { name: "Finance user" }), []);
});

test("the agent receives server group ids for the signed-in person", () => {
  const store = memoryDemo();
  const service = new Service(store);
  const endpoint = store.getEndpoint("ep_nw_fin");
  assert.ok(endpoint);
  const policy = service.agentPolicy(endpoint, [{ upn: "finance@example.com", sid: "S-1-5-21-111-222-333-1101", name: "Finance user" }]);
  assert.deepEqual(policy.subjects[0]?.groupIds, [GROUP_USB_WRITE]);
  assert.equal(endpoint.consoleUser, "finance@example.com");
  const logon = service.agentPolicy(endpoint, [{ upn: "finance", name: "finance" }]);
  assert.equal(logon.subjects[0]?.upn, "finance@example.com");
  assert.equal(logon.subjects[0]?.sid, "S-1-5-21-111-222-333-1101");
  assert.equal(logon.subjects[0]?.unresolved, false);
  assert.deepEqual(logon.subjects[0]?.groupIds, [GROUP_USB_WRITE]);
  const unknown = service.agentPolicy(endpoint, [{ upn: "contractor", name: "contractor" }]);
  assert.equal(unknown.subjects[0]?.unresolved, true);
  assert.deepEqual(unknown.subjects[0]?.groupIds, []);
});

test("a review revocation blocks the console logon", () => {
  const store = memoryDemo();
  const service = new Service(store);
  const endpoint = store.getEndpoint("ep_nw_fin");
  assert.ok(endpoint);
  const device = { vendorId: "0b0d", productId: "5501", serial: "SHOP-2" };
  const computer = { endpointId: endpoint.id, hostname: endpoint.hostname };
  const before = service.agentPolicy(endpoint, [{ upn: "plant", name: "plant" }]);
  assert.equal(before.subjects[0]?.upn, "plant@example.com");
  assert.equal(before.subjects[0]?.sid, "S-1-5-21-111-222-333-1102");
  const open = decideStorage({ policy: before.policy, user: before.subjects[0], device, computer, now: Date.now() });
  assert.equal(open.access, "read");
  assert.equal(open.reason, "group rule");
  const campaign = service.startReview("ten_northwind", actor, { autoRevoke: true, days: 90 });
  const plant = campaign.items.find((item) => item.upn === "plant@example.com" && item.source === "group");
  assert.ok(plant);
  service.decideReview("ten_northwind", actor, { campaignId: campaign.id, itemId: plant.id, decision: "revoked", reason: "No longer on the floor", denyUser: true });
  const after = service.agentPolicy(endpoint, [{ upn: "plant", name: "plant" }]);
  const blocked = decideStorage({ policy: after.policy, user: after.subjects[0], device, computer, now: Date.now() });
  assert.equal(blocked.access, "block");
  assert.equal(blocked.tier, "deny");
  assert.equal(blocked.reason, "explicit deny");
  const stranger = service.agentPolicy(endpoint, [{ upn: "contractor", name: "contractor" }]);
  const closed = decideStorage({
    policy: { ...after.policy, storage: { ...after.policy.storage, defaultAccess: "write" } },
    user: stranger.subjects[0],
    device,
    computer,
    now: Date.now(),
  });
  assert.equal(stranger.subjects[0]?.unresolved, true);
  assert.equal(closed.access, "block");
  assert.equal(closed.tier, "unresolved");
});

test("a user deny blocks temporary storage access", async () => {
  const store = memoryDemo();
  const service = new Service(store);
  service.addException("ten_northwind", "pol_nw", { kind: "user", access: "deny", upn: "finance@example.com", reason: "Left the USB group", owner: "Jordan Lee" }, actor);
  await assert.rejects(() => service.issueGrant("ten_northwind", {
    endpointId: "ep_nw_fin", vendorId: "0b0d", productId: "5501", serial: "TEMP-1", className: "storage", subjectUpn: "finance@example.com", reason: "Need a drive",
  }, actor, "production"), /explicit deny/);
});

test("marking a drive scan exempt is logged once", () => {
  const store = memoryDemo();
  const service = new Service(store);
  const policy = store.getPolicy("pol_nw");
  assert.ok(policy);
  const document = structuredClone(policy.document);
  document.exceptions = document.exceptions.map((item) => item.id === "ex_archive" ? { ...item, scanExempt: true } : item);
  service.savePolicy("ten_northwind", "pol_nw", { document }, actor);
  service.savePolicy("ten_northwind", "pol_nw", { document: store.getPolicy("pol_nw")?.document }, actor);
  const logged = store.listEvents("ten_northwind").filter((event) => event.type === "exception.scan_exempt");
  assert.equal(logged.length, 1);
  assert.match(logged[0].detail, /Scan exempt/);
});

test("usage is attributed to the console user", () => {
  const store = memoryDemo();
  const service = new Service(store);
  const endpoint = store.getEndpoint("ep_nw_fin");
  assert.ok(endpoint);
  endpoint.consoleUser = "finance@example.com";
  service.recordUsage(endpoint, [{ vendorId: "1a2b", productId: "1001", serial: "NW-ARCH-001", bytes: 4096, access: "write", observedAt: "2026-06-01T12:00:00.000Z" }]);
  const report = service.usageReport("ten_northwind", { from: "2026-06-01", to: "2026-06-01", user: "finance" });
  assert.equal(report.rows[0]?.user, "finance@example.com");
  assert.equal(report.rows[0]?.access, "write");
  assert.equal(report.top[0]?.bytes, 4096);
  assert.match(usageCsv(report.rows), /finance@example.com/);
  assert.equal(store.listEvents("ten_northwind").some((event) => event.type === "storage.used"), true);
});

test("an access review can certify and revoke", () => {
  const store = memoryDemo();
  const service = new Service(store);
  const campaign = service.startReview("ten_northwind", actor, { autoRevoke: true, days: 90 });
  const finance = campaign.items.find((item) => item.upn === "finance@example.com" && item.source === "group");
  const plant = campaign.items.find((item) => item.upn === "plant@example.com" && item.source === "group");
  assert.ok(finance);
  assert.ok(plant);
  assert.equal(plant.groupOwner, "Jordan Lee");
  service.decideReview("ten_northwind", actor, { campaignId: campaign.id, itemId: finance.id, decision: "certified", reason: "Still needs the archive" });
  service.decideReview("ten_northwind", actor, { campaignId: campaign.id, itemId: plant.id, decision: "revoked", reason: "No longer on the floor", denyUser: true });
  const denied = store.getPolicy("pol_nw")?.document.exceptions.find((item) => item.kind === "user" && item.access === "deny" && item.upn === "plant@example.com");
  assert.ok(denied);
  const events = store.listEvents("ten_northwind").map((event) => event.type);
  assert.ok(events.includes("access.review.started"));
  assert.ok(events.includes("access.review.certified"));
  assert.ok(events.includes("access.review.revoked"));
});

test("a missed review is revoked after the due date", () => {
  const store = memoryDemo();
  const service = new Service(store);
  const campaign = service.startReview("ten_lab", actor, { days: 1, autoRevoke: true });
  const saved = store.listRecords("ten_lab", "review")[0];
  const body = saved.json as { dueAt: string; remindedAt: string; startedAt: string };
  body.startedAt = new Date(Date.now() - 3 * 86400000).toISOString();
  body.dueAt = new Date(Date.now() - 1000).toISOString();
  store.putRecord(saved);
  const state = service.reviewState("ten_lab");
  assert.ok(state.campaigns[0].items.every((item) => item.decision !== "pending"));
  assert.ok(store.listEvents("ten_lab").some((event) => event.type === "access.review.revoked" && event.detail.includes("No response")));
});

test("reports count blocks, scans, and coverage", () => {
  const summary = summarize([
    { type: "device.blocked", decision: "block", actor: "plant@example.com", serial: "SHOP-2", vendorId: "0b0d", productId: "5501", endpointId: "ep" },
    { type: "scan.clean", decision: "allow", actor: "agent", serial: "", vendorId: "", productId: "" },
    { type: "exception.scan_exempt", decision: "allow", actor: "admin", serial: "", vendorId: "", productId: "" },
    { type: "jit.approved", decision: "allow", actor: "admin", serial: "", vendorId: "", productId: "" },
  ], [{ lastSeenAt: new Date(Date.now() - 3 * 86400000).toISOString() }], new Map([["ep", "plant-floor"]]));
  assert.equal(summary.blockedByUser[0]?.key, "plant@example.com");
  assert.equal(summary.blockedByComputer[0]?.key, "plant-floor");
  assert.equal(summary.scans.clean, 1);
  assert.equal(summary.scans.exempt, 1);
  assert.equal(summary.jit, 1);
  assert.equal(summary.coverage.stale, 1);
});

test("usage filters and csv stay inside the date range", () => {
  const rows = filterUsage([
    { id: "1", at: "2026-01-02T00:00:00.000Z", user: "a@example.com", computer: "pc", vendorId: "1", productId: "2", serial: "S", bytes: 10, access: "read" },
    { id: "2", at: "2026-02-02T00:00:00.000Z", user: "b@example.com", computer: "pc", vendorId: "1", productId: "2", serial: "S", bytes: 20, access: "write" },
  ], { from: "2026-02-01", to: "2026-02-28" });
  assert.equal(rows.length, 1);
  assert.equal(topUsers(rows)[0]?.user, "b@example.com");
  assert.ok(usageCsv([{ id: "3", at: "t", user: "=cmd", computer: "pc", vendorId: "1", productId: "2", serial: "S", bytes: 1, access: "read" }]).includes("'=cmd"));
});

test("review helpers keep group denies and jit expiry separate", () => {
  const policy = emptyPolicy();
  policy.storage.groups = [{ id: "g", groupId: "group-write", access: "write" }];
  const rows = peopleWithAccess({
    users: [{ upn: "a@example.com", sid: "S-1", name: "A", groupIds: ["group-write"] }],
    groups: [{ id: "group-write", name: "Writers", owner: "Owner" }],
    policies: [{ id: "pol", name: "Office", document: policy }],
    grants: [{ id: "gr", subjectUpn: "a@example.com", className: "storage", status: "approved", expiresAt: "2099-01-01T00:00:00.000Z", deviceName: "Stick", access: "write" }],
    now: Date.parse("2026-01-01T00:00:00.000Z"),
  });
  assert.equal(rows.filter((row) => row.source === "group").length, 1);
  assert.equal(rows.filter((row) => row.source === "jit").length, 1);
  const grant = planRevocation(rows.find((row) => row.source === "jit")!, true);
  assert.deepEqual(grant.expireGrantIds, ["gr"]);
  const clock = reviewClock({ id: "c", name: "Q", startedAt: "2026-01-01T00:00:00.000Z", dueAt: "2026-01-03T00:00:00.000Z", status: "open", autoRevoke: true, remindedAt: "", items: [{ ...rows[0], decision: "pending" }] }, Date.parse("2026-01-02T00:00:00.000Z"));
  assert.equal(clock.remind, true);
  assert.deepEqual(clock.revokeIds, []);
});

test("siem records redact secrets and name the sentinel request", async () => {
  const event = toSiem({
    recordedAt: "2026-06-01T00:00:00.000Z", tenantId: "ten", actor: "pc", type: "scan.clean", decision: "allow",
    vendorId: "1a2b", productId: "1001", serial: "OK", class: "storage", source: "agent", seq: 4, hash: "abc",
    detail: JSON.stringify({ engine: "clamav", engineVersion: "1.4", signatureVersion: "daily", signatureAgeHours: 2, filesScanned: 3, detections: [], durationMs: 10, result: "clean", token: "secret-token" }),
  });
  assert.equal(event.engine, "clamav");
  assert.equal(event.filesScanned, 3);
  assert.match(event.detail, /\[redacted\]/);
  assert.equal(event.detail.includes("secret-token"), false);
  assert.match(redact('authorization: Bearer abc.def'), /\[redacted\]/);
  assert.match(toCef(event), /^CEF:0\|USB Control\|/);
  assert.equal(toHec(event).sourcetype, "usbcontrol:audit");
  assert.equal(backoffMs(0), 1000);
  assert.equal(backoffMs(4), 600000);
  assert.equal(deliveryState(4, false), "retry");
  assert.equal(deliveryState(5, false), "dead");
  const request = sentinelRequest("managed-token", "https://example.ingest.monitor.azure.com", "dcr-1", "Custom-USB_CL", [event]);
  assert.match(request.url, /dataCollectionRules\/dcr-1\/streams\/Custom-USB_CL\?api-version=2023-01-01/);
  assert.equal(redact(JSON.stringify(request.headers)).includes("managed-token"), false);
  assert.equal(managedIdentityResource(), "https://monitor.azure.com/");
  const store = memoryDemo();
  const service = new Service(store);
  store.putRecord({
    id: "siem_test", tenantId: "ten_northwind", kind: "siem",
    json: { attempt: 0, state: "retry", nextAt: "2020-01-01T00:00:00.000Z", event },
  });
  const bodies: string[] = [];
  const env = { USBC_SIEM_WEBHOOK_URL: "https://siem.example/hec", USBC_SIEM_HEC_TOKEN: "hec-secret" };
  const sent = await service.flushSiem({
    env,
    now: Date.parse("2026-01-01T00:00:00.000Z"),
    transport: {
      syslog: async () => true,
      webhook: async (_url, token, body) => { bodies.push(`${token}:${body}`); return true; },
      sentinel: async () => true,
      token: async () => "managed-token",
    },
  });
  assert.equal(sent.sent, 1);
  assert.match(bodies[0] || "", /usbcontrol:audit/);
  assert.match(bodies[0] || "", /hec-secret/);
  assert.equal(JSON.stringify(store.listRecords("ten_northwind", "siem")).includes("hec-secret"), false);
  store.putRecord({
    id: "siem_fail", tenantId: "ten_northwind", kind: "siem",
    json: { attempt: 0, state: "retry", nextAt: "2020-01-01T00:00:00.000Z", event },
  });
  const fail = { syslog: async () => false, webhook: async () => false, sentinel: async () => false, token: async () => "" };
  let dead = 0;
  let now = Date.parse("2099-01-01T00:00:00.000Z");
  for (let i = 0; i < 5; i += 1) {
    const result = await service.flushSiem({ env: { USBC_SIEM_SYSLOG_HOST: "siem.example" }, now, transport: fail });
    dead += result.dead;
    now += 11 * 60_000;
  }
  assert.equal(dead, 1);
  const failed = store.listRecords("ten_northwind", "siem").find((row) => row.id === "siem_fail");
  assert.equal((failed?.json as { state: string }).state, "dead");
});
