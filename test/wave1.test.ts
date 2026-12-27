import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";
import { buildEvidencePack, canonicalJson, sha256Canonical } from "../src/evidence.js";
import { executiveSummary } from "../src/executive.js";
import { interpretRiskyUsers } from "../src/graph.js";
import { investigate } from "../src/investigations.js";
import { slackBlocks, teamsCard } from "../src/notify.js";
import { renderPdf } from "../src/pdf.js";
import { completePolicy, emptyPolicy, ruleInputError } from "../src/policy.js";
import { effectiveAccess } from "../src/posture.js";
import { Service } from "../src/service.js";
import { memoryDemo, type StoredEvent } from "../src/store.js";
import type { Device, PolicyDocument } from "../src/types.js";

type PostureCase = {
  name: string;
  now: string;
  policy: Partial<PolicyDocument>;
  user: { upn: string; sid: string; groupIds: string[]; riskLevel?: string };
  device: Device;
  computer: { endpointId: string; hostname: string; compliance: string };
  grants: { id: string; vendorId?: string; productId?: string; serial?: string; expiresAt: string; subjectUpn?: string; access?: string }[];
  want: { action: string; readOnly: boolean; reason: string };
};

const actor = { label: "Dev Viewer", kind: "person" as const, memberId: "sample-admin", email: "admin@example.com", stage: "production" as const, role: "admin" as const };

test("posture fixtures match decideStorage plus encryption and risk", () => {
  const cases = JSON.parse(readFileSync(new URL("../testdata/posture.json", import.meta.url), "utf8")) as PostureCase[];
  for (const item of cases) {
    const result = effectiveAccess({
      policy: completePolicy(item.policy),
      user: item.user,
      device: item.device,
      computer: item.computer,
      grants: item.grants,
      now: Date.parse(item.now),
    });
    assert.equal(result.decision.action, item.want.action, item.name);
    assert.equal(result.decision.readOnly, item.want.readOnly, item.name);
    assert.equal(result.decision.reason, item.want.reason, item.name);
    assert.ok(result.trace.some((step) => step.tier === "deny"));
  }
});

test("rule fields reject a blank rule and a bad vendor id", () => {
  assert.match(ruleInputError({ vendorId: "", productId: "", serial: "", class: "" }) || "", /vendor, product, serial/);
  assert.match(ruleInputError({ vendorId: "zzzz", productId: "1001" }) || "", /four hex/);
  assert.equal(ruleInputError({ vendorId: "1a2b", productId: "1001", serial: "A" }), null);
});

test("manager routing, self-approval, and single-use callback", async () => {
  const store = memoryDemo();
  const service = new Service(store);
  const policy = store.getPolicy("pol_nw");
  assert.ok(policy);
  policy.document = completePolicy({ ...policy.document, jit: { ...completePolicy(policy.document).jit, approval: "manager" } });
  store.updatePolicy(policy);
  const endpoint = store.getEndpoint("ep_nw_fin");
  assert.ok(endpoint);
  const grant = service.requestAccess(endpoint, {
    vendorId: "0b0d", productId: "5501", serial: "NEW-1", className: "storage", reason: "Need a drive today", subjectUpn: "finance@example.com", minutes: 30,
  });
  assert.equal(grant.approvalRoute, "manager");
  assert.equal(grant.managerUpn, "manager@example.com");
  assert.equal(store.listRecords("ten_northwind", "approval-notify").length > 0, true);
  const notice = store.listRecords("ten_northwind", "approval-notify").at(-1)?.json as { teams: { attachments: { content: { type: string } }[] }; slack: { blocks: unknown[] } };
  assert.equal(notice.teams.attachments[0].content.type, "AdaptiveCard");
  assert.ok(Array.isArray(notice.slack.blocks));
  await assert.rejects(() => service.approve("ten_northwind", grant.id, 30, { ...actor, email: "finance@example.com", memberId: "usr_finance" }, "production"), /own request/);
  await assert.rejects(() => service.approve("ten_northwind", grant.id, 30, { ...actor, email: "other@example.com", memberId: "usr_other", role: "approver" }, "production"), /manager/);
  const token = "usbc_appr_test_token";
  const stored = store.getGrant(grant.id);
  assert.ok(stored);
  stored.approvalTokenHash = createHash("sha256").update(token).digest("hex");
  store.updateGrant(stored);
  const manager = { ...actor, label: "People manager", email: "manager@example.com", memberId: "usr_manager", role: "manager" as const };
  const approved = await service.approvalCallback(token, "approve", "ok", manager);
  assert.equal(approved.status, "approved");
  assert.equal(approved.code, "");
  await assert.rejects(() => service.approvalCallback(token, "approve", "", manager), /already been used/);
  const events = store.listEvents("ten_northwind").map((event) => event.type);
  assert.ok(events.includes("jit.requested"));
  assert.ok(events.includes("jit.routed"));
  assert.ok(events.includes("jit.self_approval"));
  assert.ok(events.includes("jit.approved"));
  const selfGrant = service.requestAccess(endpoint, {
    vendorId: "0b0d", productId: "5501", serial: "SELF-1", className: "storage", reason: "My own drive", subjectUpn: "manager@example.com", minutes: 30,
  });
  const selfRow = store.getGrant(selfGrant.id);
  assert.ok(selfRow);
  selfRow.approvalTokenHash = createHash("sha256").update("usbc_appr_self").digest("hex");
  selfRow.approvalRoute = "manager";
  selfRow.managerUpn = "manager@example.com";
  selfRow.subjectUpn = "manager@example.com";
  store.updateGrant(selfRow);
  const selfActor = { ...actor, label: "People manager", email: "manager@example.com", memberId: "usr_manager", role: "manager" as const };
  await assert.rejects(() => service.approvalCallback("usbc_appr_self", "approve", "", selfActor), /own request/);
  await assert.rejects(() => service.approvalCallback("usbc_appr_self", "approve", "", selfActor), /already been used/);
});

test("high risk revokes an active grant", () => {
  const store = memoryDemo();
  const service = new Service(store);
  const policy = store.getPolicy("pol_nw");
  assert.ok(policy);
  policy.document = completePolicy({ ...policy.document, risk: { enabled: true, blockUserRiskAt: "high", blockNoncompliantDevice: true, unknownRisk: "block" } });
  store.updatePolicy(policy);
  const directory = store.getDirectory("ten_northwind");
  assert.ok(directory);
  directory.users = (directory.users || []).map((user) => user.upn === "lab@example.com" ? user : user.upn === "finance@example.com" ? { ...user, riskLevel: "high", riskState: "atRisk" } : user);
  store.setDirectory("ten_northwind", directory);
  const endpoint = store.getEndpoint("ep_nw_fin");
  assert.ok(endpoint);
  const grant = service.requestAccess(endpoint, { vendorId: "0b0d", productId: "5501", serial: "RISK-1", className: "storage", reason: "Copy a report", subjectUpn: "finance@example.com", minutes: 30 });
  const row = store.getGrant(grant.id);
  assert.ok(row);
  row.status = "approved";
  row.expiresAt = new Date(Date.now() + 60_000).toISOString();
  store.updateGrant(row);
  service.revokeRisky("ten_northwind");
  assert.equal(store.getGrant(grant.id)?.status, "expired");
  assert.ok(store.listEvents("ten_northwind").some((event) => event.type === "jit.revoked.risk"));
});

test("graph risk failure stays unknown", () => {
  const missing = interpretRiskyUsers(403, {});
  assert.equal(missing.users.length, 0);
  assert.match(missing.warning, /unknown/);
  const parsed = interpretRiskyUsers(200, { value: [{ id: "u1", riskLevel: "high", riskState: "atRisk" }] });
  assert.equal(parsed.users[0]?.riskLevel, "high");
  assert.equal(parsed.warning, "");
});

test("investigations filter, paginate, and stay in the tenant", () => {
  const store = memoryDemo();
  const service = new Service(store);
  const endpoint = store.getEndpoint("ep_nw_plant");
  assert.ok(endpoint);
  service.ingest(endpoint, [
    { clientEventId: "inv-1", type: "device.blocked", decision: "block", observedAt: "2026-12-01T00:00:00.000Z", device: { vendorId: "0b0d", productId: "5501", serial: "PAGE-1", class: "storage" } },
    { clientEventId: "inv-2", type: "device.allowed", decision: "allow", observedAt: "2026-12-01T00:01:00.000Z", device: { vendorId: "0b0d", productId: "5501", serial: "PAGE-1", class: "storage" } },
  ]);
  const page = service.investigations("ten_northwind", { device: "PAGE-1", limit: 1 });
  assert.equal(page.events.length, 1);
  assert.equal(page.total, 2);
  const next = service.investigations("ten_northwind", { device: "PAGE-1", limit: 1, cursor: String(page.events[0]?.seq) });
  assert.equal(next.events.length, 1);
  assert.notEqual(next.events[0]?.seq, page.events[0]?.seq);
  assert.equal(service.investigations("ten_lab", { user: "plant@example.com" }).total, 0);
  const exported = investigate(store.listEvents("ten_northwind"), { device: "SHOP-2" });
  assert.ok(exported.events.every((event) => event.serial === "SHOP-2"));
});

test("executive summary matches seeded blocks", () => {
  const now = Date.parse("2026-12-18T00:00:00.000Z");
  const summary = executiveSummary({
    now,
    range: "30d",
    exceptions: [
      { kind: "user", access: "allow", createdAt: "2026-12-01T00:00:00.000Z", expiresAt: "2027-01-01T00:00:00.000Z" },
      { kind: "device", access: "allow", createdAt: "2026-01-01T00:00:00.000Z", expiresAt: "" },
    ],
    grants: [
      { status: "approved", requestedAt: "2026-12-10T00:00:00.000Z", decidedAt: "2026-12-10T01:00:00.000Z", expiresAt: "2026-12-10T02:00:00.000Z" },
    ],
    events: [
      { type: "device.blocked", decision: "block", actor: "a@example.com", endpointId: "ep", recordedAt: "2026-12-17T00:00:00.000Z" },
      { type: "device.blocked", decision: "block", actor: "a@example.com", endpointId: "ep", recordedAt: "2026-12-17T01:00:00.000Z" },
    ],
    reviews: [{ status: "closed", items: [{ decision: "certified" }, { decision: "revoked" }] }],
    endpointNames: new Map([["ep", "pc"]]),
  });
  assert.equal(summary.jit, 1);
  assert.equal(summary.standingTotal, 2);
  assert.equal(summary.approval.medianMinutes, 60);
  assert.equal(summary.topUsers[0]?.key, "a@example.com");
  assert.equal(summary.topUsers[0]?.count, 2);
  assert.equal(summary.topEndpoints[0]?.key, "pc");
  assert.equal(summary.reviews.certified, 1);
});

test("evidence pack hashes canonical json and renders a pdf", () => {
  const store = memoryDemo();
  const service = new Service(store);
  const pack = service.evidencePack("ten_northwind", "2020-01-01T00:00:00.000Z", "2030-01-01T00:00:00.000Z");
  const { contentHash, ...body } = pack;
  assert.equal(contentHash, sha256Canonical(body));
  assert.equal(pack.signing, "hash-only");
  assert.equal(pack.chain.intact, true);
  assert.ok(pack.controls.some((control) => control.id === "MP-7" && control.supports && control.count >= 0));
  const narrow = service.evidencePack("ten_northwind", "2030-01-01T00:00:00.000Z", "2031-01-01T00:00:00.000Z");
  assert.deepEqual(narrow.decisions, {});
  const pdf = renderPdf("USB Control evidence pack", ["# Controls", "MP-7 | 1"]);
  assert.equal(pdf.subarray(0, 5).toString(), "%PDF-");
  assert.match(pdf.toString("latin1"), /Page 1 of 1/);
  const broken = buildEvidencePack({
    product: "USB Control", tenant: "Example", generatedAt: "2026-01-01T00:00:00.000Z", from: "", to: "",
    events: [{ ...store.listEvents("ten_lab")[0], hash: "0".repeat(64) } as StoredEvent],
    policies: [], grants: [], reviews: [],
  });
  assert.equal(broken.chain.intact, false);
  assert.equal(canonicalJson({ b: 1, a: 2 }), canonicalJson({ a: 2, b: 1 }));
});

test("siem dead letters return to the retry queue", async () => {
  const store = memoryDemo();
  const service = new Service(store);
  store.putRecord({
    id: "siem_dead", tenantId: "ten_lab", kind: "siem",
    json: { attempt: 5, state: "dead", nextAt: "2020-01-01T00:00:00.000Z", event: { type: "device.blocked", eventTime: "2026-01-01T00:00:00.000Z" } },
  });
  const replayed = service.retrySiem("ten_lab", actor);
  assert.equal(replayed.replayed, 1);
  const status = service.siemStatus("ten_lab");
  assert.equal(status.dead, 0);
  assert.equal(status.pending, 1);
});

test("duplicate client event ids are accepted once", () => {
  const store = memoryDemo();
  const service = new Service(store);
  const endpoint = store.getEndpoint("ep_lab_linux");
  assert.ok(endpoint);
  const event = { clientEventId: "ep-1-abcd", type: "device.blocked", decision: "block", device: { vendorId: "0b0d", productId: "5501", serial: "ONCE", class: "storage" } };
  const first = service.ingest(endpoint, [event, event]);
  const second = service.ingest(endpoint, [event]);
  assert.equal(first.accepted.length, 2);
  assert.equal(first.accepted[0]?.seq, first.accepted[1]?.seq);
  assert.equal(second.accepted[0]?.seq, first.accepted[0]?.seq);
  assert.equal(store.listEvents("ten_lab").filter((row) => row.clientEventId === "ep-1-abcd").length, 1);
});

test("a closed review can be followed by a new one", () => {
  const store = memoryDemo();
  const service = new Service(store);
  const campaign = service.startReview("ten_lab", actor, { days: 1, autoRevoke: false, name: "Cycle" });
  for (const item of campaign.items) service.decideReview("ten_lab", actor, { campaignId: campaign.id, itemId: item.id, decision: "certified", reason: "Still needed" });
  const state = service.reviewState("ten_lab");
  assert.equal(state.campaigns.some((row) => row.id === campaign.id && row.status === "closed"), true);
  assert.equal(state.campaigns.some((row) => row.status === "open"), false);
  const next = service.startReview("ten_lab", actor, { name: "Next cycle" });
  assert.equal(next.status, "open");
  assert.notEqual(next.id, campaign.id);
});

test("notification payloads stay free of a live send", () => {
  const card = teamsCard({ grantId: "g", tenantId: "t", requester: "user@example.com", managerUpn: "manager@example.com", reason: "copy", minutes: 30, device: "stick", computer: "pc", token: "secret", callbackUrl: "https://console.example/api/v1/approvals/callback" });
  const slack = slackBlocks({ grantId: "g", tenantId: "t", requester: "user@example.com", managerUpn: "manager@example.com", reason: "copy", minutes: 30, device: "stick", computer: "pc", token: "secret", callbackUrl: "https://console.example/api/v1/approvals/callback" });
  assert.equal(card.attachments[0].content.type, "AdaptiveCard");
  assert.equal(slack.blocks[0].type, "header");
  assert.equal(emptyPolicy().risk.enabled, false);
  assert.equal(emptyPolicy().jit.approval, "security");
  assert.equal(emptyPolicy().removable.encryptionUnknown, "readOnly");
});
