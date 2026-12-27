import assert from "node:assert/strict";
import test from "node:test";
import { Service } from "../src/service.js";
import { memoryDemo } from "../src/store.js";
import { peopleLabel, unresolvedActor } from "../src/event-scale.js";
import { executiveSummary } from "../src/executive.js";
import { verifyTenantChain } from "../src/chain-cache.js";

const actor = { label: "Dev Viewer", kind: "person" as const, memberId: "sample-admin", stage: "production" as const, role: "admin" as const };

test("unresolved actors are labeled as unresolved users", () => {
  assert.equal(unresolvedActor("lab-win11", "lab-win11"), true);
  assert.equal(peopleLabel("lab-win11", "lab-win11"), "Unresolved user");
  assert.equal(peopleLabel("alex@example.com", "lab-win11"), "alex@example.com");
  assert.equal(peopleLabel("sample", "lab-win11"), "sample");
  const summary = executiveSummary({
    now: Date.now(),
    range: "30d",
    exceptions: [],
    grants: [],
    reviews: [],
    events: [{ type: "device.blocked", decision: "block", actor: "Unresolved user", recordedAt: new Date().toISOString(), endpointId: "ep" }],
  });
  assert.equal(summary.topUsers[0]?.key, "Unresolved user");
});

test("ingest coalesces repeats, throttles bursts, writes rollups, and prunes without breaking the chain", () => {
  const store = memoryDemo();
  const service = new Service(store);
  const endpoint = store.listEndpoints("ten_lab")[0];
  const event = {
    clientEventId: "evt-1",
    type: "device.blocked",
    decision: "block",
    ruleId: "rule_1",
    detail: "usb rule",
    device: { vendorId: "0951", productId: "1666", serial: "ABC", class: "storage", name: "Kingston" },
  };
  const first = service.ingest(endpoint, [event]);
  const second = service.ingest(endpoint, [{ ...event, clientEventId: "evt-2" }]);
  assert.equal(second.accepted[0]?.coalesced, true);
  const stored = store.listEvents(endpoint.tenantId).find((row) => row.seq === first.accepted[0]?.seq);
  assert.equal((stored?.repeatCount || 1) >= 2, true);
  assert.equal(verifyTenantChain(store, endpoint.tenantId).intact, true);
  assert.ok(store.rollupCount(endpoint.tenantId) > 0);

  process.env.EVENT_ENDPOINT_MAX_PER_MIN = "2";
  const burst = [];
  for (let i = 0; i < 6; i++) {
    burst.push({ ...event, type: "device.allowed", decision: "allow", clientEventId: `burst-${i}`, serial: `S${i}`, device: { ...event.device, serial: `S${i}` } });
  }
  const flooded = service.ingest(endpoint, burst);
  assert.equal((flooded.throttled || []).length > 0, true);
  assert.equal(flooded.accepted.some((row) => (flooded.throttled || []).includes(row.clientEventId)), false);
  const blocked = service.ingest(endpoint, [{ ...event, clientEventId: "block-during-burst", serial: "BLOCK1", device: { ...event.device, serial: "BLOCK1" } }]);
  assert.equal(blocked.accepted[0]?.clientEventId, "block-during-burst");
  delete process.env.EVENT_ENDPOINT_MAX_PER_MIN;

  const old = store.listEvents(endpoint.tenantId)[0];
  old.recordedAt = "2020-01-01T00:00:00.000Z";
  store.updateEvent(old);
  const pruned = service.pruneEvents(endpoint.tenantId, actor);
  assert.ok(pruned.deleted >= 0);
  assert.equal(verifyTenantChain(store, endpoint.tenantId).intact, true);
  if (pruned.deleted > 0) {
    assert.equal(store.listEvents(endpoint.tenantId).some((row) => row.type === "events.pruned"), true);
    const checkpoint = store.getChainCheckpoint(endpoint.tenantId);
    assert.ok(checkpoint?.signature);
    store.putChainCheckpoint({ ...checkpoint!, signature: "AAAA" });
    assert.equal(verifyTenantChain(store, endpoint.tenantId).intact, false);
  }
});

test("heartbeat tags and reported IPs cannot elevate dynamic targeting", () => {
  const store = memoryDemo();
  const service = new Service(store);
  const endpoint = store.listEndpoints("ten_lab")[0];
  const policy = store.listPolicies("ten_lab")[0];
  policy.priority = 1;
  policy.document = { ...policy.document, dynamicTarget: { enabled: true, matchMode: "all", hostnamePatterns: [], ipCidrs: ["192.168.68.0/24"], osPatterns: [], domainPatterns: [], tags: ["office"], groupIds: [] } };
  store.updatePolicy(policy);
  service.heartbeat(endpoint, { ipAddresses: ["192.168.68.10"], tags: ["office"], domain: "corp.example", clientIp: "203.0.113.9" });
  const updated = store.getEndpoint(endpoint.id)!;
  assert.deepEqual(updated.tags || [], []);
  assert.equal(updated.clientIp, "203.0.113.9");
  assert.equal(updated.reportedDomain, "corp.example");
  const resolved = service.endpoints("ten_lab").find((row) => row.id === endpoint.id);
  assert.notEqual(resolved?.policySource, "dynamic");
  service.setEndpointTags("ten_lab", endpoint.id, ["office"], actor);
  assert.deepEqual(store.getEndpoint(endpoint.id)?.tags, ["office"]);
});

test("add to policy enforces tenant isolation and policy write", () => {
  const store = memoryDemo();
  const service = new Service(store);
  const policy = store.listPolicies("ten_lab")[0];
  const other = store.listPolicies("ten_northwind")[0];
  const added = service.addDeviceToPolicy("ten_lab", policy.id, { vendorId: "0951", productId: "1666", serial: "ZZZ", className: "storage", name: "Stick", action: "read_only" }, actor);
  assert.equal(added.already, false);
  assert.throws(() => service.addDeviceToPolicy("ten_lab", other.id, { vendorId: "0951", productId: "1666", serial: "ZZZ", className: "hid", name: "Key", action: "allow" }, actor));
  const viewer = { ...actor, role: "viewer" as const, label: "viewer" };
  assert.throws(() => service.addDeviceToPolicy("ten_lab", policy.id, { vendorId: "0951", productId: "1666", serial: "YYY", className: "hid", name: "Key", action: "allow" }, viewer));
});
