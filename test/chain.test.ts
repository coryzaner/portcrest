import assert from "node:assert/strict";
import test from "node:test";
import { GENESIS, eventHash, verifyChain } from "../src/chain.js";
import { eventsCsv } from "../src/csv.js";
import { memoryDemo } from "../src/store.js";

test("sample logs are intact and tenants stay apart", () => {
  const store = memoryDemo();
  const lab = store.listEvents("ten_lab");
  const north = store.listEvents("ten_northwind");
  assert.equal(verifyChain(lab).intact, true);
  assert.equal(verifyChain(north).intact, true);
  assert.equal(lab[0].prevHash, GENESIS);
  assert.ok(lab.every((event) => event.tenantId === "ten_lab"));
  assert.ok(north.every((event) => event.tenantId === "ten_northwind"));
});

test("changing a row breaks the chain", () => {
  const store = memoryDemo();
  const events = store.listEvents("ten_lab");
  events[1].detail = "tampered";
  const result = verifyChain(events);
  assert.equal(result.intact, false);
  assert.equal(result.brokenAt, events[1].seq);
});

test("hash uses the canonical fields only", () => {
  const store = memoryDemo();
  const event = store.listEvents("ten_lab")[0];
  const { prevHash, hash, clientEventId: _ignored, ...body } = event;
  assert.equal(eventHash(prevHash, body), hash);
  assert.equal(_ignored, "");
});

test("csv escapes spreadsheet formulas and omits unlock codes", () => {
  const csv = eventsCsv([{
    seq: 1, recordedAt: "t", observedAt: "t", tenantId: "ten", endpointId: "ep", type: "note", decision: "allow",
    ruleId: "", detail: "=cmd()", actor: "+bad", vendorId: "", productId: "", serial: "-1", class: "", deviceName: "@x",
    grantId: "", source: "server", prevHash: GENESIS, hash: "abc",
  }]);
  assert.match(csv, /"'=cmd\(\)"/);
  assert.match(csv, /"'\+bad"/);
  assert.doesNotMatch(csv, /USBC-/);
  assert.doesNotMatch(csv, /unlockKey|code/);
});
