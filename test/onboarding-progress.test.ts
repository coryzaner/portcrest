import assert from "node:assert/strict";
import test from "node:test";
import { directoryEvidence, enrolledEndpoints, exactPerson } from "../src/onboarding-progress.js";

test("identity evidence distinguishes sample, local, empty and live source records", () => {
  const snapshot = { source: "live" as const, syncedAt: "2026-12-23T00:00:00Z", entraGroups: 1, adGroups: 0, intuneDevices: 0, entraUsers: 0, adUsers: 0 };
  assert.equal(directoryEvidence("entra", null), "unverified");
  assert.equal(directoryEvidence("local", null), "local");
  assert.equal(directoryEvidence("entra", { ...snapshot, source: "sample" }), "sample");
  assert.equal(directoryEvidence("ad", snapshot), "unverified");
  assert.equal(directoryEvidence("entra", snapshot), "evidence");
});
test("preview never accepts a fallback account", () => {
  assert.equal(exactPerson("requested@example.com", "other@example.com"), false);
  assert.equal(exactPerson(" REQUESTED@example.com ", "requested@example.com"), true);
  assert.equal(exactPerson("", "requested@example.com"), false);
});
test("only active non-sample registrations count toward endpoint evidence", () => {
  const base = { id: "real", hostname: "pilot", os: "Windows", sample: false, revoked: false, online: false, lastSeenAt: "", syncStatus: "Never synced" };
  assert.deepEqual(enrolledEndpoints([base, { ...base, id: "sample", sample: true }, { ...base, id: "revoked", revoked: true }]).map((row) => row.id), ["real"]);
});
