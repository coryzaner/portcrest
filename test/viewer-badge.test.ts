import assert from "node:assert/strict";
import test from "node:test";
import { authSourceLabel, roleBadgeLabel, signedInBadge } from "../src/viewer-badge.js";
import type { Viewer } from "../src/auth.js";

const base: Viewer = {
  label: "Ava Chen",
  kind: "person",
  stage: "production",
  simulated: false,
  mode: "entra",
  memberId: "oid-ava",
  email: "ava@example.com",
  role: "admin",
};

test("role badges use the console role names", () => {
  assert.equal(roleBadgeLabel("admin"), "Admin");
  assert.equal(roleBadgeLabel("approver"), "Operator");
  assert.equal(roleBadgeLabel("auditor"), "Viewer");
  assert.equal(roleBadgeLabel("manager"), "Manager");
  assert.equal(roleBadgeLabel("requester"), "Requester");
});

test("auth source badges distinguish Entra ID, Cloudflare Access, and Local", () => {
  assert.equal(authSourceLabel({ mode: "entra", simulated: false }), "Entra ID");
  assert.equal(authSourceLabel({ mode: "platform", simulated: false, cloudflareAccess: true }), "Cloudflare Access");
  assert.equal(authSourceLabel({ mode: "platform", simulated: false }), "Platform");
  assert.equal(authSourceLabel({ mode: "demo", simulated: true }), "Local");
  assert.equal(authSourceLabel({ mode: "entra", simulated: true }), "Local");
});

test("signed-in badge shows name, email, role, source, and the matching auth action", () => {
  const entra = signedInBadge(base, { entraLogin: true });
  assert.equal(entra.name, "Ava Chen");
  assert.equal(entra.email, "ava@example.com");
  assert.equal(entra.roleLabel, "Admin");
  assert.equal(entra.sourceLabel, "Entra ID");
  assert.equal(entra.action, "sign-out");
  assert.equal(entra.actionHref, "/api/v1/auth/entra/logout");
  assert.equal(entra.actionMethod, "post");

  const local = signedInBadge({ ...base, mode: "demo", simulated: true, role: "admin", email: "dev@example.com", label: "Dev Viewer" }, { entraLogin: false });
  assert.equal(local.sourceLabel, "Local");
  assert.equal(local.action, "none");
  assert.equal(local.actionHref, "");

  const localEntra = signedInBadge({ ...base, mode: "demo", simulated: true, role: "admin", email: "dev@example.com", label: "Dev Viewer" }, { entraLogin: true });
  assert.equal(localEntra.action, "sign-in");
  assert.equal(localEntra.actionHref, "/api/v1/auth/entra/start");

  const hosted = signedInBadge({ ...base, mode: "platform", email: "ops@example.com" }, { entraLogin: false, cloudflareAccess: true });
  assert.equal(hosted.sourceLabel, "Cloudflare Access");
  assert.equal(hosted.action, "none");
});
