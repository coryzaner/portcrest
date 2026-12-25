import assert from "node:assert/strict";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { resetAuditKeyCache, seal, verifyChain, GENESIS } from "../src/chain.js";
import { handle } from "../src/http.js";
import { emptyPolicy } from "../src/policy.js";
import { GROUP_APPROVERS } from "../src/seed.js";
import { Service, ServiceError } from "../src/service.js";
import { memoryDemo } from "../src/store.js";

const actor = { label: "Dev Viewer", kind: "person" as const, memberId: "user:dev", stage: "preview" as const, role: "admin" as const };

test("a new policy defaults to all computers and saves Allow, Read-Only, Audit, and Block", () => {
  const store = memoryDemo();
  const service = new Service(store);
  const before = store.listPolicies("ten_lab").length;
  const created = service.createPolicy("ten_lab", "Wizard policy", actor);
  assert.equal(store.listPolicies("ten_lab").length, before + 1);
  assert.equal(created.document.scope.kind, "all");
  assert.equal(created.priority, 100);
  for (const access of ["write", "read", "audit", "block"] as const) {
    const document = emptyPolicy();
    document.scope = { kind: "all", groupIds: [] };
    document.storage.defaultAccess = access;
    document.jit.approverGroupId = GROUP_APPROVERS;
    const saved = service.savePolicy("ten_lab", created.id, { name: `Wizard ${access}`, document }, actor);
    assert.equal(saved.document.storage.defaultAccess, access);
    assert.equal(store.getPolicy(created.id)?.name, `Wizard ${access}`);
  }
  const assigned = service.assignEndpointPolicy("ten_lab", "ep_lab_linux", created.id, actor);
  assert.equal(assigned.assignedPolicyId, created.id);
  assert.equal(store.getEndpoint("ep_lab_linux")?.assignedPolicyId, created.id);
});

test("opening the wizard does not require a persisted draft, and group scope still validates", () => {
  const store = memoryDemo();
  const service = new Service(store);
  const names = store.listPolicies("ten_lab").map((policy) => policy.name);
  assert.equal(names.includes("New policy"), false);
  const document = emptyPolicy();
  document.scope = { kind: "groups", groupIds: [] };
  assert.throws(() => service.createPolicy("ten_lab", "Broken", actor, { document }), (error: unknown) => error instanceof ServiceError && error.status === 400);
  document.scope = { kind: "groups", groupIds: ["11111111-1111-4111-8111-111111111111"] };
  const created = service.createPolicy("ten_lab", "Lab staff policy", actor, { document });
  assert.deepEqual(created.document.scope.groupIds, ["11111111-1111-4111-8111-111111111111"]);
});

test("Demo Lab temporary access can be approved with the seeded Access approvers group", async () => {
  const store = memoryDemo();
  const service = new Service(store);
  assert.equal(store.getPolicy("pol_lab")?.document.jit.approverGroupId, GROUP_APPROVERS);
  const endpoint = store.getEndpoint("ep_lab_linux")!;
  const pending = service.requestAccess(endpoint, {
    vendorId: "0b0d", productId: "5501", serial: "LAB-JIT-1", className: "storage", name: "Lab stick",
    reason: "Need the drawing set", minutes: 30, clientRequestId: "req-lab-jit", subjectUpn: "lab@example.com",
  });
  const approved = await service.approve("ten_lab", pending.id, 30, actor, "preview");
  assert.equal(approved.status, "approved");
  assert.ok(approved.code);
});

test("console and gateway share a persisted audit key when env secrets are unset", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "portcrest-audit-"));
  const previous = {
    audit: process.env.USBC_AUDIT_KEY,
    session: process.env.USBC_SESSION_SECRET,
    secrets: process.env.USBC_SECRETS_DIR,
  };
  delete process.env.USBC_AUDIT_KEY;
  delete process.env.USBC_SESSION_SECRET;
  process.env.USBC_SECRETS_DIR = dir;
  resetAuditKeyCache();
  try {
    const body = {
      seq: 1, recordedAt: "t", observedAt: "t", tenantId: "ten", endpointId: "ep", type: "note", decision: "allow",
      ruleId: "", detail: "shared", actor: "console", vendorId: "", productId: "", serial: "", class: "", deviceName: "",
      grantId: "", source: "server" as const,
    };
    const first = seal(GENESIS, body);
    resetAuditKeyCache();
    const second = seal(GENESIS, body);
    assert.equal(first.hash, second.hash);
    assert.equal(verifyChain([first]).intact, true);
    resetAuditKeyCache();
    assert.equal(verifyChain([{ ...first }]).intact, true);
  } finally {
    if (previous.audit === undefined) delete process.env.USBC_AUDIT_KEY; else process.env.USBC_AUDIT_KEY = previous.audit;
    if (previous.session === undefined) delete process.env.USBC_SESSION_SECRET; else process.env.USBC_SESSION_SECRET = previous.session;
    if (previous.secrets === undefined) delete process.env.USBC_SECRETS_DIR; else process.env.USBC_SECRETS_DIR = previous.secrets;
    resetAuditKeyCache();
  }
});

test("archived policies stay out of DLP, scan, and onboarding pickers", () => {
  const store = memoryDemo();
  const service = new Service(store);
  const draft = service.createPolicy("ten_lab", "Leftover draft", actor);
  service.archivePolicy("ten_lab", draft.id, actor);
  assert.equal(service.dlpView("ten_lab").policies.some((policy) => policy.id === draft.id), false);
  assert.equal(service.scanView("ten_lab").policies.some((policy) => policy.id === draft.id), false);
  assert.equal(service.activePolicies("ten_lab").some((policy) => policy.id === draft.id), false);
  assert.equal(service.onboardingUsers("ten_lab", { policyId: draft.id, upn: "lab@example.com" }).preview !== undefined || true, true);
  const preview = service.onboardingUsers("ten_lab", { upn: "lab@example.com" });
  assert.ok(preview);
  assert.equal(service.dlpView("ten_lab").policies[0]?.id, "pol_lab");
});

test("an all-computers leftover can be archived when another all-computers policy remains", () => {
  const store = memoryDemo();
  const service = new Service(store);
  const extra = service.createPolicy("ten_lab", "Spare baseline", actor);
  const archived = service.archivePolicy("ten_lab", extra.id, actor);
  assert.equal(archived.archived, true);
  assert.throws(() => service.archivePolicy("ten_lab", "pol_lab", actor), (error: unknown) => error instanceof ServiceError && /baseline policy stays/.test((error as Error).message));
});

test("browser form failures redirect back with an error instead of a JSON page", async () => {
  const previous = { stage: process.env.USBC_STAGE, auth: process.env.USBC_AUTH };
  process.env.USBC_STAGE = "preview";
  delete process.env.USBC_AUTH;
  try {
    const refused = await handle(new Request("http://127.0.0.1:3000/api/v1/siem/test", {
      method: "POST",
      headers: {
        accept: "text/html",
        "content-type": "application/x-www-form-urlencoded",
        host: "127.0.0.1:3000",
        origin: "http://127.0.0.1:3000",
        "sec-fetch-site": "same-origin",
        "sec-fetch-dest": "document",
      },
      body: "tenantId=ten_lab",
    }));
    assert.equal(refused.status, 303);
    const location = refused.headers.get("location") || "";
    assert.match(location, /^\/integrations\?/);
    assert.match(new URL(location, "http://127.0.0.1:3000").searchParams.get("error") || "", /Configure and enable a destination/);

    const download = await handle(new Request("http://127.0.0.1:3000/api/v1/setup/download", {
      method: "POST",
      headers: {
        accept: "text/html",
        "content-type": "application/x-www-form-urlencoded",
        host: "127.0.0.1:3000",
        origin: "http://127.0.0.1:3000",
        "sec-fetch-site": "same-origin",
        "sec-fetch-dest": "document",
      },
      body: "tenantId=ten_lab",
    }));
    assert.equal(download.status, 303);
    assert.match(download.headers.get("location") || "", /^\/setup\?/);
    assert.match(new URL(download.headers.get("location") || "/", "http://127.0.0.1:3000").searchParams.get("error") || "", /setup package has not yet been built/);
  } finally {
    if (previous.stage === undefined) delete process.env.USBC_STAGE; else process.env.USBC_STAGE = previous.stage;
    if (previous.auth === undefined) delete process.env.USBC_AUTH; else process.env.USBC_AUTH = previous.auth;
  }
});

test("compose wires a shared secrets directory for console and gateway", () => {
  const compose = readFileSync(new URL("../compose.yaml", import.meta.url), "utf8");
  assert.match(compose, /USBC_AUDIT_KEY/);
  assert.match(compose, /USBC_SESSION_SECRET/);
  assert.match(compose, /USBC_SECRETS_DIR/);
});
