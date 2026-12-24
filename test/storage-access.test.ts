import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { combineStorage, decideStorage, type StorageDecision, type StorageUser } from "../src/access.js";
import { resolveIdentity } from "../src/identity.js";
import type { PolicyDocument } from "../src/types.js";

type Case = {
  name: string;
  now: string;
  directory?: { id: string; upn: string; sid: string; name: string; objectId?: string; sam?: string }[];
  policy: PolicyDocument;
  user: { upn: string; sid: string; groupIds: string[]; locked?: boolean; name?: string; objectId?: string } | null;
  device: { vendorId: string; productId: string; serial: string };
  computer: { endpointId: string; hostname: string };
  grants: { id: string; subjectUpn?: string; subjectSid?: string; vendorId?: string; productId?: string; serial?: string; access?: string; expiresAt: string }[];
  want: StorageDecision;
};

const cases = JSON.parse(readFileSync(new URL("../testdata/storage-access.json", import.meta.url), "utf8")) as Case[];

test("storage exceptions follow deny, exception, group, default", () => {
  for (const item of cases) {
    let user: StorageUser | null = item.user;
    if (item.directory && item.user && !item.user.locked) {
      const resolved = resolveIdentity({ users: item.directory, groups: [] }, item.user);
      user = resolved
        ? { ...item.user, upn: resolved.upn, sid: resolved.sid, name: resolved.name, objectId: resolved.objectId, groupIds: item.user.groupIds }
        : { ...item.user, groupIds: [], unresolved: true };
    }
    const got = decideStorage({
      policy: item.policy,
      user,
      device: item.device,
      computer: item.computer,
      grants: item.grants.map((grant) => ({ ...grant, upn: grant.subjectUpn, sid: grant.subjectSid })),
      now: Date.parse(item.now),
    });
    assert.deepEqual(got, item.want, item.name);
  }
});

test("two sessions keep the stricter result and still scan", () => {
  const policy = {
    storage: { defaultAccess: "block" as const, groups: [{ id: "g", groupId: "write", access: "write" as const }] },
    exceptions: [],
  };
  const device = { vendorId: "1111", productId: "2222", serial: "ABC" };
  const computer = { endpointId: "ep", hostname: "pc" };
  const now = Date.parse("2026-06-01T00:00:00Z");
  const write = decideStorage({ policy, user: { upn: "a@b.c", sid: "S-1", groupIds: ["write"] }, device, computer, now });
  const blocked = decideStorage({ policy, user: { upn: "b@b.c", sid: "S-2", groupIds: [] }, device, computer, now });
  const combined = combineStorage([write, blocked]);
  assert.equal(combined.access, "block");
  assert.equal(combined.scan, "skip");
  const read = decideStorage({
    policy,
    user: { upn: "c@b.c", sid: "S-3", groupIds: [] },
    device,
    computer,
    now,
    grants: [{ id: "gr", upn: "c@b.c", access: "read", expiresAt: "2026-06-01T03:00:00Z" }],
  });
  const both = combineStorage([write, read]);
  assert.equal(both.access, "read");
  assert.equal(both.scan, "enforce");
  assert.equal(combineStorage([]).reason, "no signed-in user");
});
