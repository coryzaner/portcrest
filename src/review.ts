import { decideStorage } from "./access.js";
import type { PolicyDocument } from "./types.js";

export type ReviewSource = "group" | "user" | "device" | "computer" | "jit";

export type ReviewDraft = {
  id: string;
  policyId: string;
  person: string;
  upn: string;
  sid: string;
  source: ReviewSource;
  sourceLabel: string;
  sourceId: string;
  access: string;
  groupOwner: string;
  decision: "pending" | "certified" | "revoked";
  reason: string;
  reviewer: string;
};

export type Campaign = {
  id: string;
  name: string;
  startedAt: string;
  dueAt: string;
  status: "open" | "closed";
  autoRevoke: boolean;
  remindedAt: string;
  items: ReviewDraft[];
};

type Person = { upn: string; sid: string; name: string; groupIds: string[] };
type Group = { id: string; name: string; owner?: string };

export function peopleWithAccess(input: {
  users: Person[];
  groups: Group[];
  policies: { id: string; name: string; document: PolicyDocument }[];
  grants: { id: string; subjectUpn?: string; subjectSid?: string; className: string; status: string; expiresAt: string; access?: string; deviceName: string }[];
  now: number;
}): ReviewDraft[] {
  const rows: ReviewDraft[] = [];
  for (const policy of input.policies) {
    const document = policy.document;
    for (const item of document.exceptions || []) {
      if (!open(item.expiresAt, input.now)) continue;
      if (item.kind === "user") {
        rows.push(draft(policy.id, item.upn || item.sid, item.upn, item.sid, "user", `${item.access} for one person`, item.id, item.access, ""));
      } else if (item.kind === "computer") {
        const where = item.hostname || item.endpointId || "a computer";
        rows.push(draft(policy.id, `Anyone at ${where}`, "", "", "computer", where, item.id, item.access, ""));
      } else if (item.kind === "device") {
        const label = `${item.vendorId}:${item.productId}:${item.serial}`;
        const limited = matchingPeople(input.users, item.limitUsers || [], item.limitGroupIds || []);
        if ((item.limitUsers || []).length === 0 && (item.limitGroupIds || []).length === 0) {
          rows.push(draft(policy.id, "Anyone signed in", "", "", "device", label, item.id, item.access, ""));
        } else {
          for (const person of limited) rows.push(draft(policy.id, person.name || person.upn, person.upn, person.sid, "device", label, item.id, item.access, ""));
        }
      }
    }
    for (const user of input.users) {
      const decision = decideStorage({
        policy: document,
        user: { upn: user.upn, sid: user.sid, groupIds: user.groupIds },
        device: { vendorId: "", productId: "", serial: "" },
        computer: { endpointId: "", hostname: "" },
        grants: [],
        now: input.now,
      });
      if (decision.tier !== "group" || decision.access === "block") continue;
      const match = (document.storage?.groups || []).find((group) => user.groupIds.includes(group.groupId));
      const group = input.groups.find((item) => item.id === match?.groupId);
      rows.push(draft(policy.id, user.name || user.upn, user.upn, user.sid, "group", group?.name || "Group rule", group?.id || "", decision.access, group?.owner || ""));
    }
  }
  for (const grant of input.grants) {
    if (grant.status !== "approved") continue;
    if (grant.className !== "storage" && grant.className !== "volume") continue;
    if (!open(grant.expiresAt, input.now)) continue;
    if (!grant.subjectUpn && !grant.subjectSid) continue;
    const person = input.users.find((user) => user.upn.toLowerCase() === (grant.subjectUpn || "").toLowerCase() || (grant.subjectSid && user.sid.toLowerCase() === grant.subjectSid.toLowerCase()));
    rows.push(draft("", person?.name || grant.subjectUpn || grant.subjectSid || "", grant.subjectUpn || "", grant.subjectSid || "", "jit", grant.deviceName || "Temporary access", grant.id, grant.access || "write", ""));
  }
  return rows;
}

export function planRevocation(item: Pick<ReviewDraft, "source" | "sourceId" | "upn" | "sid">, denyUser = true): { removeExceptionIds: string[]; expireGrantIds: string[]; stripUser?: { exceptionId: string; upn: string }; deny?: { upn: string; sid: string } } {
  if (item.source === "jit") return { removeExceptionIds: [], expireGrantIds: [item.sourceId] };
  if (item.source === "user" || item.source === "computer") return { removeExceptionIds: [item.sourceId], expireGrantIds: [] };
  if (item.source === "device") {
    if (!item.upn) return { removeExceptionIds: [item.sourceId], expireGrantIds: [] };
    return { removeExceptionIds: [], expireGrantIds: [], stripUser: { exceptionId: item.sourceId, upn: item.upn } };
  }
  if (item.source === "group" && denyUser && (item.upn || item.sid)) return { removeExceptionIds: [], expireGrantIds: [], deny: { upn: item.upn, sid: item.sid } };
  return { removeExceptionIds: [], expireGrantIds: [] };
}

export function reviewClock(campaign: Campaign, now: number): { remind: boolean; revokeIds: string[] } {
  const due = Date.parse(campaign.dueAt);
  const start = Date.parse(campaign.startedAt);
  const remind = !campaign.remindedAt && Number.isFinite(due) && Number.isFinite(start) && now >= start + (due - start) / 2 && now < due;
  const revokeIds = campaign.autoRevoke && Number.isFinite(due) && now >= due
    ? campaign.items.filter((item) => item.decision === "pending").map((item) => item.id)
    : [];
  return { remind, revokeIds };
}

function draft(policyId: string, person: string, upn: string, sid: string, source: ReviewSource, sourceLabel: string, sourceId: string, access: string, groupOwner: string): ReviewDraft {
  return {
    id: `${policyId}:${source}:${sourceId}:${upn.toLowerCase()}`,
    policyId, person, upn, sid, source, sourceLabel, sourceId, access, groupOwner,
    decision: "pending", reason: "", reviewer: "",
  };
}

function open(expiresAt: string, now: number): boolean {
  if (!expiresAt) return true;
  const expiry = Date.parse(expiresAt);
  return Number.isFinite(expiry) && expiry > now;
}

function matchingPeople(users: Person[], limitUsers: string[], limitGroupIds: string[]): Person[] {
  const wanted = new Set(limitUsers.map((value) => value.toLowerCase()));
  return users.filter((user) => wanted.has(user.upn.toLowerCase()) || (user.sid && wanted.has(user.sid.toLowerCase())) || limitGroupIds.some((id) => user.groupIds.includes(id)));
}
