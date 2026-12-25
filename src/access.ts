import { canonicalId } from "./policy.js";
import type { AccessException, ExceptionAccess, PolicyDocument, StorageAccess } from "./types.js";

export const PRECEDENCE = "Explicit deny wins, then an exception that allows access, then a group rule, then the default. A scan still runs for an exception unless an administrator marks that drive scan exempt.";

export type StorageLevel = "block" | "read" | "write" | "audit";
export type StorageTier = "deny" | "exception" | "group" | "default" | "nobody" | "unresolved" | "usb";
export type ScanMode = "enforce" | "learn" | "skip";

export type StorageDecision = {
  access: StorageLevel;
  tier: StorageTier;
  reason: string;
  exceptionId: string;
  scan: ScanMode;
};

export type StorageUser = {
  upn: string;
  sid: string;
  groupIds: string[];
  locked?: boolean;
  name?: string;
  logon?: string;
  objectId?: string;
  unresolved?: boolean;
  riskLevel?: string;
};

export type StorageDevice = { vendorId: string; productId: string; serial: string };
export type StorageComputer = { endpointId: string; hostname: string; compliance?: string };

export type StorageGrant = {
  id: string;
  upn?: string;
  sid?: string;
  vendorId?: string;
  productId?: string;
  serial?: string;
  access?: string;
  expiresAt: string;
  breakGlass?: boolean;
};

const SERIAL = /^[A-Za-z0-9._-]{1,64}$/;

export type TraceStep = { tier: string; matched: boolean; id: string; detail: string };

export function decideStorage(input: {
  policy: Partial<Pick<PolicyDocument, "storage" | "exceptions">> | undefined;
  user: StorageUser | null;
  device: StorageDevice;
  computer: StorageComputer;
  grants?: StorageGrant[];
  now: number;
  trace?: TraceStep[];
}): StorageDecision {
  const note = (tier: string, matched: boolean, id: string, detail: string) => {
    input.trace?.push({ tier, matched, id, detail });
  };
  const user = usable(input.user);
  if (!user) {
    note("nobody", true, "", "no signed-in user");
    return nobody();
  }
  if (user.unresolved) {
    note("unresolved", true, "", "unresolved user");
    return unresolved();
  }
  const now = input.now;
  const exceptions = (input.policy?.exceptions || []).filter((item) => active(item, now));
  const device = input.device;
  const computer = input.computer;

  const userDeny = exceptions.find((item) => item.kind === "user" && item.access === "deny" && userMatches(item, user));
  const deviceDeny = exceptions.find((item) => item.kind === "device" && item.access === "deny" && deviceMatches(item, device) && limitedTo(item, user));
  const computerDeny = exceptions.find((item) => item.kind === "computer" && item.access === "deny" && computerMatches(item, computer));
  const deny = userDeny || deviceDeny || computerDeny;
  note("deny", Boolean(deny), deny?.id || "", deny?.kind || "");
  if (deny) return denied(deny);

  const userAllow = exceptions.find((item) => item.kind === "user" && item.access !== "deny" && userMatches(item, user));
  const deviceAllow = exceptions.find((item) => item.kind === "device" && item.access !== "deny" && deviceMatches(item, device) && limitedTo(item, user));
  const computerAllow = exceptions.find((item) => item.kind === "computer" && item.access !== "deny" && computerMatches(item, computer));
  const allowEx = userAllow || deviceAllow || computerAllow;
  note("exception", Boolean(allowEx), allowEx?.id || "", allowEx?.kind || "");
  if (allowEx) return allowed(allowEx);

  const grant = matchingGrant(input.grants || [], user, device, now);
  note("grant", Boolean(grant), grant?.id || "", grant ? "temporary access" : "");
  if (grant) {
    return {
      access: grant.access === "read" ? "read" : "write",
      tier: "exception",
      reason: "temporary access",
      exceptionId: grant.id,
      scan: "enforce",
    };
  }

  let best: "read" | "write" | "" = "";
  let groupId = "";
  for (const group of input.policy?.storage?.groups || []) {
    if (!user.groupIds.includes(group.groupId)) continue;
    if (group.access === "write") {
      best = "write";
      groupId = group.groupId;
    } else if (group.access === "read" && best !== "write") {
      best = "read";
      groupId = group.groupId;
    }
  }
  note("group", Boolean(best), groupId, best);
  if (best) return { access: best, tier: "group", reason: "group rule", exceptionId: "", scan: "enforce" };
  const fallbackDecision = fallback(input.policy?.storage?.defaultAccess);
  note("default", true, "", fallbackDecision.access);
  return fallbackDecision;
}

/** The most restrictive signed-in session wins. An empty list means nobody is signed in. */
export function combineStorage(decisions: StorageDecision[]): StorageDecision {
  if (decisions.length === 0) return nobody();
  const rank: Record<StorageLevel, number> = { block: 0, audit: 1, read: 2, write: 3 };
  let chosen = decisions[0];
  for (const candidate of decisions.slice(1)) {
    if (rank[candidate.access] < rank[chosen.access]) chosen = candidate;
  }
  if (chosen.access === "block") return { ...chosen, scan: "skip" };
  const open = decisions.filter((item) => item.access !== "block");
  const scan: ScanMode = open.some((item) => item.scan === "enforce") ? "enforce" : open.some((item) => item.scan === "learn") ? "learn" : "skip";
  return { ...chosen, scan };
}

export function activeSessions(users: Array<StorageUser | null | undefined>): StorageUser[] {
  return users.filter((user): user is StorageUser => Boolean(usable(user || null)));
}

function usable(user: StorageUser | null): StorageUser | null {
  if (!user || user.locked) return null;
  const upn = (user.upn || "").trim();
  const sid = (user.sid || "").trim();
  const name = (user.name || "").trim();
  const logon = (user.logon || "").trim();
  if (user.unresolved) {
    if (!upn && !sid && !name && !logon) return null;
    return { upn, sid, name, logon, objectId: user.objectId, groupIds: [], locked: false, unresolved: true };
  }
  if (!upn && !sid) return null;
  return { upn, sid, name, logon, objectId: user.objectId, groupIds: user.groupIds || [], locked: false };
}

function nobody(): StorageDecision {
  return { access: "block", tier: "nobody", reason: "no signed-in user", exceptionId: "", scan: "skip" };
}

function unresolved(): StorageDecision {
  return { access: "block", tier: "unresolved", reason: "unresolved user", exceptionId: "", scan: "skip" };
}

function denied(item: AccessException): StorageDecision {
  return { access: "block", tier: "deny", reason: "explicit deny", exceptionId: item.id, scan: "skip" };
}

function allowed(item: AccessException): StorageDecision {
  const access = level(item.access);
  const exempt = item.kind === "device" && item.scanExempt && access !== "block";
  return {
    access,
    tier: "exception",
    reason: item.kind === "user" ? "user exception" : item.kind === "device" ? "device exception" : "computer exception",
    exceptionId: item.id,
    scan: exempt ? "skip" : access === "audit" ? "learn" : "enforce",
  };
}

function level(access: ExceptionAccess): StorageLevel {
  if (access === "deny") return "block";
  if (access === "read") return "read";
  return "write";
}

function fallback(access: StorageAccess | undefined): StorageDecision {
  if (access === "write" || access === "read") return { access, tier: "default", reason: "default", exceptionId: "", scan: "enforce" };
  if (access === "audit") return { access: "audit", tier: "default", reason: "default", exceptionId: "", scan: "learn" };
  return { access: "block", tier: "default", reason: "default", exceptionId: "", scan: "skip" };
}

function active(item: AccessException, now: number): boolean {
  if (!item.expiresAt) return true;
  const expiry = Date.parse(item.expiresAt);
  return Number.isFinite(expiry) && expiry > now;
}

function userMatches(item: AccessException, user: StorageUser): boolean {
  const upn = (item.upn || "").trim().toLowerCase();
  const sid = (item.sid || "").trim().toLowerCase();
  if (!upn && !sid) return false;
  if (upn && upn === user.upn.toLowerCase()) return true;
  if (sid && sid === user.sid.toLowerCase()) return true;
  return false;
}

function deviceMatches(item: AccessException, device: StorageDevice): boolean {
  const vendor = canonicalId(item.vendorId || "");
  const product = canonicalId(item.productId || "");
  const deviceVendor = canonicalId(device.vendorId || "");
  const deviceProduct = canonicalId(device.productId || "");
  const serial = (item.serial || "").trim();
  if (!vendor.ok || !product.ok || !deviceVendor.ok || !deviceProduct.ok) return false;
  if (!vendor.id || !product.id || !SERIAL.test(serial)) return false;
  return vendor.id === deviceVendor.id && product.id === deviceProduct.id && serial === (device.serial || "").trim();
}

function computerMatches(item: AccessException, computer: StorageComputer): boolean {
  if (item.endpointId && item.endpointId === computer.endpointId) return true;
  const host = (item.hostname || "").trim().toLowerCase();
  const current = (computer.hostname || "").trim().toLowerCase();
  return Boolean(host && current && host === current);
}

function limitedTo(item: AccessException, user: StorageUser): boolean {
  const groups = item.limitGroupIds || [];
  const users = (item.limitUsers || []).map((value) => value.trim().toLowerCase()).filter(Boolean);
  if (groups.length === 0 && users.length === 0) return true;
  if (users.includes(user.upn.toLowerCase())) return true;
  if (user.sid && users.includes(user.sid.toLowerCase())) return true;
  return groups.some((id) => user.groupIds.includes(id));
}

function matchingGrant(grants: StorageGrant[], user: StorageUser, device: StorageDevice, now: number): StorageGrant | undefined {
  return grants.find((grant) => {
    const expiry = Date.parse(grant.expiresAt || "");
    if (!Number.isFinite(expiry) || expiry <= now) return false;
    const upn = (grant.upn || "").trim().toLowerCase();
    const sid = (grant.sid || "").trim().toLowerCase();
    const breakGlass = Boolean(grant.breakGlass) || grant.id === "break-glass" || upn === "*";
    if (!breakGlass && !upn && !sid) return false;
    const sameUser = breakGlass || (upn && upn === user.upn.toLowerCase()) || (sid && sid === user.sid.toLowerCase());
    if (!sameUser) return false;
    const vendor = canonicalId(grant.vendorId || "");
    const product = canonicalId(grant.productId || "");
    const serial = (grant.serial || "").trim();
    const scoped = Boolean((vendor.ok && vendor.id) || (product.ok && product.id) || serial);
    if (!scoped) return true;
    if (!vendor.ok || !product.ok || !vendor.id || !product.id || !SERIAL.test(serial)) return false;
    const deviceVendor = canonicalId(device.vendorId || "");
    const deviceProduct = canonicalId(device.productId || "");
    return vendor.id === deviceVendor.id && product.id === deviceProduct.id && serial === (device.serial || "").trim();
  });
}
