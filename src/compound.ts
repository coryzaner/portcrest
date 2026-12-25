import type { Action, Decision, Device } from "./types.js";
import { canonicalId } from "./policy.js";

export type ConflictMode = "deny-overrides" | "priority";

export type CompoundRule = {
  id: string;
  action: Action;
  readOnly?: boolean;
  priority: number;
  comment: string;
  users: string[];
  userSids: string[];
  userGroupIds: string[];
  endpointIds: string[];
  endpointGroupIds: string[];
  posture: string[];
  vendorId: string;
  productId: string;
  serial: string;
  class: string;
  match?: "exact" | "prefix";
};

export type CompoundPolicy = {
  conflict: ConflictMode;
  rules: CompoundRule[];
};

export type CompoundUser = {
  upn?: string;
  sid?: string;
  groupIds?: string[];
};

export type CompoundEndpoint = {
  endpointId?: string;
  hostname?: string;
  groupIds?: string[];
  posture?: string[];
};

export function emptyCompound(): CompoundPolicy {
  return { conflict: "deny-overrides", rules: [] };
}

export function normalizeCompound(input: Partial<CompoundPolicy> | undefined): CompoundPolicy {
  const conflict: ConflictMode = input?.conflict === "priority" ? "priority" : "deny-overrides";
  const rules = Array.isArray(input?.rules) ? input.rules.map(normalizeCompoundRule).filter((rule) => rule.id) : [];
  return { conflict, rules: rules.slice(0, 200) };
}

function normalizeCompoundRule(rule: Partial<CompoundRule>): CompoundRule {
  const action: Action = rule.action === "allow" || rule.action === "audit" ? rule.action : "block";
  return {
    id: String(rule.id || "").slice(0, 80),
    action,
    readOnly: Boolean(rule.readOnly) && (action === "allow" || action === "audit"),
    priority: Number.isFinite(rule.priority) ? Math.max(0, Math.min(10_000, Math.round(Number(rule.priority)))) : 100,
    comment: String(rule.comment || "").slice(0, 180),
    users: list(rule.users),
    userSids: list(rule.userSids),
    userGroupIds: list(rule.userGroupIds),
    endpointIds: list(rule.endpointIds),
    endpointGroupIds: list(rule.endpointGroupIds),
    posture: list(rule.posture),
    vendorId: String(rule.vendorId || ""),
    productId: String(rule.productId || ""),
    serial: String(rule.serial || "").slice(0, 128),
    class: String(rule.class || "").slice(0, 32),
    match: rule.match === "prefix" ? "prefix" : "exact",
  };
}

function list(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.map((item) => String(item || "").trim()).filter(Boolean).slice(0, 64);
}

function hasUser(rule: CompoundRule): boolean {
  return rule.users.length + rule.userSids.length + rule.userGroupIds.length > 0;
}
function hasEndpoint(rule: CompoundRule): boolean {
  return rule.endpointIds.length + rule.endpointGroupIds.length + rule.posture.length > 0;
}
function hasDevice(rule: CompoundRule): boolean {
  return Boolean(rule.vendorId || rule.productId || rule.serial || rule.class);
}

function userMatches(rule: CompoundRule, user: CompoundUser | undefined): boolean {
  if (!hasUser(rule)) return true;
  if (!user) return false;
  const upn = (user.upn || "").trim().toLowerCase();
  const sid = (user.sid || "").trim();
  const groups = new Set((user.groupIds || []).map((item) => item.trim()).filter(Boolean));
  if (rule.users.some((item) => item.toLowerCase() === upn && upn)) return true;
  if (rule.userSids.some((item) => item === sid && sid)) return true;
  if (rule.userGroupIds.some((item) => groups.has(item))) return true;
  return false;
}

function endpointMatches(rule: CompoundRule, endpoint: CompoundEndpoint | undefined): boolean {
  if (!hasEndpoint(rule)) return true;
  if (!endpoint) return false;
  if (rule.endpointIds.length && !rule.endpointIds.includes(endpoint.endpointId || "") && !rule.endpointIds.includes(endpoint.hostname || "")) return false;
  if (rule.endpointGroupIds.length) {
    const groups = new Set(endpoint.groupIds || []);
    if (!rule.endpointGroupIds.some((id) => groups.has(id))) return false;
  }
  if (rule.posture.length) {
    const flags = new Set((endpoint.posture || []).map((item) => item.toLowerCase()));
    if (!rule.posture.every((item) => flags.has(item.toLowerCase()))) return false;
  }
  return true;
}

function deviceMatches(rule: CompoundRule, device: Device): boolean {
  if (!hasDevice(rule)) return true;
  const vendor = canonicalId(rule.vendorId || "");
  const product = canonicalId(rule.productId || "");
  const deviceVendor = canonicalId(device.vendorId || "");
  const deviceProduct = canonicalId(device.productId || "");
  if (vendor.id && vendor.id !== deviceVendor.id) return false;
  if (product.id && product.id !== deviceProduct.id) return false;
  const serial = (rule.serial || "").trim();
  if (serial) {
    const current = (device.serial || "").trim();
    if (rule.match === "prefix" ? !current.startsWith(serial) : current !== serial) return false;
  }
  const cls = (rule.class || "").trim().toLowerCase();
  if (cls && cls !== (device.class || "").trim().toLowerCase()) return false;
  return vendor.ok && product.ok;
}

function rank(action: Action, readOnly: boolean): number {
  if (action === "block") return 4;
  if (readOnly) return 3;
  if (action === "audit") return 2;
  return 1;
}

/** Compound rules match only when every specified User, Endpoint, and Device clause matches. Empty clauses are wildcards. */
export function evaluateCompound(compound: CompoundPolicy | undefined, device: Device, user?: CompoundUser, endpoint?: CompoundEndpoint): Decision | undefined {
  const policy = normalizeCompound(compound);
  const matched = policy.rules.filter((rule) => userMatches(rule, user) && endpointMatches(rule, endpoint) && deviceMatches(rule, device));
  if (matched.length === 0) return undefined;
  let chosen = matched[0];
  if (policy.conflict === "priority") {
    for (const candidate of matched.slice(1)) {
      if (candidate.priority < chosen.priority || (candidate.priority === chosen.priority && rank(candidate.action, Boolean(candidate.readOnly)) > rank(chosen.action, Boolean(chosen.readOnly)))) {
        chosen = candidate;
      }
    }
  } else {
    for (const candidate of matched.slice(1)) {
      const left = rank(candidate.action, Boolean(candidate.readOnly));
      const right = rank(chosen.action, Boolean(chosen.readOnly));
      if (left > right || (left === right && candidate.priority < chosen.priority)) chosen = candidate;
    }
  }
  return {
    action: chosen.action,
    ruleId: chosen.id,
    readOnly: Boolean(chosen.readOnly) && (chosen.action === "allow" || chosen.action === "audit"),
    noExec: false,
    reason: "compound rule",
  };
}

export function compoundError(compound: CompoundPolicy | undefined): string | null {
  const policy = normalizeCompound(compound);
  if (policy.rules.length > 200) return "Use 200 compound rules or fewer.";
  for (const rule of policy.rules) {
    if (!hasUser(rule) && !hasEndpoint(rule) && !hasDevice(rule)) return "Each compound rule needs a user, an endpoint, or a device.";
    const vendor = canonicalId(rule.vendorId || "");
    const product = canonicalId(rule.productId || "");
    if (!vendor.ok || !product.ok) return "Vendor and product IDs are four hex digits, like 1a2b.";
  }
  return null;
}
