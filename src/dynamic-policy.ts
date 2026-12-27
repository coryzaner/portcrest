import { anyGlobMatch, anyIpInCidrs, globPatternError, cidrListError } from "./match.js";
import type { Device, EndpointFacts, PolicyDocument, StoredPolicy } from "./types.js";

export type DynamicMatchMode = "all" | "any";
export type DynamicDeviceType =
  | "mass_storage"
  | "bluetooth"
  | "hid"
  | "audio"
  | "video"
  | "network"
  | "mtp_ptp"
  | "printer"
  | "smartcard"
  | "hub"
  | "any";
export type DynamicRuleAction = "allow" | "read_only" | "block";

export type DynamicTarget = {
  enabled: boolean;
  matchMode: DynamicMatchMode;
  hostnamePatterns: string[];
  ipCidrs: string[];
  osPatterns: string[];
  domainPatterns: string[];
  tags: string[];
  groupIds: string[];
};

export type DynamicRule = {
  id: string;
  name: string;
  priority: number;
  action: DynamicRuleAction;
  enabled: boolean;
  deviceType: DynamicDeviceType;
  namePattern: string;
  vendorPattern: string;
  productPattern: string;
  serialPattern: string;
  userPatterns: string[];
  groupIds: string[];
  hostnamePatterns: string[];
  ipCidrs: string[];
  tags: string[];
};

export type DynamicFacts = EndpointFacts & {
  hostname?: string;
  os?: string;
  osVersion?: string;
  domain?: string;
  ipAddresses?: string[];
  tags?: string[];
};

export type DynamicContext = {
  hostname?: string;
  ipAddresses?: string[];
  tags?: string[];
  user?: string;
  groupIds?: string[];
};

export type DynamicDecision = {
  action: "allow" | "block" | "audit";
  ruleId: string;
  ruleName: string;
  readOnly: boolean;
  noExec: boolean;
  reason: string;
};

export type PolicyResolution = {
  policy?: StoredPolicy;
  source: "manual" | "dynamic" | "scope" | "none";
  matched: string[];
};

const DEVICE_TYPES = new Set<DynamicDeviceType>([
  "mass_storage", "bluetooth", "hid", "audio", "video", "network", "mtp_ptp", "printer", "smartcard", "hub", "any",
]);

export function emptyDynamicTarget(): DynamicTarget {
  return {
    enabled: false,
    matchMode: "all",
    hostnamePatterns: [],
    ipCidrs: [],
    osPatterns: [],
    domainPatterns: [],
    tags: [],
    groupIds: [],
  };
}

export function normalizeDynamicTarget(input: Partial<DynamicTarget> | undefined): DynamicTarget {
  const base = emptyDynamicTarget();
  if (!input) return base;
  return {
    enabled: Boolean(input.enabled),
    matchMode: input.matchMode === "any" ? "any" : "all",
    hostnamePatterns: cleanList(input.hostnamePatterns, 32, 128),
    ipCidrs: cleanList(input.ipCidrs, 32, 64),
    osPatterns: cleanList(input.osPatterns, 16, 128),
    domainPatterns: cleanList(input.domainPatterns, 16, 128),
    tags: cleanList(input.tags, 32, 64),
    groupIds: cleanList(input.groupIds, 64, 180),
  };
}

export function normalizeDynamicRule(input: Partial<DynamicRule> | undefined): DynamicRule | null {
  if (!input) return null;
  const id = String(input.id || "").trim().slice(0, 80);
  if (!id) return null;
  const action: DynamicRuleAction = input.action === "allow" || input.action === "read_only" ? input.action : "block";
  const deviceType = DEVICE_TYPES.has(input.deviceType as DynamicDeviceType) ? (input.deviceType as DynamicDeviceType) : "any";
  return {
    id,
    name: String(input.name || "Dynamic rule").trim().slice(0, 80) || "Dynamic rule",
    priority: clampPriority(input.priority),
    action,
    enabled: input.enabled !== false,
    deviceType,
    namePattern: String(input.namePattern || "").trim().slice(0, 128),
    vendorPattern: String(input.vendorPattern || "").trim().slice(0, 128),
    productPattern: String(input.productPattern || "").trim().slice(0, 128),
    serialPattern: String(input.serialPattern || "").trim().slice(0, 128),
    userPatterns: cleanList(input.userPatterns, 32, 128),
    groupIds: cleanList(input.groupIds, 64, 180),
    hostnamePatterns: cleanList(input.hostnamePatterns, 32, 128),
    ipCidrs: cleanList(input.ipCidrs, 32, 64),
    tags: cleanList(input.tags, 32, 64),
  };
}

export function normalizeDynamicRules(input: unknown): DynamicRule[] {
  if (!Array.isArray(input)) return [];
  return input.map((item) => normalizeDynamicRule(item as Partial<DynamicRule>)).filter((item): item is DynamicRule => Boolean(item)).slice(0, 200);
}

export function dynamicTargetError(target: DynamicTarget | undefined): string | null {
  if (!target?.enabled) return null;
  for (const pattern of [...target.hostnamePatterns, ...target.osPatterns, ...target.domainPatterns]) {
    const problem = globPatternError(pattern);
    if (problem) return problem;
  }
  return cidrListError(target.ipCidrs);
}

export function dynamicRulesError(rules: DynamicRule[] | undefined): string | null {
  for (const rule of rules || []) {
    for (const pattern of [rule.namePattern, rule.vendorPattern, rule.productPattern, rule.serialPattern, ...rule.userPatterns, ...rule.hostnamePatterns].filter(Boolean)) {
      const problem = globPatternError(pattern);
      if (problem) return problem;
    }
    const cidrProblem = cidrListError(rule.ipCidrs);
    if (cidrProblem) return cidrProblem;
  }
  return null;
}

export function dynamicTargetMatches(target: DynamicTarget | undefined, facts: DynamicFacts): { ok: boolean; matched: string[] } {
  const normalized = normalizeDynamicTarget(target);
  if (!normalized.enabled) return { ok: true, matched: [] };
  const checks: { name: string; hit: boolean; used: boolean }[] = [
    { name: "hostname", used: normalized.hostnamePatterns.length > 0, hit: anyGlobMatch(normalized.hostnamePatterns, facts.hostname || "") },
    { name: "ip", used: normalized.ipCidrs.length > 0, hit: anyIpInCidrs(facts.ipAddresses, normalized.ipCidrs) },
    { name: "os", used: normalized.osPatterns.length > 0, hit: anyGlobMatch(normalized.osPatterns, `${facts.os || ""} ${facts.osVersion || ""}`.trim()) },
    { name: "domain", used: normalized.domainPatterns.length > 0, hit: anyGlobMatch(normalized.domainPatterns, facts.domain || "") },
    { name: "tags", used: normalized.tags.length > 0, hit: hasAllOrAny(normalized.tags, facts.tags || [], normalized.matchMode) },
    { name: "groups", used: normalized.groupIds.length > 0, hit: (facts.groupIds || []).some((id) => normalized.groupIds.includes(id)) },
  ];
  const used = checks.filter((item) => item.used);
  if (used.length === 0) return { ok: true, matched: ["dynamic"] };
  const matched = used.filter((item) => item.hit).map((item) => item.name);
  const ok = normalized.matchMode === "any" ? matched.length > 0 : matched.length === used.length;
  return { ok, matched };
}

export function resolvePolicyDetailed(policies: StoredPolicy[], facts: DynamicFacts, assignedPolicyId = ""): PolicyResolution {
  if (assignedPolicyId) {
    const assigned = policies.find((policy) => policy.id === assignedPolicyId && !policy.archived);
    if (assigned) return { policy: assigned, source: "manual", matched: ["manual assignment"] };
  }
  const ordered = [...policies].filter((policy) => !policy.archived).sort((a, b) => a.priority - b.priority || a.name.localeCompare(b.name));
  for (const policy of ordered) {
    const scopeOk = scopeStillMatches(policy.document, facts);
    if (!scopeOk) continue;
    const dynamic = dynamicTargetMatches(policy.document.dynamicTarget, facts);
    if (!dynamic.ok) continue;
    const source = policy.document.dynamicTarget?.enabled ? "dynamic" : "scope";
    return { policy, source, matched: dynamic.matched };
  }
  return { source: "none", matched: [] };
}

export function evaluateDynamicRules(rules: DynamicRule[] | undefined, device: Device, context: DynamicContext = {}): DynamicDecision | null {
  const enabled = (rules || []).filter((rule) => rule.enabled !== false);
  const matched = enabled.filter((rule) => dynamicRuleMatches(rule, device, context));
  if (matched.length === 0) return null;
  const denies = matched.filter((rule) => rule.action === "block");
  const pool = denies.length > 0 ? denies : matched;
  pool.sort((a, b) => a.priority - b.priority || a.name.localeCompare(b.name) || a.id.localeCompare(b.id));
  const chosen = pool[0];
  if (chosen.action === "block") {
    return { action: "block", ruleId: chosen.id, ruleName: chosen.name, readOnly: false, noExec: false, reason: chosen.name || "dynamic rule" };
  }
  if (chosen.action === "read_only") {
    return { action: "allow", ruleId: chosen.id, ruleName: chosen.name, readOnly: true, noExec: false, reason: chosen.name || "dynamic rule" };
  }
  return { action: "allow", ruleId: chosen.id, ruleName: chosen.name, readOnly: false, noExec: false, reason: chosen.name || "dynamic rule" };
}

export function deviceTypeOf(device: { class?: string; name?: string }): DynamicDeviceType {
  const cls = (device.class || "").trim().toLowerCase();
  const name = (device.name || "").trim().toLowerCase();
  if (cls === "storage" || cls === "volume" || cls === "mass_storage" || cls === "08") return "mass_storage";
  if (cls === "bluetooth") return "bluetooth";
  if (cls === "hid" || cls === "keyboard" || cls === "mouse") return "hid";
  if (cls === "audio") return "audio";
  if (cls === "video" || cls === "camera") return "video";
  if (cls === "network" || cls === "wifi" || cls === "usbnetwork" || cls === "usb_network") return "network";
  if (cls === "mtp" || cls === "ptp" || cls === "mtp_ptp") return "mtp_ptp";
  if (cls === "printer") return "printer";
  if (cls === "smartcard" || cls === "smart_card") return "smartcard";
  if (cls === "hub") return "hub";
  if (/thumb|flash|storage/.test(name)) return "mass_storage";
  return "any";
}

export function classLabel(className: string, name = ""): string {
  const type = deviceTypeOf({ class: className, name });
  switch (type) {
    case "mass_storage": return "USB storage";
    case "bluetooth": return "Bluetooth";
    case "hid": return "Keyboard / pointer";
    case "audio": return "Audio";
    case "video": return "Camera";
    case "network": return "Network";
    case "mtp_ptp": return "Phone / camera (MTP)";
    case "printer": return "Printer";
    case "smartcard": return "Smart card";
    case "hub": return "Hub";
    default: return className || "USB device";
  }
}

function dynamicRuleMatches(rule: DynamicRule, device: Device, context: DynamicContext): boolean {
  if (rule.deviceType !== "any" && deviceTypeOf(device) !== rule.deviceType) return false;
  if (rule.namePattern && !anyGlobMatch([rule.namePattern], device.name || "")) return false;
  if (rule.vendorPattern && !anyGlobMatch([rule.vendorPattern], device.vendorId || "")) return false;
  if (rule.productPattern && !anyGlobMatch([rule.productPattern], device.productId || "")) return false;
  if (rule.serialPattern && !anyGlobMatch([rule.serialPattern], device.serial || "")) return false;
  if (rule.userPatterns.length > 0 && !anyGlobMatch(rule.userPatterns, context.user || "")) return false;
  if (rule.groupIds.length > 0 && !(context.groupIds || []).some((id) => rule.groupIds.includes(id))) return false;
  if (rule.hostnamePatterns.length > 0 && !anyGlobMatch(rule.hostnamePatterns, context.hostname || "")) return false;
  if (rule.ipCidrs.length > 0 && !anyIpInCidrs(context.ipAddresses, rule.ipCidrs)) return false;
  if (rule.tags.length > 0 && !rule.tags.every((tag) => (context.tags || []).includes(tag))) return false;
  return true;
}

function scopeStillMatches(document: PolicyDocument, facts: EndpointFacts): boolean {
  const scope = document.scope;
  if (!scope || scope.kind === "all") return true;
  if (scope.kind === "groups") {
    const wanted = new Set(scope.groupIds || []);
    return (facts.groupIds || []).some((id) => wanted.has(id));
  }
  if (scope.kind === "intune-enrolled") return facts.intune === "compliant" || facts.intune === "noncompliant";
  if (scope.kind === "intune-compliant") return facts.intune === "compliant";
  if (scope.kind === "not-intune") return facts.intune === "not_enrolled";
  return false;
}

function hasAllOrAny(wanted: string[], have: string[], mode: DynamicMatchMode): boolean {
  if (wanted.length === 0) return true;
  if (mode === "any") return wanted.some((tag) => have.includes(tag));
  return wanted.every((tag) => have.includes(tag));
}

function cleanList(input: unknown, maxItems: number, maxLen: number): string[] {
  if (!Array.isArray(input)) return [];
  const out: string[] = [];
  for (const item of input) {
    const text = String(item || "").trim().slice(0, maxLen);
    if (text && !out.includes(text)) out.push(text);
    if (out.length >= maxItems) break;
  }
  return out;
}

function clampPriority(value: number | undefined): number {
  if (!Number.isFinite(value)) return 100;
  return Math.max(1, Math.min(1000, Math.round(Number(value))));
}
