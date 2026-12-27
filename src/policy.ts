import type {
  AccessException,
  Action,
  CatalogEntry,
  Decision,
  Device,
  DlpRule,
  DlpSettings,
  EndpointFacts,
  PolicyDocument,
  ScanException,
  StorageAccess,
  StorageGroup,
  StoredPolicy,
  USBRule,
} from "./types.js";
import { compoundError, emptyCompound, evaluateCompound, normalizeCompound, type CompoundEndpoint, type CompoundUser } from "./compound.js";
import { dynamicRulesError, dynamicTargetError, dynamicTargetMatches, emptyDynamicTarget, evaluateDynamicRules, normalizeDynamicRules, normalizeDynamicTarget, resolvePolicyDetailed, type DynamicContext } from "./dynamic-policy.js";

const ACTIONS = new Set<Action>(["allow", "block", "audit"]);

/** Scope used when a policy applies only to computers assigned on the endpoint page. */
export const ASSIGNED_ONLY_GROUP = "__portcrest_assigned_only__";

export function emptyPolicy(): PolicyDocument {
  return {
    usb: { defaultAction: "block", rules: [] },
    removable: { blockExecution: true, readOnly: false, requireEncryption: false, encryptionUnknown: "readOnly" },
    channels: {
      printer: "allow",
      wifi: "allow",
      bluetooth: "allow",
      camera: "allow",
      mtp: "block",
      keyboard: "audit",
      usbNetwork: "block",
      vendor: "audit",
      serial: "audit",
      adb: "block",
    },
    storage: { defaultAccess: "block", groups: [] },
    exceptions: [],
    catalog: [],
    scan: { maxSignatureAgeHours: 72, yaraEnabled: false, yaraRules: "", forceBeforeMount: false },
    scanExceptions: [],
    dlp: { enabled: false, rules: defaultDlpRules(), encryptedContainers: "audit", secretsPack: true, piiPack: true, maxFileBytes: 2 << 20 },
    scope: { kind: "all", groupIds: [] },
    dynamicTarget: emptyDynamicTarget(),
    dynamicRules: [],
    jit: { enabled: true, maxMinutes: 240, approverGroupId: "", approval: "security" },
    risk: { enabled: false, blockUserRiskAt: "high", blockNoncompliantDevice: false, unknownRisk: "readOnly" },
    posture: { enabled: false, outdatedOs: "off", outdatedAgent: "off", missingAv: "off", staleSignatures: "off", missingEncryption: "off", intuneNoncompliant: "off", missingCriticalPatches: "off", missingImportantPatches: "off", criticalPatchOverdueDays: 7, rebootPending: "off" },
    review: { required: false, cadenceDays: 0, reviewerRole: "approver", owner: "" },
    inspect: { magicBytes: "off", authenticode: "off", trustedPublishers: [] },
    compound: emptyCompound(),
    forensics: { enabled: false, shadowCopy: false, maxFileBytes: 8 << 20, retentionFiles: 200, retentionBytes: 64 << 20 },
  };
}

export function canonicalId(value: string): { id: string; ok: boolean } {
  let s = value.trim().toLowerCase();
  if (s.startsWith("0x")) s = s.slice(2);
  if (s === "") return { id: "", ok: true };
  if (!/^[0-9a-f]{1,4}$/.test(s)) return { id: "", ok: false };
  return { id: s.padStart(4, "0"), ok: true };
}

function normAction(value: string): Action {
  const a = value.trim().toLowerCase();
  return ACTIONS.has(a as Action) ? (a as Action) : "block";
}

function normDevice(device: Device): Device {
  const vendor = canonicalId(device.vendorId || "");
  const product = canonicalId(device.productId || "");
  const cls = (device.class || "").trim().toLowerCase() || "other";
  return {
    ...device,
    vendorId: vendor.ok ? vendor.id : "",
    productId: product.ok ? product.id : "",
    serial: (device.serial || "").trim(),
    class: cls,
  };
}

function scoreRule(rule: USBRule, device: Device): { score: number; ok: boolean } {
  const vendor = canonicalId(rule.vendorId || "");
  const product = canonicalId(rule.productId || "");
  if (!vendor.ok || !product.ok) return { score: 0, ok: false };
  const serial = (rule.serial || "").trim();
  const cls = (rule.class || "").trim().toLowerCase();
  if (!vendor.id && !product.id && !serial && !cls) return { score: 0, ok: false };
  let score = 0;
  if (vendor.id) {
    if (vendor.id !== device.vendorId) return { score: 0, ok: false };
    score += 2;
  }
  if (product.id) {
    if (product.id !== device.productId) return { score: 0, ok: false };
    score += 4;
  }
  if (serial) {
    const mode = rule.match === "prefix" ? "prefix" : "exact";
    if (mode === "prefix") {
      if (!device.serial.startsWith(serial)) return { score: 0, ok: false };
      score += 8;
    } else {
      if (serial !== device.serial) return { score: 0, ok: false };
      score += 9;
    }
  }
  if (cls) {
    if (cls !== device.class) return { score: 0, ok: false };
    score += 1;
  }
  return { score, ok: true };
}

function channelDefault(doc: PolicyDocument, className: string): Action | undefined {
  switch (className) {
    case "printer":
      return normAction(doc.channels.printer || "allow");
    case "wifi":
      return normAction(doc.channels.wifi || "allow");
    case "bluetooth":
      return normAction(doc.channels.bluetooth || "allow");
    case "camera":
      return normAction(doc.channels.camera || "allow");
    case "mtp":
    case "ptp":
      return normAction(doc.channels.mtp || "block");
    case "usbnetwork":
      return normAction(doc.channels.usbNetwork || "block");
    case "vendor":
      return normAction(doc.channels.vendor || "audit");
    case "serial":
      return normAction(doc.channels.serial || "audit");
    case "adb":
      return normAction(doc.channels.adb || "block");
    default:
      return undefined;
  }
}

type LoosePolicy = {
  usb?: { defaultAction?: string; rules?: USBRule[] };
  removable?: { blockExecution?: boolean; readOnly?: boolean; requireEncryption?: boolean; encryptionUnknown?: "readOnly" | "block"; unencryptedAction?: "block" | "readOnly" };
  compound?: PolicyDocument["compound"];
  channels?: Partial<PolicyDocument["channels"]>;
  dynamicRules?: PolicyDocument["dynamicRules"];
};

function withRemovable(removable: PolicyDocument["removable"], device: Device, decision: Decision): Decision {
  if (device.class !== "storage") return decision;
  if (decision.action !== "allow" && decision.action !== "audit") {
    return removable.blockExecution ? { ...decision, noExec: true } : decision;
  }
  const next = { ...decision };
  if (removable.requireEncryption) {
    if (device.encrypted === false) {
      if (removable.unencryptedAction === "readOnly") {
        return { action: decision.action, ruleId: decision.ruleId, readOnly: true, noExec: removable.blockExecution, reason: "encryption required; write denied" };
      }
      return { action: "block", ruleId: decision.ruleId, readOnly: false, noExec: removable.blockExecution, reason: "encryption required" };
    }
    if (device.encrypted === undefined || device.encrypted === null) {
      if (removable.encryptionUnknown === "block") {
        return { action: "block", ruleId: decision.ruleId, readOnly: false, noExec: removable.blockExecution, reason: "encryption required" };
      }
      next.readOnly = true;
      next.reason = "encryption unknown; write denied";
    }
  }
  if (removable.readOnly) next.readOnly = true;
  if (removable.blockExecution) next.noExec = true;
  return next;
}

/** Fail closed. More specific USB rules win. Equal specificity: block beats audit beats allow. Omitted booleans stay false so this matches the Go agent. */
export function evaluate(policy: LoosePolicy, input: Device, context?: { user?: CompoundUser; endpoint?: CompoundEndpoint & DynamicContext }): Decision {
  const device = normDevice(input);
  const dynamic = evaluateDynamicRules((policy as PolicyDocument).dynamicRules, device, {
    hostname: context?.endpoint?.hostname,
    ipAddresses: context?.endpoint?.ipAddresses,
    tags: context?.endpoint?.tags,
    user: context?.user?.upn,
    groupIds: context?.user?.groupIds,
  });
  if (dynamic) {
    return withRemovable({
      blockExecution: policy.removable?.blockExecution ?? false,
      readOnly: policy.removable?.readOnly ?? false,
      requireEncryption: policy.removable?.requireEncryption ?? false,
      encryptionUnknown: policy.removable?.encryptionUnknown === "block" ? "block" as const : "readOnly" as const,
      unencryptedAction: policy.removable?.unencryptedAction === "readOnly" ? "readOnly" as const : "block" as const,
    }, device, dynamic);
  }
  const rules = policy.usb?.rules ?? [];
  const removable = {
    blockExecution: policy.removable?.blockExecution ?? false,
    readOnly: policy.removable?.readOnly ?? false,
    requireEncryption: policy.removable?.requireEncryption ?? false,
    encryptionUnknown: policy.removable?.encryptionUnknown === "block" ? "block" as const : "readOnly" as const,
    unencryptedAction: policy.removable?.unencryptedAction === "readOnly" ? "readOnly" as const : "block" as const,
  };
  const channels = {
    printer: policy.channels?.printer ?? "",
    wifi: policy.channels?.wifi ?? "",
    bluetooth: policy.channels?.bluetooth ?? "",
    camera: policy.channels?.camera ?? "",
    mtp: policy.channels?.mtp ?? "",
    keyboard: policy.channels?.keyboard ?? "",
    usbNetwork: policy.channels?.usbNetwork ?? "",
    vendor: policy.channels?.vendor ?? "",
    serial: policy.channels?.serial ?? "",
    adb: policy.channels?.adb ?? "",
  };
  let best = -1;
  const matched: { rule: USBRule; index: number }[] = [];
  rules.forEach((rule, index) => {
    const scored = scoreRule(rule, device);
    if (!scored.ok) return;
    if (scored.score > best) {
      best = scored.score;
      matched.length = 0;
      matched.push({ rule, index });
    } else if (scored.score === best) {
      matched.push({ rule, index });
    }
  });

  let decision: Decision;
  if (matched.length > 0) {
    const rank: Record<Action, number> = { block: 3, audit: 2, allow: 1 };
    let chosen = matched[0];
    for (const candidate of matched.slice(1)) {
      const left = rank[normAction(candidate.rule.action)];
      const right = rank[normAction(chosen.rule.action)];
      if (left > right || (left === right && candidate.index < chosen.index)) chosen = candidate;
    }
    const action = normAction(chosen.rule.action);
    decision = {
      action,
      ruleId: chosen.rule.id || "",
      readOnly: Boolean(chosen.rule.readOnly) && (action === "allow" || action === "audit"),
      noExec: false,
      reason: "usb rule",
    };
  } else if (device.class === "storage") {
    decision = {
      action: normAction(policy.usb?.defaultAction || "block"),
      ruleId: "",
      readOnly: false,
      noExec: false,
      reason: "default for removable storage",
    };
  } else if (device.class === "keyboard" && device.baseline) {
    decision = { action: "allow", ruleId: "", readOnly: false, noExec: false, reason: "confirmed console keyboard" };
  } else if (device.class === "keyboard") {
    decision = {
      action: normAction(channels.keyboard || "block"),
      ruleId: "",
      readOnly: false,
      noExec: false,
      reason: "keyboard policy",
    };
  } else {
    const channel = channelDefault({ channels } as PolicyDocument, device.class);
    decision = channel
      ? { action: channel, ruleId: "", readOnly: false, noExec: false, reason: "channel policy" }
      : { action: "allow", ruleId: "", readOnly: false, noExec: false, reason: "default allow" };
  }
  const compound = evaluateCompound((policy as PolicyDocument).compound, device, context?.user, context?.endpoint);
  if (compound) decision = compound;
  return withRemovable(removable, device, decision);
}

export function completePolicy(input: Partial<PolicyDocument> | undefined): PolicyDocument {
  const base = emptyPolicy();
  if (!input) return base;
  return {
    usb: {
      defaultAction: normAction(input.usb?.defaultAction || base.usb.defaultAction),
      rules: Array.isArray(input.usb?.rules) ? input.usb.rules.map(normalizeRule) : [],
    },
    removable: {
      blockExecution: input.removable?.blockExecution ?? base.removable.blockExecution,
      readOnly: input.removable?.readOnly ?? false,
      requireEncryption: input.removable?.requireEncryption ?? false,
      encryptionUnknown: input.removable?.encryptionUnknown === "block" ? "block" : "readOnly",
      unencryptedAction: input.removable?.unencryptedAction === "readOnly" ? "readOnly" : "block",
    },
    channels: {
      printer: normAction(input.channels?.printer || base.channels.printer),
      wifi: normAction(input.channels?.wifi || base.channels.wifi),
      bluetooth: normAction(input.channels?.bluetooth || base.channels.bluetooth),
      camera: normAction(input.channels?.camera || base.channels.camera),
      mtp: normAction(input.channels?.mtp || base.channels.mtp),
      keyboard: normAction(input.channels?.keyboard || base.channels.keyboard),
      usbNetwork: normAction(input.channels?.usbNetwork || base.channels.usbNetwork),
      vendor: normAction(input.channels?.vendor || base.channels.vendor),
      serial: normAction(input.channels?.serial || base.channels.serial),
      adb: normAction(input.channels?.adb || base.channels.adb),
    },
    storage: {
      defaultAccess: knownStorage(input.storage?.defaultAccess),
      groups: Array.isArray(input.storage?.groups) ? input.storage.groups.map(normalizeGroup).filter((group) => group.groupId) : [],
    },
    exceptions: Array.isArray(input.exceptions) ? input.exceptions.map(normalizeException) : [],
    catalog: Array.isArray(input.catalog) ? input.catalog.map(normalizeCatalog) : [],
    scan: {
      maxSignatureAgeHours: clampAge(input.scan?.maxSignatureAgeHours ?? base.scan.maxSignatureAgeHours),
      yaraEnabled: input.scan?.yaraEnabled ?? false,
      yaraRules: (input.scan?.yaraRules || "").slice(0, 65536),
      forceBeforeMount: Boolean(input.scan?.forceBeforeMount),
    },
    scanExceptions: Array.isArray(input.scanExceptions) ? input.scanExceptions.map(normalizeScanException) : [],
    dlp: normalizeDlp(input.dlp, base.dlp),
    scope: {
      kind: knownScope(input.scope?.kind),
      groupIds: Array.isArray(input.scope?.groupIds) ? input.scope.groupIds.filter(Boolean) : [],
    },
    dynamicTarget: normalizeDynamicTarget(input.dynamicTarget),
    dynamicRules: normalizeDynamicRules(input.dynamicRules),
    jit: {
      enabled: input.jit?.enabled ?? true,
      maxMinutes: clampMinutes(input.jit?.maxMinutes ?? 240),
      approverGroupId: (input.jit?.approverGroupId || "").trim(),
      approval: knownApproval(input.jit?.approval),
    },
    risk: {
      enabled: input.risk?.enabled ?? false,
      blockUserRiskAt: input.risk?.blockUserRiskAt === "medium" ? "medium" : "high",
      blockNoncompliantDevice: input.risk?.blockNoncompliantDevice ?? false,
      unknownRisk: knownUnknown(input.risk?.unknownRisk),
    },
    posture: {
      enabled: Boolean(input.posture?.enabled),
      outdatedOs: knownPosture(input.posture?.outdatedOs),
      outdatedAgent: knownPosture(input.posture?.outdatedAgent),
      missingAv: knownPosture(input.posture?.missingAv),
      staleSignatures: knownPosture(input.posture?.staleSignatures),
      missingEncryption: knownPosture(input.posture?.missingEncryption),
      intuneNoncompliant: knownPosture(input.posture?.intuneNoncompliant),
      missingCriticalPatches: knownPosture(input.posture?.missingCriticalPatches),
      missingImportantPatches: knownPosture(input.posture?.missingImportantPatches),
      criticalPatchOverdueDays: Math.max(1, Math.min(365, Math.round(Number(input.posture?.criticalPatchOverdueDays || 7)))),
      rebootPending: knownPosture(input.posture?.rebootPending),
    },
    review: {
      required: Boolean(input.review?.required),
      cadenceDays: knownCadence(input.review?.cadenceDays),
      reviewerRole: (input.review?.reviewerRole || "approver").slice(0, 40),
      owner: (input.review?.owner || "").slice(0, 80),
    },
    inspect: {
      magicBytes: knownInspect(input.inspect?.magicBytes),
      authenticode: knownInspect(input.inspect?.authenticode),
      trustedPublishers: Array.isArray(input.inspect?.trustedPublishers) ? input.inspect.trustedPublishers.map((item) => String(item).slice(0, 120)).filter(Boolean).slice(0, 40) : [],
    },
    compound: normalizeCompound(input.compound),
    forensics: {
      enabled: Boolean(input.forensics?.enabled),
      shadowCopy: Boolean(input.forensics?.shadowCopy),
      maxFileBytes: clampBytes(input.forensics?.maxFileBytes, 8 << 20, 32 << 20),
      retentionFiles: clampCount(input.forensics?.retentionFiles, 200, 2000),
      retentionBytes: clampBytes(input.forensics?.retentionBytes, 64 << 20, 256 << 20),
    },
  };
}

function clampBytes(value: number | undefined, fallback: number, max: number): number {
  if (!Number.isFinite(value) || !value || value < 1024) return fallback;
  return Math.min(Math.round(value), max);
}

function clampCount(value: number | undefined, fallback: number, max: number): number {
  if (!Number.isFinite(value) || !value || value < 1) return fallback;
  return Math.min(Math.round(value), max);
}

function knownPosture(value: string | undefined): "off" | "block" | "read" {
  if (value === "block" || value === "read") return value;
  return "off";
}

function knownCadence(value: number | undefined): 0 | 90 | 180 | 365 {
  if (value === 90 || value === 180 || value === 365) return value;
  return 0;
}

function knownInspect(value: string | undefined): "off" | "audit" | "block" {
  if (value === "audit" || value === "block") return value;
  return "off";
}

function knownApproval(value: string | undefined): PolicyDocument["jit"]["approval"] {
  if (value === "manager" || value === "manager-then-security") return value;
  return "security";
}

function knownUnknown(value: string | undefined): PolicyDocument["risk"]["unknownRisk"] {
  if (value === "allow" || value === "block") return value;
  return "readOnly";
}

function normalizeRule(rule: USBRule): USBRule {
  return {
    id: rule.id || "",
    action: normAction(rule.action || "block"),
    vendorId: rule.vendorId || "",
    productId: rule.productId || "",
    serial: rule.serial || "",
    class: rule.class || "",
    comment: rule.comment || "",
    match: rule.match === "prefix" ? "prefix" : "exact",
    readOnly: Boolean(rule.readOnly),
  };
}

function clampMinutes(value: number): number {
  if (!Number.isFinite(value)) return 240;
  return Math.max(15, Math.min(24 * 60, Math.round(value)));
}

function clampAge(value: number): number {
  if (!Number.isFinite(value)) return 72;
  return Math.max(1, Math.min(24 * 30, Math.round(value)));
}

function knownStorage(value: string | undefined): StorageAccess {
  if (value === "read" || value === "write" || value === "audit" || value === "block") return value;
  return "block";
}

function normalizeGroup(group: StorageGroup): StorageGroup {
  return { id: group.id || "", groupId: (group.groupId || "").trim(), access: group.access === "write" ? "write" : "read" };
}

function normalizeException(item: AccessException): AccessException {
  return {
    id: item.id || "",
    kind: item.kind === "device" || item.kind === "computer" ? item.kind : "user",
    access: item.access === "read" || item.access === "deny" ? item.access : "allow",
    upn: item.upn || "",
    sid: item.sid || "",
    vendorId: item.vendorId || "",
    productId: item.productId || "",
    serial: item.serial || "",
    limitGroupIds: Array.isArray(item.limitGroupIds) ? item.limitGroupIds.filter(Boolean) : [],
    limitUsers: Array.isArray(item.limitUsers) ? item.limitUsers.filter(Boolean) : [],
    endpointId: item.endpointId || "",
    hostname: item.hostname || "",
    scanExempt: Boolean(item.scanExempt) && item.kind === "device",
    encryptionExempt: Boolean(item.encryptionExempt) && item.kind === "device",
    owner: item.owner || "",
    reason: item.reason || "",
    expiresAt: item.expiresAt || "",
    createdAt: item.createdAt || "",
    expiryNoted: Boolean(item.expiryNoted),
  };
}

function normalizeCatalog(item: CatalogEntry): CatalogEntry {
  return {
    id: item.id || "",
    vendorId: item.vendorId || "",
    productId: item.productId || "",
    serial: item.serial || "",
    class: item.class || "",
    comment: item.comment || "",
  };
}

export type Template = {
  id: string;
  name: string;
  plain: string;
  document: PolicyDocument;
};

export function templates(): Template[] {
  const block = emptyPolicy();
  const readOnly = emptyPolicy();
  readOnly.storage.defaultAccess = "read";
  readOnly.removable.readOnly = true;
  readOnly.removable.blockExecution = true;
  const learning = emptyPolicy();
  learning.storage.defaultAccess = "audit";
  learning.removable.readOnly = true;
  learning.removable.blockExecution = true;
  return [
    {
      id: "block-except-approved",
      name: "USB storage blocked",
      plain: "Nobody can use a USB drive unless a group rule or an exception says so. A confirmed console keyboard keeps working. New keyboards are recorded.",
      document: block,
    },
    {
      id: "read-only",
      name: "Read-only for everyone",
      plain: "Anyone signed in can open files on a USB drive after a clean scan. They cannot change those files or run programs from the drive.",
      document: readOnly,
    },
    {
      id: "learning",
      name: "Learning mode",
      plain: "USB drives mount read-only and nothing on them can run. The log records who used them so you can write group rules before you enforce.",
      document: learning,
    },
  ];
}

export function ruleCovers(rule: { action?: string; vendorId?: string; productId?: string; serial?: string; class?: string }, device: { vendorId?: string; productId?: string; serial?: string; class?: string }): boolean {
  if ((rule.action || "allow") !== "allow") return false;
  const vendor = canonicalId(rule.vendorId || "");
  const product = canonicalId(rule.productId || "");
  const deviceVendor = canonicalId(device.vendorId || "");
  const deviceProduct = canonicalId(device.productId || "");
  if (!vendor.ok || !product.ok || !deviceVendor.ok || !deviceProduct.ok) return false;
  const serial = (rule.serial || "").trim();
  const deviceSerial = (device.serial || "").trim();
  const kind = (rule.class || "").trim().toLowerCase();
  const deviceKind = (device.class || "").trim().toLowerCase();
  if (vendor.id && vendor.id !== deviceVendor.id) return false;
  if (product.id && product.id !== deviceProduct.id) return false;
  if (serial && serial !== deviceSerial) return false;
  if (kind && kind !== deviceKind) return false;
  return Boolean(vendor.id || product.id || serial || kind);
}

export function ruleIdentity(rule: { action?: string; vendorId?: string; productId?: string; serial?: string; class?: string }): string {
  const vendor = canonicalId(rule.vendorId || "");
  const product = canonicalId(rule.productId || "");
  return [
    (rule.action || "allow").trim().toLowerCase(),
    vendor.ok ? vendor.id : "",
    product.ok ? product.id : "",
    (rule.serial || "").trim(),
    (rule.class || "").trim().toLowerCase(),
  ].join("|");
}

export function templateById(id: string): Template | undefined {
  return templates().find((item) => item.id === id);
}

export function scopeMatches(document: PolicyDocument, facts: EndpointFacts): boolean {
  const scope = document.scope;
  if (scope.kind === "all") return true;
  if (scope.kind === "groups") {
    const wanted = new Set(scope.groupIds);
    return facts.groupIds.some((id) => wanted.has(id));
  }
  if (scope.kind === "intune-enrolled") return facts.intune === "compliant" || facts.intune === "noncompliant";
  if (scope.kind === "intune-compliant") return facts.intune === "compliant";
  if (scope.kind === "not-intune") return facts.intune === "not_enrolled";
  return false;
}

export function policyApplies(document: PolicyDocument, facts: EndpointFacts): boolean {
  if (!scopeMatches(document, facts)) return false;
  return dynamicTargetMatches(document.dynamicTarget, facts).ok;
}

function knownScope(kind: string | undefined): PolicyDocument["scope"]["kind"] {
  if (kind === "groups" || kind === "intune-enrolled" || kind === "intune-compliant" || kind === "not-intune") return kind;
  return "all";
}

/** Lower priority number wins. "All computers" policies should use a high number so group policies are checked first. */
export function resolvePolicy(policies: StoredPolicy[], facts: EndpointFacts): StoredPolicy | undefined {
  return resolvePolicyDetailed(policies, facts).policy;
}

export function resolvePolicyWithReason(policies: StoredPolicy[], facts: EndpointFacts, assignedPolicyId = "") {
  return resolvePolicyDetailed(policies, facts, assignedPolicyId);
}

export function validateDocument(document: PolicyDocument): string | null {
  if (!ACTIONS.has(document.usb.defaultAction)) return "Choose allow, block, or record for USB drives.";
  if (document.usb.rules.length > 200) return "Use 200 approved entries or fewer.";
  for (const rule of document.usb.rules) {
    const vendor = canonicalId(rule.vendorId || "");
    const product = canonicalId(rule.productId || "");
    if (!vendor.ok || !product.ok) return "Vendor and product IDs are four hex digits, like 1a2b.";
    const serial = (rule.serial || "").trim();
    const cls = (rule.class || "").trim();
    if (!vendor.id && !product.id && !serial && !cls) return "Each approved entry needs a vendor, product, serial, or kind of device.";
    if (serial.length > 128) return "Serial numbers must be 128 characters or fewer.";
    if (rule.match && rule.match !== "exact" && rule.match !== "prefix") return "Serial match is exact or prefix.";
  }
  if (document.scope.kind === "groups" && document.scope.groupIds.length === 0) {
    return "Pick at least one Entra group, or apply the policy to all computers.";
  }
  if (document.storage.groups.length > 50) return "Use 50 storage groups or fewer.";
  if (document.exceptions.length > 200) return "Use 200 exceptions or fewer.";
  for (const item of document.exceptions) {
    if (!item.owner.trim()) return "Each exception needs an owner.";
    if (item.reason.trim().length < 3) return "Each exception needs a short reason.";
    if (item.kind === "user" && !item.upn.trim() && !item.sid.trim()) return "A person exception needs an email or a Windows SID.";
    if (item.kind === "device") {
      const vendor = canonicalId(item.vendorId);
      const product = canonicalId(item.productId);
      if (!vendor.ok || !product.ok || !vendor.id || !product.id) return "A drive exception needs a vendor and product ID.";
      if (!/^[A-Za-z0-9._-]{1,64}$/.test(item.serial.trim())) return "A drive exception needs a serial of letters, numbers, dots, or dashes.";
    }
    if (item.kind === "computer" && !item.endpointId.trim() && !item.hostname.trim()) return "A computer exception needs a computer.";
    if (item.scanExempt && item.kind !== "device") return "Only a drive exception can skip the scan.";
    if (item.encryptionExempt && item.kind !== "device") return "Only a drive exception can skip encryption.";
    if (item.expiresAt && !Number.isFinite(Date.parse(item.expiresAt))) return "An exception end date is not a date.";
  }
  if (document.scan.yaraRules.length > 65536) return "YARA rules must be 64 KB or smaller.";
  if (document.scan.maxSignatureAgeHours < 1 || document.scan.maxSignatureAgeHours > 24 * 30) return "Signature age must be between 1 hour and 30 days.";
  if (document.scanExceptions.length > 200) return "Use 200 scan exceptions or fewer.";
  for (const item of document.scanExceptions) {
    const problem = scanExceptionError(item);
    if (problem) return problem;
  }
  if (document.dlp.rules.length > 50) return "Use 50 DLP rules or fewer.";
  for (const rule of document.dlp.rules) {
    if (!DLP_KINDS.has(rule.kind)) return "A DLP rule uses an unknown detector.";
    if (rule.action !== "block" && rule.action !== "audit") return "A DLP rule action is block or audit.";
  }
  if (document.dlp.encryptedContainers && !["block", "audit", "off"].includes(document.dlp.encryptedContainers)) {
    return "Encrypted containers are blocked, audited, or left alone.";
  }
  const targetProblem = dynamicTargetError(document.dynamicTarget);
  if (targetProblem) return targetProblem;
  const ruleProblem = dynamicRulesError(document.dynamicRules);
  if (ruleProblem) return ruleProblem;
  return compoundError(document.compound);
}

const DLP_KINDS = new Set(["purview-label", "credit-card", "password", "private-key", "aws-token", "github-token", "api-token", "ssn", "email", "gcp-token", "azure-token", "gitlab-token", "slack-token", "stripe-token", "jwt", "db-connection", "iban", "passport", "drivers-license", "mrn", "dob"]);

export function defaultDlpRules(): DlpRule[] {
  const rule = (id: string, kind: DlpRule["kind"], name: string, action: DlpRule["action"], labelName = "", labelGuid = ""): DlpRule => ({ id, kind, name, action, enabled: true, labelName, labelGuid });
  return [
    rule("dlp_confidential", "purview-label", "Confidential", "block", "Confidential", "11111111-2222-4333-8444-555555555555"),
    rule("dlp_highly", "purview-label", "Highly Confidential", "block", "Highly Confidential", "22222222-3333-4444-8555-666666666666"),
    rule("dlp_card", "credit-card", "Credit card", "block"),
    rule("dlp_ssn", "ssn", "US Social Security number", "block"),
    rule("dlp_key", "private-key", "Private key", "block"),
    rule("dlp_aws", "aws-token", "Cloud access key", "block"),
    rule("dlp_gh", "github-token", "Source hosting token", "block"),
    rule("dlp_api", "api-token", "API token", "audit"),
    rule("dlp_password", "password", "Password", "audit"),
    rule("dlp_email", "email", "Email address", "audit"),
    rule("dlp_gcp", "gcp-token", "Google Cloud API key", "block"),
    rule("dlp_azure", "azure-token", "Azure storage or service bus key", "block"),
    rule("dlp_gitlab", "gitlab-token", "GitLab token", "block"),
    rule("dlp_slack", "slack-token", "Slack token", "block"),
    rule("dlp_stripe", "stripe-token", "Stripe live key", "block"),
    rule("dlp_jwt", "jwt", "JSON Web Token", "audit"),
    rule("dlp_db", "db-connection", "Database connection string", "block"),
    rule("dlp_iban", "iban", "IBAN", "block"),
    rule("dlp_passport", "passport", "US passport number", "block"),
    rule("dlp_dl", "drivers-license", "Driver license number", "audit"),
    rule("dlp_mrn", "mrn", "Medical record number", "block"),
    rule("dlp_dob", "dob", "Date of birth", "audit"),
  ];
}

export function scanExceptionError(item: ScanException): string | null {
  if (!item.owner.trim()) return "Each scan exception needs an owner.";
  if (item.reason.trim().length < 3) return "Each scan exception needs a short reason.";
  if (!["serial", "sha256", "path", "user", "group"].includes(item.kind)) return "A scan exception covers a serial, a file hash, a path, a person, or a group.";
  if (item.kind === "serial" && !/^[A-Za-z0-9._-]{1,64}$/.test(item.serial.trim())) return "A serial exception needs a serial of letters, numbers, dots, or dashes.";
  if (item.kind === "sha256" && !/^[a-fA-F0-9]{64}$/.test(item.sha256.trim())) return "A file exception needs a SHA-256 hash.";
  if (item.kind === "path" && (item.pathPattern.trim().length < 2 || item.pathPattern.length > 180)) return "A path exception needs a short pattern.";
  if (item.kind === "user" && !item.upn.trim()) return "A person exception needs an email.";
  if (item.kind === "group" && !item.groupId.trim()) return "A group exception needs a group.";
  if (item.expiresAt && !Number.isFinite(Date.parse(item.expiresAt))) return "A scan exception end date is not a date.";
  return null;
}

function normalizeScanException(item: ScanException): ScanException {
  const kind = ["serial", "sha256", "path", "user", "group"].includes(item.kind) ? item.kind : "serial";
  return {
    id: item.id || "",
    kind,
    serial: item.serial || "",
    sha256: (item.sha256 || "").toLowerCase(),
    pathPattern: item.pathPattern || "",
    upn: item.upn || "",
    groupId: item.groupId || "",
    owner: item.owner || "",
    reason: item.reason || "",
    expiresAt: item.expiresAt || "",
    createdAt: item.createdAt || "",
  };
}

function normalizeDlp(input: DlpSettings | undefined, base: DlpSettings): DlpSettings {
  const rules = Array.isArray(input?.rules) && input.rules.length ? input.rules.map(normalizeDlpRule) : base.rules;
  const encrypted = input?.encryptedContainers === "block" || input?.encryptedContainers === "off" ? input.encryptedContainers : "audit";
  const secretsPack = input?.secretsPack !== false;
  const piiPack = input?.piiPack !== false;
  const maxFileBytes = clampBytes(input?.maxFileBytes, 2 << 20, 8 << 20);
  const packed = rules.map((rule) => {
    if (!secretsPack && ["aws-token", "github-token", "api-token", "private-key", "password", "gcp-token", "azure-token", "gitlab-token", "slack-token", "stripe-token", "jwt", "db-connection"].includes(rule.kind)) {
      return { ...rule, enabled: false };
    }
    if (!piiPack && ["credit-card", "ssn", "email", "iban", "passport", "drivers-license", "mrn", "dob"].includes(rule.kind)) {
      return { ...rule, enabled: false };
    }
    return rule;
  });
  return { enabled: Boolean(input?.enabled), rules: packed, encryptedContainers: encrypted, secretsPack, piiPack, maxFileBytes };
}

function normalizeDlpRule(rule: DlpRule): DlpRule {
  const kind = DLP_KINDS.has(rule.kind) ? rule.kind : "email";
  return {
    id: rule.id || "",
    kind,
    enabled: rule.enabled !== false,
    action: rule.action === "audit" ? "audit" : "block",
    labelName: rule.labelName || "",
    labelGuid: (rule.labelGuid || "").trim().toLowerCase(),
    name: rule.name || rule.kind,
  };
}

/** An active grant lifts a block and read-only for that device. Programs stay blocked when the policy says so. */
export function applyGrant(decision: Decision, grants: { id: string; vendorId: string; productId: string; serial: string; class: string; expiresAt: string }[], device: Device, nowMs: number): Decision {
  const current = normDevice(device);
  const grant = grants.find((item) => {
    if (Date.parse(item.expiresAt) <= nowMs) return false;
    const vendor = canonicalId(item.vendorId || "");
    const product = canonicalId(item.productId || "");
    if (!vendor.ok || !product.ok) return false;
    if (vendor.id && vendor.id !== current.vendorId) return false;
    if (product.id && product.id !== current.productId) return false;
    if ((item.serial || "").trim() && item.serial.trim() !== current.serial) return false;
    if ((item.class || "").trim() && item.class.trim().toLowerCase() !== current.class) return false;
    return Boolean(vendor.id || product.id || item.serial || item.class);
  });
  if (!grant) return decision;
  if (decision.action !== "block" && !decision.readOnly) return decision;
  return {
    action: decision.action === "block" ? "allow" : decision.action,
    ruleId: grant.id,
    readOnly: false,
    noExec: decision.noExec,
    reason: "temporary access",
  };
}

/** Rejects a blank peripheral rule and a vendor or product id that is not hex. Short ids are still padded to four digits. */
export function ruleInputError(input: { vendorId?: string; productId?: string; serial?: string; class?: string }): string | null {
  const vendor = canonicalId(input.vendorId || "");
  const product = canonicalId(input.productId || "");
  if ((input.vendorId || "").trim() && !vendor.ok) return "Vendor and product IDs are four hex digits, like 1a2b.";
  if ((input.productId || "").trim() && !product.ok) return "Vendor and product IDs are four hex digits, like 1a2b.";
  const serial = (input.serial || "").trim();
  const cls = (input.class || "").trim();
  if (!vendor.id && !product.id && !serial && !cls) return "Each approved entry needs a vendor, product, serial, or kind of device.";
  return null;
}

export function deviceKey(device: Device): string {
  const n = normDevice(device);
  return [n.vendorId, n.productId, n.serial, (n.instancePath || "").toLowerCase()].join("|");
}
