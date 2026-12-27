import { decideStorage, type StorageDecision, type StorageUser, type TraceStep } from "./access.js";
import { evaluate } from "./policy.js";
import type { Device, PatchPostureFacts, PolicyDocument, RiskPolicy } from "./types.js";
import { patchPostureFlags } from "./patches.js";

export type PostureGrant = {
  id: string;
  upn?: string;
  subjectUpn?: string;
  sid?: string;
  vendorId?: string;
  productId?: string;
  serial?: string;
  class?: string;
  access?: string;
  expiresAt: string;
};

export type PostureResult = {
  decision: { action: "allow" | "block" | "audit"; ruleId: string; readOnly: boolean; noExec: boolean; reason: string };
  tier: string;
  winningRuleId: string;
  exceptionId: string;
  grantId: string;
  scan: string;
  trace: TraceStep[];
};

/** The agent decision: storage precedence, then a USB rule, then risk, then encryption. A grant cannot skip encryption. */
export function effectiveAccess(input: {
  policy: PolicyDocument;
  user: StorageUser | null;
  device: Device;
  computer: { endpointId: string; hostname: string; compliance?: string; posture?: string[]; patch?: PatchPostureFacts; ipAddresses?: string[]; tags?: string[] };
  grants?: PostureGrant[];
  now: number;
}): PostureResult {
  const trace: TraceStep[] = [];
  const storage = decideStorage({
    policy: input.policy,
    user: input.user,
    device: { vendorId: input.device.vendorId, productId: input.device.productId, serial: input.device.serial },
    computer: input.computer,
    grants: (input.grants || []).map((grant) => ({
      id: grant.id,
      upn: grant.upn || grant.subjectUpn,
      sid: grant.sid,
      vendorId: grant.vendorId,
      productId: grant.productId,
      serial: grant.serial,
      access: grant.access,
      expiresAt: grant.expiresAt,
    })),
    now: input.now,
    trace,
  });
  const grantId = storage.reason === "temporary access" ? storage.exceptionId : "";
  const patchFlags = input.computer.patch ? patchPostureFlags(input.computer.patch, { criticalOverdueDays: input.policy.posture?.criticalPatchOverdueDays || 7 }) : [];
  const probe = usbProbe(input.policy, input.device, { ...input.computer, posture: [...(input.computer.posture || []), ...patchFlags] }, input.user);
  const usbMatched = Boolean(probe.ruleId);
  const constrained = constrainStorage(input.policy, storage, input.device, input.user, input.computer.compliance || "", input.computer.patch, input.computer);
  trace.push({
    tier: "usb",
    matched: usbMatched && storage.tier !== "deny" && storage.tier !== "nobody" && storage.tier !== "unresolved",
    id: usbMatched ? probe.ruleId : "",
    detail: usbMatched ? probe.action : "",
  });
  const riskReason = constrained.reason === "user risk" || constrained.reason === "device noncompliant" || constrained.reason === "risk unknown";
  trace.push({ tier: "risk", matched: riskReason, id: input.user?.riskLevel || "", detail: riskReason ? constrained.reason : "" });
  const encryption = constrained.reason === "encryption required" || constrained.reason === "encryption unknown; write denied";
  trace.push({ tier: "encryption", matched: encryption, id: "", detail: encryption ? constrained.reason : "" });
  const decision = toDecision(input.policy, constrained);
  const winningRuleId = constrained.reason === "usb rule" || constrained.tier === "usb" ? constrained.exceptionId : "";
  const exceptionId = constrained.reason === "temporary access" || constrained.reason === "usb rule" ? "" : storage.tier === "deny" || storage.tier === "exception" ? storage.exceptionId : "";
  return { decision, tier: constrained.tier, winningRuleId, exceptionId, grantId, scan: constrained.scan, trace };
}

export function constrainStorage(policy: PolicyDocument, storage: StorageDecision, device: Device, user: StorageUser | null, compliance: string, patch?: PatchPostureFacts, computer?: { endpointId: string; hostname: string; ipAddresses?: string[]; tags?: string[] }): StorageDecision {
  let decision = applyUsb(policy, storage, device, computer, user);
  decision = applyRisk(policy.risk, decision, user?.riskLevel || "", compliance);
  decision = applyPatchPosture(policy, decision, patch);
  decision = applyEncryption(policy, decision, device);
  if (policy.removable.readOnly && decision.access === "write") decision = { ...decision, access: "read" };
  return decision;
}

function applyPatchPosture(policy: PolicyDocument, decision: StorageDecision, patch?: PatchPostureFacts): StorageDecision {
  if (!policy.posture?.enabled || decision.access === "block" || !patch) return decision;
  const overdueDays = policy.posture.criticalPatchOverdueDays || 7;
  const flags = new Set(patchPostureFlags({
    missingCriticalPatches: patch.missingCriticalPatches,
    missingImportantPatches: patch.missingImportantPatches,
    oldestCriticalPatchDays: patch.oldestCriticalPatchDays,
    rebootPending: patch.rebootPending,
  }, { criticalOverdueDays: overdueDays }));
  const apply = (action: string | undefined, reason: string): StorageDecision | undefined => {
    if (action === "block") return { access: "block", tier: decision.tier, reason, exceptionId: decision.exceptionId, scan: "skip" };
    if (action === "read" && decision.access === "write") return { ...decision, access: "read", reason };
    return undefined;
  };
  if (flags.has("critical-patches-overdue") || (patch.missingCriticalPatches > 0 && policy.posture.missingCriticalPatches && policy.posture.missingCriticalPatches !== "off")) {
    const next = apply(policy.posture.missingCriticalPatches, "critical patches overdue");
    if (next) return next;
  }
  if (patch.missingImportantPatches > 0) {
    const next = apply(policy.posture.missingImportantPatches, "important patches missing");
    if (next) return next;
  }
  if (patch.rebootPending) {
    const next = apply(policy.posture.rebootPending, "reboot pending after patches");
    if (next) return next;
  }
  return decision;
}

function usbProbe(policy: PolicyDocument, device: Device, computer?: { endpointId: string; hostname: string; posture?: string[]; ipAddresses?: string[]; tags?: string[] }, user?: StorageUser | null) {
  return evaluate({
    usb: policy.usb,
    channels: policy.channels,
    removable: { blockExecution: false, readOnly: false, requireEncryption: false, encryptionUnknown: "readOnly" },
    compound: policy.compound,
    dynamicRules: policy.dynamicRules,
  }, { ...device, class: device.class || "storage", encrypted: true }, { user: user ? { upn: user.upn, sid: user.sid, groupIds: user.groupIds } : undefined, endpoint: computer });
}

function applyUsb(policy: PolicyDocument, decision: StorageDecision, device: Device, computer?: { endpointId: string; hostname: string; posture?: string[]; ipAddresses?: string[]; tags?: string[] }, user?: StorageUser | null): StorageDecision {
  if (decision.tier === "deny" || decision.tier === "nobody" || decision.tier === "unresolved") return decision;
  const usb = usbProbe(policy, device, computer, user);
  if (!usb.ruleId) return decision;
  if (usb.action === "block") {
    return { access: "block", tier: "usb", reason: "usb rule", exceptionId: usb.ruleId, scan: "skip" };
  }
  if (decision.tier === "default") {
    const access = usb.action === "audit" ? "audit" : usb.readOnly ? "read" : "write";
    return { access, tier: "usb", reason: "usb rule", exceptionId: usb.ruleId, scan: access === "audit" ? "learn" : "enforce" };
  }
  if (usb.readOnly && decision.access === "write") return { ...decision, access: "read" };
  return decision;
}

function applyRisk(risk: RiskPolicy | undefined, decision: StorageDecision, riskLevel: string, compliance: string): StorageDecision {
  if (!risk?.enabled || decision.access === "block") return decision;
  const level = (riskLevel || "").trim().toLowerCase();
  if (!level || level === "unknown") return unknownRisk(decision, risk.unknownRisk);
  if (rank(level) >= rank(risk.blockUserRiskAt === "medium" ? "medium" : "high")) {
    return { access: "block", tier: decision.tier, reason: "user risk", exceptionId: decision.exceptionId, scan: "skip" };
  }
  if (risk.blockNoncompliantDevice && compliance === "noncompliant") {
    return { access: "block", tier: decision.tier, reason: "device noncompliant", exceptionId: decision.exceptionId, scan: "skip" };
  }
  return decision;
}

function unknownRisk(decision: StorageDecision, mode: RiskPolicy["unknownRisk"]): StorageDecision {
  if (mode === "block") return { access: "block", tier: decision.tier, reason: "risk unknown", exceptionId: decision.exceptionId, scan: "skip" };
  if (mode === "readOnly" && decision.access === "write") return { ...decision, access: "read", reason: "risk unknown" };
  return decision;
}

function rank(level: string): number {
  if (level === "low") return 1;
  if (level === "medium") return 2;
  if (level === "high") return 3;
  return 0;
}

function applyEncryption(policy: PolicyDocument, decision: StorageDecision, device: Device): StorageDecision {
  if (!policy.removable.requireEncryption || exempt(policy, decision)) return decision;
  if (decision.access === "block") return decision;
  if (device.class && device.class !== "storage" && device.class !== "volume") return decision;
  if (device.encrypted === false) {
    return { access: "block", tier: decision.tier, reason: "encryption required", exceptionId: decision.exceptionId, scan: "skip" };
  }
  if (device.encrypted === undefined || device.encrypted === null) {
    if (policy.removable.encryptionUnknown === "block") {
      return { access: "block", tier: decision.tier, reason: "encryption required", exceptionId: decision.exceptionId, scan: "skip" };
    }
    return {
      ...decision,
      access: decision.access === "write" ? "read" : decision.access,
      reason: "encryption unknown; write denied",
    };
  }
  return decision;
}

function exempt(policy: PolicyDocument, decision: StorageDecision): boolean {
  if (decision.reason !== "device exception") return false;
  const item = policy.exceptions.find((row) => row.id === decision.exceptionId);
  return Boolean(item && item.kind === "device" && item.encryptionExempt);
}

function toDecision(policy: PolicyDocument, chosen: StorageDecision): PostureResult["decision"] {
  const decision: PostureResult["decision"] = { action: "block", ruleId: chosen.exceptionId, readOnly: false, noExec: false, reason: chosen.reason };
  if (chosen.access === "write") decision.action = "allow";
  if (chosen.access === "read") {
    decision.action = "allow";
    decision.readOnly = true;
  }
  if (chosen.access === "audit") {
    decision.action = "audit";
    decision.readOnly = true;
    decision.noExec = true;
  }
  if (policy.removable.blockExecution) decision.noExec = true;
  if (chosen.scan === "skip" && chosen.access !== "block" && chosen.reason === "device exception") {
    decision.reason = "device exception; scan exempt";
  }
  return decision;
}
