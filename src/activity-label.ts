import type { StoredPolicy } from "./types.js";

export function policyRuleLabel(event: {
  policyId?: string;
  policyName?: string;
  ruleId?: string;
  ruleName?: string;
  detail?: string;
  actor?: string;
}, policies: Pick<StoredPolicy, "id" | "name" | "document">[] = []): string {
  const resolved = resolveNames(event, policies);
  if (resolved.policyName && resolved.ruleName) return `${resolved.policyName} · ${resolved.ruleName}`;
  if (resolved.policyName) return resolved.policyName;
  if (resolved.ruleName) return resolved.ruleName;
  const detail = (event.detail || "").toLowerCase();
  if (detail.includes("default allow")) return "Default allow";
  if (detail.includes("channel policy") || detail.includes("keyboard policy")) return "Channel policy";
  if (unresolved(event.actor || "")) return "Unresolved user";
  return event.ruleId ? event.ruleId : "—";
}

export function deviceLabel(event: { deviceName?: string; vendorId?: string; productId?: string; serial?: string }): string {
  const ids = [event.vendorId, event.productId].filter(Boolean).join(":");
  const name = event.deviceName || "";
  if (name && ids) return `${name} (${ids})`;
  if (name) return name;
  if (ids) return ids;
  return event.serial || "—";
}

export function resolveNames(event: { policyId?: string; policyName?: string; ruleId?: string; ruleName?: string }, policies: Pick<StoredPolicy, "id" | "name" | "document">[]) {
  let policyName = event.policyName || "";
  let ruleName = event.ruleName || "";
  const policy = policies.find((item) => item.id === event.policyId) || policies.find((item) => ruleInPolicy(item, event.ruleId || ""));
  if (!policyName && policy) policyName = policy.name;
  if (!ruleName && event.ruleId && policy) ruleName = ruleNameOf(policy, event.ruleId);
  return { policyId: event.policyId || policy?.id || "", policyName, ruleName };
}

function ruleInPolicy(policy: Pick<StoredPolicy, "document">, ruleId: string): boolean {
  if (!ruleId) return false;
  return Boolean(ruleNameOf(policy, ruleId));
}

function ruleNameOf(policy: Pick<StoredPolicy, "document">, ruleId: string): string {
  const usb = policy.document.usb?.rules?.find((rule) => rule.id === ruleId);
  if (usb) return usb.comment || usb.id;
  const dynamic = policy.document.dynamicRules?.find((rule) => rule.id === ruleId);
  if (dynamic) return dynamic.name || dynamic.id;
  const compound = policy.document.compound?.rules?.find((rule) => rule.id === ruleId);
  if (compound) return compound.comment || compound.id;
  return "";
}

function unresolved(actor: string): boolean {
  const text = actor.trim().toLowerCase();
  return !text || text === "unknown" || text === "unresolved user" || text === "no signed-in user";
}
