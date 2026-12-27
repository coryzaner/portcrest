import type { StoredPolicy } from "./store.js";
import type { AccessException, PolicyDocument, USBRule } from "./types.js";

export const POLICY_VERSION_KIND = "policy-version";

export type PolicyVersionRecord = {
  id: string;
  tenantId: string;
  policyId: string;
  version: number;
  actor: string;
  changeSummary: string;
  createdAt: string;
  snapshot: StoredPolicy;
};

export type FieldChange = { path: string; from: unknown; to: unknown };

export type EntryDiff<T> = {
  added: T[];
  removed: T[];
  changed: Array<{ id: string; from: T; to: T; fields: FieldChange[] }>;
};

export type PolicyDiff = {
  fromVersion: number;
  toVersion: number;
  fields: { added: FieldChange[]; removed: FieldChange[]; changed: FieldChange[] };
  rules: EntryDiff<USBRule>;
  exceptions: EntryDiff<AccessException>;
};

export function versionRecordId(tenantId: string, policyId: string, version: number): string {
  return `pver_${tenantId}_${policyId}_${version}`.replace(/[^A-Za-z0-9_-]/g, "_").slice(0, 160);
}

export function publicVersion(row: PolicyVersionRecord) {
  return {
    id: row.id,
    policyId: row.policyId,
    version: row.version,
    actor: row.actor,
    changeSummary: row.changeSummary,
    createdAt: row.createdAt,
    name: row.snapshot.name,
    archived: Boolean(row.snapshot.archived),
  };
}

export function diffPolicies(from: StoredPolicy, to: StoredPolicy, fromVersion: number, toVersion: number): PolicyDiff {
  const left = flattenPolicy(from);
  const right = flattenPolicy(to);
  const added: FieldChange[] = [];
  const removed: FieldChange[] = [];
  const changed: FieldChange[] = [];
  const keys = new Set([...Object.keys(left), ...Object.keys(right)]);
  for (const path of [...keys].sort()) {
    const hasLeft = Object.prototype.hasOwnProperty.call(left, path);
    const hasRight = Object.prototype.hasOwnProperty.call(right, path);
    if (!hasLeft && hasRight) added.push({ path, from: undefined, to: right[path] });
    else if (hasLeft && !hasRight) removed.push({ path, from: left[path], to: undefined });
    else if (!same(left[path], right[path])) changed.push({ path, from: left[path], to: right[path] });
  }
  return {
    fromVersion,
    toVersion,
    fields: { added, removed, changed },
    rules: diffEntries(from.document.usb?.rules || [], to.document.usb?.rules || [], ruleKey),
    exceptions: diffEntries(from.document.exceptions || [], to.document.exceptions || [], (item) => item.id),
  };
}

function flattenPolicy(policy: StoredPolicy): Record<string, unknown> {
  const document = policy.document || ({} as PolicyDocument);
  const out: Record<string, unknown> = {
    name: policy.name,
    priority: policy.priority,
    archived: Boolean(policy.archived),
    "usb.defaultAction": document.usb?.defaultAction,
    "storage.defaultAccess": document.storage?.defaultAccess,
    "scope.kind": document.scope?.kind,
    "scope.groupIds": document.scope?.groupIds || [],
    "jit.enabled": document.jit?.enabled,
    "jit.maxMinutes": document.jit?.maxMinutes,
    "jit.approverGroupId": document.jit?.approverGroupId || "",
    "jit.approval": document.jit?.approval || "",
    "scan.forceBeforeMount": document.scan?.forceBeforeMount,
    "dlp.enabled": document.dlp?.enabled,
  };
  for (const [key, value] of Object.entries(document.channels || {})) out[`channels.${key}`] = value;
  for (const [key, value] of Object.entries(document.removable || {})) out[`removable.${key}`] = value;
  (document.storage?.groups || []).forEach((group, index) => {
    out[`storage.groups.${group.id || index}`] = group;
  });
  return out;
}

function diffEntries<T extends { id: string }>(from: T[], to: T[], key: (item: T) => string): EntryDiff<T> {
  const left = new Map(from.map((item) => [key(item), item]));
  const right = new Map(to.map((item) => [key(item), item]));
  const added: T[] = [];
  const removed: T[] = [];
  const changed: Array<{ id: string; from: T; to: T; fields: FieldChange[] }> = [];
  for (const [id, item] of right) {
    const prior = left.get(id);
    if (!prior) added.push(item);
    else if (!same(prior, item)) changed.push({ id, from: prior, to: item, fields: objectChanges(prior, item) });
  }
  for (const [id, item] of left) {
    if (!right.has(id)) removed.push(item);
  }
  return { added, removed, changed };
}

function objectChanges(from: unknown, to: unknown): FieldChange[] {
  const left = from && typeof from === "object" ? from as Record<string, unknown> : {};
  const right = to && typeof to === "object" ? to as Record<string, unknown> : {};
  const keys = new Set([...Object.keys(left), ...Object.keys(right)]);
  const fields: FieldChange[] = [];
  for (const path of [...keys].sort()) {
    if (!same(left[path], right[path])) fields.push({ path, from: left[path], to: right[path] });
  }
  return fields;
}

function ruleKey(rule: USBRule): string {
  return rule.id || `${rule.vendorId}:${rule.productId}:${rule.serial}:${rule.class}`;
}

function same(left: unknown, right: unknown): boolean {
  return JSON.stringify(left) === JSON.stringify(right);
}
