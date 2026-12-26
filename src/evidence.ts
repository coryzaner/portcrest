import { createHash } from "node:crypto";
import { GENESIS, verifyChain } from "./chain.js";
import { inParsedRange, parseDateRange } from "./date-range.js";
import { COMPLIANCE_MAP } from "./compliance-map.js";
import type { StoredEvent } from "./store.js";
import type { PolicyDocument } from "./types.js";

export type EvidencePack = {
  product: string;
  generatedAt: string;
  from: string;
  to: string;
  tenant: string;
  signing: "hash-only";
  chain: { intact: boolean; checked: number; brokenAt: number | null; reason: string; head: string };
  contentHash: string;
  policies: { id: string; name: string; version: number; updatedAt: string; archived: boolean }[];
  exceptions: { id: string; kind: string; access: string; owner: string; reason: string; expiresAt: string; upn: string; serial: string }[];
  grants: { id: string; status: string; subjectUpn: string; approver: string; requestedAt: string; decidedAt: string; expiresAt: string; reason: string }[];
  reviews: { id: string; name: string; status: string; startedAt: string; dueAt: string; pending: number; certified: number; revoked: number }[];
  decisions: Record<string, number>;
  controls: { framework: string; id: string; title: string; supports: true; count: number }[];
};

type PackEvent = Pick<StoredEvent, "type" | "decision" | "recordedAt" | "hash">;

export function inRange(at: string, from: string, to: string): boolean {
  const range = parseDateRange(from, to);
  if (!from && !to) return Number.isFinite(Date.parse(at));
  return inParsedRange(at, range);
}

export function buildEvidencePack(input: {
  product: string;
  tenant: string;
  generatedAt: string;
  from: string;
  to: string;
  events: StoredEvent[];
  policies: { id: string; name: string; version: number; updatedAt: string; archived?: boolean; document: PolicyDocument }[];
  grants: { id: string; status: string; subjectUpn?: string; approver: string; requestedAt: string; decidedAt: string; expiresAt: string; reason: string }[];
  reviews: { id: string; name: string; status: string; startedAt: string; dueAt: string; items: { decision: string }[] }[];
  chain?: { intact: boolean; checked: number; brokenAt?: number; reason?: string };
  head?: string;
  typeCounts?: Record<string, number>;
  decisionCounts?: Record<string, number>;
}): EvidencePack {
  const events = input.events.filter((event) => inRange(event.recordedAt, input.from, input.to));
  const chain = input.chain || verifyChain(input.events);
  const head = input.head ?? (input.events.length ? input.events[input.events.length - 1].hash : GENESIS);
  const decisions: Record<string, number> = input.decisionCounts ? { ...input.decisionCounts } : {};
  if (!input.decisionCounts) {
    for (const event of events) {
      const key = event.decision || "unknown";
      decisions[key] = (decisions[key] || 0) + 1;
    }
  }
  const counts = new Map<string, number>(Object.entries(input.typeCounts || {}));
  if (!input.typeCounts) {
    for (const event of events) counts.set(event.type, (counts.get(event.type) || 0) + 1);
  }
  const body: Omit<EvidencePack, "contentHash"> = {
    product: input.product,
    generatedAt: input.generatedAt,
    from: input.from,
    to: input.to,
    tenant: input.tenant,
    signing: "hash-only",
    chain: { intact: chain.intact, checked: chain.checked, brokenAt: chain.brokenAt ?? null, reason: chain.reason || "", head },
    policies: input.policies.map((policy) => ({ id: policy.id, name: policy.name, version: policy.version, updatedAt: policy.updatedAt, archived: Boolean(policy.archived) })),
    exceptions: input.policies.flatMap((policy) => policy.document.exceptions.filter((item) => !item.expiresAt || Date.parse(item.expiresAt) > Date.parse(input.generatedAt)).map((item) => ({
      id: item.id, kind: item.kind, access: item.access, owner: item.owner, reason: item.reason, expiresAt: item.expiresAt, upn: item.upn, serial: item.serial,
    }))),
    grants: input.grants.map((grant) => ({
      id: grant.id, status: grant.status, subjectUpn: grant.subjectUpn || "", approver: grant.approver,
      requestedAt: grant.requestedAt, decidedAt: grant.decidedAt, expiresAt: grant.expiresAt, reason: grant.reason,
    })),
    reviews: input.reviews.map((campaign) => ({
      id: campaign.id, name: campaign.name, status: campaign.status, startedAt: campaign.startedAt, dueAt: campaign.dueAt,
      pending: campaign.items.filter((item) => item.decision === "pending").length,
      certified: campaign.items.filter((item) => item.decision === "certified").length,
      revoked: campaign.items.filter((item) => item.decision === "revoked").length,
    })),
    decisions,
    controls: COMPLIANCE_MAP.map((control) => ({
      framework: control.framework,
      id: control.id,
      title: control.title,
      supports: true as const,
      count: control.eventTypes.reduce((sum, type) => sum + (counts.get(type) || 0), 0),
    })),
  };
  return { ...body, contentHash: sha256Canonical(body) };
}

export function sha256Canonical(value: unknown): string {
  return createHash("sha256").update(canonicalJson(value)).digest("hex");
}

export function canonicalJson(value: unknown): string {
  return JSON.stringify(sortValue(value));
}

function sortValue(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortValue);
  if (!value || typeof value !== "object") return value;
  const out: Record<string, unknown> = {};
  for (const key of Object.keys(value as Record<string, unknown>).sort()) out[key] = sortValue((value as Record<string, unknown>)[key]);
  return out;
}

export function evidenceLines(pack: EvidencePack): string[] {
  const lines = [
    `# ${pack.product} evidence pack`,
    `Tenant: ${pack.tenant}`,
    `Generated: ${pack.generatedAt}`,
    `Range: ${pack.from || "start"} to ${pack.to || "now"}`,
    `Signing: ${pack.signing}. Content SHA-256 ${pack.contentHash}.`,
    `Audit chain: ${pack.chain.intact ? "intact" : "failed"} · head ${pack.chain.head}`,
    "# Controls this evidence supports",
  ];
  for (const control of pack.controls) {
    lines.push(`${control.framework} ${control.id} ${control.title} | ${control.count}`);
  }
  lines.push("# Decisions");
  for (const [key, count] of Object.entries(pack.decisions)) lines.push(`${key} | ${count}`);
  lines.push("# Active exceptions");
  if (pack.exceptions.length === 0) lines.push("None");
  for (const item of pack.exceptions) lines.push(`${item.kind} ${item.access} | ${item.owner} | ${item.expiresAt || "no expiry"} | ${item.reason}`);
  lines.push("# Grants");
  if (pack.grants.length === 0) lines.push("None");
  for (const grant of pack.grants) lines.push(`${grant.status} | ${grant.subjectUpn || "unspecified"} | ${grant.expiresAt || "no expiry"} | ${grant.reason}`);
  lines.push("# Reviews");
  if (pack.reviews.length === 0) lines.push("None");
  for (const review of pack.reviews) lines.push(`${review.name} | ${review.status} | certified ${review.certified} | revoked ${review.revoked} | waiting ${review.pending}`);
  return lines;
}

export type { PackEvent };
