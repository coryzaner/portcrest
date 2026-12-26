import { createHmac } from "node:crypto";
import { persistedSecret } from "./local-secret.js";

export const GENESIS = "0".repeat(64);

function auditKey(): string {
  const fromEnv = process.env.USBC_AUDIT_KEY || process.env.USBC_SESSION_SECRET || "";
  if (fromEnv.length >= 16) return fromEnv;
  const box = globalThis as { __usbcAuditKey?: string };
  if (!box.__usbcAuditKey) box.__usbcAuditKey = persistedSecret("audit-key", fromEnv);
  return box.__usbcAuditKey;
}

export function resetAuditKeyCache(): void {
  const box = globalThis as { __usbcAuditKey?: string };
  delete box.__usbcAuditKey;
}

export const CANONICAL_FIELDS = [
  "prevHash",
  "seq",
  "recordedAt",
  "observedAt",
  "tenantId",
  "endpointId",
  "type",
  "decision",
  "ruleId",
  "detail",
  "actor",
  "vendorId",
  "productId",
  "serial",
  "class",
  "deviceName",
  "grantId",
  "source",
] as const;

export type ChainBody = {
  seq: number;
  recordedAt: string;
  observedAt: string;
  tenantId: string;
  endpointId: string;
  type: string;
  decision: string;
  ruleId: string;
  detail: string;
  actor: string;
  vendorId: string;
  productId: string;
  serial: string;
  class: string;
  deviceName: string;
  grantId: string;
  source: "agent" | "server";
};

export type ChainedEvent = ChainBody & { prevHash: string; hash: string };

export function canonicalLine(prevHash: string, body: ChainBody): string {
  const values = [
    prevHash,
    String(body.seq),
    body.recordedAt,
    body.observedAt,
    body.tenantId,
    body.endpointId,
    body.type,
    body.decision,
    body.ruleId,
    body.detail,
    body.actor,
    body.vendorId,
    body.productId,
    body.serial,
    body.class,
    body.deviceName,
    body.grantId,
    body.source,
  ];
  return values.join("\n");
}

export function eventHash(prevHash: string, body: ChainBody): string {
  return createHmac("sha256", auditKey()).update(canonicalLine(prevHash, body)).digest("hex");
}

export function seal(prevHash: string, body: ChainBody): ChainedEvent {
  const hash = eventHash(prevHash, body);
  return { ...body, prevHash, hash };
}

export type VerifyResult = { intact: boolean; checked: number; brokenAt?: number; reason?: string };

export function verifyChain(events: ChainedEvent[]): VerifyResult {
  return verifyChainFrom(GENESIS, 0, events);
}

/** Continues a previously verified prefix. `lastSeq` is 0 and `prevHash` is GENESIS at the start of the log. */
export function verifyChainFrom(prevHash: string, lastSeq: number, events: ChainedEvent[]): VerifyResult {
  let prev = prevHash;
  for (let i = 0; i < events.length; i++) {
    const event = events[i];
    if (event.seq !== lastSeq + i + 1) {
      return { intact: false, checked: i, brokenAt: event.seq, reason: "The sequence has a gap." };
    }
    if (event.prevHash !== prev) {
      return { intact: false, checked: i, brokenAt: event.seq, reason: "This row does not follow the previous hash." };
    }
    const { prevHash: _prev, hash, ...body } = event;
    if (eventHash(event.prevHash, body) !== hash) {
      return { intact: false, checked: i, brokenAt: event.seq, reason: "This row was changed after it was recorded." };
    }
    prev = hash;
  }
  return { intact: true, checked: events.length };
}
