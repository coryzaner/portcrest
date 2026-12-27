import { GENESIS, verifyChainFrom, type VerifyResult } from "./chain.js";
import { signBytes, verifyBytes } from "./signing.js";
import type { ChainCheckpoint, Store, StoredEvent } from "./store.js";

export function checkpointPayload(row: Pick<ChainCheckpoint, "tenantId" | "lastSeq" | "lastHash" | "prunedAt">): string {
  return [row.tenantId, String(row.lastSeq), row.lastHash, row.prunedAt].join("\n");
}

export function signCheckpoint(row: Pick<ChainCheckpoint, "tenantId" | "lastSeq" | "lastHash" | "prunedAt">): string {
  return signBytes(checkpointPayload(row)).toString("base64");
}

export function checkpointValid(row: ChainCheckpoint | undefined): boolean {
  if (!row) return true;
  if (!row.signature) return false;
  return verifyBytes(checkpointPayload(row), Buffer.from(row.signature, "base64"));
}

type CacheEntry = {
  seq: number;
  hash: string;
  result: VerifyResult;
  /** Timestamp of the last full `verifyTenantChain` pass. Incremental updates must not advance this. */
  fullVerifiedAt: number;
};

const caches = new WeakMap<Store, Map<string, CacheEntry>>();
const DEFAULT_CHAIN_TTL_MS = 30_000;
export const MAX_CHAIN_TTL_MS = 300_000;

export function chainTtlMs(env: NodeJS.ProcessEnv = process.env): number {
  const raw = Number(env.USBC_CHAIN_TTL_MS);
  if (!Number.isFinite(raw) || raw < 0) return DEFAULT_CHAIN_TTL_MS;
  return Math.min(raw, MAX_CHAIN_TTL_MS);
}

export function resetChainCache(store?: Store): void {
  if (store) caches.delete(store);
}

export function verifyTenantChain(store: Store, tenantId: string, batchSize = 1000): VerifyResult {
  const checkpoint = store.getChainCheckpoint(tenantId);
  if (checkpoint && !checkpointValid(checkpoint)) {
    return { intact: false, checked: 0, brokenAt: checkpoint.lastSeq, reason: "The prune checkpoint signature is missing or invalid." };
  }
  let prev = checkpoint?.lastHash || GENESIS;
  let lastSeq = checkpoint?.lastSeq || 0;
  let checked = 0;
  for (;;) {
    const batch = store.eventsAfter(tenantId, lastSeq, batchSize);
    if (batch.length === 0) break;
    const step = verifyChainFrom(prev, lastSeq, batch);
    if (!step.intact) return { ...step, checked: checked + step.checked };
    checked += batch.length;
    const last = batch[batch.length - 1];
    prev = last.hash;
    lastSeq = last.seq;
    if (batch.length < batchSize) break;
  }
  return { intact: true, checked };
}

export function cachedChainStatus(store: Store, tenantId: string, options: { full?: boolean; now?: number } = {}): VerifyResult & { head: string } {
  const last = store.lastEvent(tenantId);
  if (!last) return { intact: true, checked: 0, head: GENESIS };
  const now = options.now ?? Date.now();
  const byTenant = tenantCache(store);
  const cached = byTenant.get(tenantId);
  const ttlMs = chainTtlMs();
  const fullFresh = Boolean(cached && now - cached.fullVerifiedAt < ttlMs);
  if (!options.full && cached && fullFresh && cached.seq === last.seq && cached.hash === last.hash) {
    return { ...cached.result, head: last.hash };
  }
  if (!options.full && cached && fullFresh && cached.result.intact && last.seq > cached.seq) {
    const newer = store.eventsAfter(tenantId, cached.seq);
    const step = verifyChainFrom(cached.hash, cached.seq, newer);
    const result: VerifyResult = step.intact
      ? { intact: true, checked: cached.result.checked + step.checked }
      : { ...step, checked: cached.result.checked + step.checked };
    byTenant.set(tenantId, { seq: last.seq, hash: last.hash, result, fullVerifiedAt: cached.fullVerifiedAt });
    return { ...result, head: last.hash };
  }
  const result = verifyTenantChain(store, tenantId);
  byTenant.set(tenantId, { seq: last.seq, hash: last.hash, result, fullVerifiedAt: now });
  return { ...result, head: last.hash };
}

function tenantCache(store: Store): Map<string, CacheEntry> {
  let byTenant = caches.get(store);
  if (!byTenant) {
    byTenant = new Map();
    caches.set(store, byTenant);
  }
  return byTenant;
}

export type { StoredEvent };
