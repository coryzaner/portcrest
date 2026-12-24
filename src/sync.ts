import { canonical } from "./canonical.js";
import { endpointState, endpointStateLabel, type EndpointState } from "./endpoint-state.js";
import { sha256 } from "./ids.js";
import type { Endpoint } from "./store.js";

export const SYNC_STATUSES = ["Synced", "Sync Pending", "Stale", "Offline", "Enrolled, no policy confirmed", "Policy apply failed"] as const;
export type SyncStatus = (typeof SYNC_STATUSES)[number];

/** Stable identity of the policy an endpoint should be enforcing. Grants and sessions are not part of it. */
export function policyFingerprint(input: { policyId: string; version: number; syncGeneration: number; document: unknown }): string {
  return sha256(canonical({
    policyId: input.policyId,
    version: input.version,
    syncGeneration: input.syncGeneration,
    document: input.document,
  }));
}

export function syncStatus(endpoint: Pick<Endpoint, "lastSeenAt" | "syncRequestedAt" | "lastSyncAt" | "appliedPolicyHash" | "appliedPolicyVersion"> & { applyError?: string }, expectedHash: string, now = Date.now()): SyncStatus {
  const state = endpointState(endpoint, expectedHash, now);
  return labelFor(state);
}

export function endpointSyncState(endpoint: Pick<Endpoint, "lastSeenAt" | "syncRequestedAt" | "lastSyncAt" | "appliedPolicyHash" | "appliedPolicyVersion"> & { applyError?: string }, expectedHash: string, now = Date.now()): EndpointState {
  return endpointState(endpoint, expectedHash, now);
}

function labelFor(state: EndpointState): SyncStatus {
  if (state === "synced") return "Synced";
  if (state === "sync_pending") return "Sync Pending";
  if (state === "stale") return "Stale";
  if (state === "never_synced") return "Enrolled, no policy confirmed";
  if (state === "error") return "Policy apply failed";
  return "Offline";
}

export { endpointStateLabel };
