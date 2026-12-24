import type { Endpoint } from "./store.js";

export const ENDPOINT_STATES = ["never_synced", "offline", "error", "stale", "sync_pending", "synced"] as const;
export type EndpointState = (typeof ENDPOINT_STATES)[number];

export const ENDPOINT_STATE_LABEL: Record<EndpointState, string> = {
  never_synced: "Enrolled, no policy confirmed",
  offline: "Offline",
  error: "Policy apply failed",
  stale: "Stale",
  sync_pending: "Sync pending",
  synced: "Synced",
};

const ONLINE_MS = 15 * 60_000;
const STALE_MS = 60 * 60_000;

export type EndpointStateInput = Pick<Endpoint, "lastSeenAt" | "appliedPolicyHash" | "appliedPolicyVersion" | "lastSyncAt" | "syncRequestedAt"> & {
  applyError?: string;
  assignedPolicyVersion?: number;
  assignedPolicyHash?: string;
};

export function endpointState(endpoint: EndpointStateInput, expectedHash: string, now = Date.now()): EndpointState {
  const confirmed = Boolean(endpoint.appliedPolicyHash);
  if (!confirmed) return "never_synced";
  const seen = Date.parse(endpoint.lastSeenAt || "");
  if (!Number.isFinite(seen) || now - seen >= ONLINE_MS) return "offline";
  if (endpoint.applyError) return "error";
  const assigned = expectedHash;
  const applied = endpoint.appliedPolicyHash || "";
  if (applied === assigned) return "synced";
  const behindSince = Date.parse(endpoint.syncRequestedAt || endpoint.lastSyncAt || endpoint.lastSeenAt || "");
  if (Number.isFinite(behindSince) && now - behindSince > STALE_MS) return "stale";
  return "sync_pending";
}

export function endpointStateLabel(state: EndpointState, endpoint: EndpointStateInput): string {
  if (state === "offline") {
    const seen = endpoint.lastSeenAt ? endpoint.lastSeenAt : "unknown";
    const version = endpoint.appliedPolicyVersion ? ` · last confirmed policy v${endpoint.appliedPolicyVersion}` : "";
    return `Offline · last seen ${seen}${version}`;
  }
  if (state === "error") return endpoint.applyError || ENDPOINT_STATE_LABEL.error;
  return ENDPOINT_STATE_LABEL[state];
}

export function emptyStateCounts(): Record<EndpointState, number> {
  return { never_synced: 0, offline: 0, error: 0, stale: 0, sync_pending: 0, synced: 0 };
}
