import type { Endpoint, Grant, Tenant } from "./store.js";

export type ArchivePolicy = {
  autoArchiveRevoked: boolean;
  autoArchiveStaleDays: number;
};

export type FleetMetrics = {
  activeEndpoints: number;
  agentsBehind: number;
  pendingJit: number;
  activeJit: number;
  latestVersion: string;
};

export function archivePolicyOf(tenant: Tenant | undefined): ArchivePolicy {
  const days = Number(tenant?.autoArchiveStaleDays);
  return {
    autoArchiveRevoked: tenant?.autoArchiveRevoked !== false,
    autoArchiveStaleDays: Number.isFinite(days) ? Math.max(0, Math.min(3650, Math.round(days))) : 90,
  };
}

export function isHiddenEndpoint(row: Pick<Endpoint, "revokedAt" | "archivedAt">): boolean {
  return Boolean(row.revokedAt || row.archivedAt);
}

export function isLiveEndpoint(row: Pick<Endpoint, "revokedAt" | "archivedAt" | "sample">, includeSample = true): boolean {
  if (isHiddenEndpoint(row)) return false;
  if (!includeSample && row.sample) return false;
  return true;
}

export function liveEndpoints<T extends Pick<Endpoint, "revokedAt" | "archivedAt">>(rows: T[]): T[] {
  return rows.filter((row) => !isHiddenEndpoint(row));
}

export function fleetMetrics(input: {
  endpoints: Array<Pick<Endpoint, "id" | "revokedAt" | "archivedAt" | "agentVersion">>;
  grants: Array<Pick<Grant, "status" | "expiresAt" | "endpointId">>;
  latestVersion: string;
  now?: number;
}): FleetMetrics {
  const now = input.now ?? Date.now();
  const live = liveEndpoints(input.endpoints);
  const liveIds = new Set(live.map((row) => row.id));
  const grants = input.grants.filter((row) => !row.endpointId || liveIds.has(row.endpointId));
  return {
    activeEndpoints: live.length,
    agentsBehind: live.filter((row) => row.agentVersion && row.agentVersion !== input.latestVersion).length,
    pendingJit: grants.filter((row) => row.status === "pending").length,
    activeJit: grants.filter((row) => row.status === "approved" && Date.parse(row.expiresAt) > now).length,
    latestVersion: input.latestVersion,
  };
}

export function heartbeatAge(lastSeenAt: string, now = Date.now()): { label: string; stale: boolean; minutes: number } {
  const then = Date.parse(lastSeenAt || "");
  if (!Number.isFinite(then)) return { label: "Never seen", stale: true, minutes: Number.POSITIVE_INFINITY };
  const minutes = Math.max(0, Math.round((now - then) / 60_000));
  if (minutes < 1) return { label: "Just now", stale: false, minutes };
  if (minutes < 60) return { label: `${minutes} min ago`, stale: minutes >= 15, minutes };
  const hours = Math.round(minutes / 60);
  if (hours < 48) return { label: `${hours} h ago`, stale: true, minutes };
  const days = Math.round(hours / 24);
  return { label: `${days} d ago`, stale: true, minutes };
}

export function versionDrift(agentVersion: string, targetVersion: string): { behind: boolean; label: string } {
  const agent = (agentVersion || "").trim();
  const target = (targetVersion || "").trim();
  if (!agent) return { behind: true, label: "No agent version" };
  if (!target || agent === target) return { behind: false, label: agent };
  return { behind: true, label: `${agent} · behind ${target}` };
}

export function shouldAutoArchive(row: Endpoint, policy: ArchivePolicy, now = Date.now()): boolean {
  if (row.sample || row.archivedAt || row.restoredAt) return false;
  if (row.revokedAt && policy.autoArchiveRevoked) return true;
  if (policy.autoArchiveStaleDays <= 0 || row.revokedAt) return false;
  const seen = Date.parse(row.lastSeenAt || row.createdAt || "");
  if (!Number.isFinite(seen)) return false;
  return now - seen >= policy.autoArchiveStaleDays * 86400000;
}

export function canonicalMachineEndpoint(rows: Endpoint[], machineId: string): Endpoint | undefined {
  const matches = rows.filter((row) => row.machineId === machineId && !row.sample);
  if (matches.length === 0) return undefined;
  return [...matches].sort((a, b) => rankEndpoint(b) - rankEndpoint(a) || (b.lastSeenAt || "").localeCompare(a.lastSeenAt || ""))[0];
}

export function duplicateMachineEndpoints(rows: Endpoint[], machineId: string, keepId: string): Endpoint[] {
  return rows.filter((row) => row.machineId === machineId && !row.sample && row.id !== keepId);
}

function rankEndpoint(row: Endpoint): number {
  if (row.revokedAt) return 0;
  if (row.archivedAt) return 1;
  return 2;
}
