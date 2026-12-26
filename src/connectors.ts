import { adConfigured, resolveAdBind, type AdBind } from "./ad.js";
import { entraAppConfigured } from "./entra-consent.js";
import { graphConfigured } from "./graph.js";
import { isSampleDirectory } from "./seed.js";
import type { DirectorySnapshot, Endpoint, Tenant } from "./store.js";
import type { DirectoryStatus } from "./directory-status.js";
import type { PublicSiemDestination } from "./siem.js";

export type ConnectorBadge = "Connected" | "Ready" | "Not configured" | "Needs sync" | "No labels synced";
export type ConnectorCategory = "identity" | "protection" | "siem" | "endpoint";

export type ConnectorCardStatus = {
  id: string;
  name: string;
  category: ConnectorCategory;
  badge: ConnectorBadge;
  summary: string;
};

export type AdConnectorRecord = {
  url: string;
  bindDn: string;
  password: string;
  updatedAt: string;
};

export type PublicAdConnector = {
  url: string;
  bindDn: string;
  passwordSet: boolean;
  passwordMasked: string;
  baseDn: string;
  source: "tenant" | "environment" | "none";
  updatedAt: string;
};

export function publicAdConnector(stored: AdConnectorRecord | undefined, tenant: Tenant): PublicAdConnector {
  const bind = resolveAdBind(stored);
  const source = stored?.url || stored?.bindDn || stored?.password ? "tenant" : adConfigured() ? "environment" : "none";
  return {
    url: stored?.url || (source === "environment" ? bind.url : ""),
    bindDn: stored?.bindDn || (source === "environment" ? bind.bindDn : ""),
    passwordSet: Boolean(stored?.password || (source === "environment" && bind.password)),
    passwordMasked: stored?.password || (source === "environment" && bind.password) ? "••••••••" : "",
    baseDn: tenant.adBaseDn || "",
    source,
    updatedAt: stored?.updatedAt || "",
  };
}

export function microsoftBadge(input: { tenant: Tenant; directory: DirectoryStatus; consented: boolean }): ConnectorBadge {
  if (!entraAppConfigured() && !graphConfigured()) return "Not configured";
  if (input.directory.status === "connected" && input.tenant.entraTenantId && !isSampleDirectory(input.tenant.entraTenantId)) return "Connected";
  if (input.consented || input.tenant.entraTenantId || entraAppConfigured()) return "Ready";
  return "Not configured";
}

export function purviewBadge(input: { source: string; warning: string; syncedAt: string; microsoft: ConnectorBadge; labelCount?: number }): ConnectorBadge {
  if (input.microsoft === "Not configured") return "Not configured";
  const labels = input.labelCount ?? 0;
  if (labels <= 0) return input.syncedAt ? "No labels synced" : "Needs sync";
  if (input.source === "live" && input.syncedAt && !input.warning) return "Connected";
  return "Ready";
}

export function siemBadge(destinations: PublicSiemDestination[]): ConnectorBadge {
  const enabled = destinations.filter((row) => row.enabled);
  if (enabled.length === 0) return "Not configured";
  if (enabled.some((row) => row.lastSuccessAt && !row.lastError)) return "Connected";
  return "Ready";
}

export function adBadge(input: { tenant: Tenant; stored?: AdConnectorRecord; directory: DirectoryStatus; stage: "preview" | "production" }): ConnectorBadge {
  const bind = resolveAdBind(input.stored);
  const configured = Boolean(input.tenant.adBaseDn) && adConfigured(bind);
  if (!configured) return "Not configured";
  if (input.stage !== "preview" && input.directory.status === "connected" && (input.directory.connector === "ad" || input.directory.connector === "entra+ad")) return "Connected";
  return "Ready";
}

export function clamavBadge(input: { activeVersion: string; lastSyncAt: string }): ConnectorBadge {
  if (input.activeVersion) return "Connected";
  if (input.lastSyncAt) return "Ready";
  return "Not configured";
}

export function intuneBadge(input: { microsoft: ConnectorBadge; devices: number; snapshot?: DirectorySnapshot | null }): ConnectorBadge {
  if (input.microsoft === "Not configured") return "Not configured";
  if ((input.snapshot?.intuneDevices || []).length > 0 || input.devices > 0) return "Connected";
  return "Ready";
}

export function defenderBadge(endpoints: Endpoint[]): ConnectorBadge {
  const live = endpoints.filter((row) => !row.sample && !row.revokedAt && !row.archivedAt);
  if (live.some((row) => /defender/i.test(row.scanner || ""))) return "Connected";
  if (live.some((row) => row.os.toLowerCase().includes("windows"))) return "Ready";
  return "Not configured";
}

export function windowsIdentitySummary(endpoints: Endpoint[]): { reporting: number; enrolled: number } {
  const live = endpoints.filter((row) => !row.sample && !row.revokedAt && !row.archivedAt);
  return {
    enrolled: live.length,
    reporting: live.filter((row) => (row.reportedAdGroups || []).length > 0).length,
  };
}

export function bindFromStored(stored?: AdConnectorRecord): AdBind {
  return resolveAdBind(stored);
}
