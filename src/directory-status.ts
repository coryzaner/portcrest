import { adMode } from "./ad.js";
import { graphMode } from "./graph.js";
import { isSampleDirectory } from "./seed.js";
import type { DirectorySnapshot, Tenant } from "./store.js";

export type ConnectorStatus = "not_configured" | "connected" | "failing" | "sample";

export type DirectoryStatus = {
  status: ConnectorStatus;
  connector: "none" | "sample" | "entra" | "ad" | "entra+ad";
  configured: boolean;
  verifiedRecords: number;
  syncedAt: string;
  lastError: string;
};

export function connectorKind(tenant: Pick<Tenant, "entraTenantId" | "adBaseDn">, stage: "preview" | "production"): DirectoryStatus["connector"] {
  const entra = Boolean(tenant.entraTenantId);
  const ad = Boolean(tenant.adBaseDn);
  if (stage === "preview" || isSampleDirectory(tenant.entraTenantId) || (tenant.adBaseDn && adMode("preview", tenant.adBaseDn) === "sample" && !entra)) {
    if (entra || ad) return "sample";
  }
  if (entra && ad) return "entra+ad";
  if (entra) return "entra";
  if (ad) return "ad";
  return "none";
}

export function directoryConfigured(tenant: Pick<Tenant, "entraTenantId" | "adBaseDn">): boolean {
  return Boolean(tenant.entraTenantId || tenant.adBaseDn);
}

export function verifiedRecordCount(snapshot: DirectorySnapshot | undefined | null): number {
  if (!snapshot) return 0;
  return (snapshot.groups || []).length + (snapshot.users || []).length + (snapshot.intuneDevices || []).length;
}

export function computeDirectoryStatus(input: {
  tenant: Pick<Tenant, "entraTenantId" | "adBaseDn">;
  snapshot?: DirectorySnapshot | null;
  stage: "preview" | "production";
  lastError?: string;
  adBind?: import("./ad.js").AdBind;
}): DirectoryStatus {
  const connector = connectorKind(input.tenant, input.stage);
  const configured = directoryConfigured(input.tenant);
  const snapshot = input.snapshot || null;
  const verifiedRecords = verifiedRecordCount(snapshot);
  const lastError = input.lastError || "";
  if (!configured) {
    return { status: "not_configured", connector: "none", configured: false, verifiedRecords: 0, syncedAt: "", lastError };
  }
  const live = graphMode(input.stage, input.tenant.entraTenantId) === "live" || adMode(input.stage, input.tenant.adBaseDn || "", input.adBind) === "live";
  if (!live || snapshot?.source === "sample" || connector === "sample") {
    return { status: "sample", connector: connector === "none" ? "sample" : connector, configured: true, verifiedRecords, syncedAt: snapshot?.syncedAt || "", lastError };
  }
  if (lastError) {
    return { status: "failing", connector, configured: true, verifiedRecords, syncedAt: snapshot?.syncedAt || "", lastError };
  }
  if (snapshot && snapshot.source === "live" && verifiedRecords > 0) {
    return { status: "connected", connector, configured: true, verifiedRecords, syncedAt: snapshot.syncedAt || "", lastError: "" };
  }
  if (snapshot && snapshot.source === "live") {
    return { status: "connected", connector, configured: true, verifiedRecords: 0, syncedAt: snapshot.syncedAt || "", lastError: "" };
  }
  return { status: "failing", connector, configured: true, verifiedRecords, syncedAt: snapshot?.syncedAt || "", lastError: lastError || "Directory has not returned a verified sync yet." };
}

export function directoryChecklistDone(status: DirectoryStatus): boolean {
  return status.status === "connected" && status.verifiedRecords > 0;
}
