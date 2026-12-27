import { consoleLock, loadConsole, ready } from "../lib/context";
import { managementLabel } from "../lib/text";
import { ConnectorStatusPill } from "../../components/ops/connector-status-pill";
import { EndpointsBoard, type EndpointRecord } from "../../components/ops/endpoints-board";

export async function EndpointsScreen({ heading, lede, open, showHidden = false, behindOnly = false, listPath = "/endpoints" }: { heading: string; lede: string; open?: string; showHidden?: boolean; behindOnly?: boolean; listPath?: string }) {
  const ctx = await loadConsole();
  if (!ready(ctx)) return null;
  const locked = consoleLock(ctx);
  if (locked) return <p className="lede">{locked}</p>;
  const directory = ctx.store.getDirectory(ctx.tenant.id);
  const names = new Map((directory?.groups || []).map((group) => [group.id, group.name]));
  const users = directory?.users || [];
  const devices = ctx.service.devices(ctx.tenant.id);
  const rows: EndpointRecord[] = ctx.service.endpoints(ctx.tenant.id).map((row) => {
    const user = users.find((item) => item.upn && row.consoleUser.toLowerCase().includes(item.upn.toLowerCase()));
    return {
      id: row.id,
      hostname: row.hostname,
      os: row.os,
      osVersion: row.osVersion,
      agentVersion: row.agentVersion,
      trayVersion: row.trayVersion,
      latestAgentVersion: row.latestAgentVersion,
      updateStatus: row.updateStatus,
      updateError: row.updateError,
      updateRequestedAt: row.updateRequestedAt,
      lastSeenAt: row.lastSeenAt,
      online: row.online,
      management: managementLabel(row.intune),
      groups: row.groupIds.map((id) => names.get(id) || "Group").join(", "),
      sample: row.sample,
      consoleUser: row.consoleUser,
      scanner: row.scanner,
      revoked: row.revoked,
      archived: row.archived,
      archivedAt: row.archivedAt,
      heartbeatAge: row.heartbeatAge,
      heartbeatStale: row.heartbeatStale,
      versionBehind: row.versionBehind,
      versionLabel: row.versionLabel,
      appliedPolicyVersion: row.appliedPolicyVersion,
      appliedPolicyHash: row.appliedPolicyHash,
      expectedPolicyVersion: row.expectedPolicyVersion,
      expectedPolicyHash: row.expectedPolicyHash,
      expectedPolicyId: row.expectedPolicyId,
      expectedPolicyName: row.expectedPolicyName,
      policySource: row.policySource,
      policyMatch: row.policyMatch,
      lastSyncAt: row.lastSyncAt,
      syncRequestedAt: row.syncRequestedAt,
      syncGeneration: row.syncGeneration,
      syncStatus: row.syncStatus,
      state: row.state,
      stateLabel: row.stateLabel,
      assignedPolicyVersion: row.assignedPolicyVersion,
      assignedPolicyHash: row.assignedPolicyHash,
      risk: user?.riskLevel || "unknown",
      devices: devices.filter((device) => device.endpointId === row.id).map((device) => ({
        name: device.name,
        serial: device.serial,
        className: device.className,
        encrypted: device.encrypted === true ? "Encrypted" : device.encrypted === false ? "Not encrypted" : "Unknown",
        decision: device.lastDecision || "Seen",
      })),
    };
  });
  const updatePolicy = ctx.service.updatePolicy(ctx.tenant.id);
  const connectors = ctx.service.connectorsView(ctx.tenant.id, ctx.viewer.stage);
  const fleet = ctx.service.fleetView(ctx.tenant.id);
  const archivePolicy = ctx.service.archiveSettings(ctx.tenant.id);
  return (
    <div className="stack">
    <ConnectorStatusPill label="Microsoft 365" badge={connectors.microsoft.badge} />
    <EndpointsBoard
      rows={rows}
      tenantId={ctx.tenant.id}
      readOnly={ctx.viewer.role === "auditor"}
      canAdmin={ctx.viewer.role === "admin" || ctx.viewer.mode !== "entra"}
      canRevoke={ctx.viewer.role === "admin" || ctx.viewer.mode !== "entra"}
      initialOpen={open}
      heading={heading}
      lede={lede}
      updatePolicy={updatePolicy}
      showHidden={showHidden}
      behindOnly={behindOnly}
      archivePolicy={archivePolicy}
      fleet={fleet}
      listPath={listPath}
    />
    </div>
  );
}
