import { existsSync } from "node:fs";
import path from "node:path";
import { OnboardingBoard } from "../../components/ops/onboarding-board";
import { consoleLock, loadConsole, ready } from "../lib/context";

export default async function OnboardingPage() {
  const ctx = await loadConsole();
  if (!ready(ctx)) return null;
  const locked = consoleLock(ctx, "operator");
  if (locked) return <p className="lede">{locked}</p>;
  const policies = ctx.service.activePolicies(ctx.tenant.id).map((policy) => ({ id: policy.id, name: policy.name }));
  const downloadsReady = existsSync(path.join(process.cwd(), "public/downloads/PortCrest-Setup.exe"));
  const endpoints = ctx.service.endpoints(ctx.tenant.id).map(({ id, hostname, os, sample, revoked, online, lastSeenAt, syncStatus }) => ({ id, hostname, os, sample, revoked, online, lastSeenAt, syncStatus }));
  const realIds = new Set(endpoints.filter((endpoint) => !endpoint.sample && !endpoint.revoked).map((endpoint) => endpoint.id));
  const devices = ctx.service.devices(ctx.tenant.id).filter((device) => realIds.has(device.endpointId)).slice(0, 8).map((device) => ({ vendorId: device.vendorId, productId: device.productId, serial: device.serial, name: device.name }));
  const directory = ctx.service.directory(ctx.tenant.id, ctx.viewer.stage);
  const snapshot = directory.snapshot;
  const status = ctx.service.directoryStatus(ctx.tenant.id, ctx.viewer.stage);
  const evidence = snapshot ? {
    source: snapshot.source,
    syncedAt: snapshot.syncedAt,
    entraGroups: snapshot.groups.filter((group) => group.source === "entra").length,
    adGroups: snapshot.groups.filter((group) => group.source === "ad").length,
    intuneDevices: snapshot.intuneDevices.length,
    entraUsers: (snapshot.users || []).filter((person) => Boolean(person.objectId)).length,
    adUsers: (snapshot.users || []).filter((person) => !person.objectId && Boolean(person.sid || person.upn)).length,
  } : null;
  return (
    <OnboardingBoard
      key={ctx.tenant.id}
      tenantId={ctx.tenant.id}
      tenantName={ctx.tenant.name}
      readOnly={ctx.viewer.role !== "admin"}
      snapshot={evidence}
      endpoints={endpoints}
      devices={devices}
      policies={policies}
      downloadsReady={downloadsReady}
      adBaseDn={ctx.tenant.adBaseDn || ""}
      connectorStatus={status.status}
    />
  );
}
