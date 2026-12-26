import { DirectoryBoard } from "../../components/ops/directory-board";
import { ConnectorStatusPill } from "../../components/ops/connector-status-pill";
import { Button } from "../../components/ui/button";
import { consoleLock, loadConsole, ready } from "../lib/context";
import { intuneLabel, sourceLabel } from "../lib/text";

export default async function DirectoryPage({ searchParams }: { searchParams: Promise<{ q?: string; cursor?: string }> }) {
  const ctx = await loadConsole();
  if (!ready(ctx)) return null;
  const locked = consoleLock(ctx, "operator");
  if (locked) return <p className="lede">{locked}</p>;
  await searchParams;
  const directory = ctx.service.directory(ctx.tenant.id, ctx.viewer.stage);
  const snapshot = directory.snapshot;
  const status = directory.status;
  const connectors = ctx.service.connectorsView(ctx.tenant.id, ctx.viewer.stage);
  const readOnly = ctx.viewer.role === "auditor";
  return (
    <div className="stack">
      <div className="spread">
        <div>
          <h1>Directory</h1>
          <p className="lede">Groups, people, and Intune computers used by policy. Connector setup lives on Connectors.</p>
        </div>
        <form method="post" action="/api/v1/directory/sync">
          <input type="hidden" name="tenantId" value={ctx.tenant.id} />
          <Button type="submit" disabled={readOnly}>{readOnly ? "Sync directories (read only)" : directory.mode === "sample" ? "Refresh sample directory" : "Sync directories"}</Button>
        </form>
      </div>
      <ConnectorStatusPill label="Microsoft 365" badge={connectors.microsoft.badge} />
      <p className="note">Connector status: {status.status.replace("_", " ")}. {status.status === "sample" ? "This view is sample data until a real directory is connected and synced." : status.status === "not_configured" ? "No Entra or Active Directory connector is configured." : status.status === "failing" ? (status.lastError || "The last directory sync failed.") : "This view was read from the directories that are configured."}</p>
      {snapshot?.riskStatus === "unknown" ? <p className="error">{snapshot.riskWarning || "User risk is unknown. USB policy will follow the unknown-risk setting and will not assume the user is safe."}</p> : null}
      {ctx.viewer.mode === "entra" ? (
        <form method="post" action="/api/v1/auth/entra/logout"><button className="button ghost" type="submit">Sign out of Microsoft</button></form>
      ) : ctx.entra ? (
        <a href="/api/v1/auth/entra/start">Sign in with Microsoft</a>
      ) : (
        <p className="note">Microsoft sign-in appears here after ENTRA_CLIENT_ID, ENTRA_CLIENT_SECRET, and ENTRA_REDIRECT_URI are set for the server.</p>
      )}
      {!snapshot ? (
        <div className="empty"><h2>No directory yet</h2><p>Open Connectors to connect a directory, then sync.</p></div>
      ) : (
        <section className="card">
          <DirectoryBoard
            groups={(snapshot.groups || []).map((group) => ({ id: group.id, name: group.name, description: group.description, source: sourceLabel(group.source), members: group.memberIds.length }))}
            people={(snapshot.users || []).map((user) => ({ id: user.id, name: user.name, upn: user.upn, manager: user.managerUpn || "—", risk: user.riskLevel || "unknown" }))}
            computers={(snapshot.intuneDevices || []).map((device) => ({ id: device.id, name: device.name, os: device.os, user: device.user, compliance: intuneLabel(device.compliance) }))}
          />
        </section>
      )}
    </div>
  );
}
