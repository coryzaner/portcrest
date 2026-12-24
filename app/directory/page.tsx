import { DirectoryBoard } from "../../components/ops/directory-board";
import { Button } from "../../components/ui/button";
import { consoleLock, loadConsole, ready } from "../lib/context";
import { intuneLabel, sourceLabel } from "../lib/text";
import { CONSENT_PERMISSIONS, consentRedirectUri, entraAppConfigured } from "../../src/entra-consent";

export default async function DirectoryPage({ searchParams }: { searchParams: Promise<{ q?: string; cursor?: string; consent?: string; detail?: string; synced?: string }> }) {
  const ctx = await loadConsole();
  if (!ready(ctx)) return null;
  const locked = consoleLock(ctx, "operator");
  if (locked) return <p className="lede">{locked}</p>;
  const query = await searchParams;
  const directory = ctx.service.directory(ctx.tenant.id, ctx.viewer.stage);
  const snapshot = directory.snapshot;
  const status = directory.status;
  const readOnly = ctx.viewer.role === "auditor";
  const configured = entraAppConfigured();
  const redirect = consentRedirectUri();
  return (
    <div className="stack">
      <div className="spread">
        <div>
          <h1>Directory</h1>
          <p className="lede">Connect Microsoft Entra so policies can target real groups, people, and Intune computers. Active Directory remains an optional on-prem connector.</p>
        </div>
        <form method="post" action="/api/v1/directory/sync">
          <input type="hidden" name="tenantId" value={ctx.tenant.id} />
          <Button type="submit" disabled={readOnly}>{readOnly ? "Sync directories (read only)" : directory.mode === "sample" ? "Refresh sample directory" : "Sync directories"}</Button>
        </form>
      </div>
      {query.consent === "ok" ? <p className="okbox">Microsoft Entra admin consent succeeded. The directory ID was saved{query.synced === "1" ? " and the directory was synced." : ". Sync the directory if groups have not appeared yet."}</p> : null}
      {query.consent === "error" ? <p className="error">{query.detail || "Microsoft Entra consent did not complete."}</p> : null}
      <section className="card stack">
        <h2>Microsoft Entra ID</h2>
        {!configured ? <p className="error">Microsoft Entra is not configured on this server yet. Set ENTRA_CLIENT_ID (and the Graph client secret) before connecting a directory.</p> : (
          <>
            <p>A tenant administrator can grant the Graph application permissions on Microsoft’s consent screen. PortCrest never asks you to paste a client secret here.</p>
            <p className="note">Permissions requested: {CONSENT_PERMISSIONS.join(", ")}.</p>
            {redirect ? <p className="note">Register this redirect URI on the Entra app: {redirect}</p> : <p className="note">Set ENTRA_REDIRECT_URI or ENTRA_CONSENT_REDIRECT_URI so Microsoft can return to this console.</p>}
            {readOnly ? <p className="note">Connecting Microsoft Entra is limited to administrators.</p> : <a className="button" href="/api/v1/directory/entra/consent">Connect Microsoft Entra</a>}
          </>
        )}
        {ctx.tenant.entraTenantId ? <p>Saved Entra directory ID: <span className="mono">{ctx.tenant.entraTenantId}</span></p> : <p className="note">No Entra directory ID is saved yet.</p>}
        <form className="fields" method="post" action="/api/v1/tenants/settings">
          <input type="hidden" name="tenantId" value={ctx.tenant.id} />
          <label className="field">Entra directory ID (optional override)
            <input name="entraTenantId" defaultValue={ctx.tenant.entraTenantId} placeholder="Filled in automatically after admin consent" />
          </label>
          <label className="field">Active Directory base DN
            <input name="adBaseDn" defaultValue={ctx.tenant.adBaseDn} placeholder="DC=corp,DC=example" />
          </label>
          <label className="field">Organization name
            <input name="name" defaultValue={ctx.tenant.name} />
          </label>
          <div><Button type="submit" disabled={readOnly}>{readOnly ? "Save (read only)" : "Save"}</Button></div>
        </form>
        <p className="note">Connector status: {status.status.replace("_", " ")}. The on-prem connector is a read-only LDAPS bind. Nested groups are included. {status.status === "sample" ? "This view is sample data until a real directory is connected and synced." : status.status === "not_configured" ? "No Entra or Active Directory connector is configured." : status.status === "failing" ? (status.lastError || "The last directory sync failed.") : "This view was read from the directories that are configured."}</p>
        {snapshot?.riskStatus === "unknown" ? <p className="error">{snapshot.riskWarning || "User risk is unknown. USB policy will follow the unknown-risk setting and will not assume the user is safe."}</p> : null}
        {ctx.entra ? <a href="/api/v1/auth/entra/start">Sign in with Microsoft</a> : <p className="note">Microsoft sign-in appears here after ENTRA_CLIENT_ID, ENTRA_CLIENT_SECRET, and ENTRA_REDIRECT_URI are set for the server.</p>}
        {ctx.viewer.mode === "entra" ? (
          <form method="post" action="/api/v1/auth/entra/logout"><button className="button ghost" type="submit">Sign out of Microsoft</button></form>
        ) : null}
      </section>
      {!snapshot ? (
        <div className="empty"><h2>No directory yet</h2><p>Connect Microsoft Entra, or save a directory ID and sync.</p></div>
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
