import Link from "next/link";
import { notFound } from "next/navigation";
import { EndpointPolicyForm } from "../../../components/EndpointPolicyForm";
import { QuickActions } from "../../../components/QuickActions";
import { consoleLock, loadConsole, ready } from "../../lib/context";
import { ago, policyMode } from "../../lib/text";
import { RefreshButton } from "../../../components/ops/refresh-button";
import { AddToPolicy } from "../../../components/ops/add-to-policy";
import { deviceLabel, policyRuleLabel } from "../../../src/activity-label";

export default async function EndpointPage({ params }: { params: Promise<{ id: string }> }) {
  const ctx = await loadConsole();
  if (!ready(ctx)) return null;
  const locked = consoleLock(ctx, "operator");
  if (locked) return <p className="lede">{locked}</p>;
  const { id } = await params;
  const row = ctx.service.endpoints(ctx.tenant.id).find((item) => item.id === id);
  if (!row) notFound();
  const events = ctx.service.investigations(ctx.tenant.id, { endpoint: id, limit: 50, includeHidden: true }).events;
  const devices = ctx.service.devices(ctx.tenant.id).filter((device) => device.endpointId === id);
  const policies = ctx.service.policies(ctx.tenant.id).policies.filter((policy) => !policy.archived);
  const directory = ctx.store.getDirectory(ctx.tenant.id);
  const user = (directory?.users || []).find((item) => item.upn && row.consoleUser.includes(item.upn));
  const canAdmin = ctx.viewer.role === "admin" || ctx.viewer.mode !== "entra";
  const policyOptions = policies.map((policy) => ({
    id: policy.id,
    name: policy.name,
    mode: policyMode(policy.document.storage.defaultAccess).label,
  }));
  const current = policyOptions.find((policy) => policy.id === (row.assignedPolicyId || row.expectedPolicyId));
  return (
    <div className="stack">
      <div>
        <p className="note"><Link href="/endpoints">Endpoints</Link> · {row.id}</p>
        <div className="spread">
          <div>
            <h1>{row.hostname}</h1>
            <p className="lede">{row.os} {row.osVersion}. Last seen {ago(row.lastSeenAt)}. {row.online ? "Online" : "Offline"}.</p>
          </div>
          <RefreshButton />
        </div>
      </div>
      <section className="card stack">
        <h2>Policy on this endpoint</h2>
        <p>Currently using <strong>{current?.name || "no policy"}</strong>{current ? ` · ${current.mode}` : ""}. {row.assignedPolicyId ? "This computer has a policy assigned directly." : row.policySource === "dynamic" ? `This computer matched dynamic targeting (${(row.policyMatch || []).join(", ") || "criteria"}).` : "This computer is using automatic matching."}</p>
        <QuickActions tenantId={ctx.tenant.id} readOnly={ctx.viewer.role === "auditor"} kind="endpoint" endpointId={row.id} />
        {ctx.viewer.role !== "auditor" ? (
          <form method="post" action="/api/v1/endpoints/tags" className="fields">
            <input type="hidden" name="tenantId" value={ctx.tenant.id} />
            <input type="hidden" name="endpointId" value={row.id} />
            <label className="field">Admin tags<input name="tags" defaultValue={(row.tags || []).join(", ")} placeholder="office, lab" /></label>
            <button className="button" type="submit">Save tags</button>
          </form>
        ) : <p className="note">Tags: {(row.tags || []).join(", ") || "none"}</p>}
        <EndpointPolicyForm
          tenantId={ctx.tenant.id}
          endpointId={row.id}
          currentPolicyId={row.assignedPolicyId || ""}
          policies={policyOptions}
          readOnly={ctx.viewer.role === "auditor"}
        />
      </section>
      <section className="card stack">
        <p>Signed in: {row.consoleUser || "—"} {user?.riskLevel ? <span className={user.riskLevel === "high" ? "pill stop" : "pill"}>{user.riskLevel} risk</span> : null}</p>
        <p>Management: {row.intune}. Agent {row.agentVersion}. Tray {row.trayVersion || "—"}. Server {row.latestAgentVersion}. {row.updateStatus}{row.updateError ? ` · ${row.updateError}` : ""}.</p>
        <p>Sync: {row.syncStatus}. Applied policy v{row.appliedPolicyVersion || "—"}.</p>
        {ctx.viewer.role !== "auditor" && !row.revoked ? (
          <form method="post" action="/api/v1/endpoints/update">
            <input type="hidden" name="tenantId" value={ctx.tenant.id} />
            <input type="hidden" name="endpointId" value={row.id} />
            <button className="button" type="submit">Push update now</button>
          </form>
        ) : null}
        <p><Link href={`/investigations?endpoint=${encodeURIComponent(row.id)}`}>Open the activity timeline</Link></p>
        {canAdmin ? (
          <form method="post" action="/api/v1/endpoints/pin" className="fields">
            <input type="hidden" name="tenantId" value={ctx.tenant.id} />
            <input type="hidden" name="endpointId" value={row.id} />
            <label className="field">Endpoint uninstall PIN override<input name="pin" type="password" minLength={6} maxLength={64} autoComplete="new-password" /></label>
            <button className="button" type="submit">Save endpoint PIN</button>
          </form>
        ) : null}
        {canAdmin ? (
          <form method="post" action="/api/v1/endpoints/revoke">
            <input type="hidden" name="tenantId" value={ctx.tenant.id} />
            <input type="hidden" name="endpointId" value={row.id} />
            <button className="button copper" type="submit">Revoke this computer</button>
          </form>
        ) : <p className="note">Revoking a computer is limited to administrators.</p>}
      </section>
      <section className="card stack">
        <h2>Patch & software</h2>
        {(() => {
          const inventory = ctx.service.patchInventory(ctx.tenant.id, row.id);
          const history = ctx.service.patchJobHistory(ctx.tenant.id, row.id);
          if (!inventory) return <p className="note">No patch inventory has been reported yet.</p>;
          return (
            <>
              <p>Missing critical {inventory.missingCriticalPatches}. Missing important {inventory.missingImportantPatches}. Outdated apps {inventory.outdatedApps}. Reboot pending: {inventory.rebootPending ? "yes" : "no"}.</p>
              <p className="note">Collected {inventory.collectedAt || "—"}.</p>
              <table>
                <thead><tr><th>Product</th><th>Version</th><th>Publisher</th></tr></thead>
                <tbody>{inventory.apps.slice(0, 25).map((app) => <tr key={`${app.name}-${app.version}`}><td>{app.name}</td><td>{app.version}</td><td>{app.publisher}</td></tr>)}</tbody>
              </table>
              <table>
                <thead><tr><th>KB</th><th>Title</th><th>Severity</th></tr></thead>
                <tbody>{inventory.osUpdates.slice(0, 15).map((item) => <tr key={item.kb + item.title}><td>{item.kb}</td><td>{item.title}</td><td>{item.severity}</td></tr>)}</tbody>
              </table>
              {history.length ? <p className="note">Last job {history[0].status} at {history[0].at.slice(0, 16).replace("T", " ")}.</p> : <p className="note">No patch jobs have run on this computer yet.</p>}
              {ctx.viewer.role === "admin" || ctx.viewer.mode !== "entra" ? (
                <div className="spread">
                  <form method="post" action="/api/v1/patches/jobs">
                    <input type="hidden" name="tenantId" value={ctx.tenant.id} />
                    <input type="hidden" name="kind" value="scan" />
                    <input type="hidden" name="endpointId" value={row.id} />
                    <button className="button" type="submit">Scan Now</button>
                  </form>
                  <form method="post" action="/api/v1/patches/jobs">
                    <input type="hidden" name="tenantId" value={ctx.tenant.id} />
                    <input type="hidden" name="kind" value="patch" />
                    <input type="hidden" name="mode" value="winget" />
                    <input type="hidden" name="endpointId" value={row.id} />
                    <button className="button" type="submit">Patch Now</button>
                  </form>
                </div>
              ) : null}
            </>
          );
        })()}
      </section>
      <section className="card stack">
        <h2>Connected USB devices</h2>
        {devices.length === 0 ? <p className="note">No USB devices have been reported for this computer.</p> : (
          <table>
            <thead><tr><th>Device</th><th>IDs</th><th>Last result</th><th></th></tr></thead>
            <tbody>
              {devices.map((device) => (
                <tr key={device.id}>
                  <td>{device.name || "USB device"}<div className="note">{device.className}</div></td>
                  <td className="mono">{device.vendorId}:{device.productId}<div className="note">{device.serial}</div></td>
                  <td>{device.lastDecision || "Seen"}</td>
                  <td><AddToPolicy tenantId={ctx.tenant.id} policies={policyOptions} readOnly={ctx.viewer.role === "auditor" || !ctx.access.permissions.includes("policy:write")} device={{ vendorId: device.vendorId, productId: device.productId, serial: device.serial, className: device.className, name: device.name }} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
      <section className="card">
        <h2>Recent activity</h2>
        <p className="note">Showing {events.length} events. <a href={`/investigations?endpoint=${encodeURIComponent(row.id)}`}>The timeline has the rest.</a></p>
        {events.length === 0 ? <p className="note">No events yet.</p> : (
          <div className="table-scroll" tabIndex={0} role="region" aria-label="Recent activity">
          <table>
            <thead><tr><th>When</th><th>What</th><th>Device</th><th>Policy / rule</th><th>Detail</th></tr></thead>
            <tbody>
              {events.map((event) => <tr key={event.hash}><td>{event.recordedAt.slice(0, 16).replace("T", " ")}</td><td>{event.type}{(event.repeatCount || 1) > 1 ? ` ×${event.repeatCount}` : ""}</td><td>{deviceLabel(event)}</td><td>{policyRuleLabel(event, policies)}</td><td>{event.detail}</td></tr>)}
            </tbody>
          </table>
          </div>
        )}
      </section>
    </div>
  );
}
