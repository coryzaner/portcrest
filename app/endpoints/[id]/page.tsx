import Link from "next/link";
import { notFound } from "next/navigation";
import { EndpointPolicyForm } from "../../../components/EndpointPolicyForm";
import { QuickActions } from "../../../components/QuickActions";
import { consoleLock, loadConsole, ready } from "../../lib/context";
import { ago, policyMode } from "../../lib/text";

export default async function EndpointPage({ params }: { params: Promise<{ id: string }> }) {
  const ctx = await loadConsole();
  if (!ready(ctx)) return null;
  const locked = consoleLock(ctx, "operator");
  if (locked) return <p className="lede">{locked}</p>;
  const { id } = await params;
  const row = ctx.service.endpoints(ctx.tenant.id).find((item) => item.id === id);
  if (!row) notFound();
  const events = ctx.service.investigations(ctx.tenant.id, { endpoint: id, limit: 25 }).events;
  const directory = ctx.store.getDirectory(ctx.tenant.id);
  const user = (directory?.users || []).find((item) => item.upn && row.consoleUser.includes(item.upn));
  const canAdmin = ctx.viewer.role === "admin" || ctx.viewer.mode !== "entra";
  const policies = ctx.service.policies(ctx.tenant.id).policies.filter((policy) => !policy.archived).map((policy) => ({
    id: policy.id,
    name: policy.name,
    mode: policyMode(policy.document.storage.defaultAccess).label,
  }));
  const current = policies.find((policy) => policy.id === (row.assignedPolicyId || row.expectedPolicyId));
  return (
    <div className="stack">
      <div>
        <p className="note"><Link href="/endpoints">Endpoints</Link> · {row.id}</p>
        <h1>{row.hostname}</h1>
        <p className="lede">{row.os} {row.osVersion}. Last seen {ago(row.lastSeenAt)}. {row.online ? "Online" : "Offline"}.</p>
      </div>
      <section className="card stack">
        <h2>Policy on this endpoint</h2>
        <p>Currently using <strong>{current?.name || "no policy"}</strong>{current ? ` · ${current.mode}` : ""}. {row.assignedPolicyId ? "This computer has a policy assigned directly." : "This computer is using automatic matching."}</p>
        <QuickActions tenantId={ctx.tenant.id} readOnly={ctx.viewer.role === "auditor"} kind="endpoint" endpointId={row.id} />
        <EndpointPolicyForm
          tenantId={ctx.tenant.id}
          endpointId={row.id}
          currentPolicyId={row.assignedPolicyId || ""}
          policies={policies}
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
      <section className="card">
        <h2>Recent activity</h2>
        <p className="note">Showing {events.length} events. The timeline has the rest.</p>
        {events.length === 0 ? <p className="note">No events yet.</p> : (
          <table>
            <thead><tr><th>When</th><th>What</th><th>Detail</th></tr></thead>
            <tbody>
              {events.map((event) => <tr key={event.hash}><td>{event.recordedAt.slice(0, 16).replace("T", " ")}</td><td>{event.type}</td><td>{event.detail}</td></tr>)}
            </tbody>
          </table>
        )}
      </section>
    </div>
  );
}
