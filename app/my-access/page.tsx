import { loadConsole, ready } from "../lib/context";

export default async function MyAccessPage() {
  const ctx = await loadConsole();
  if (!ready(ctx)) return null;
  const rows = ctx.service.myAccess(ctx.tenant.id, { label: ctx.viewer.label, kind: ctx.viewer.kind, memberId: ctx.viewer.memberId, email: ctx.viewer.email, stage: ctx.viewer.stage, role: ctx.viewer.role });
  return (
    <div className="stack">
      <div>
        <h1>My access</h1>
        <p className="lede">Requests made for your account, including ones that are waiting, active, or finished.</p>
      </div>
      {rows.length === 0 ? <div className="empty"><h2>No requests</h2><p>Ask from the computer when a drive is blocked. The request is routed to your manager.</p></div> : (
        <div className="card">
          <table>
            <thead><tr><th>Device</th><th>Computer</th><th>Status</th><th>Until</th></tr></thead>
            <tbody>
              {rows.map((row) => (
                <tr key={row.id}>
                  <td>{row.deviceName}<div className="note">{row.reason}</div></td>
                  <td>{row.hostname}</td>
                  <td>{row.status}</td>
                  <td>{row.expiresAt ? row.expiresAt.slice(0, 16).replace("T", " ") : "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
