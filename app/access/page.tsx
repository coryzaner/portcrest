import { consoleLock, loadConsole, ready } from "../lib/context";
import { accessList } from "../../src/service";
import { ago } from "../lib/text";
import { pageOf } from "../../src/paging";
import { BreakGlassForm } from "../../components/BreakGlassForm";

export default async function AccessPage({ searchParams }: { searchParams: Promise<{ issued?: string; q?: string; cursor?: string }> }) {
  const ctx = await loadConsole();
  if (!ready(ctx)) return null;
  const locked = consoleLock(ctx, "operator");
  if (locked) return <p className="lede">{locked}</p>;
  const query = await searchParams;
  const issued = query.issued || "";
  const fresh = issued ? ctx.store.getGrant(issued) : undefined;
  const showCode = Boolean(fresh && fresh.status === "approved" && fresh.approver === ctx.viewer.label && Date.now() - Date.parse(fresh.decidedAt) < 10 * 60_000);
  const grants = accessList(ctx.store, ctx.tenant.id);
  const history = pageOf(grants.filter((grant) => grant.status !== "pending"), { q: query.q, cursor: query.cursor, limit: 25 }, (grant) => grant.id, (grant) => `${grant.subjectUpn} ${grant.deviceName} ${grant.hostname} ${grant.status}`);
  const directory = ctx.store.getDirectory(ctx.tenant.id);
  const waiting = grants.filter((grant) => grant.status === "pending");
  return (
    <div className="stack">
      <div>
        <h1>Temporary access</h1>
        <p className="lede">Temporary access is a time-boxed exception for one person. It needs that person, a reason, and an end time. An explicit deny still wins. If the computer is offline, read them the code. The code is not stored in the audit log.</p>
      </div>
      <BreakGlassForm tenantId={ctx.tenant.id} endpoints={ctx.service.endpoints(ctx.tenant.id).map((row) => ({ id: row.id, hostname: row.hostname }))} readOnly={ctx.viewer.role === "auditor"} />
      {waiting.length === 0 ? (
        <div className="empty">
          <h2>No one is waiting</h2>
          <p>When a blocked device is needed, the person at the computer requests access with a reason. You will see it here.</p>
        </div>
      ) : waiting.map((grant) => (
        <article className="card stack" key={grant.id}>
          <div className="spread">
            <h2>{grant.deviceName} on {grant.hostname}</h2>
            <span className="pill wait">Waiting · {grant.minutes} min requested</span>
          </div>
          <p>{grant.reason}</p>
          <p className="note">{grant.subjectUpn || grant.subjectSid || "No person named"} · {ago(grant.requestedAt)} · {grant.vendorId}:{grant.productId} {grant.serial}{riskLabel(directory?.users || [], grant.subjectUpn || "")}</p>
          {!ctx.access.permissions.includes("approvals:decide") ? <p className="note">This account can review requests and cannot approve them.</p> : (
          <div className="row">
            <form method="post" action="/api/v1/grants/approve">
              <input type="hidden" name="tenantId" value={ctx.tenant.id} />
              <input type="hidden" name="grantId" value={grant.id} />
              <button className="button" type="submit">Approve</button>
            </form>
            <form method="post" action="/api/v1/grants/deny">
              <input type="hidden" name="tenantId" value={ctx.tenant.id} />
              <input type="hidden" name="grantId" value={grant.id} />
              <button className="button copper" type="submit">Deny</button>
            </form>
          </div>
          )}
        </article>
      ))}
      {showCode && fresh ? (
        <section className="card">
          <h2>Read this code once</h2>
          <p>Only you can see this code, and only for a few minutes. Read it to the person at the computer if that computer is offline.</p>
          <p className="mono">{fresh.code}</p>
        </section>
      ) : null}
      <section className="card">
        <h2>Earlier requests</h2>
        <form className="fields" method="get">
          <label className="field">Search<input name="q" defaultValue={query.q || ""} placeholder="user@example.com" /></label>
          <div className="field"><span>Filter</span><button className="button" type="submit">Show</button></div>
        </form>
        <p className="note">Showing {history.rows.length ? history.start + 1 : 0}–{history.start + history.rows.length} of {history.total}.</p>
        {history.rows.length === 0 ? <p className="note">None yet.</p> : (
          <table>
            <thead><tr><th>Device</th><th>Person</th><th>Status</th></tr></thead>
            <tbody>
              {history.rows.map((grant) => (
                <tr key={grant.id}>
                  <td>{grant.deviceName}<div className="note">{grant.hostname} · {grant.reason}</div></td>
                  <td>{grant.subjectUpn || grant.subjectSid || "—"}<div className="note">{grant.expiresAt ? `Until ${grant.expiresAt.slice(0, 16).replace("T", " ")}` : ""}</div></td>
                  <td>{grant.status === "approved" ? "Approved" : grant.status === "denied" ? "Denied" : "Expired"}<div className="note">{grant.approver}</div>{grant.status === "approved" && ctx.access.permissions.includes("approvals:decide") ? (
                    <form method="post" action="/api/v1/grants/revoke">
                      <input type="hidden" name="tenantId" value={ctx.tenant.id} />
                      <input type="hidden" name="grantId" value={grant.id} />
                      <input type="hidden" name="reason" value="Revoked from Temporary Access" />
                      <button className="button copper" type="submit">Revoke</button>
                    </form>
                  ) : null}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {history.next ? <p><a href={`/access?q=${encodeURIComponent(query.q || "")}&cursor=${encodeURIComponent(history.next)}`}>Next page</a></p> : null}
      </section>
    </div>
  );
}

function riskLabel(users: { upn: string; riskLevel?: string }[], upn: string) {
  const level = users.find((user) => user.upn.toLowerCase() === upn.toLowerCase())?.riskLevel;
  return level && level !== "none" ? ` · ${level} risk` : "";
}
