import { DeadLetterTable } from "../../components/ops/queues";
import { SiemDestinations } from "../../components/ops/siem-destinations";
import { Button } from "../../components/ui/button";
import { consoleLock, loadConsole, ready } from "../lib/context";

export default async function IntegrationsPage() {
  const ctx = await loadConsole();
  if (!ready(ctx)) return null;
  const locked = consoleLock(ctx, "operator");
  if (locked) return <p className="lede">{locked}</p>;
  const status = ctx.service.siemStatus(ctx.tenant.id);
  const readOnly = ctx.viewer.role === "auditor";
  return (
    <div className="stack">
      <div>
        <h1>Integrations</h1>
        <p className="lede">Configure a SIEM or webhook destination, then send a test event. Delivery retries in the background. Dead letters stay here until you replay them.</p>
      </div>
      <SiemDestinations tenantId={ctx.tenant.id} readOnly={readOnly} destinations={status.destinations} />
      <section className="grid stats">
        <article className="card stat"><strong>{status.pending}</strong><span>Pending</span></article>
        <article className="card stat"><strong>{status.retrying}</strong><span>Retrying</span></article>
        <article className="card stat"><strong>{status.dead}</strong><span>Dead</span></article>
        <article className="card stat"><strong>{status.sent}</strong><span>Sent</span></article>
      </section>
      <p className="note">Last success {status.lastSuccess || "none yet"}.</p>
      <div className="row">
        <form method="post" action="/api/v1/siem/retry"><input type="hidden" name="tenantId" value={ctx.tenant.id} /><Button type="submit" disabled={readOnly}>{readOnly ? "Replay dead letters (read only)" : "Replay dead letters"}</Button></form>
        <form method="post" action="/api/v1/siem/test"><input type="hidden" name="tenantId" value={ctx.tenant.id} /><Button variant="outline" type="submit" disabled={readOnly}>{readOnly ? "Send a test event (read only)" : "Send a test event"}</Button></form>
      </div>
      <section className="card">
        <h2>Dead letters</h2>
        <DeadLetterTable rows={status.deadLetters} />
      </section>
    </div>
  );
}
