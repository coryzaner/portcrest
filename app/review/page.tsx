import { ReviewBoard, type ReviewRecord } from "../../components/ops/queues";
import { Button } from "../../components/ui/button";
import { consoleLock, loadConsole, ready } from "../lib/context";
import { PRECEDENCE } from "../../src/access";

export default async function ReviewPage({ searchParams }: { searchParams: Promise<{ campaign?: string }> }) {
  const ctx = await loadConsole();
  if (!ready(ctx)) return null;
  const locked = consoleLock(ctx, "operator");
  if (locked) return <p className="lede">{locked}</p>;
  const query = await searchParams;
  const { campaigns } = ctx.service.reviewState(ctx.tenant.id);
  const open = campaigns.find((campaign) => campaign.status === "open");
  const selected = campaigns.find((campaign) => campaign.id === query.campaign) || open;
  const download = `tenant=${encodeURIComponent(ctx.tenant.id)}`;
  const readOnly = ctx.viewer.role === "auditor";
  const reviewRows: ReviewRecord[] = (selected?.items || []).map((item) => ({
    id: item.id, person: item.person, upn: item.upn, sourceLabel: item.sourceLabel, access: item.access, decision: item.decision, reason: item.reason, reviewer: item.reviewer, groupOwner: item.groupOwner,
  }));
  return (
    <div className="stack">
      <div className="spread">
        <div>
          <h1>Access review</h1>
          <p className="lede">Certify each person who can use USB storage through a group, an exception, or temporary access. {PRECEDENCE}</p>
        </div>
        <Button variant="outline" asChild><a href={`/api/v1/review.csv?${download}`}>Download evidence</a></Button>
      </div>
      {campaigns.length > 0 ? (
        <form className="fields" method="get">
          <label className="field">Past and open reviews
            <select name="campaign" defaultValue={selected?.id || ""}>
              {campaigns.map((campaign) => <option key={campaign.id} value={campaign.id}>{campaign.name} · {campaign.status}</option>)}
            </select>
          </label>
          <div className="field"><span>Show</span><button className="button" type="submit">Open</button></div>
        </form>
      ) : null}
      {!open ? (
        <form className="card stack" method="post" action="/api/v1/reviews/start">
          <input type="hidden" name="tenantId" value={ctx.tenant.id} />
          <h2>Start a review</h2>
          <p className="note">A review stays open for 90 days. Auto-revoke stays off until an administrator turns it on. Closing a review does not hide this form.</p>
          <input type="hidden" name="autoRevoke" value="0" />
          <label className="check"><input type="checkbox" name="autoRevoke" value="1" /> Revoke when the due date passes with no answer</label>
          <div><Button type="submit" disabled={readOnly}>{readOnly ? "Start quarterly review (read only)" : "Start quarterly review"}</Button></div>
        </form>
      ) : null}
      {selected ? (
        <section className="card stack">
          <div className="spread">
            <h2>{selected.name}</h2>
            <span className="pill quiet">{selected.status === "open" ? "Open" : "Closed"} · due {selected.dueAt.slice(0, 10)}</span>
          </div>
          <ReviewBoard rows={reviewRows} tenantId={ctx.tenant.id} campaignId={selected.id} openCampaign={selected.status === "open"} readOnly={readOnly} />
        </section>
      ) : null}
    </div>
  );
}
