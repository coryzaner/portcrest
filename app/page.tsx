import Link from "next/link";
import { Button } from "../components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "../components/ui/card";
import { BlockedTrendChart, ExceptionAgeChart, JitRatioChart } from "../components/ops/charts";
import { consoleLock, loadConsole, ready } from "./lib/context";
import { ago } from "./lib/text";

export default async function HomePage() {
  const ctx = await loadConsole();
  if (!ready(ctx)) return null;
  const locked = consoleLock(ctx, "operator");
  if (locked) return <p className="lede">{locked}</p>;
  const home = ctx.service.home(ctx.tenant.id);
  const summary = ctx.service.executive(ctx.tenant.id, "30d");
  return (
    <div className="stack">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <p className="text-[11px] font-semibold uppercase tracking-[0.18em] text-primary">Device access governance</p>
          <h1 className="mt-1 text-3xl font-semibold tracking-tight">{ctx.tenant.name} overview</h1>
          <p className="lede">Monitor enrolled endpoints, investigate blocked devices and manage access requests.</p>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button asChild><Link href="/onboarding">Getting started</Link></Button>
          <Button variant="outline" asChild><Link href="/setup">Set up a computer</Link></Button>
        </div>
      </div>
      {!home.setupDismissed ? (
        <section className="guide">
          <div className="spread">
            <h2>Get your workspace ready</h2>
            <form method="post" action="/api/v1/setup/dismiss">
              <input type="hidden" name="tenantId" value={ctx.tenant.id} />
              <Button variant="outline" type="submit">Hide this guide</Button>
            </form>
          </div>
          <ol className="mt-3 list-decimal space-y-2 pl-5 text-sm">
            <li><Link href="/policies">Start with policy design.</Link> Review the default posture and model which groups or devices should be allowed.</li>
            <li><Link href="/setup">Create an enrollment token</Link> and install the agent on a computer.</li>
            <li><Link href="/onboarding">Open the onboarding wizard</Link> for guided identity, policy and endpoint setup.</li>
            <li><Link href="/connectors">Open Connectors</Link> when a policy should follow a group, Purview label, or SIEM destination.</li>
          </ol>
        </section>
      ) : null}
      <section className="grid stats">
        <article className="card stat"><strong>{home.counts.computers}</strong><span>Enrolled computers</span></article>
        <article className="card stat"><strong>{home.counts.online}</strong><span>Seen in past 15 minutes</span></article>
        <article className="card stat"><strong>{home.counts.blocked}</strong><span>Devices last blocked</span></article>
        <article className="card stat"><strong>{home.counts.waiting}</strong><span>Pending approvals</span></article>
      </section>
      <section className="grid gap-3 lg:grid-cols-3">
        <Card><CardHeader><CardTitle>Exception age burn-down</CardTitle></CardHeader><CardContent><ExceptionAgeChart rows={summary.standing} /></CardContent></Card>
        <Card><CardHeader><CardTitle>JIT vs standing access</CardTitle></CardHeader><CardContent><JitRatioChart jit={summary.jit} standing={summary.standingTotal} /></CardContent></Card>
        <Card><CardHeader><CardTitle>Blocked attempts</CardTitle></CardHeader><CardContent><BlockedTrendChart rows={summary.blockedByDay} /></CardContent></Card>
      </section>
      <section className="grid split">
        <article className="card stack">
          <h2>Setup progress</h2>
          <ul className="space-y-1 text-sm">
            {home.checklist.map((item) => <li key={item.id}><Link href={item.href}>{item.done ? "Done" : "To do"}: {item.label}</Link></li>)}
            <li className="note">Directory connector: {home.directory.status.replace("_", " ")}</li>
          </ul>
          <p className="note">{home.chain.intact ? `Audit log checks out (${home.chain.checked} ${home.chain.checked === 1 ? "row" : "rows"}).` : `Audit log needs attention: ${home.chain.reason}`}</p>
        </article>
        <article className="card stack">
          <div className="spread"><h2>Recent activity</h2><Link href="/reports">Open the log</Link></div>
          {home.recent.length === 0 ? <p className="note">Nothing has been recorded yet.</p> : (
            <ul className="space-y-1 text-sm">
              {home.recent.map((event) => <li key={event.hash}>{event.deviceName || event.type} · {event.detail.length > 140 ? `${event.detail.slice(0, 140)}…` : event.detail} · <time dateTime={event.recordedAt} title={event.recordedAt}>{ago(event.recordedAt)}</time></li>)}
            </ul>
          )}
        </article>
      </section>
    </div>
  );
}
