import Link from "next/link";
import { Button } from "../components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "../components/ui/card";
import { BlockedTrendChart, ExceptionAgeChart, JitRatioChart } from "../components/ops/charts";
import { DashboardKpis } from "../components/ops/dashboard-kpis";
import { RecentActivity } from "../components/ops/recent-activity";
import { consoleLock, loadConsole, ready } from "./lib/context";

export default async function HomePage() {
  const ctx = await loadConsole();
  if (!ready(ctx)) return null;
  const locked = consoleLock(ctx, "operator");
  if (locked) return <p className="lede">{locked}</p>;
  const home = ctx.service.home(ctx.tenant.id);
  const summary = ctx.service.executive(ctx.tenant.id, "30d");
  const ops = home.operations;
  const blockedAttempts = summary.blockedByDay.reduce((sum, row) => sum + row.count, 0);
  return (
    <div className="stack">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <p className="text-[11px] font-semibold uppercase tracking-[0.18em] text-primary">Device access governance</p>
          <h1 className="mt-1 text-3xl font-semibold tracking-tight">{ctx.tenant.name} overview</h1>
          <p className="lede">Fleet coverage, endpoint health, and blocked activity for this organization.</p>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button asChild><Link href="/onboarding">Getting started</Link></Button>
          <Button variant="outline" asChild><Link href="/reports/coverage">Coverage report</Link></Button>
          <Button variant="outline" asChild><a href={`/api/v1/reports/compliance.json?tenant=${encodeURIComponent(ctx.tenant.id)}`}>Compliance JSON</a></Button>
          <Button variant="outline" asChild><a href={`/api/v1/reports.csv?tenant=${encodeURIComponent(ctx.tenant.id)}`}>Compliance CSV</a></Button>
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
      <DashboardKpis
        activeEndpoints={ops.fleet.activeEndpoints}
        agentsBehind={ops.fleet.agentsBehind}
        latestVersion={ops.fleet.latestVersion}
        pendingJit={ops.fleet.pendingJit}
        activeJit={ops.fleet.activeJit}
      />
      <p className="note">Health: {ops.health.online} online · {ops.health.stale} stale · {ops.health.offline} offline · {ops.drift} agents behind {ops.latestVersion} · {ops.detections7d} detections in 7 days · coverage {ops.coverage.enrolled} / {ops.coverage.directoryDevices} ({ops.coverage.coveragePct}%) · {blockedAttempts} blocked in 30 days</p>
      <section className="grid gap-3 lg:grid-cols-3">
        <Card><CardHeader><CardTitle>Exception age burn-down</CardTitle></CardHeader><CardContent><ExceptionAgeChart rows={summary.standing} /></CardContent></Card>
        <Card><CardHeader><CardTitle>JIT vs standing access</CardTitle></CardHeader><CardContent><JitRatioChart jit={summary.jit} standing={summary.standingTotal} /></CardContent></Card>
        <Link href="/investigations" className="blocked-attempts-link" aria-label="Open investigations for blocked attempts">
          <Card className="blocked-attempts-card"><CardHeader className="relative"><CardTitle>Blocked attempts</CardTitle><span className="stat-cue" aria-hidden="true">→</span></CardHeader><CardContent><BlockedTrendChart rows={summary.blockedByDay} /></CardContent></Card>
        </Link>
      </section>
      <section className="grid split">
        <article className="card stack">
          <h2>Setup progress</h2>
          <ul className="space-y-2 text-sm p-0 m-0 list-none">
            {home.checklist.map((item) => (
              <li key={item.id} className="flex items-start gap-2">
                <span aria-hidden="true" className={item.done ? "mt-0.5 inline-flex h-4 w-4 items-center justify-center rounded-sm border border-[#1f7f70] bg-[#0f3d36] text-[10px] text-[#d8fff6]" : "mt-0.5 inline-flex h-4 w-4 rounded-sm border border-[#8296b0] bg-[#0d192b]"}>{item.done ? "✓" : ""}</span>
                <Link href={item.href}>{item.label}</Link>
                <span className="sr-only">{item.done ? "Complete" : "Incomplete"}</span>
              </li>
            ))}
            <li className="note">Directory connector: {home.directory.status.replace("_", " ")}</li>
          </ul>
          <p className="note">{home.chain.intact ? `Audit log checks out (${home.chain.checked} ${home.chain.checked === 1 ? "row" : "rows"}).` : `Audit log needs attention: ${home.chain.reason}`}</p>
        </article>
        <article className="card stack">
          <div className="spread"><h2>Recent activity</h2><Link href="/reports">Open the log</Link></div>
          {home.recent.length === 0 ? <p className="note">Nothing has been recorded yet.</p> : (
            <RecentActivity rows={home.recent.map((event) => ({ hash: event.hash, type: event.type, decision: event.decision, detail: event.detail, deviceName: event.deviceName, className: event.class, recordedAt: event.recordedAt, vendorId: event.vendorId, productId: event.productId, policyName: event.policyName, ruleName: event.ruleName, repeatCount: event.repeatCount }))} />
          )}
        </article>
      </section>
    </div>
  );
}
