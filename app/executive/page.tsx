import { Card, CardContent, CardHeader, CardTitle } from "../../components/ui/card";
import { BlockedTrendChart, ExceptionAgeChart, JitRatioChart, RankChart } from "../../components/ops/charts";
import { RangeSelect } from "../../components/ops/range-select";
import { consoleLock, loadConsole, ready } from "../lib/context";

export default async function ExecutivePage({ searchParams }: { searchParams: Promise<{ range?: string }> }) {
  const ctx = await loadConsole();
  if (!ready(ctx)) return null;
  const locked = consoleLock(ctx, "operator");
  if (locked) return <p className="lede">{locked}</p>;
  if (ctx.viewer.role !== "admin" && ctx.viewer.mode === "entra") {
    return <p className="lede">The executive view is for administrators.</p>;
  }
  const range = (await searchParams).range || "30d";
  const summary = ctx.service.executive(ctx.tenant.id, range);
  return (
    <div className="stack">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Executive summary</h1>
          <p className="lede">Standing exceptions, temporary access, approval time, and blocked attempts. The numbers are computed on the server.</p>
        </div>
        <RangeSelect value={range === "24h" || range === "7d" || range === "90d" ? range : "30d"} />
      </div>
      <section className="grid stats">
        <article className="card stat"><strong>{summary.fleet.activeEndpoints}</strong><span>Active endpoints</span></article>
        <article className="card stat"><strong>{summary.fleet.agentsBehind}</strong><span>Agents behind {summary.fleet.latestVersion}</span></article>
        <article className="card stat"><strong>{summary.fleet.pendingJit}</strong><span>Pending JIT grants</span></article>
        <article className="card stat"><strong>{summary.fleet.activeJit}</strong><span>Active JIT grants</span></article>
      </section>
      <section className="grid stats">
        <article className="card stat"><strong>{summary.standingTotal}</strong><span>Standing exceptions</span></article>
        <article className="card stat"><strong>{summary.jit}</strong><span>JIT requests in range</span></article>
        <article className="card stat"><strong>{Math.round(summary.jitRatio * 100)}%</strong><span>JIT share of access</span></article>
        <article className="card stat"><strong>{summary.approval.medianMinutes ?? "—"}</strong><span>Median approval minutes</span></article>
      </section>
      <section className="grid gap-3 lg:grid-cols-3">
        <Card><CardHeader><CardTitle>Exception age burn-down</CardTitle></CardHeader><CardContent><ExceptionAgeChart rows={summary.standing} /></CardContent></Card>
        <Card><CardHeader><CardTitle>JIT vs standing access</CardTitle></CardHeader><CardContent><JitRatioChart jit={summary.jit} standing={summary.standingTotal} /></CardContent></Card>
        <Card><CardHeader><CardTitle>Blocked attempts</CardTitle></CardHeader><CardContent><BlockedTrendChart rows={summary.blockedByDay} /></CardContent></Card>
      </section>
      <section className="grid gap-3 lg:grid-cols-2">
        <Card><CardHeader><CardTitle>Top people by blocks</CardTitle></CardHeader><CardContent><RankChart rows={summary.topUsers} name="Blocks" /></CardContent></Card>
        <Card><CardHeader><CardTitle>Top computers by blocks</CardTitle></CardHeader><CardContent><RankChart rows={summary.topEndpoints} name="Blocks" /></CardContent></Card>
      </section>
      <article className="card">
        <h2>Reviews</h2>
        <p className="note">Open {summary.reviews.open}, closed {summary.reviews.closed}, certified {summary.reviews.certified}, revoked {summary.reviews.revoked}, waiting {summary.reviews.pending}. p90 approval {summary.approval.p90Minutes ?? "—"} minutes.</p>
      </article>
    </div>
  );
}
