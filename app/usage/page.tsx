import { InsightsBoard } from "../../components/ops/insights-board";
import { consoleLock, loadConsole, ready } from "../lib/context";
import { windowDays } from "../../src/wave2";
import { usbChartLabel, usbIdPair } from "../../src/usb-ids";

export default async function UsagePage({ searchParams }: { searchParams: Promise<{ from?: string; to?: string; user?: string; view?: string; window?: string }> }) {
  const ctx = await loadConsole();
  if (!ready(ctx)) return null;
  const locked = consoleLock(ctx, "operator");
  if (locked) return <p className="lede">{locked}</p>;
  const query = await searchParams;
  const report = ctx.service.usageReport(ctx.tenant.id, { from: query.from || "", to: query.to || "", user: query.user || "" });
  const exportQuery = new URLSearchParams({ tenant: ctx.tenant.id, from: query.from || "", to: query.to || "", user: query.user || "" });
  const insights = ctx.service.insightView(ctx.tenant.id, windowDays(query.window));
  return (
    <div className="stack">
      <div className="spread">
        <div>
          <h1>Usage</h1>
          <p className="lede">Who used a USB drive, on which computer, and whether it was read or write. Drive capacity is the size of the volume the agent saw. It is not bytes transferred, and it does not list files.</p>
        </div>
        <div className="row">
          <a className="button" href={`/api/v1/usage.csv?${exportQuery.toString()}`}>Export CSV</a>
          <a className="button ghost" href="/usage?view=insights">Unused permissions, top devices, anomalies</a>
        </div>
      </div>
      <form className="fields" method="get">
        <label className="field">From<input type="date" name="from" defaultValue={query.from || ""} /></label>
        <label className="field">To<input type="date" name="to" defaultValue={query.to || ""} /></label>
        <label className="field">Person<input name="user" defaultValue={query.user || ""} placeholder="user@example.com" /></label>
        <div className="field"><span>Filter</span><button className="button" type="submit">Show</button></div>
      </form>
      <section className="card">
        <h2>Top people</h2>
        {report.top.length === 0 ? <p className="note">No USB storage use in this range.</p> : (
          <table>
            <thead><tr><th>Person</th><th>Uses</th><th>Drive capacity</th></tr></thead>
            <tbody>
              {report.top.map((row) => (
                <tr key={row.user}><td>{row.user}</td><td>{row.count}</td><td>{row.bytes}</td></tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
      <section className="card">
        <h2>Activity</h2>
        {report.rows.length === 0 ? <p className="note">Nothing matched.</p> : (
          <table>
            <thead><tr><th>When</th><th>Person</th><th>Computer</th><th>Drive</th><th>Access</th></tr></thead>
            <tbody>
              {report.rows.slice(0, 100).map((row) => (
                <tr key={row.id}>
                  <td>{row.at.replace("T", " ").slice(0, 16)}</td>
                  <td>{row.user}</td>
                  <td>{row.computer}</td>
                  <td>{usbChartLabel({ vendorId: row.vendorId, productId: row.productId })}<div className="note mono">{usbIdPair(row.vendorId, row.productId)} · {row.serial || "No serial"} · drive capacity {row.bytes} bytes</div></td>
                  <td>{row.access === "write" ? "Read and write" : "Read"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
      <p className="note">Showing {Math.min(report.rows.length, 100)} of {report.rows.length}. Download the CSV for the full filter. Scheduled email export is not available.</p>
      <InsightsBoard tenantId={ctx.tenant.id} readOnly={ctx.viewer.role === "auditor"} windowDays={insights.windowDays} unused={insights.unused} unusedState={insights.unusedState} top={insights.top} anomalies={insights.anomalies} />
    </div>
  );
}
