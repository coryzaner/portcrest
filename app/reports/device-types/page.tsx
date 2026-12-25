import { consoleLock, loadConsole, ready } from "../../lib/context";
import { DEVICE_TYPE_CLASSES } from "../../../src/usb-ids";

export default async function DeviceTypesPage({ searchParams }: { searchParams: Promise<{ class?: string }> }) {
  const ctx = await loadConsole();
  if (!ready(ctx)) return null;
  const locked = consoleLock(ctx, "operator");
  if (locked) return <p className="lede">{locked}</p>;
  const query = await searchParams;
  const rows = ctx.service.deviceTypeView(ctx.tenant.id, query.class || "");
  return (
    <div className="stack">
      <div className="spread">
        <div>
          <h1>Device type report</h1>
          <p className="lede">USB peripherals seen across the fleet, grouped by class, vendor, and serial.</p>
        </div>
        <a className="button" href={`/api/v1/reports/device-types.csv?tenant=${encodeURIComponent(ctx.tenant.id)}&class=${encodeURIComponent(query.class || "")}`}>Export CSV</a>
      </div>
      <form className="fields" method="get">
        <label className="field">Device class
          <select name="class" defaultValue={query.class || ""}>
            <option value="">All classes</option>
            {DEVICE_TYPE_CLASSES.map((item) => <option key={item} value={item}>{item}</option>)}
          </select>
        </label>
        <div className="field"><span>Filter</span><button className="button" type="submit">Show</button></div>
      </form>
      <section className="card">
        {rows.length === 0 ? <p className="note">No USB devices match this filter.</p> : (
          <table>
            <thead><tr><th>Device</th><th>Class</th><th>VID:PID</th><th>Serial</th><th>Endpoints</th><th>Mounts</th><th>Blocks</th><th>Last seen</th></tr></thead>
            <tbody>
              {rows.map((row) => (
                <tr key={row.key}>
                  <td>{row.friendlyName}</td>
                  <td>{row.classLabel}</td>
                  <td className="mono">{row.vendorId}:{row.productId}</td>
                  <td className={row.serialLabel === "No serial" ? "note" : "mono"}>{row.serialLabel}</td>
                  <td>{row.endpointCount}</td>
                  <td>{row.mounts}</td>
                  <td>{row.blocks > 0 ? <span className="pill stop">{row.blocks}</span> : row.blocks}</td>
                  <td>{row.lastSeen ? row.lastSeen.replace("T", " ").slice(0, 16) : "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </div>
  );
}
