import { consoleLock, loadConsole, ready } from "../lib/context";
import { ago } from "../lib/text";

export default async function ReportsPage({ searchParams }: { searchParams: Promise<{ q?: string; cursor?: string; from?: string; to?: string }> }) {
  const ctx = await loadConsole();
  if (!ready(ctx)) return null;
  const locked = consoleLock(ctx, "operator");
  if (locked) return <p className="lede">{locked}</p>;
  const queryParams = await searchParams;
  const chain = ctx.service.chainStatus(ctx.tenant.id);
  const eventCount = ctx.service.eventCount(ctx.tenant.id);
  const from = queryParams.from || "";
  const to = queryParams.to || "";
  const q = (queryParams.q || "").toLowerCase();
  let rangeError = "";
  let summary;
  try {
    summary = ctx.service.dashboard(ctx.tenant.id, { from, to }).summary;
  } catch (error) {
    rangeError = error instanceof Error ? error.message : "The date range could not be used.";
    summary = ctx.service.dashboard(ctx.tenant.id).summary;
  }
  const query = `tenant=${encodeURIComponent(ctx.tenant.id)}&from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`;
  let filtered: Awaited<ReturnType<typeof ctx.service.investigations>>["events"] = [];
  try {
    const page = ctx.service.investigations(ctx.tenant.id, { from, to, q: queryParams.q || "", limit: 200 });
    filtered = page.events;
  } catch (error) {
    rangeError = error instanceof Error ? error.message : rangeError;
    filtered = [];
  }
  void q;
  const start = Math.min(filtered.length, Math.max(0, Number(queryParams.cursor || 0) || 0));
  const page = filtered.slice(start, start + 50);
  const next = start + 50 < filtered.length ? String(start + 50) : "";
  return (
    <div className="stack">
      <div className="spread">
        <div>
          <h1>Reports</h1>
          <p className="lede">Blocks, scans, exceptions, temporary access, and policy changes are in the log. Explicit deny wins, then an exception that allows access, then a group rule, then the default.</p>
        </div>
        <div className="row">
          <a className="button" href={`/api/v1/reports.csv?${query}`}>Export CSV</a>
          <a className="button ghost" href={`/api/v1/reports.pdf?${query}`}>Report PDF</a>
          <a className="button ghost" href={`/api/v1/evidence.csv?${query}`}>Evidence CSV</a>
          <a className="button ghost" href={`/api/v1/evidence.pdf?${query}`}>Evidence PDF</a>
          <a className="button ghost" href={`/api/v1/evidence/pack.json?${query}&from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`}>Evidence pack (JSON)</a>
          <a className="button ghost" href={`/api/v1/evidence/pack.pdf?${query}&from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`}>Evidence pack (PDF)</a>
          <a className="button ghost" href="/scans">AV scans</a>
          <a className="button ghost" href="/insights">Usage insights</a>
          <a className="button ghost" href="/dlp">DLP events</a>
          <a className="button ghost" href="/reports/coverage">Coverage</a>
          <a className="button ghost" href="/reports/device-types">Device types</a>
          <a className="button ghost" href={`/api/v1/forensics.csv?tenant=${encodeURIComponent(ctx.tenant.id)}`}>File forensics CSV</a>
        </div>
      </div>
      <section className="card stack">
        <h2>File forensics</h2>
        <p className="note">SHA-256, filename, size, user, device serial, and time for files written to allowed removable media. Shadow copies stay bounded on the endpoint.</p>
        {ctx.service.forensicsView(ctx.tenant.id).length === 0 ? <p className="note">No file-forensics records yet.</p> : (
          <table>
            <thead><tr><th>When</th><th>File</th><th>SHA-256</th><th>Size</th><th>User</th><th>Serial</th><th>Computer</th></tr></thead>
            <tbody>
              {ctx.service.forensicsView(ctx.tenant.id).slice(0, 50).map((row) => (
                <tr key={row.id}><td>{row.timestamp.replace("T", " ").slice(0, 16)}</td><td>{row.name}</td><td className="mono">{row.sha256.slice(0, 16)}</td><td>{row.size}</td><td>{row.user}</td><td>{row.serial}</td><td>{row.hostname}</td></tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
      <section className="grid stats">
        <article className="card stat"><strong>{summary.blockedByUser.reduce((sum, row) => sum + row.count, 0)}</strong><span>Blocked attempts</span></article>
        <article className="card stat"><strong>{summary.scans.clean}</strong><span>Clean scans</span></article>
        <article className="card stat"><strong>{summary.exceptions}</strong><span>Exception events</span></article>
        <article className="card stat"><strong>{summary.coverage.stale}</strong><span>Computers not seen in a day</span></article>
      </section>
      <section className="grid split">
        <CountCard title="Blocked by person" rows={summary.blockedByUser} />
        <CountCard title="Blocked by drive" rows={summary.blockedByDevice} />
        <CountCard title="Blocked by computer" rows={summary.blockedByComputer} />
      </section>
      <article className={chain.intact ? "okbox" : "error"}>
        {chain.intact ? `The log checks out. ${chain.checked} rows, and each one matches the hash of the row before it.` : `The log does not check out at row ${chain.brokenAt}. ${chain.reason}`}
      </article>
      <form className="fields" method="get">
        <label className="field">From<input type="date" name="from" defaultValue={from} /></label>
        <label className="field">To<input type="date" name="to" defaultValue={to} /></label>
        <label className="field">Search<input name="q" defaultValue={queryParams.q || ""} placeholder="person, device, or event" /></label>
        <div className="field"><span>Filter</span><button className="button" type="submit">Show</button></div>
      </form>
      {rangeError ? <p className="error">{rangeError}</p> : null}
      {eventCount === 0 ? (
        <div className="empty"><h2>The log is empty</h2><p>Enroll a computer or change a policy and the first row will appear here.</p></div>
      ) : filtered.length === 0 ? (
        <div className="empty"><h2>No matches</h2><p>The log has rows, but none match this query.</p></div>
      ) : (
        <div className="card">
          <p className="note">Showing {start + 1}–{start + page.length} of {filtered.length}.</p>
          <table>
            <thead><tr><th>#</th><th>When</th><th>What</th><th>Detail</th><th>Who</th></tr></thead>
            <tbody>
              {page.map((event) => (
                <tr key={event.hash}>
                  <td>{event.seq}</td>
                  <td>{ago(event.recordedAt)}</td>
                  <td>{event.type}<div className="note">{event.decision}</div></td>
                  <td>{event.deviceName ? `${event.deviceName}: ` : ""}{event.detail}</td>
                  <td>{event.actor}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <div className="pager">
            {start > 0 ? <a className="button ghost small" href={`/reports?from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}&q=${encodeURIComponent(queryParams.q || "")}&cursor=${Math.max(0, start - 50)}`}>Previous</a> : null}
            {next ? <a className="button ghost small" href={`/reports?from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}&q=${encodeURIComponent(queryParams.q || "")}&cursor=${next}`}>Next</a> : null}
          </div>
        </div>
      )}
    </div>
  );
}

function CountCard({ title, rows }: { title: string; rows: { key: string; count: number }[] }) {
  return (
    <article className="card">
      <h2>{title}</h2>
      {rows.length === 0 ? <p className="note">None yet.</p> : (
        <table>
          <tbody>
            {rows.slice(0, 8).map((row) => (
              <tr key={row.key}><td>{row.key}</td><td>{row.count}</td></tr>
            ))}
          </tbody>
        </table>
      )}
    </article>
  );
}
