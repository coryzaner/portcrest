import { Button } from "../../components/ui/button";
import { InvestigationsBoard, type InvestigationRecord } from "../../components/ops/queues";
import { consoleLock, loadConsole, ready } from "../lib/context";
import { INVESTIGATION_TYPES } from "../../src/event-labels";
import { ServiceError } from "../../src/service";

export default async function InvestigationsPage({ searchParams }: { searchParams: Promise<{ user?: string; device?: string; endpoint?: string; from?: string; to?: string; types?: string | string[]; q?: string; cursor?: string }> }) {
  const ctx = await loadConsole();
  if (!ready(ctx)) return null;
  const locked = consoleLock(ctx, "operator");
  if (locked) return <p className="lede">{locked}</p>;
  const query = await searchParams;
  const selected = Array.isArray(query.types) ? query.types : (query.types || "").split(",").filter(Boolean);
  let page;
  let error = "";
  try {
    page = ctx.service.investigations(ctx.tenant.id, { user: query.user, device: query.device, endpoint: query.endpoint, from: query.from, to: query.to, cursor: query.cursor, q: query.q, types: selected, limit: 50 });
  } catch (caught) {
    error = caught instanceof ServiceError ? caught.message : "The date range could not be used.";
    page = { total: 0, next: "", events: [], csv: "", logEmpty: ctx.service.events(ctx.tenant.id).events.length === 0 };
  }
  const params = new URLSearchParams({ tenant: ctx.tenant.id, user: query.user || "", device: query.device || "", endpoint: query.endpoint || "", from: query.from || "", to: query.to || "", types: selected.join(","), q: query.q || "", format: "csv" });
  const rows: InvestigationRecord[] = page.events.map((event) => ({
    hash: event.hash, recordedAt: event.recordedAt, type: event.type, decision: event.decision, actor: event.actor, detail: event.detail, endpointId: event.endpointId || "", grantId: event.grantId || "", deviceName: event.deviceName || "", serial: event.serial || "",
  }));
  return (
    <div className="stack">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Investigations</h1>
          <p className="lede">One timeline of connects, blocks, scans, requests, approvals, grants, and revocations. Newest events are first.</p>
        </div>
        <Button asChild><a href={`/api/v1/investigations?${params.toString()}`}>Export CSV</a></Button>
      </div>
      <form className="fields" method="get">
        <label className="field">Search<input name="q" defaultValue={query.q || ""} placeholder="person, device, or detail" /></label>
        <label className="field">Person<input name="user" defaultValue={query.user || ""} placeholder="user@example.com" /></label>
        <label className="field">Device<input name="device" defaultValue={query.device || ""} placeholder="serial or vendor" /></label>
        <label className="field">Computer
          <select name="endpoint" defaultValue={query.endpoint || ""}>
            <option value="">Any</option>
            {ctx.service.endpoints(ctx.tenant.id).map((row) => <option key={row.id} value={row.id}>{row.hostname}</option>)}
          </select>
        </label>
        <label className="field">From<input type="date" name="from" defaultValue={query.from || ""} /></label>
        <label className="field">To<input type="date" name="to" defaultValue={query.to || ""} /></label>
        <fieldset className="field">
          <legend>Event types</legend>
          {INVESTIGATION_TYPES.map((item) => (
            <label key={item.value} className="check"><input type="checkbox" name="types" value={item.value} defaultChecked={selected.includes(item.value)} /> {item.label}</label>
          ))}
        </fieldset>
        <div className="field"><span>Query the log</span><Button type="submit">Show</Button></div>
      </form>
      {error ? <p className="error">{error}</p> : null}
      <p className="note">{page.total} events match. This page loaded {page.events.length}.</p>
      {page.logEmpty ? <div className="empty"><h2>The log is empty</h2><p>Enroll a computer or change a policy and the first row will appear here.</p></div>
        : page.total === 0 ? <div className="empty"><h2>No matches</h2><p>The log has rows, but none match this query.</p></div>
        : <InvestigationsBoard rows={rows} />}
      {page.next ? <p><a href={`/investigations?user=${encodeURIComponent(query.user || "")}&device=${encodeURIComponent(query.device || "")}&endpoint=${encodeURIComponent(query.endpoint || "")}&from=${encodeURIComponent(query.from || "")}&to=${encodeURIComponent(query.to || "")}&types=${encodeURIComponent(selected.join(","))}&q=${encodeURIComponent(query.q || "")}&cursor=${page.next}`}>Next page</a></p> : null}
    </div>
  );
}
