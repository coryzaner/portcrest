import Link from "next/link";
import { GrantPanel } from "../../components/GrantPanel";
import { QuickActions } from "../../components/QuickActions";
import { consoleLock, loadConsole, ready } from "../lib/context";
import { actionLabel } from "../lib/text";
import { pageOf } from "../../src/paging";
import { completePolicy, ruleCovers } from "../../src/policy";
import { serialLabel, usbFriendlyName, usbIdPair } from "../../src/usb-ids";
import { RefreshButton } from "../../components/ops/refresh-button";
import { AddToPolicy } from "../../components/ops/add-to-policy";

export default async function DevicesPage({ searchParams }: { searchParams: Promise<{ q?: string; cursor?: string }> }) {
  const ctx = await loadConsole();
  if (!ready(ctx)) return null;
  const locked = consoleLock(ctx, "operator");
  if (locked) return <p className="lede">{locked}</p>;
  const query = await searchParams;
  const page = pageOf(ctx.service.devices(ctx.tenant.id), { q: query.q, cursor: query.cursor, limit: 25 }, (row) => row.id, (row) => `${row.name} ${row.serial} ${row.hostname} ${row.vendorId} ${row.productId}`);
  const rows = page.rows;
  const document = completePolicy(ctx.service.baselinePolicy(ctx.tenant.id).document);
  const approved = document.usb.rules;
  const driveExceptions = document.exceptions.filter((item) => item.kind === "device");
  const readOnly = ctx.viewer.role === "auditor" || ctx.viewer.role === "requester";
  const policies = ctx.service.policies(ctx.tenant.id).policies.filter((policy) => !policy.archived).map((policy) => ({ id: policy.id, name: policy.name }));
  return (
    <div className="stack">
      <div className="spread">
        <div>
          <h1>USB devices</h1>
          <p className="lede">Devices the agents have seen. Temporary storage access is granted from one panel, defaults to read-only for 30 minutes, and requires a reason. Peripherals use Allow or Block.</p>
        </div>
        <RefreshButton />
      </div>
      {rows.length === 0 ? (
        <div className="empty">
          <h2>No USB devices yet</h2>
          <p>When someone plugs in a drive, phone, or keyboard, it will be listed here with the decision.</p>
        </div>
      ) : (
        <div className="card">
          <form className="fields" method="get">
            <label className="field">Search<input name="q" defaultValue={query.q || ""} placeholder="serial, vendor, or computer" /></label>
            <div className="field"><span>Filter</span><button className="button" type="submit">Show</button></div>
          </form>
          <p className="note">Showing {page.start + 1}–{page.start + rows.length} of {page.total}.</p>
          <table>
            <thead><tr><th>Device</th><th>Computer</th><th>IDs</th><th>Encryption</th><th>Last result</th><th></th></tr></thead>
            <tbody>
              {rows.map((row) => {
                const storage = row.className === "storage" || row.className === "volume";
                return (
                <tr key={row.id}>
                  <td>{usbFriendlyName({ vendorId: row.vendorId, productId: row.productId, name: row.name, className: row.className }).label}<div className="note">{row.name || "USB device"}</div></td>
                  <td>{row.hostname}</td>
                  <td className="mono">{usbIdPair(row.vendorId, row.productId)}<div className="note">{serialLabel(row.serial)}</div></td>
                  <td>{row.encrypted === true ? "Encrypted" : row.encrypted === false ? "Not encrypted" : "Unknown"}</td>
                  <td><span className={row.lastDecision === "block" ? "pill stop" : "pill"}>{actionLabel(row.lastDecision)}</span><div className="note"><a href={`/investigations?device=${encodeURIComponent(row.serial)}&endpoint=${encodeURIComponent(row.endpointId)}`}>Activity</a></div></td>
                  <td>
                    <div className="row">
                      <QuickActions tenantId={ctx.tenant.id} readOnly={readOnly} kind="device" device={{ vendorId: row.vendorId, productId: row.productId, serial: row.serial, className: row.className, name: row.name }} />
                      <AddToPolicy tenantId={ctx.tenant.id} policies={policies} readOnly={readOnly || !ctx.access.permissions.includes("policy:write")} device={{ vendorId: row.vendorId, productId: row.productId, serial: row.serial, className: row.className, name: row.name }} />
                      {driveExceptions.some((item) => sameDrive(item, row)) ? (
                        <Link href="/policy">Drive exception</Link>
                      ) : approved.some((rule) => ruleCovers(rule, { vendorId: row.vendorId, productId: row.productId, serial: row.serial, class: row.className })) ? (
                        <Link href="/policy">On the peripheral list</Link>
                      ) : readOnly ? (
                        <span className="note">Read only</span>
                      ) : storage && !row.serial ? (
                        <span className="note">Need a serial before a drive exception</span>
                      ) : (
                      <form method="post" action="/api/v1/policies/rules">
                        <input type="hidden" name="tenantId" value={ctx.tenant.id} />
                        <input type="hidden" name="vendorId" value={row.vendorId} />
                        <input type="hidden" name="productId" value={row.productId} />
                        <input type="hidden" name="serial" value={row.serial} />
                        <input type="hidden" name="className" value={row.className} />
                        <input type="hidden" name="comment" value={row.name} />
                        <input type="hidden" name="action" value="allow" />
                        <button className="button small" type="submit">{storage ? "Add a drive exception" : "Add to peripheral list"}</button>
                      </form>
                      )}
                      {readOnly || !storage ? null : <GrantPanel tenantId={ctx.tenant.id} device={{ endpointId: row.endpointId, vendorId: row.vendorId, productId: row.productId, serial: row.serial, className: row.className, name: row.name }} disabled={!row.serial} />}
                    </div>
                  </td>
                </tr>
                );
              })}
            </tbody>
          </table>
          <div className="pager">
            {page.start > 0 ? <a className="button ghost small" href={`/devices?q=${encodeURIComponent(query.q || "")}`}>Previous</a> : null}
            {page.next ? <a className="button ghost small" href={`/devices?q=${encodeURIComponent(query.q || "")}&cursor=${encodeURIComponent(page.next)}`}>Next</a> : null}
          </div>
          <p className="note" style={{ marginTop: 10 }}>A drive exception is added to the policy that covers all computers. <Link href="/policy">Edit the policy</Link> to limit it to a person or a group, or to mark it scan exempt.</p>
        </div>
      )}
    </div>
  );
}

function sameDrive(item: { vendorId: string; productId: string; serial: string }, row: { vendorId: string; productId: string; serial: string }) {
  return item.vendorId.toLowerCase() === row.vendorId.toLowerCase()
    && item.productId.toLowerCase() === row.productId.toLowerCase()
    && item.serial === row.serial;
}
