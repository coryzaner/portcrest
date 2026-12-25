"use client";

import { useState } from "react";
import { Button } from "../ui/button";
import type { CoverageReport } from "../../src/coverage";

export function CoverageBoard({ tenantId, readOnly, report }: { tenantId: string; readOnly: boolean; report: CoverageReport }) {
  const [selected, setSelected] = useState<string[]>([]);
  const [bundle, setBundle] = useState("");
  return (
    <div className="stack">
      <div className="spread">
        <div>
          <h1>Coverage / unmanaged devices</h1>
          <p className="lede">Directory computers from Active Directory and Entra/Intune compared with enrolled PortCrest agents.</p>
        </div>
        <a className="button" href={`/api/v1/reports/coverage.csv?tenant=${encodeURIComponent(tenantId)}`}>Export CSV</a>
      </div>
      <section className="grid stats">
        <article className="card stat"><strong>{report.coveragePct}%</strong><span>Coverage</span></article>
        <article className="card stat"><strong>{report.enrolled}</strong><span>Enrolled matches</span></article>
        <article className="card stat"><strong>{report.missing}</strong><span>Missing agents</span></article>
        <article className="card stat"><strong>{report.directoryDevices}</strong><span>Directory devices</span></article>
      </section>
      <section className="card">
        <table>
          <thead><tr><th></th><th>Hostname</th><th>OS</th><th>Source</th><th>Last seen</th><th>Agent</th></tr></thead>
          <tbody>
            {report.rows.map((row) => (
              <tr key={row.hostname}>
                <td>{row.enrolled ? null : <input type="checkbox" checked={selected.includes(row.hostname)} onChange={(event) => setSelected(event.target.checked ? [...selected, row.hostname] : selected.filter((item) => item !== row.hostname))} />}</td>
                <td>{row.hostname}</td>
                <td>{row.os || "—"}</td>
                <td>{row.source}</td>
                <td>{row.lastSeen ? row.lastSeen.replace("T", " ").slice(0, 16) : "—"}</td>
                <td>{row.enrolled ? "Enrolled" : "Missing"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
      <div className="row">
        <Button type="button" disabled={readOnly || selected.length === 0} onClick={async () => {
          const response = await fetch("/api/v1/reports/push-agent", { method: "POST", headers: { "content-type": "application/json", accept: "application/json" }, body: JSON.stringify({ tenantId, hostnames: selected }) });
          const payload = await response.json().catch(() => ({})) as { ad?: { winrm?: string }; intune?: { install?: string } };
          setBundle([payload.intune?.install || "", payload.ad?.winrm || ""].filter(Boolean).join("\n\n"));
        }}>Push Agent</Button>
        <a className="button ghost" href="/connectors">Open Connectors</a>
      </div>
      {bundle ? <pre className="codebox">{bundle}</pre> : <p className="note">Select missing devices, then Push Agent to download Intune and AD deployment scripts for those hostnames.</p>}
    </div>
  );
}
