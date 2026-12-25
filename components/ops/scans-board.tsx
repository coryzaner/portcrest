"use client";

import { type ColumnDef } from "@tanstack/react-table";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { OpsTable } from "./ops-table";
import { ConnectorStatusPill } from "./connector-status-pill";
import type { SignatureBoard } from "./signature-updates";

export type ScanRow = {
  id: string;
  at: string;
  outcome: string;
  engine: string;
  signatureVersion: string;
  signatureAgeHours: number;
  durationMs: number;
  filesScanned: number;
  threat: string;
  exceptionId: string;
  summary: string;
  computer: string;
  serial: string;
  vendorId: string;
  productId: string;
};

export type ScanExceptionRow = {
  id: string;
  policyId: string;
  policyName: string;
  kind: string;
  serial: string;
  sha256: string;
  pathPattern: string;
  upn: string;
  groupId: string;
  owner: string;
  reason: string;
  expiresAt: string;
  status: string;
};

const columns: ColumnDef<ScanRow, unknown>[] = [
  { accessorKey: "at", header: "When", cell: ({ row }) => row.original.at.replace("T", " ").slice(0, 16) },
  { accessorKey: "outcome", header: "Outcome", cell: ({ row }) => <Badge variant={row.original.outcome === "infected" || row.original.outcome === "failed" ? "destructive" : row.original.outcome === "exempt" ? "warning" : "default"}>{row.original.outcome}</Badge> },
  { accessorKey: "computer", header: "Computer" },
  { accessorKey: "serial", header: "Serial", cell: ({ row }) => <span className="break-all">{row.original.serial || "—"}</span> },
  { accessorKey: "engine", header: "Engine", cell: ({ row }) => <span>{row.original.engine || "—"}<span className="block text-xs text-muted-foreground">{row.original.signatureVersion}</span></span> },
  { accessorKey: "filesScanned", header: "Files" },
  { accessorKey: "threat", header: "Threat", cell: ({ row }) => row.original.threat || row.original.exceptionId || "—" },
];

export function ScansBoard({ tenantId, readOnly, kpis, rows, exceptions, policies, signatures }: {
  tenantId: string;
  readOnly: boolean;
  kpis: { clean: number; infected: number; failed: number; incomplete: number; exempt: number };
  rows: ScanRow[];
  exceptions: ScanExceptionRow[];
  policies: { id: string; name: string; forceBeforeMount: boolean }[];
  signatures: SignatureBoard;
}) {
  const router = useRouter();
  const [error, setError] = useState("");
  const [kind, setKind] = useState("serial");
  async function submit(form: FormData) {
    setError("");
    const response = await fetch("/api/v1/scan-exceptions", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ tenantId, ...Object.fromEntries(form.entries()) }) });
    const payload = await response.json().catch(() => ({})) as { error?: string };
    if (!response.ok) { setError(payload.error || "Could not save the exception."); return; }
    router.refresh();
  }
  async function remove(policyId: string, exceptionId: string) {
    const response = await fetch("/api/v1/scan-exceptions/delete", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ tenantId, policyId, exceptionId }) });
    if (!response.ok) { setError("Could not remove the exception."); return; }
    router.refresh();
  }
  return (
    <div className="stack">
      <div>
        <h1>AV scans and exceptions</h1>
        <p className="lede">Removable storage can be held until an open-source scan finishes. A failed, timed out, or stale scan leaves the drive blocked. Exceptions are logged when they are created and again when they are used.</p>
      </div>
      <section className="grid stats">
        <article className="card stat"><strong>{kpis.clean}</strong><span>Clean</span></article>
        <article className="card stat"><strong>{kpis.infected}</strong><span>Infected</span></article>
        <article className="card stat"><strong>{kpis.failed + kpis.incomplete}</strong><span>Failed or incomplete</span></article>
        <article className="card stat"><strong>{kpis.exempt}</strong><span>Exception applied</span></article>
      </section>
      <p className="note">{policies.filter((policy) => policy.forceBeforeMount).map((policy) => policy.name).join(", ") || "No policy"} requires a scan before mount.</p>
      <ConnectorStatusPill label="ClamAV" badge={signatures.active ? "Connected" : signatures.settings?.lastSyncAt ? "Ready" : "Not configured"} />
      <p className="note">Signature feed status: {signatures.active ? `${signatures.active.engine} ${signatures.active.version}` : "no active bundle"}. Last update {signatures.settings?.lastSyncAt ? signatures.settings.lastSyncAt.slice(0, 16).replace("T", " ") : "none yet"}.</p>
      <OpsTable data={rows} columns={columns} search={(row) => `${row.outcome} ${row.computer} ${row.serial} ${row.threat} ${row.engine} ${row.summary}`} getRowId={(row) => row.id} emptyTitle="No scans yet" emptyBody="Scan results appear here after an agent reports them." facets={[{ id: "outcome", label: "Outcome", options: ["clean", "infected", "failed", "incomplete", "exempt"].map((value) => ({ value, label: value })), value: (row) => row.outcome }]} />
      <section className="card stack">
        <h2>Scan exceptions</h2>
        {error ? <p className="error">{error}</p> : null}
        <fieldset disabled={readOnly} className="stack m-0 min-w-0 border-0 p-0">
          <form className="fields" action={(form) => { void submit(form); }}>
            <label className="field">Policy
              <select name="policyId" defaultValue={policies[0]?.id}>{policies.map((policy) => <option key={policy.id} value={policy.id}>{policy.name}</option>)}</select>
            </label>
            <label className="field">Covers
              <select name="kind" value={kind} onChange={(event) => setKind(event.target.value)}>
                <option value="serial">Device serial</option>
                <option value="sha256">File SHA-256</option>
                <option value="path">Path pattern</option>
                <option value="user">Person</option>
                <option value="group">Group</option>
              </select>
            </label>
            {kind === "serial" ? <label className="field">Serial<input name="serial" type="text" required /></label> : null}
            {kind === "sha256" ? <label className="field">SHA-256<input name="sha256" type="text" required className="font-mono" /></label> : null}
            {kind === "path" ? <label className="field">Path pattern<input name="pathPattern" type="text" placeholder="*.log" required /></label> : null}
            {kind === "user" ? <label className="field">Person<input name="upn" type="email" required /></label> : null}
            {kind === "group" ? <label className="field">Group id<input name="groupId" type="text" required /></label> : null}
            <label className="field">Owner<input name="owner" type="text" required /></label>
            <label className="field">Reason<input name="reason" type="text" required minLength={3} /></label>
            <label className="field">Expires<input name="expiresAt" type="datetime-local" /></label>
            <div className="field"><span>Save</span><Button type="submit" disabled={readOnly}>Add exception</Button></div>
          </form>
        </fieldset>
        <div className="min-w-0 overflow-x-auto">
          <table>
            <thead><tr><th>Kind</th><th>Target</th><th>Owner</th><th>Reason</th><th>Status</th><th></th></tr></thead>
            <tbody>
              {exceptions.map((item) => (
                <tr key={item.id}>
                  <td>{item.kind}</td>
                  <td className="break-all">{item.serial || item.sha256 || item.pathPattern || item.upn || item.groupId}</td>
                  <td>{item.owner}</td>
                  <td>{item.reason}</td>
                  <td>{item.status}</td>
                  <td><Button variant="outline" size="sm" type="button" disabled={readOnly} onClick={() => { void remove(item.policyId, item.id); }}>Remove</Button></td>
                </tr>
              ))}
            </tbody>
          </table>
          {exceptions.length === 0 ? <p className="note">No scan exceptions.</p> : null}
        </div>
      </section>
    </div>
  );
}
