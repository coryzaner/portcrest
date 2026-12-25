"use client";

import { type ColumnDef } from "@tanstack/react-table";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { OpsTable } from "./ops-table";
import { PurviewLabelPicker, PurviewLabelsPanel, type PurviewLabelOption, type PurviewPanelState } from "./purview-labels";

export type DlpRuleRow = { id: string; kind: string; name: string; enabled: boolean; action: "block" | "audit"; labelName: string; labelGuid: string };
export type DlpPolicy = { id: string; name: string; dlp: { enabled: boolean; rules: DlpRuleRow[]; encryptedContainers?: "block" | "audit" | "off"; secretsPack?: boolean; piiPack?: boolean; maxFileBytes?: number } };
export type DlpEvent = { id: string; at: string; action: string; detector: string; rule: string; path: string; sha256: string; masked: string; count: number; user: string; computer: string; serial: string };

const columns: ColumnDef<DlpEvent, unknown>[] = [
  { accessorKey: "at", header: "When", cell: ({ row }) => row.original.at.replace("T", " ").slice(0, 16) },
  { accessorKey: "action", header: "Action", cell: ({ row }) => <Badge variant={row.original.action === "block" ? "destructive" : "warning"}>{row.original.action}</Badge> },
  { accessorKey: "detector", header: "Detector" },
  { accessorKey: "rule", header: "Rule" },
  { accessorKey: "path", header: "File", cell: ({ row }) => <span className="break-all">{row.original.path}</span> },
  { accessorKey: "masked", header: "Masked" },
  { accessorKey: "count", header: "Count" },
  { accessorKey: "user", header: "Person" },
  { accessorKey: "computer", header: "Computer" },
];

export function DlpBoard({ tenantId, readOnly, entraConfigured, policies, events, purview }: {
  tenantId: string;
  readOnly: boolean;
  entraConfigured: boolean;
  policies: DlpPolicy[];
  events: DlpEvent[];
  purview: PurviewPanelState;
}) {
  const router = useRouter();
  const [policyId, setPolicyId] = useState(policies[0]?.id || "");
  const current = policies.find((policy) => policy.id === policyId) || policies[0];
  const [enabled, setEnabled] = useState(current?.dlp.enabled || false);
  const [encryptedContainers, setEncryptedContainers] = useState<"block" | "audit" | "off">(current?.dlp.encryptedContainers || "audit");
  const [rules, setRules] = useState<DlpRuleRow[]>(current?.dlp.rules || []);
  const [secretsPack, setSecretsPack] = useState(current?.dlp.secretsPack !== false);
  const [piiPack, setPiiPack] = useState(current?.dlp.piiPack !== false);
  const [error, setError] = useState("");
  const [saved, setSaved] = useState(false);
  const labels: PurviewLabelOption[] = purview.labels || [];
  function choose(id: string) {
    const next = policies.find((policy) => policy.id === id);
    setSaved(false);
    setError("");
    setPolicyId(id);
    setEnabled(next?.dlp.enabled || false);
    setEncryptedContainers(next?.dlp.encryptedContainers || "audit");
    setRules(next?.dlp.rules || []);
    setSecretsPack(next?.dlp.secretsPack !== false);
    setPiiPack(next?.dlp.piiPack !== false);
  }
  async function save() {
    setError("");
    setSaved(false);
    const response = await fetch("/api/v1/dlp/save", { method: "POST", headers: { "content-type": "application/json", accept: "application/json" }, body: JSON.stringify({ tenantId, policyId, dlp: { enabled, rules, encryptedContainers, secretsPack, piiPack } }) });
    const payload = await response.json().catch(() => ({})) as { error?: string };
    if (!response.ok) { setError(payload.error || "Could not save DLP policy."); return; }
    setSaved(true);
    router.refresh();
  }
  return (
    <div className="stack">
      <div className="spread">
        <div>
          <h1>DLP policies and events</h1>
          <p className="lede">Inspection stays on the endpoint. The console stores the detector, the file hash, and a masked snippet. Raw secrets are not logged.</p>
        </div>
        <a className="button" href={`/api/v1/dlp/events.csv?tenant=${encodeURIComponent(tenantId)}`}>Export events</a>
      </div>
      <PurviewLabelsPanel tenantId={tenantId} readOnly={readOnly} entraConfigured={entraConfigured} state={purview} />
      <section className="card stack">
        <div className="fields">
          <label className="field">Policy
            <select aria-label="DLP policy" value={policyId} onChange={(event) => choose(event.target.value)}>{policies.map((policy) => <option key={policy.id} value={policy.id}>{policy.name}</option>)}</select>
          </label>
          <label className="check"><input type="checkbox" aria-label="Inspect files before a USB transfer" checked={enabled} disabled={readOnly} onChange={(event) => setEnabled(event.target.checked)} /> Inspect files before a USB transfer</label>
          <label className="check"><input type="checkbox" aria-label="Secrets pack" checked={secretsPack} disabled={readOnly} onChange={(event) => setSecretsPack(event.target.checked)} /> Secrets pack</label>
          <label className="check"><input type="checkbox" aria-label="PII PCI HIPAA pack" checked={piiPack} disabled={readOnly} onChange={(event) => setPiiPack(event.target.checked)} /> PII / PCI / HIPAA pack</label>
        </div>
        <label className="field">RMS-encrypted Office/PDF containers
          <select aria-label="RMS-encrypted Office and PDF containers" value={encryptedContainers} disabled={readOnly} onChange={(event) => setEncryptedContainers(event.target.value === "block" || event.target.value === "off" ? event.target.value : "audit")}>
            <option value="audit">Audit encrypted containers</option>
            <option value="block">Block encrypted containers</option>
            <option value="off">Leave encrypted containers alone</option>
          </select>
        </label>
        <p className="note">Encrypted file bodies are not decrypted without the MIP SDK. Unencrypted Purview-labeled Office and PDF files are inspected locally from <span className="mono">MSIP_Label_*</span> metadata. Matching uses the label GUID first (case-insensitive) and the label name as a fallback.</p>
        <div className="min-w-0 overflow-x-auto">
          <table>
            <thead><tr><th>Detector</th><th>On</th><th>Action</th><th>Label</th></tr></thead>
            <tbody>
              {rules.map((rule, index) => (
                <tr key={rule.id || rule.kind + index}>
                  <td>{rule.name || rule.kind}</td>
                  <td><input type="checkbox" aria-label={`Enable ${rule.name || rule.kind}`} checked={rule.enabled} disabled={readOnly} onChange={(event) => setRules(rules.map((item, itemIndex) => itemIndex === index ? { ...item, enabled: event.target.checked } : item))} /></td>
                  <td>
                    <select aria-label={`Action for ${rule.name || rule.kind}`} value={rule.action} disabled={readOnly} onChange={(event) => setRules(rules.map((item, itemIndex) => itemIndex === index ? { ...item, action: event.target.value === "audit" ? "audit" : "block" } : item))}>
                      <option value="block">Block</option>
                      <option value="audit">Audit</option>
                    </select>
                  </td>
                  <td>{rule.kind === "purview-label" ? <PurviewLabelPicker labels={labels} labelName={rule.labelName} labelGuid={rule.labelGuid} disabled={readOnly} onChange={(next) => setRules(rules.map((item, itemIndex) => itemIndex === index ? { ...item, ...next } : item))} /> : "Built in"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {error ? <p className="error" role="alert">{error}</p> : null}
        {saved ? <p className="okbox" role="status">Saved. Computers pick this up the next time the agent checks in.</p> : null}
        <div><Button type="button" disabled={readOnly || !policyId} onClick={() => { void save(); }}>Save DLP policy</Button></div>
        {policies.length === 0 ? <p className="note">No active policy is available. Create or restore a policy before saving DLP settings.</p> : null}
      </section>
      <OpsTable data={events} columns={columns} search={(row) => `${row.detector} ${row.rule} ${row.path} ${row.user} ${row.computer} ${row.action}`} getRowId={(row) => row.id} emptyTitle="No DLP events" emptyBody="Blocked and audited matches from endpoints show up here." facets={[{ id: "action", label: "Action", options: [{ value: "block", label: "Block" }, { value: "audit", label: "Audit" }], value: (row) => row.action }]} />
    </div>
  );
}
