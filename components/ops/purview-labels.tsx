"use client";

import { useRouter } from "next/navigation";
import { useMemo, useState } from "react";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";

export type PurviewLabelOption = {
  id: string;
  name: string;
  description: string;
  parentId: string;
  isActive: boolean;
  color: string;
  priority: number;
  syncedAt: string;
  source: "graph" | "sample" | "custom";
};

export type PurviewPanelState = {
  source: "sample" | "live" | "unconfigured";
  syncedAt: string;
  warning: string;
  permission: string;
  labels: PurviewLabelOption[];
  consentPath: string;
};

export function PurviewLabelsPanel({ tenantId, readOnly, entraConfigured, state }: {
  tenantId: string;
  readOnly: boolean;
  entraConfigured: boolean;
  state: PurviewPanelState;
}) {
  const router = useRouter();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [customId, setCustomId] = useState("");
  const [customName, setCustomName] = useState("");
  const [customDescription, setCustomDescription] = useState("");
  const status = state.syncedAt ? `Last synced ${state.syncedAt.replace("T", " ").slice(0, 16)} UTC` : "Not synced yet";
  async function post(path: string, body: Record<string, unknown>) {
    setBusy(true);
    setError("");
    const response = await fetch(path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ tenantId, ...body }) });
    const payload = await response.json().catch(() => ({})) as { error?: string };
    setBusy(false);
    if (!response.ok) { setError(payload.error || "The Purview request failed."); return false; }
    router.refresh();
    return true;
  }
  return (
    <section className="card stack">
      <div className="spread">
        <div>
          <h2>Microsoft Purview Sensitivity Labels</h2>
          <p className="lede">Sync tenant labels from Microsoft Graph, then pick them on DLP rules. Matching uses the label GUID first and the label name if the GUID is missing.</p>
        </div>
        <Badge variant={state.warning ? "warning" : "secondary"}>{state.source === "live" ? "Live Graph" : state.source === "sample" ? "Sample labels" : "Entra not configured"}</Badge>
      </div>
      <p>{status}. {state.labels.length} label{state.labels.length === 1 ? "" : "s"} available.</p>
      {state.warning ? <p className="error">{state.warning}</p> : null}
      {error ? <p className="error">{error}</p> : null}
      <p className="note">The Entra app needs the application permission <span className="mono">{state.permission || "InformationProtectionPolicy.Read.All"}</span> with admin consent. Unencrypted Office and PDF files that carry <span className="mono">MSIP_Label_*</span> metadata are inspected on the computer. RMS-encrypted containers are not decrypted without the MIP SDK.</p>
      {!entraConfigured ? <p className="note">Microsoft Entra is not configured on this server. You can still add custom label definitions for an offline or air-gapped tenant.</p> : null}
      <div className="fields">
        <Button type="button" disabled={readOnly || busy} onClick={() => { void post("/api/v1/purview/sync", {}); }}>{readOnly ? "Sync from Purview (read only)" : "Sync from Purview"}</Button>
        {entraConfigured && !readOnly ? <a className="button ghost" href={state.consentPath || "/api/v1/directory/entra/consent"}>Open Entra consent</a> : <a href="/directory">Directory setup</a>}
      </div>
      {state.labels.length === 0 ? <p className="note">No labels are stored yet. Sync from Purview, or add a custom label below.</p> : (
        <div className="min-w-0 overflow-x-auto">
          <table>
            <thead><tr><th>Label</th><th>GUID</th><th>Parent</th><th>Active</th><th>Source</th><th></th></tr></thead>
            <tbody>
              {state.labels.map((label) => (
                <tr key={label.id}>
                  <td>{label.name}{label.description ? <div className="note">{label.description}</div> : null}</td>
                  <td className="mono">{label.id}</td>
                  <td className="mono">{label.parentId || "—"}</td>
                  <td>{label.isActive ? "Yes" : "No"}</td>
                  <td>{label.source}</td>
                  <td>{label.source === "custom" && !readOnly ? <button className="button ghost small" type="button" disabled={busy} onClick={() => { void post("/api/v1/purview/labels/custom/delete", { id: label.id }); }}>Remove</button> : null}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {readOnly ? <p className="note">Custom labels can be added by an administrator.</p> : (
        <div className="fields">
          <label className="field">Custom label GUID
            <input value={customId} onChange={(event) => setCustomId(event.target.value)} placeholder="11111111-2222-4333-8444-555555555555" />
          </label>
          <label className="field">Custom label name
            <input value={customName} onChange={(event) => setCustomName(event.target.value)} placeholder="Confidential" />
          </label>
          <label className="field">Description
            <input value={customDescription} onChange={(event) => setCustomDescription(event.target.value)} />
          </label>
          <div className="field" style={{ alignSelf: "end" }}>
            <Button type="button" variant="outline" disabled={busy} onClick={() => {
              void post("/api/v1/purview/labels/custom", { id: customId, name: customName, description: customDescription }).then((ok) => {
                if (!ok) return;
                setCustomId("");
                setCustomName("");
                setCustomDescription("");
              });
            }}>Add custom label</Button>
          </div>
        </div>
      )}
    </section>
  );
}

export function PurviewLabelPicker({ labels, labelName, labelGuid, disabled, onChange }: {
  labels: PurviewLabelOption[];
  labelName: string;
  labelGuid: string;
  disabled?: boolean;
  onChange: (next: { labelName: string; labelGuid: string }) => void;
}) {
  const [query, setQuery] = useState("");
  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase();
    if (!needle) return labels;
    return labels.filter((label) => `${label.name} ${label.id}`.toLowerCase().includes(needle));
  }, [labels, query]);
  const selected = labels.find((label) => label.id === labelGuid.toLowerCase()) || labels.find((label) => label.name.toLowerCase() === labelName.toLowerCase());
  return (
    <div className="stack">
      {labels.length > 0 ? (
        <>
          <input value={query} disabled={disabled} onChange={(event) => setQuery(event.target.value)} placeholder="Search label name or GUID" aria-label="Search Purview labels" />
          <select
            value={selected?.id || ""}
            disabled={disabled}
            onChange={(event) => {
              const label = labels.find((item) => item.id === event.target.value);
              if (!label) { onChange({ labelName, labelGuid: "" }); return; }
              onChange({ labelName: label.name, labelGuid: label.id });
            }}
          >
            <option value="">Choose a synced label</option>
            {filtered.map((label) => <option key={label.id} value={label.id}>{label.name} · {label.id}</option>)}
          </select>
        </>
      ) : <p className="note">Sync Purview labels to pick from the tenant list.</p>}
      <label className="field">Label name
        <input value={labelName} disabled={disabled} onChange={(event) => onChange({ labelName: event.target.value, labelGuid })} />
      </label>
      <label className="field">Label GUID
        <input value={labelGuid} disabled={disabled} onChange={(event) => onChange({ labelName, labelGuid: event.target.value })} placeholder="Optional GUID" />
      </label>
    </div>
  );
}
