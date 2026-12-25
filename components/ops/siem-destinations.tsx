"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { Button } from "../ui/button";

export type DestinationView = {
  id: string;
  name: string;
  kind: string;
  enabled: boolean;
  url: string;
  host: string;
  port: number;
  tokenSet: boolean;
  tokenMasked: string;
  sentinelRuleId: string;
  sentinelStream: string;
  useManagedIdentity: boolean;
  format?: string;
  lastError: string;
  lastSuccessAt: string;
};

const KINDS = [
  ["webhook", "Generic webhook / JSON HTTPS"],
  ["splunk", "Splunk HEC"],
  ["sentinel", "Microsoft Sentinel / Log Analytics"],
  ["syslog", "Syslog over TLS"],
] as const;

export function SiemDestinations({ tenantId, readOnly, destinations }: { tenantId: string; readOnly: boolean; destinations: DestinationView[] }) {
  const router = useRouter();
  const [error, setError] = useState("");
  const [ok, setOk] = useState("");
  const [busy, setBusy] = useState(false);
  const [kind, setKind] = useState("webhook");
  const [editing, setEditing] = useState<DestinationView | null>(null);

  async function post(path: string, body: unknown) {
    setBusy(true);
    setError("");
    setOk("");
    try {
      const response = await fetch(path, { method: "POST", headers: { "content-type": "application/json", accept: "application/json" }, body: JSON.stringify(body) });
      const payload = await response.json().catch(() => ({})) as { error?: string };
      if (!response.ok) { setError(payload.error || "That destination change was refused."); return false; }
      router.refresh();
      return true;
    } catch {
      setError("The console could not save that destination.");
      return false;
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="card stack">
      <div>
        <h2>Configure destination</h2>
        <p className="note">Add a SIEM or webhook destination here. Secrets are stored on the server and shown only as a mask. Test events report delivery success or the last error.</p>
      </div>
      {error ? <p className="error">{error}</p> : null}
      {ok ? <p className="okbox">{ok}</p> : null}
      {destinations.length === 0 ? <p className="note">No destination is configured yet. Nothing is sent until you add one.</p> : (
        <table>
          <thead><tr><th>Name</th><th>Type</th><th>Target</th><th>Secret</th><th>Status</th><th></th></tr></thead>
          <tbody>
            {destinations.map((row) => (
              <tr key={row.id}>
                <td>{row.name}</td>
                <td>{KINDS.find(([value]) => value === row.kind)?.[1] || row.kind}<div className="note">{(row.format || "json").toUpperCase()}</div></td>
                <td className="mono">{row.kind === "syslog" ? `${row.host}:${row.port}` : row.url}</td>
                <td>{row.tokenSet ? row.tokenMasked : "—"}</td>
                <td>{row.enabled ? (row.lastError || "Enabled") : "Disabled"}{row.lastSuccessAt ? <div className="note">Last success {row.lastSuccessAt.slice(0, 16).replace("T", " ")}</div> : null}</td>
                <td className="whitespace-nowrap">
                  <Button type="button" variant="outline" size="sm" disabled={readOnly || busy} onClick={() => { setEditing(row); setKind(row.kind); }}>Edit</Button>
                  {" "}
                  <Button type="button" variant="outline" size="sm" disabled={readOnly || busy} onClick={() => { void post("/api/v1/siem/destinations", { tenantId, ...row, token: "", enabled: !row.enabled }); }}>{row.enabled ? "Disable" : "Enable"}</Button>
                  {" "}
                  <Button type="button" variant="outline" size="sm" disabled={readOnly || busy} onClick={() => { void post("/api/v1/siem/destinations/delete", { tenantId, id: row.id }); }}>Remove</Button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <form className="fields" onSubmit={async (event) => {
        event.preventDefault();
        const form = new FormData(event.currentTarget);
        const saved = await post("/api/v1/siem/destinations", {
          tenantId,
          id: editing?.id || "",
          name: form.get("name"),
          kind,
          url: form.get("url"),
          host: form.get("host"),
          port: form.get("port"),
          token: form.get("token"),
          sentinelRuleId: form.get("sentinelRuleId"),
          sentinelStream: form.get("sentinelStream"),
          useManagedIdentity: form.get("useManagedIdentity") === "on",
          format: form.get("format") || "json",
          enabled: true,
        });
        if (saved) { setOk("Destination saved."); setEditing(null); event.currentTarget.reset(); }
      }}>
        <label className="field">Name<input name="name" required defaultValue={editing?.name || ""} placeholder="SOC webhook" /></label>
        <label className="field">Type
          <select value={kind} onChange={(event) => setKind(event.target.value)}>
            {KINDS.map(([value, label]) => <option key={value} value={value}>{label}</option>)}
          </select>
        </label>
        <label className="field">Format
          <select name="format" defaultValue={editing?.format || "json"}>
            <option value="json">JSON</option>
            <option value="cef">CEF</option>
            <option value="leef">LEEF</option>
          </select>
        </label>
        {kind === "syslog" ? (
          <>
            <label className="field">Syslog host<input name="host" required defaultValue={editing?.host || ""} placeholder="siem.example" /></label>
            <label className="field">Port<input name="port" type="number" defaultValue={editing?.port || 6514} /></label>
          </>
        ) : (
          <label className="field">{kind === "sentinel" ? "Data collection endpoint" : "HTTPS URL"}<input name="url" type="url" required defaultValue={editing?.url || ""} placeholder="https://siem.example/services/collector" /></label>
        )}
        {kind === "sentinel" ? (
          <>
            <label className="field">Data collection rule ID<input name="sentinelRuleId" defaultValue={editing?.sentinelRuleId || ""} /></label>
            <label className="field">Stream name<input name="sentinelStream" defaultValue={editing?.sentinelStream || "Custom-USBControl_CL"} /></label>
            <label className="check"><input name="useManagedIdentity" type="checkbox" defaultChecked={editing?.useManagedIdentity} /> Use managed identity</label>
          </>
        ) : null}
        {kind !== "syslog" ? <label className="field">Token or shared secret<input name="token" type="password" placeholder={editing?.tokenSet ? "Leave blank to keep the saved secret" : "Optional"} /></label> : null}
        <div className="field"><span>{editing ? "Update destination" : "Add destination"}</span><Button type="submit" disabled={readOnly || busy}>{readOnly ? "Read only" : editing ? "Save destination" : "Add destination"}</Button></div>
      </form>
    </section>
  );
}
