"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";

export type SignatureRow = {
  id: string;
  engine: string;
  version: string;
  publishedAt: string;
  importedAt: string;
  importedBy: string;
  source: string;
  sha256: string;
  sizeBytes: number;
  active: boolean;
  ageHours: number;
};

export type SignatureBoard = {
  active: SignatureRow | null;
  history: SignatureRow[];
  synced: number;
  stale: number;
  enrolled: number;
  settings?: { autoSync: boolean; lastSyncAt: string };
};

function ageLabel(hours: number): string {
  if (hours < 0) return "unknown";
  if (hours < 48) return `${hours} hour${hours === 1 ? "" : "s"}`;
  const days = Math.floor(hours / 24);
  return `${days} day${days === 1 ? "" : "s"}`;
}

function sizeLabel(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function sourceLabel(source: string): string {
  if (source === "online") return "Online sync";
  if (source === "url") return "Internal mirror";
  if (source === "upload") return "Offline upload";
  return "Endpoint import";
}

export function SignatureUpdates({ tenantId, readOnly, board }: { tenantId: string; readOnly: boolean; board: SignatureBoard }) {
  const router = useRouter();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState("");
  const [mode, setMode] = useState<"online" | "offline">("online");
  const [engine, setEngine] = useState("clamav");
  const active = board.active;
  const autoSync = board.settings?.autoSync === true;

  async function finish(response: Response) {
    const payload = await response.json().catch(() => ({})) as { error?: string };
    if (!response.ok) {
      setError(payload.error || `Signature update failed (${response.status} ${response.statusText || "error"}).`);
      return;
    }
    setError("");
    router.refresh();
  }

  async function syncOnline() {
    setBusy("sync");
    setError("");
    try {
      const response = await fetch("/api/v1/av/signatures/sync", {
        method: "POST",
        headers: { "content-type": "application/json", accept: "application/json" },
        body: JSON.stringify({ tenantId, engine }),
      });
      await finish(response);
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "The signature sync request did not complete.");
    } finally {
      setBusy("");
    }
  }

  async function toggleAuto(next: boolean) {
    setBusy("auto");
    setError("");
    try {
      const response = await fetch("/api/v1/av/signatures/settings", {
        method: "POST",
        headers: { "content-type": "application/json", accept: "application/json" },
        body: JSON.stringify({ tenantId, autoSync: next }),
      });
      await finish(response);
    } finally {
      setBusy("");
    }
  }

  async function fetchUrl(form: FormData) {
    setBusy("fetch");
    setError("");
    try {
      const response = await fetch("/api/v1/av/signatures/fetch", {
        method: "POST",
        headers: { "content-type": "application/json", accept: "application/json" },
        body: JSON.stringify({ tenantId, url: form.get("url"), sha256: form.get("sha256"), engine: form.get("engine") || "clamav" }),
      });
      await finish(response);
    } finally {
      setBusy("");
    }
  }

  async function upload(form: FormData) {
    setBusy("upload");
    setError("");
    form.set("tenantId", tenantId);
    try {
      const response = await fetch("/api/v1/av/signatures/upload", { method: "POST", body: form, headers: { accept: "application/json" } });
      await finish(response);
    } finally {
      setBusy("");
    }
  }

  async function activate(id: string) {
    setBusy(id);
    setError("");
    try {
      const response = await fetch(`/api/v1/av/signatures/${id}/activate`, {
        method: "POST",
        headers: { "content-type": "application/json", accept: "application/json" },
        body: JSON.stringify({ tenantId }),
      });
      await finish(response);
    } finally {
      setBusy("");
    }
  }

  async function remove(id: string) {
    setBusy(id);
    setError("");
    try {
      const response = await fetch(`/api/v1/av/signatures/${id}?tenant=${encodeURIComponent(tenantId)}`, { method: "DELETE", headers: { accept: "application/json" } });
      await finish(response);
    } finally {
      setBusy("");
    }
  }

  return (
    <section className="card stack" id="signature-updates">
      <div>
        <h2>AV Signature Updates</h2>
        <p className="note">The PortCrest server keeps the signature bundle and serves it to enrolled computers over the existing agent connection. Those computers do not download signatures from the internet.</p>
        <div className="row">
          <Button type="button" variant={mode === "online" ? "default" : "outline"} onClick={() => setMode("online")}>Online sync</Button>
          <Button type="button" variant={mode === "offline" ? "default" : "outline"} onClick={() => setMode("offline")}>Offline / air-gapped</Button>
        </div>
      </div>
      <div className="grid stats">
        <article className="card stat"><strong>{active?.version || "None"}</strong><span>Active {active?.engine || "bundle"}</span></article>
        <article className="card stat"><strong>{active ? ageLabel(active.ageHours) : "—"}</strong><span>Signature age</span></article>
        <article className="card stat"><strong>{board.synced}</strong><span>Endpoints synced</span></article>
        <article className="card stat"><strong>{board.stale}</strong><span>Endpoints stale</span></article>
      </div>
      {active ? (
        <p className="note break-all">SHA-256 <span className="mono">{active.sha256}</span> · {sourceLabel(active.source)} · {active.importedBy} · {sizeLabel(active.sizeBytes)}</p>
      ) : <p className="note">No signature bundle is active. Scans that require fresh signatures stay blocked.</p>}
      {error ? <p className="error">{error}</p> : null}
      <fieldset disabled={readOnly || busy !== ""} className="stack m-0 min-w-0 border-0 p-0">
        {mode === "online" ? (
          <div className="stack">
            <p>Sync official signatures for the selected engine. You do not need to paste a mirror URL.</p>
            <div className="fields">
              <label className="field">Engine
                <select value={engine} onChange={(event) => setEngine(event.target.value)}>
                  <option value="clamav">ClamAV</option>
                  <option value="yara">YARA</option>
                </select>
              </label>
              <div className="field"><span>Official source</span><Button type="button" disabled={readOnly} onClick={() => { void syncOnline(); }}>{busy === "sync" ? "Syncing…" : "Sync signatures online now"}</Button></div>
            </div>
            {engine === "yara" ? <p className="note">YARA has no official online feed. Use Offline / air-gapped to upload rules or point at an internal mirror.</p> : <p className="note">ClamAV sync downloads the official daily database over HTTPS. The server still applies the same URL and address checks used for custom mirrors.</p>}
            <label className="check"><input type="checkbox" checked={autoSync} disabled={readOnly} onChange={(event) => { void toggleAuto(event.target.checked); }} /> Automatically sync ClamAV signatures online every 6 hours</label>
            {board.settings?.lastSyncAt ? <p className="note">Last online sync: {board.settings.lastSyncAt.slice(0, 16).replace("T", " ")}</p> : null}
          </div>
        ) : (
          <>
        <p className="note">Use this path for OT or air-gapped networks. Upload a bundle carried across the gap, or fetch from an internal HTTPS mirror.</p>
        <form className="fields" action={(form) => { void fetchUrl(form); }}>
          <label className="field">Internal mirror URL
            <input name="url" type="url" required placeholder="https://mirror.example/clamav/daily.cvd" />
          </label>
          <label className="field">Engine
            <select name="engine" defaultValue="clamav">
              <option value="clamav">ClamAV</option>
              <option value="yara">YARA</option>
            </select>
          </label>
          <label className="field">SHA-256 check (optional)
            <input name="sha256" type="text" className="font-mono" placeholder="64 hex characters" spellCheck={false} />
          </label>
          <div className="field"><span>Download on the server</span><Button type="submit" disabled={readOnly}>Fetch from internal mirror</Button></div>
        </form>
        <form className="fields" action={(form) => { void upload(form); }}>
          <label className="field">Offline bundle
            <input name="file" type="file" required accept=".cvd,.cld,.zip,.tar.gz,.tgz,.yar,.yara" />
          </label>
          <label className="field">Engine
            <select name="engine" defaultValue="clamav">
              <option value="clamav">ClamAV</option>
              <option value="yara">YARA</option>
            </select>
          </label>
          <label className="field">SHA-256 check (optional)
            <input name="sha256" type="text" className="font-mono" placeholder="64 hex characters" spellCheck={false} />
          </label>
          <div className="field"><span>Import a file carried across the air gap</span><Button type="submit" disabled={readOnly}>Upload offline bundle</Button></div>
        </form>
          </>
        )}
      </fieldset>
      <div className="min-w-0 overflow-x-auto">
        <table>
          <thead><tr><th>Version</th><th>Engine</th><th>Age</th><th>Source</th><th>SHA-256</th><th>Status</th><th></th></tr></thead>
          <tbody>
            {board.history.map((row) => (
              <tr key={row.id}>
                <td>{row.version}</td>
                <td>{row.engine}</td>
                <td>{ageLabel(row.ageHours)}</td>
                <td>{sourceLabel(row.source)}</td>
                <td className="break-all font-mono text-xs">{row.sha256}</td>
                <td>{row.active ? <Badge>active</Badge> : <Badge variant="secondary">stored</Badge>}</td>
                <td className="whitespace-nowrap">
                  <Button variant="outline" size="sm" type="button" disabled={readOnly || row.active || busy !== ""} onClick={() => { void activate(row.id); }}>Activate</Button>
                  {" "}
                  <Button variant="outline" size="sm" type="button" disabled={readOnly || busy !== ""} onClick={() => { void remove(row.id); }}>Remove</Button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {board.history.length === 0 ? <p className="note">No signature bundles yet.</p> : null}
      </div>
    </section>
  );
}
