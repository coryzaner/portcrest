"use client";

import { useRouter } from "next/navigation";
import { useMemo, useState } from "react";
import { formatInstalledDate } from "../../src/installed-date";
import { Button } from "../ui/button";
import { PackageLibrary, type CatalogRow } from "./package-library";

type Overview = {
  endpoints: number;
  missingCritical: number;
  missingImportant: number;
  outdatedApps: number;
  pendingReboots: number;
  compliancePercent: number;
  inventories: { endpointId: string; hostname: string; missingCriticalPatches: number; missingImportantPatches: number; outdatedApps: number; rebootPending: boolean; collectedAt: string }[];
  endpointRows?: { hostname: string; endpointId: string; inventory: { missingCriticalPatches: number; missingImportantPatches: number; outdatedApps: number; rebootPending: boolean; collectedAt: string } }[];
};

type SoftwareRow = { hostname: string; endpointId: string; name: string; version: string; publisher: string; installedAt: string; productCode: string };
type Pack = { id: string; originalName: string; sha256: string; size: number; silentArgs: string[]; createdAt: string };
type Job = { id: string; kind: string; mode: string; status: string; createdAt: string; ring: string };

export function PatchesBoard({
  tenantId, readOnly, overview, software, packages, jobs, storage, proxy, catalog,
}: {
  tenantId: string;
  readOnly: boolean;
  overview: Overview;
  software: SoftwareRow[];
  packages: Pack[];
  jobs: Job[];
  storage: { backend: string; label: string; configured: boolean; cdn: string; health: string; directory?: string };
  proxy?: { url: string; host: string; tokenSet: boolean; tokenMasked: string; active: boolean; badge: string };
  catalog: CatalogRow[];
}) {
  const router = useRouter();
  const [query, setQuery] = useState("");
  const [error, setError] = useState("");
  const [ok, setOk] = useState("");
  const [busy, setBusy] = useState("");
  const [libraryTab, setLibraryTab] = useState<"catalog" | "custom">("catalog");
  const filtered = useMemo(() => software.filter((row) => `${row.hostname} ${row.name} ${row.publisher}`.toLowerCase().includes(query.toLowerCase())), [software, query]);

  async function post(path: string, body: Record<string, unknown>) {
    setError("");
    setOk("");
    const response = await fetch(path, { method: "POST", headers: { "content-type": "application/json", accept: "application/json" }, body: JSON.stringify({ tenantId, ...body }) });
    const payload = await response.json().catch(() => ({})) as { error?: string };
    if (!response.ok) { setError(payload.error || "The patch request failed."); return null; }
    router.refresh();
    return payload;
  }

  return (
    <div className="stack">
      <div>
        <h1>Patch Management</h1>
        <p className="lede">Fleet patch posture, software inventory, and package deployment for enrolled computers.</p>
      </div>
      {error ? <p className="error" role="alert">{error}</p> : null}
      {ok ? <p className="okbox" role="status">{ok}</p> : null}

      <section className="grid gap-3 md:grid-cols-5">
        <div className="card stat"><p className="note">Compliance</p><strong>{overview.compliancePercent}%</strong></div>
        <div className="card stat"><p className="note">Missing critical</p><strong>{overview.missingCritical}</strong></div>
        <div className="card stat"><p className="note">Missing important</p><strong>{overview.missingImportant}</strong></div>
        <div className="card stat"><p className="note">Outdated apps</p><strong>{overview.outdatedApps}</strong></div>
        <div className="card stat"><p className="note">Pending reboots</p><strong>{overview.pendingReboots}</strong></div>
      </section>

      <section className="card stack">
        <h2>Fleet Patch Overview</h2>
        <table>
          <thead><tr><th>Computer</th><th>Critical</th><th>Important</th><th>Outdated apps</th><th>Reboot</th><th>Collected</th><th></th></tr></thead>
          <tbody>
            {(overview.endpointRows || overview.inventories.map((row) => ({ hostname: row.hostname, endpointId: row.endpointId, inventory: row }))).map((row) => (
              <tr key={row.endpointId}>
                <td>{row.hostname}</td>
                <td>{row.inventory.missingCriticalPatches}</td>
                <td>{row.inventory.missingImportantPatches}</td>
                <td>{row.inventory.outdatedApps}</td>
                <td>{row.inventory.rebootPending ? "Yes" : "No"}</td>
                <td>{row.inventory.collectedAt ? row.inventory.collectedAt.slice(0, 16).replace("T", " ") : "—"}</td>
                <td className="spread">
                  <Button type="button" size="sm" disabled={readOnly} onClick={() => post("/api/v1/patches/jobs", { kind: "scan", target: { kind: "endpoint", endpointId: row.endpointId } }).then((saved) => saved && setOk("Scan queued."))}>Scan Now</Button>
                  <Button type="button" size="sm" disabled={readOnly} onClick={() => post("/api/v1/patches/jobs", { kind: "patch", mode: "winget", target: { kind: "endpoint", endpointId: row.endpointId } }).then((saved) => saved && setOk("Patch queued."))}>Patch Now</Button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {overview.inventories.length === 0 ? <p className="note">No patch inventory yet. Agents report software and missing updates on check-in.</p> : null}
      </section>

      <section className="card stack">
        <div className="spread">
          <h2>Software Inventory</h2>
          <a className="button" href={`/api/v1/patches/inventory.csv?tenant=${encodeURIComponent(tenantId)}`}>Export CSV</a>
        </div>
        <label className="field">Search<input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Computer, product, or publisher" /></label>
        <table>
          <thead><tr><th>Computer</th><th>Product</th><th>Version</th><th>Publisher</th><th>Installed</th></tr></thead>
          <tbody>
            {filtered.slice(0, 200).map((row) => (
              <tr key={`${row.endpointId}-${row.name}-${row.version}`}><td>{row.hostname}</td><td>{row.name}</td><td>{row.version}</td><td>{row.publisher}</td><td>{formatInstalledDate(row.installedAt)}</td></tr>
            ))}
          </tbody>
        </table>
      </section>

      <div className="row" role="tablist" aria-label="Package sources">
        <button type="button" className={libraryTab === "catalog" ? "button small" : "button ghost small"} aria-pressed={libraryTab === "catalog"} onClick={() => setLibraryTab("catalog")}>Package Library</button>
        <button type="button" className={libraryTab === "custom" ? "button small" : "button ghost small"} aria-pressed={libraryTab === "custom"} onClick={() => setLibraryTab("custom")}>Custom packages</button>
      </div>

      {libraryTab === "catalog" ? (
        <PackageLibrary
          rows={catalog}
          readOnly={readOnly}
          busy={busy}
          onDownload={async (id) => {
            setBusy(`download:${id}`);
            const saved = await post("/api/v1/patches/catalog/import", { catalogId: id });
            setBusy("");
            if (saved) { setOk("Catalog installer cached and hash-pinned."); window.scrollTo({ top: 0, behavior: "smooth" }); }
          }}
          onRefresh={async (id) => {
            setBusy(`refresh:${id}`);
            const saved = await post("/api/v1/patches/catalog/refresh", { catalogId: id });
            setBusy("");
            if (saved) { setOk("Catalog installer re-synced and hash-pinned."); window.scrollTo({ top: 0, behavior: "smooth" }); }
          }}
          onDeploy={async (id) => {
            setBusy(`deploy:${id}`);
            const saved = await post("/api/v1/patches/catalog/deploy", { catalogId: id, target: { kind: "all" } });
            setBusy("");
            if (saved) { setOk("Package deployment queued."); window.scrollTo({ top: 0, behavior: "smooth" }); }
          }}
        />
      ) : (
      <section className="card stack">
        <h2>Custom packages</h2>
        <p className="note">Administrators upload .msi, .exe, or .msix installers. SHA-256 is computed on upload and pinned on every job.</p>
        <form className="fields" onSubmit={async (event) => {
          event.preventDefault();
          const form = event.currentTarget;
          const data = new FormData(form);
          data.set("tenantId", tenantId);
          const response = await fetch("/api/v1/patches/packages", { method: "POST", body: data });
          const payload = await response.json().catch(() => ({})) as { error?: string };
          if (!response.ok) { setError(payload.error || "The package upload failed."); return; }
          setOk("Package uploaded and hash-pinned.");
          form.reset();
          router.refresh();
        }}>
          <label className="field">Installer<input name="file" type="file" accept=".msi,.exe,.msix" disabled={readOnly} required /></label>
          <label className="field">Silent arguments<input name="silentArgs" placeholder="/qn /norestart" disabled={readOnly} /></label>
          <div><Button type="submit" disabled={readOnly}>Upload package</Button></div>
        </form>
        <form className="fields" onSubmit={async (event) => {
          event.preventDefault();
          const form = new FormData(event.currentTarget);
          const saved = await post("/api/v1/patches/packages/cache", { url: form.get("url"), filename: form.get("filename"), sha256: form.get("sha256"), silentArgs: form.get("silentArgs") });
          if (saved) setOk("Installer cached and hash-pinned.");
        }}>
          <label className="field">Vendor HTTPS URL<input name="url" placeholder="https://vendor.example/setup.msi" disabled={readOnly} required /></label>
          <label className="field">File name<input name="filename" placeholder="setup.msi" disabled={readOnly} /></label>
          <label className="field">Expected SHA-256<input name="sha256" disabled={readOnly} /></label>
          <label className="field">Silent arguments<input name="silentArgs" placeholder="/qn /norestart" disabled={readOnly} /></label>
          <div><Button type="submit" disabled={readOnly}>Cache installer</Button></div>
        </form>
        <table>
          <thead><tr><th>Package</th><th>SHA-256</th><th>Size</th><th></th></tr></thead>
          <tbody>
            {packages.map((row) => (
              <tr key={row.id}>
                <td>{row.originalName}</td>
                <td className="break-all">{row.sha256}</td>
                <td>{row.size}</td>
                <td className="spread">
                  <Button type="button" size="sm" disabled={readOnly} onClick={() => post("/api/v1/patches/jobs", { kind: "package", packageId: row.id, target: { kind: "all" } }).then((saved) => saved && setOk("Package deployment queued."))}>Deploy</Button>
                  <Button type="button" size="sm" variant="outline" disabled={readOnly} onClick={() => post("/api/v1/patches/packages/delete", { packageId: row.id }).then((saved) => saved && setOk("Package deleted."))}>Delete</Button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
      )}

      <section className="card stack">
        <h2>Jobs and rollout rings</h2>
        <form className="fields" onSubmit={async (event) => {
          event.preventDefault();
          const form = new FormData(event.currentTarget);
          const saved = await post("/api/v1/patches/jobs", {
            kind: "patch",
            mode: String(form.get("mode") || "winget"),
            target: { kind: "ring", ring: String(form.get("ring") || "Pilot") },
            maintenance: { days: [1, 2, 3, 4, 5], startHour: Number(form.get("startHour") || 1), endHour: Number(form.get("endHour") || 5) },
          });
          if (saved) setOk("Rollout job queued.");
        }}>
          <label className="field">Mode
            <select name="mode" disabled={readOnly}><option value="winget">Third-party winget</option><option value="wua">Windows Update</option></select>
          </label>
          <label className="field">Ring
            <select name="ring" disabled={readOnly}><option>Pilot</option><option>Broad</option><option>All</option></select>
          </label>
          <label className="field">Window start hour<input name="startHour" type="number" min={0} max={23} defaultValue={1} disabled={readOnly} /></label>
          <label className="field">Window end hour<input name="endHour" type="number" min={0} max={24} defaultValue={5} disabled={readOnly} /></label>
          <div><Button type="submit" disabled={readOnly}>Queue ring rollout</Button></div>
        </form>
        <table>
          <thead><tr><th>When</th><th>Kind</th><th>Mode</th><th>Ring</th><th>Status</th></tr></thead>
          <tbody>
            {jobs.map((job) => <tr key={job.id}><td>{job.createdAt.slice(0, 16).replace("T", " ")}</td><td>{job.kind}</td><td>{job.mode}</td><td>{job.ring || "—"}</td><td>{job.status}</td></tr>)}
          </tbody>
        </table>
      </section>

      <section className="card stack">
        <h2>Patch Repository</h2>
        <p>Active backend: <strong>{storage.label}</strong> ({storage.backend}). Health: {storage.health}.{storage.directory ? ` Directory: ${storage.directory}` : ""}{storage.cdn ? ` CDN: ${storage.cdn}` : ""}</p>
        {proxy?.active ? <p className="okbox">{proxy.badge || `Single-URL OT Egress Proxy active (\`${proxy.host}\`)`}</p> : <p className="note">No upstream proxy is configured. Vendor fetches leave this server directly.</p>}
        <p className="note">Local / NFS storage is the default. Bind-mount `/var/lib/usb-control/patches` and set PATCH_STORAGE_DIR to that path. Optional PATCH_STORAGE_BACKEND=r2 keeps Cloudflare R2 available.</p>
        <form className="fields" onSubmit={async (event) => {
          event.preventDefault();
          const form = new FormData(event.currentTarget);
          const saved = await post("/api/v1/patches/proxy", { url: form.get("url"), token: form.get("token") });
          if (saved) setOk("Upstream proxy settings saved.");
        }}>
          <label className="field">PATCH_UPSTREAM_PROXY_URL<input name="url" defaultValue={proxy?.url || ""} placeholder="https://patches.example.com" disabled={readOnly} /></label>
          <label className="field">PATCH_UPSTREAM_PROXY_TOKEN<input name="token" type="password" placeholder={proxy?.tokenSet ? "••••••••" : ""} disabled={readOnly} autoComplete="new-password" /></label>
          <div className="spread">
            <Button type="submit" disabled={readOnly}>Save upstream proxy</Button>
            <Button type="button" variant="outline" disabled={readOnly} onClick={async () => {
              const response = await fetch(`/api/v1/patches/proxy/test?tenant=${encodeURIComponent(tenantId)}`, { headers: { accept: "application/json" } });
              const payload = await response.json().catch(() => ({})) as { error?: string; detail?: string; ok?: boolean };
              if (!response.ok || payload.ok === false) setError(payload.error || payload.detail || "The upstream proxy health check failed.");
              else setOk(payload.detail || "Upstream proxy health check passed.");
            }}>Test Upstream Proxy</Button>
          </div>
        </form>
      </section>
    </div>
  );
}
