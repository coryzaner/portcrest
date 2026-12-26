"use client";

import { useMemo, useState } from "react";
import { Button } from "../ui/button";

export type CatalogRow = {
  id: string;
  name: string;
  vendor: string;
  category: string;
  installerType: "msi" | "exe";
  silentInstallArgs: string[];
  cacheStatus: "cached" | "missing";
  cachedPackageId: string;
  cachedSize: number;
  installedCount: number;
  missingCount: number;
};

const CATEGORIES = ["All", "Browsers", "PDF & Docs", "Admin & Transfer", "Utilities", "Dev & Comms"];

function formatSize(bytes: number): string {
  if (!bytes) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export function PackageLibrary({
  rows, readOnly, busy, onDownload, onRefresh, onDeploy,
}: {
  rows: CatalogRow[];
  readOnly: boolean;
  busy: string;
  onDownload: (id: string) => Promise<void>;
  onRefresh: (id: string) => Promise<void>;
  onDeploy: (id: string) => Promise<void>;
}) {
  const [query, setQuery] = useState("");
  const [category, setCategory] = useState("All");
  const filtered = useMemo(() => rows.filter((row) => {
    if (category !== "All" && row.category !== category) return false;
    const haystack = `${row.name} ${row.vendor} ${row.category} ${row.installerType}`.toLowerCase();
    return haystack.includes(query.trim().toLowerCase());
  }), [rows, query, category]);

  return (
    <section className="card stack">
      <div>
        <h2>Package Library</h2>
        <p className="note">Curated Windows enterprise installers from official vendor HTTPS URLs. Download to the server cache, then deploy the hash-pinned package to enrolled computers.</p>
      </div>
      <label className="field">Search<input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Name, vendor, or category" /></label>
      <div className="row" role="tablist" aria-label="Package categories">
        {CATEGORIES.map((item) => (
          <button
            key={item}
            type="button"
            className={category === item ? "button small" : "button ghost small"}
            aria-pressed={category === item}
            onClick={() => setCategory(item)}
          >
            {item}
          </button>
        ))}
      </div>
      <div className="grid md:grid-cols-2">
        {filtered.map((row) => (
          <article key={row.id} className="card stack" style={{ padding: "0.9rem 1rem" }}>
            <div className="spread">
              <div>
                <h3>{row.name}</h3>
                <p className="note">{row.vendor} · {row.category}</p>
              </div>
              <span className="pill quiet">{row.installerType.toUpperCase()}</span>
            </div>
            <p className="note">Silent flags: <span className="mono">{row.silentInstallArgs.join(" ")}</span></p>
            <p className="note">
              {row.cacheStatus === "cached" ? `Cached · ${formatSize(row.cachedSize)}` : "Not cached"}
              {` · ${row.installedCount} installed · ${row.missingCount} missing`}
            </p>
            <div className="spread">
              {row.cacheStatus === "cached" ? (
                <Button type="button" size="sm" variant="outline" disabled={readOnly || Boolean(busy)} onClick={() => onRefresh(row.id)}>
                  {busy === `refresh:${row.id}` ? "Refreshing…" : "Re-sync"}
                </Button>
              ) : (
                <Button type="button" size="sm" disabled={readOnly || Boolean(busy)} onClick={() => onDownload(row.id)}>
                  {busy === `download:${row.id}` ? "Downloading…" : "Download to Server"}
                </Button>
              )}
              <Button type="button" size="sm" disabled={readOnly || row.cacheStatus !== "cached" || Boolean(busy)} onClick={() => onDeploy(row.id)}>
                {busy === `deploy:${row.id}` ? "Queuing…" : "Deploy"}
              </Button>
            </div>
          </article>
        ))}
      </div>
      {filtered.length === 0 ? <p className="note">No catalog packages match that search.</p> : null}
    </section>
  );
}
