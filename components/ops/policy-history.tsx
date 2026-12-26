"use client";

import { useMemo, useState } from "react";
import { useRouter } from "next/navigation";
import { Button } from "../ui/button";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle, SheetTrigger } from "../ui/sheet";

type VersionRow = {
  id: string;
  policyId: string;
  version: number;
  actor: string;
  changeSummary: string;
  createdAt: string;
  name: string;
  archived: boolean;
};

type FieldChange = { path: string; from: unknown; to: unknown };
type PolicyDiff = {
  fromVersion: number;
  toVersion: number;
  fields: { added: FieldChange[]; removed: FieldChange[]; changed: FieldChange[] };
  rules: { added: unknown[]; removed: unknown[]; changed: Array<{ id: string; fields: FieldChange[] }> };
  exceptions: { added: unknown[]; removed: unknown[]; changed: Array<{ id: string; fields: FieldChange[] }> };
};

export function PolicyHistory({ tenantId, policyId, currentVersion, versions, canRollback }: {
  tenantId: string;
  policyId: string;
  currentVersion: number;
  versions: VersionRow[];
  canRollback: boolean;
}) {
  const router = useRouter();
  const [open, setOpen] = useState(false);
  const [selected, setSelected] = useState(versions[0]?.version || currentVersion);
  const [compareTo, setCompareTo] = useState(currentVersion);
  const [diff, setDiff] = useState<PolicyDiff | null>(null);
  const [error, setError] = useState("");
  const [reason, setReason] = useState("");
  const [confirm, setConfirm] = useState(false);
  const selectedRow = useMemo(() => versions.find((row) => row.version === selected), [versions, selected]);

  async function loadDiff(fromVersion: number, toVersion: number) {
    setError("");
    const response = await fetch(`/api/v1/policies/diff?tenant=${encodeURIComponent(tenantId)}&policyId=${encodeURIComponent(policyId)}&fromVersion=${fromVersion}&toVersion=${toVersion}`, { headers: { accept: "application/json" } });
    const payload = await response.json().catch(() => ({})) as PolicyDiff & { error?: string };
    if (!response.ok) { setError(payload.error || "The policy diff could not be loaded."); return; }
    setDiff(payload);
  }

  async function rollback() {
    setError("");
    const response = await fetch("/api/v1/policies/rollback", {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify({ tenantId, policyId, version: selected, reason }),
    });
    const payload = await response.json().catch(() => ({})) as { error?: string };
    if (!response.ok) { setError(payload.error || "The rollback was refused."); return; }
    setConfirm(false);
    setOpen(false);
    router.refresh();
  }

  return (
    <section className="card stack">
      <div className="spread">
        <div>
          <h2>Version history</h2>
          <p className="note">Every save keeps an immutable snapshot. Rollback writes a new head version and leaves earlier snapshots in place.</p>
        </div>
        <Sheet open={open} onOpenChange={(next) => { setOpen(next); if (next) void loadDiff(selected, compareTo); }}>
          <SheetTrigger asChild><Button type="button" variant="outline">Open history</Button></SheetTrigger>
          <SheetContent className="w-[min(40rem,100%)]">
            <SheetHeader>
              <SheetTitle>Policy versions</SheetTitle>
              <SheetDescription>Compare any snapshot with the current policy, then roll back if you have write access.</SheetDescription>
            </SheetHeader>
            {error ? <p className="error" role="alert">{error}</p> : null}
            <div className="stack">
              {versions.map((row) => (
                <button key={row.id} type="button" className={row.version === selected ? "card" : "card"} onClick={() => { setSelected(row.version); void loadDiff(row.version, compareTo); }}>
                  <strong>Version {row.version}</strong>
                  <p className="note">{row.createdAt.replace("T", " ").slice(0, 19)} · {row.actor}</p>
                  <p>{row.changeSummary}</p>
                </button>
              ))}
            </div>
            <label className="field">Compare with version
              <select value={compareTo} onChange={(event) => { const next = Number(event.target.value); setCompareTo(next); void loadDiff(selected, next); }}>
                {versions.map((row) => <option key={row.id} value={row.version}>Version {row.version}{row.version === currentVersion ? " (current)" : ""}</option>)}
              </select>
            </label>
            {diff ? <DiffView diff={diff} /> : <p className="note">Choose a version to see the structured diff.</p>}
            {canRollback && selectedRow && selectedRow.version !== currentVersion ? (
              confirm ? (
                <div className="stack">
                  <label className="field">Rollback reason (optional)<input value={reason} onChange={(event) => setReason(event.target.value)} maxLength={200} /></label>
                  <p>Roll back to version {selected}? This creates a new current version and keeps the full history.</p>
                  <div className="row">
                    <Button type="button" onClick={() => { void rollback(); }}>Confirm rollback</Button>
                    <Button type="button" variant="outline" onClick={() => setConfirm(false)}>Cancel</Button>
                  </div>
                </div>
              ) : <Button type="button" onClick={() => setConfirm(true)}>Rollback to version {selected}</Button>
            ) : <p className="note">{canRollback ? "This is the current version." : "Rollback needs policy write access."}</p>}
          </SheetContent>
        </Sheet>
      </div>
      <p className="note">{versions.length} saved version{versions.length === 1 ? "" : "s"}. Current version {currentVersion}.</p>
    </section>
  );
}

function DiffView({ diff }: { diff: PolicyDiff }) {
  return (
    <div className="stack">
      <h3>Diff {diff.fromVersion} → {diff.toVersion}</h3>
      <DiffList title="Added fields" rows={diff.fields.added} />
      <DiffList title="Removed fields" rows={diff.fields.removed} />
      <DiffList title="Changed fields" rows={diff.fields.changed} />
      <p className="note">Rules added {diff.rules.added.length}, removed {diff.rules.removed.length}, changed {diff.rules.changed.length}.</p>
      <p className="note">Exceptions added {diff.exceptions.added.length}, removed {diff.exceptions.removed.length}, changed {diff.exceptions.changed.length}.</p>
    </div>
  );
}

function DiffList({ title, rows }: { title: string; rows: FieldChange[] }) {
  if (!rows.length) return <p className="note">{title}: none</p>;
  return (
    <div>
      <h4>{title}</h4>
      <ul>
        {rows.map((row) => <li key={row.path}><span className="mono">{row.path}</span>: {format(row.from)} → {format(row.to)}</li>)}
      </ul>
    </div>
  );
}

function format(value: unknown): string {
  if (value === undefined) return "—";
  if (typeof value === "string") return value || "empty";
  return JSON.stringify(value);
}
