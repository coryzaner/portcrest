"use client";

import { type ColumnDef } from "@tanstack/react-table";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useMemo, useState } from "react";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "../ui/sheet";
import { TopDevicesChart } from "./charts";
import { OpsTable } from "./ops-table";

export type UnusedRow = { id: string; kind: string; name: string; access: string; source: string; policyId: string; policyName: string; exceptionId: string };
export type TopRow = { serial: string; vendorId: string; productId: string; name?: string; className?: string; label?: string; primaryUser: string; lastSeen: string; mounts: number; bytes: number; blocks: number };
export type AnomalyRow = { id: string; severity: string; kind: string; title: string; explanation: string; status: string; subject: string; at: string };

const unusedColumns: ColumnDef<UnusedRow, unknown>[] = [
  { accessorKey: "kind", header: "Kind" },
  { accessorKey: "name", header: "Name" },
  { accessorKey: "access", header: "Access" },
  { accessorKey: "source", header: "Source" },
  { accessorKey: "policyName", header: "Policy" },
];

const deviceColumns: ColumnDef<TopRow, unknown>[] = [
  { id: "device", header: "Device", cell: ({ row }) => row.original.label || row.original.name || "USB device" },
  { accessorKey: "serial", header: "Serial", cell: ({ row }) => row.original.serial || "No serial" },
  { id: "vid", header: "VID:PID", cell: ({ row }) => {
    const vendor = (row.original.vendorId || "").trim();
    const product = (row.original.productId || "").trim();
    if (vendor && product) return `${vendor}:${product}`;
    return vendor || product || "—";
  } },
  { accessorKey: "primaryUser", header: "Primary user" },
  { accessorKey: "mounts", header: "Mounts" },
  { accessorKey: "bytes", header: "Bytes" },
  { accessorKey: "blocks", header: "Blocks", cell: ({ row }) => row.original.blocks > 0 ? <span className="pill stop">{row.original.blocks}</span> : row.original.blocks },
  { accessorKey: "lastSeen", header: "Last seen", cell: ({ row }) => (row.original.lastSeen || "").replace("T", " ").slice(0, 16) },
];

export function InsightsBoard({ tenantId, readOnly, windowDays, unused, unusedState = "unused", top, anomalies }: {
  tenantId: string;
  readOnly: boolean;
  windowDays: number;
  unused: UnusedRow[];
  unusedState?: "unused" | "none" | "insufficient";
  top: TopRow[];
  anomalies: AnomalyRow[];
}) {
  const router = useRouter();
  const [open, setOpen] = useState<AnomalyRow | null>(null);
  const [error, setError] = useState("");
  const unusedTableColumns = useMemo(() => [...unusedColumns, {
    id: "act",
    header: "Action",
    cell: ({ row }: { row: { original: UnusedRow } }) => (
      <div className="flex flex-wrap gap-1">
        <Button size="sm" variant="outline" type="button" disabled={readOnly} onClick={() => { void post("/api/v1/insights/revoke", { policyId: row.original.policyId, kind: row.original.kind, name: row.original.name, exceptionId: row.original.exceptionId }); }}>Revoke</Button>
        <Button size="sm" variant="outline" type="button" disabled={readOnly} onClick={() => { void post("/api/v1/insights/review", { name: `Review ${row.original.name}` }); }}>Review</Button>
      </div>
    ),
  }], [readOnly]);
  const unusedFacets = useMemo(() => [{ id: "kind", label: "Kind", options: [{ value: "user", label: "User" }, { value: "group", label: "Group" }], value: (row: UnusedRow) => row.kind }], []);
  const anomalyColumns = useMemo(() => [
    { accessorKey: "severity", header: "Severity", cell: ({ row }: { row: { original: AnomalyRow } }) => <Badge variant={row.original.severity === "high" ? "destructive" : "warning"}>{row.original.severity}</Badge> },
    { accessorKey: "title", header: "Anomaly" },
    { accessorKey: "subject", header: "Subject", cell: ({ row }: { row: { original: AnomalyRow } }) => <span className="break-all">{row.original.subject}</span> },
    { accessorKey: "status", header: "Status" },
  ], []);
  const anomalyFacets = useMemo(() => [
    { id: "severity", label: "Severity", options: ["high", "medium", "low"].map((value) => ({ value, label: value })), value: (row: AnomalyRow) => row.severity },
    { id: "status", label: "Status", options: ["open", "acknowledged", "investigating"].map((value) => ({ value, label: value })), value: (row: AnomalyRow) => row.status },
  ], []);
  const query = `tenant=${encodeURIComponent(tenantId)}&window=${windowDays}`;
  async function post(path: string, body: Record<string, string>) {
    setError("");
    const response = await fetch(path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ tenantId, ...body }) });
    const payload = await response.json().catch(() => ({})) as { error?: string };
    if (!response.ok) { setError(payload.error || "The server refused that change."); return; }
    router.refresh();
  }
  return (
    <div className="stack">
      <div className="spread">
        <div>
          <h1>Usage insights</h1>
          <p className="lede">Unused USB permissions, the busiest devices, and anomalies computed on the server from the audit log.</p>
        </div>
        <div className="row">
          {[{ days: 1, label: "24h" }, { days: 7, label: "7d" }, { days: 30, label: "30d" }].map((item) => <Link key={item.days} className={item.days === windowDays ? "button small" : "button ghost small"} href={`/usage?view=insights&window=${item.days}`}>{item.label}</Link>)}
        </div>
      </div>
      {error ? <p className="error">{error}</p> : null}
      <section className="card stack">
        <div className="spread">
          <h2>Unused USB permissions</h2>
          <div className="row">
            <a className="button small" href={`/api/v1/insights/unused.csv?${query}`}>CSV</a>
            <a className="button ghost small" href={`/api/v1/insights/unused.json?${query}`}>JSON</a>
          </div>
        </div>
        <p className="note">People and groups allowed to use USB storage with no recorded use in this window.</p>
        <OpsTable
          data={unused}
          columns={unusedTableColumns}
          search={(row) => `${row.kind} ${row.name} ${row.source} ${row.policyName}`}
          getRowId={(row) => row.id}
          emptyTitle={unusedState === "insufficient" ? "Not enough data to judge" : "No unused permissions"}
          emptyBody={unusedState === "insufficient" ? "There is no USB storage usage or no directory groups in this window, so unused access cannot be judged yet." : "Every listed USB permission was used in this window."}
          facets={unusedFacets}
        />
      </section>
      <section className="card stack">
        <h2>Top 10 devices</h2>
        <TopDevicesChart rows={top.map((row) => ({ label: row.label || row.name || "USB device", mounts: row.mounts, blocks: row.blocks }))} />
        <OpsTable data={top} columns={deviceColumns} search={(row) => `${row.label || ""} ${row.serial} ${row.primaryUser} ${row.vendorId}`} getRowId={(row) => `${row.vendorId}:${row.productId}:${row.serial}:${row.label || ""}`} emptyTitle="No device activity" emptyBody="Mounts, transfers, and blocks will rank devices here." />
      </section>
      <section className="card stack">
        <h2>Usage anomalies</h2>
        <OpsTable
          data={anomalies}
          columns={anomalyColumns}
          search={(row) => `${row.severity} ${row.title} ${row.subject} ${row.status} ${row.explanation}`}
          getRowId={(row) => row.id}
          onOpen={setOpen}
          emptyTitle="No anomalies"
          emptyBody="Nothing in this window crossed a detection rule."
          facets={anomalyFacets}
        />
      </section>
      <Sheet open={Boolean(open)} onOpenChange={(next) => { if (!next) setOpen(null); }}>
        <SheetContent>
          <SheetHeader>
            <SheetTitle>{open?.title}</SheetTitle>
            <SheetDescription>{open?.explanation}</SheetDescription>
          </SheetHeader>
          {open ? (
            <div className="stack">
              <p className="note">{open.severity} · {open.status} · {open.at.replace("T", " ").slice(0, 16)}</p>
              <div className="row">
                <Button type="button" disabled={readOnly} onClick={() => { void post("/api/v1/insights/anomaly", { id: open.id, status: "acknowledged" }); setOpen({ ...open, status: "acknowledged" }); }}>Acknowledge</Button>
                <Button type="button" variant="outline" disabled={readOnly} onClick={() => { void post("/api/v1/insights/anomaly", { id: open.id, status: "investigating" }); setOpen({ ...open, status: "investigating" }); }}>Investigate</Button>
              </div>
            </div>
          ) : null}
        </SheetContent>
      </Sheet>
    </div>
  );
}
