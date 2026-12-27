"use client";

import type { ColumnDef } from "@tanstack/react-table";
import Link from "next/link";
import { useEffect, useMemo, useState } from "react";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { DropdownMenuItem } from "../ui/dropdown-menu";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "../ui/sheet";
import { OpsTable } from "./ops-table";
import { QuickActions } from "../QuickActions";
import { RefreshButton } from "./refresh-button";

export type EndpointDevice = { name: string; serial: string; className: string; encrypted: string; decision: string };
export type EndpointRecord = {
  id: string;
  hostname: string;
  os: string;
  osVersion: string;
  agentVersion: string;
  trayVersion?: string;
  latestAgentVersion: string;
  updateStatus: "Up to date" | "Update available" | "Updating" | "Failed" | "Rolled back";
  updateError?: string;
  updateRequestedAt?: string;
  lastSeenAt: string;
  online: boolean;
  management: string;
  groups: string;
  sample: boolean;
  consoleUser: string;
  scanner: string;
  revoked: boolean;
  archived?: boolean;
  archivedAt?: string;
  heartbeatAge?: string;
  heartbeatStale?: boolean;
  versionBehind?: boolean;
  versionLabel?: string;
  appliedPolicyVersion: number;
  appliedPolicyHash: string;
  expectedPolicyVersion: number;
  expectedPolicyHash: string;
  expectedPolicyId: string;
  lastSyncAt: string;
  syncRequestedAt: string;
  syncGeneration: number;
  syncStatus: string;
  state?: string;
  stateLabel?: string;
  assignedPolicyVersion?: number;
  assignedPolicyHash?: string;
  expectedPolicyName?: string;
  policySource?: string;
  policyMatch?: string[];
  risk: string;
  devices: EndpointDevice[];
};

const TONE: Record<string, "default" | "warning" | "destructive" | "secondary"> = {
  Synced: "default",
  "Sync Pending": "warning",
  Stale: "warning",
  Offline: "destructive",
  "Enrolled, no policy confirmed": "secondary",
  "Policy apply failed": "destructive",
  "Up to date": "default",
  "Update available": "warning",
  Updating: "warning",
  Failed: "destructive",
  "Rolled back": "destructive",
};

function stamp(value: string) {
  return value ? value.slice(0, 16).replace("T", " ") : "—";
}
function short(value: string) {
  return value ? value.slice(0, 12) : "—";
}

export function EndpointsBoard({ rows, tenantId, readOnly, canAdmin, canRevoke, initialOpen, heading, lede, updatePolicy, showHidden = false, behindOnly = false, archivePolicy, fleet, listPath = "/endpoints" }: {
  rows: EndpointRecord[];
  tenantId: string;
  readOnly: boolean;
  canAdmin?: boolean;
  canRevoke: boolean;
  initialOpen?: string;
  heading: string;
  lede: string;
  updatePolicy?: { autoUpdateEnabled: boolean; paused: boolean; targetVersion: string; serverVersion: string };
  showHidden?: boolean;
  behindOnly?: boolean;
  archivePolicy?: { autoArchiveRevoked: boolean; autoArchiveStaleDays: number };
  fleet?: { activeEndpoints: number; agentsBehind: number; pendingJit: number; activeJit: number; latestVersion: string };
  listPath?: string;
}) {
  const [openId, setOpenId] = useState(initialOpen || "");
  useEffect(() => { if (initialOpen) setOpenId(initialOpen); }, [initialOpen]);
  const live = showHidden ? rows : rows.filter((row) => !row.revoked && !row.archived);
  const visible = behindOnly ? live.filter((row) => row.versionBehind) : live;
  const open = rows.find((row) => row.id === openId) || null;
  const current = visible.filter((row) => row.updateStatus === "Up to date").length;
  const metrics = fleet || { activeEndpoints: visible.length, agentsBehind: visible.filter((row) => row.versionBehind).length, pendingJit: 0, activeJit: 0, latestVersion: visible[0]?.latestAgentVersion || "" };
  const policy = updatePolicy || { autoUpdateEnabled: true, paused: false, targetVersion: rows[0]?.latestAgentVersion || "", serverVersion: rows[0]?.latestAgentVersion || "" };
  const columns = useMemo<ColumnDef<EndpointRecord, unknown>[]>(() => [
    { accessorKey: "hostname", header: "Endpoint", cell: ({ row }) => <span>{row.original.hostname}{row.original.sample ? <span className="note block">Sample</span> : null}</span> },
    { accessorKey: "agentVersion", header: "Agent", cell: ({ row }) => <span>{row.original.versionLabel || row.original.agentVersion}{row.original.trayVersion ? <span className="note block">Tray {row.original.trayVersion}</span> : null}<span className="note block">{row.original.updateStatus}{row.original.versionBehind ? " · behind target" : ""}</span></span> },
    { id: "policy", header: "Assigned / applied", accessorFn: (row) => row.appliedPolicyVersion, cell: ({ row }) => <span className="mono">{row.original.expectedPolicyName || "policy"} · {row.original.policySource === "manual" ? "manually assigned" : row.original.policySource === "dynamic" ? `dynamic (${(row.original.policyMatch || []).join(", ") || "matched"})` : "automatic"} · assigned v{row.original.assignedPolicyVersion || row.original.expectedPolicyVersion} · applied v{row.original.appliedPolicyVersion || "—"} · {short(row.original.appliedPolicyHash)}</span> },
    { accessorKey: "lastSyncAt", header: "Last sync", cell: ({ row }) => stamp(row.original.lastSyncAt) },
    { accessorKey: "syncStatus", header: "Sync", cell: ({ row }) => <Badge variant={TONE[row.original.syncStatus] || "secondary"}>{row.original.syncStatus}</Badge> },
    { id: "heartbeat", header: "Heartbeat", accessorFn: (row) => row.heartbeatAge || row.lastSeenAt, cell: ({ row }) => <span>{row.original.heartbeatAge || stamp(row.original.lastSeenAt)}{row.original.heartbeatStale ? <span className="note block">Stale</span> : null}{row.original.revoked ? <span className="note block">Revoked</span> : null}{row.original.archived ? <span className="note block">Archived</span> : null}</span> },
    { id: "presence", header: "Presence", accessorFn: (row) => row.online ? "Online" : "Offline", cell: ({ row }) => row.original.online ? <Badge>Online</Badge> : <Badge variant="secondary">Offline</Badge> },
  ], []);
  return (
    <div className="space-y-4">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">{heading}</h1>
          <p className="mt-1 max-w-2xl text-sm text-muted-foreground">{lede}</p>
        </div>
        <div className="flex flex-wrap gap-2">
          <RefreshButton />
          <SyncForm tenantId={tenantId} readOnly={readOnly} label="Push policy to fleet" />
          <Button variant="outline" asChild><Link href="/setup">Add an endpoint</Link></Button>
        </div>
      </div>
      <section className="grid stats">
        <article className="card stat"><strong>{metrics.activeEndpoints}</strong><span>Active endpoints</span></article>
        <article className="card stat"><strong>{metrics.agentsBehind}</strong><span>Agents behind {metrics.latestVersion}</span></article>
        <article className="card stat"><strong>{metrics.pendingJit}</strong><span>Pending JIT grants</span></article>
        <article className="card stat"><strong>{metrics.activeJit}</strong><span>Active JIT grants</span></article>
      </section>
      <section id="policy-sync" className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <article className="card stat"><strong>{visible.filter((row) => row.state === "synced" || row.syncStatus === "Synced").length}</strong><span>Synced</span></article>
        <article className="card stat"><strong>{visible.filter((row) => row.state === "sync_pending" || row.syncStatus === "Sync Pending").length}</strong><span>Sync pending</span></article>
        <article className="card stat"><strong>{visible.filter((row) => row.state === "stale" || row.syncStatus === "Stale").length}</strong><span>Stale</span></article>
        <article className="card stat"><strong>{visible.filter((row) => row.state === "never_synced" || row.state === "offline" || row.state === "error").length}</strong><span>Not confirmed / offline / error</span></article>
        <article className="card stat"><strong>{current} / {visible.length}</strong><span>Agents on {visible[0]?.latestAgentVersion || "current"}</span></article>
      </section>
      <section className="card stack">
        <div className="spread">
          <p className="note">{behindOnly ? "Showing computers whose agent is behind the current release." : showHidden ? "Showing archived and revoked computers." : "Archived and revoked computers are hidden from live fleet views."}</p>
          <a className="button ghost small" href={showHidden ? listPath : `${listPath}?archived=1`}>{showHidden ? "Hide archived / revoked" : "Show archived / revoked"}</a>
        </div>
        {canAdmin ? (
          <form className="fields" method="post" action="/api/v1/endpoints/archive-policy">
            <input type="hidden" name="tenantId" value={tenantId} />
            <label className="check"><input type="checkbox" name="autoArchiveRevoked" value="1" defaultChecked={archivePolicy?.autoArchiveRevoked !== false} disabled={readOnly} /> Auto-archive revoked endpoints</label>
            <label className="field">Auto-archive stale after days<input type="number" name="autoArchiveStaleDays" min={0} max={3650} defaultValue={archivePolicy?.autoArchiveStaleDays ?? 90} disabled={readOnly} /></label>
            <div className="field"><span>Archive rules</span><Button type="submit" variant="outline" disabled={readOnly}>Save archive rules</Button></div>
          </form>
        ) : null}
      </section>
      <section className="card">
        <h2 className="mb-2 text-base font-semibold">Client updates</h2>
        <p className="note mb-3">Server release {policy.serverVersion}. Target {policy.targetVersion}. Enrolled computers download usbcontrol-agent.exe and PortCrest-Tray.exe from the mTLS gateway on their next sync. Administrators do not need to re-run PortCrest Setup.</p>
        <div className="mb-3 flex flex-wrap gap-2">
          {versionCounts(visible).map((item) => <Badge key={item.version} variant={item.version === policy.targetVersion ? "default" : "warning"}>{item.version} · {item.count}</Badge>)}
          <Badge variant="secondary">{metrics.agentsBehind} behind</Badge>
          <Badge variant={policy.paused ? "warning" : "default"}>{policy.paused ? "Rollout paused" : policy.autoUpdateEnabled ? "Automatic updates on" : "Manual updates"}</Badge>
        </div>
        <div className="flex flex-wrap gap-2">
          {canAdmin ? (
            <>
              <form method="post" action="/api/v1/updates/policy">
                <input type="hidden" name="tenantId" value={tenantId} />
                <input type="hidden" name="autoUpdateEnabled" value={policy.autoUpdateEnabled ? "0" : "1"} />
                <input type="hidden" name="paused" value={policy.paused ? "1" : "0"} />
                <Button type="submit" variant="outline" disabled={readOnly}>{policy.autoUpdateEnabled ? "Turn automatic updates off" : "Turn automatic updates on"}</Button>
              </form>
              <form method="post" action="/api/v1/updates/policy">
                <input type="hidden" name="tenantId" value={tenantId} />
                <input type="hidden" name="autoUpdateEnabled" value={policy.autoUpdateEnabled ? "1" : "0"} />
                <input type="hidden" name="paused" value={policy.paused ? "0" : "1"} />
                <Button type="submit" variant="outline" disabled={readOnly}>{policy.paused ? "Resume rollouts" : "Pause rollouts"}</Button>
              </form>
            </>
          ) : null}
          <form method="post" action="/api/v1/endpoints/update">
            <input type="hidden" name="tenantId" value={tenantId} />
            <Button type="submit" disabled={readOnly}>{readOnly ? "Update all outdated endpoints (read only)" : "Update all outdated endpoints"}</Button>
          </form>
        </div>
      </section>
      <section className="card">
        <OpsTable
          data={visible}
          columns={columns}
          getRowId={(row) => row.id}
          search={(row) => `${row.hostname} ${row.agentVersion} ${row.syncStatus} ${row.consoleUser} ${row.appliedPolicyHash} ${row.groups}`}
          facets={[{ id: "sync", label: "Sync", options: ["Synced", "Sync Pending", "Stale", "Offline", "Enrolled, no policy confirmed", "Policy apply failed"].map((value) => ({ value, label: value })), value: (row) => row.syncStatus }]}
          onOpen={(row) => setOpenId(row.id)}
          menuItems={(row) => readOnly || row.revoked ? null : (
            <>
              <DropdownMenuItem asChild>
                <form method="post" action="/api/v1/quick/endpoint" onClick={(event) => event.stopPropagation()}>
                  <input type="hidden" name="tenantId" value={tenantId} />
                  <input type="hidden" name="endpointId" value={row.id} />
                  <input type="hidden" name="action" value="allow" />
                  <button className="w-full text-left" type="submit">Allow</button>
                </form>
              </DropdownMenuItem>
              <DropdownMenuItem asChild>
                <form method="post" action="/api/v1/quick/endpoint" onClick={(event) => event.stopPropagation()}>
                  <input type="hidden" name="tenantId" value={tenantId} />
                  <input type="hidden" name="endpointId" value={row.id} />
                  <input type="hidden" name="action" value="block" />
                  <button className="w-full text-left" type="submit">Block</button>
                </form>
              </DropdownMenuItem>
            </>
          )}
          emptyTitle="No endpoints yet"
          emptyBody="Create an enrollment token and install the agent. It will show up here on its own."
        />
      </section>
      <Sheet open={Boolean(open)} onOpenChange={(next) => { if (!next) setOpenId(""); }}>
        <SheetContent>
          {open ? (
            <>
              <SheetHeader>
                <SheetTitle>{open.hostname}</SheetTitle>
                <SheetDescription>{open.os} {open.osVersion}. {open.online ? "Online" : "Offline"}.</SheetDescription>
              </SheetHeader>
              <div className="space-y-3 text-sm">
                <p><Badge variant={TONE[open.syncStatus] || "secondary"}>{open.syncStatus}</Badge></p>
                <p>Agent {open.versionLabel || open.agentVersion} · tray {open.trayVersion || "—"} · server {open.latestAgentVersion} · {open.updateStatus}{open.updateError ? ` · ${open.updateError}` : ""}</p>
                <p>Heartbeat {open.heartbeatAge || stamp(open.lastSeenAt)}{open.heartbeatStale ? " · stale" : ""}.</p>
                <p>Applied policy v{open.appliedPolicyVersion || "—"} <span className="mono">{open.appliedPolicyHash || "no hash reported"}</span></p>
                <p>Expected v{open.expectedPolicyVersion} <span className="mono">{open.expectedPolicyHash}</span></p>
                <p>Last sync {stamp(open.lastSyncAt)}. Requested {stamp(open.syncRequestedAt)}. Generation {open.syncGeneration}.</p>
                <p>Signed in: {open.consoleUser || "—"}</p>
                <section className="rounded-md border border-border p-3">
                  <h3 className="mb-1 font-semibold">BitLocker and risk posture</h3>
                  <p className="note">User risk: {open.risk || "unknown"}. Management: {open.management}. Scanner: {open.scanner || "—"}. Groups: {open.groups || "—"}.</p>
                  {open.devices.length === 0 ? <p className="note mt-2">No USB devices have been reported for this endpoint.</p> : (
                    <ul className="mt-2 space-y-1">
                      {open.devices.map((device) => <li key={`${device.serial}-${device.name}`}>{device.name || "USB device"} · {device.className} · {device.encrypted} · {device.decision}</li>)}
                    </ul>
                  )}
                </section>
                <div className="flex flex-wrap gap-2">
                  <SyncForm tenantId={tenantId} endpointId={open.id} readOnly={readOnly || open.revoked} label="Push / Sync Policy" />
                  <form method="post" action="/api/v1/endpoints/update">
                    <input type="hidden" name="tenantId" value={tenantId} />
                    <input type="hidden" name="endpointId" value={open.id} />
                    <Button type="submit" variant="outline" disabled={readOnly || open.revoked}>Push update now</Button>
                  </form>
                  <Button variant="outline" asChild><Link href={`/policy/simulate?policyId=${encodeURIComponent(open.expectedPolicyId)}`}>Simulate policy</Link></Button>
                  <QuickActions tenantId={tenantId} readOnly={readOnly || open.revoked} kind="endpoint" endpointId={open.id} />
                  <Button variant="outline" asChild><Link href={`/endpoints/${open.id}`}>Open full record</Link></Button>
                  <Button variant="outline" asChild><Link href={`/investigations?endpoint=${encodeURIComponent(open.id)}`}>Activity</Link></Button>
                </div>
                {canRevoke && !open.revoked ? (
                  <form method="post" action="/api/v1/endpoints/revoke">
                    <input type="hidden" name="tenantId" value={tenantId} />
                    <input type="hidden" name="endpointId" value={open.id} />
                    <Button variant="destructive" type="submit" disabled={readOnly}>Revoke endpoint</Button>
                  </form>
                ) : <p className="note">{open.revoked ? "This endpoint is revoked." : "Revoking an endpoint is limited to administrators."}</p>}
                {canAdmin && !open.archived ? (
                  <form method="post" action="/api/v1/endpoints/archive">
                    <input type="hidden" name="tenantId" value={tenantId} />
                    <input type="hidden" name="endpointId" value={open.id} />
                    <Button variant="outline" type="submit" disabled={readOnly}>Archive endpoint</Button>
                  </form>
                ) : null}
                {canAdmin && open.archived ? (
                  <form method="post" action="/api/v1/endpoints/restore">
                    <input type="hidden" name="tenantId" value={tenantId} />
                    <input type="hidden" name="endpointId" value={open.id} />
                    <Button variant="outline" type="submit" disabled={readOnly}>Restore endpoint</Button>
                  </form>
                ) : null}
                {readOnly ? <p className="note">Read only. Auditor sessions cannot push policy or revoke endpoints.</p> : null}
              </div>
            </>
          ) : null}
        </SheetContent>
      </Sheet>
    </div>
  );
}

function SyncForm({ tenantId, endpointId, readOnly, label }: { tenantId: string; endpointId?: string; readOnly: boolean; label: string }) {
  return (
    <form method="post" action="/api/v1/endpoints/sync">
      <input type="hidden" name="tenantId" value={tenantId} />
      {endpointId ? <input type="hidden" name="endpointId" value={endpointId} /> : null}
      <Button type="submit" disabled={readOnly}>{readOnly ? `${label} (read only)` : label}</Button>
    </form>
  );
}

function versionCounts(rows: EndpointRecord[]) {
  const map = new Map<string, number>();
  for (const row of rows.filter((item) => !item.revoked && !item.archived)) map.set(row.agentVersion || "unknown", (map.get(row.agentVersion || "unknown") || 0) + 1);
  return [...map.entries()].map(([version, count]) => ({ version, count })).sort((a, b) => b.count - a.count);
}
