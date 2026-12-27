"use client";

import type { ColumnDef } from "@tanstack/react-table";
import Link from "next/link";
import { useMemo, useState } from "react";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { Input } from "../ui/input";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "../ui/sheet";
import { OpsTable } from "./ops-table";
import { eventLabel, eventOutcome } from "../../src/event-labels";
import { stamp, stampTitle } from "../../app/lib/text";

function tone(status: string): "default" | "warning" | "destructive" | "secondary" {
  if (["pending", "waiting", "Sync Pending"].includes(status)) return "warning";
  if (["denied", "revoked", "block", "expired", "dead"].includes(status)) return "destructive";
  if (["approved", "certified", "allow", "active"].includes(status)) return "default";
  return "secondary";
}

export type ApprovalRecord = {
  id: string; deviceName: string; hostname: string; reason: string; subjectUpn: string; minutes: number; routeNote: string; status: string; decidedAt: string;
};

export function ApprovalsBoard({ rows, tenantId, readOnly }: { rows: ApprovalRecord[]; tenantId: string; readOnly: boolean }) {
  const [id, setId] = useState("");
  const open = rows.find((row) => row.id === id) || null;
  const columns = useMemo<ColumnDef<ApprovalRecord, unknown>[]>(() => [
    { accessorKey: "subjectUpn", header: "Person" },
    { accessorKey: "deviceName", header: "Device" },
    { accessorKey: "hostname", header: "Endpoint" },
    { accessorKey: "status", header: "Status", cell: ({ row }) => <Badge variant={tone(row.original.status)}>{row.original.status}</Badge> },
    { accessorKey: "minutes", header: "Minutes" },
  ], []);
  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Approvals queue</h1>
        <p className="lede">Requests routed to you as a manager, plus security-routed requests waiting on tenant admins and approvers. You cannot approve your own request.</p>
      </div>
      <section className="card">
        <OpsTable data={rows} columns={columns} getRowId={(row) => row.id} search={(row) => `${row.subjectUpn} ${row.deviceName} ${row.hostname} ${row.status} ${row.reason} ${row.routeNote}`} facets={[{ id: "status", label: "Status", options: ["pending", "approved", "denied", "expired"].map((value) => ({ value, label: value })), value: (row) => row.status }]} onOpen={(row) => setId(row.id)} emptyTitle="Nothing is waiting on you" emptyBody="Manager-assigned requests and security-routed requests for this organization show up here." />
      </section>
      <Sheet open={Boolean(open)} onOpenChange={(next) => { if (!next) setId(""); }}>
        <SheetContent>
          {open ? (
            <>
              <SheetHeader>
                <SheetTitle>{open.deviceName} · {open.hostname}</SheetTitle>
                <SheetDescription>{open.subjectUpn} · {open.minutes} minutes</SheetDescription>
              </SheetHeader>
              <div className="space-y-3 text-sm">
                <Badge variant={tone(open.status)}>{open.status}</Badge>
                <p>{open.reason}</p>
                <p className="note">{open.routeNote}</p>
                {open.status === "pending" ? (
                  readOnly ? <p className="note">Read only. This account can review requests and cannot approve them.</p> : (
                    <div className="space-y-3">
                      <form className="space-y-2" method="post" action="/api/v1/grants/approve">
                        <input type="hidden" name="tenantId" value={tenantId} />
                        <input type="hidden" name="grantId" value={open.id} />
                        <Input name="comment" placeholder="Comment" aria-label="Approval comment" />
                        <Button type="submit">Approve</Button>
                      </form>
                      <form className="space-y-2" method="post" action="/api/v1/grants/deny">
                        <input type="hidden" name="tenantId" value={tenantId} />
                        <input type="hidden" name="grantId" value={open.id} />
                        <Input name="comment" placeholder="Comment" aria-label="Denial comment" />
                        <Button variant="destructive" type="submit">Deny</Button>
                      </form>
                    </div>
                  )
                ) : <p className="note">Decided {open.decidedAt.slice(0, 16).replace("T", " ") || "—"}</p>}
              </div>
            </>
          ) : null}
        </SheetContent>
      </Sheet>
    </div>
  );
}

export type InvestigationRecord = {
  hash: string; recordedAt: string; type: string; decision: string; actor: string; detail: string; endpointId: string; grantId: string; deviceName: string; serial: string; vendorId?: string; productId?: string; policyLabel?: string; repeatCount?: number;
};

export function InvestigationsBoard({ rows }: { rows: InvestigationRecord[] }) {
  const [hash, setHash] = useState("");
  const open = rows.find((row) => row.hash === hash) || null;
  const types = [...new Set(rows.map((row) => row.type))].slice(0, 8);
  const columns = useMemo<ColumnDef<InvestigationRecord, unknown>[]>(() => [
    { accessorKey: "recordedAt", header: "When", cell: ({ row }) => <time dateTime={row.original.recordedAt} title={stampTitle(row.original.recordedAt)}>{stamp(row.original.recordedAt)}</time> },
    { accessorKey: "type", header: "What", cell: ({ row }) => eventLabel(row.original.type) },
    { accessorKey: "decision", header: "Result", cell: ({ row }) => { const outcome = eventOutcome(row.original.type, row.original.decision); return <Badge variant={outcome.tone === "failure" || outcome.tone === "block" ? "destructive" : "secondary"}>{outcome.label}</Badge>; } },
    { accessorKey: "actor", header: "Who" },
    { id: "device", header: "Device", accessorFn: (row) => row.deviceName || row.serial, cell: ({ row }) => <span>{row.original.deviceName || "—"}{(row.original.vendorId || row.original.productId) ? <span className="note block">{[row.original.vendorId, row.original.productId].filter(Boolean).join(":")}</span> : null}</span> },
    { accessorKey: "policyLabel", header: "Policy / rule", cell: ({ row }) => row.original.policyLabel || "—" },
    { accessorKey: "detail", header: "Detail", cell: ({ row }) => <span>{row.original.detail}{(row.original.repeatCount || 1) > 1 ? ` ×${row.original.repeatCount}` : ""}</span> },
  ], []);
  return (
    <>
      <section className="card">
        <OpsTable data={rows} columns={columns} getRowId={(row) => row.hash} search={(row) => `${row.type} ${row.actor} ${row.detail} ${row.deviceName} ${row.decision}`} facets={[{ id: "type", label: "Type", options: types.map((value) => ({ value, label: eventLabel(value) })), value: (row) => row.type }]} onOpen={(row) => setHash(row.hash)} emptyTitle="No events" emptyBody="Nothing matched this query." pageSize={12} />
      </section>
      <Sheet open={Boolean(open)} onOpenChange={(next) => { if (!next) setHash(""); }}>
        <SheetContent>
          {open ? (
            <>
              <SheetHeader>
                <SheetTitle>{open.type}</SheetTitle>
                <SheetDescription>{open.recordedAt.replace("T", " ")}</SheetDescription>
              </SheetHeader>
              <div className="space-y-2 text-sm">
                <p>{open.detail}</p>
                <p className="note">{open.actor} · {open.decision || "no decision"} · {open.deviceName || "no device"} {open.serial}</p>
                <div className="flex flex-wrap gap-2">
                  {open.endpointId ? <Button variant="outline" asChild><Link href={`/endpoints?open=${encodeURIComponent(open.endpointId)}`}>Open endpoint</Link></Button> : null}
                  <Button variant="outline" asChild><Link href="/policy/simulate">Simulate policy</Link></Button>
                </div>
                {open.grantId ? <p className="note">Grant {open.grantId}</p> : null}
              </div>
            </>
          ) : null}
        </SheetContent>
      </Sheet>
    </>
  );
}

export type ExceptionRecord = {
  id: string; policyId: string; policyName: string; kind: string; access: string; target: string; owner: string; reason: string; expiresAt: string; status: string; scanExempt: boolean; encryptionExempt: boolean;
};

export function ExceptionsBoard({ rows, tenantId, readOnly }: { rows: ExceptionRecord[]; tenantId: string; readOnly: boolean }) {
  const [id, setId] = useState("");
  const open = rows.find((row) => row.id === id) || null;
  const columns = useMemo<ColumnDef<ExceptionRecord, unknown>[]>(() => [
    { accessorKey: "policyName", header: "Policy" },
    { accessorKey: "kind", header: "Kind" },
    { accessorKey: "access", header: "Access" },
    { accessorKey: "target", header: "Target" },
    { accessorKey: "owner", header: "Owner" },
    { accessorKey: "status", header: "Status", cell: ({ row }) => <Badge variant={tone(row.original.status)}>{row.original.status}</Badge> },
  ], []);
  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Exceptions</h1>
        <p className="lede">Standing exceptions for one person, one drive, or one computer. Explicit deny still wins.</p>
      </div>
      <section className="card">
        <OpsTable data={rows} columns={columns} getRowId={(row) => `${row.policyId}-${row.id}`} search={(row) => `${row.policyName} ${row.kind} ${row.target} ${row.owner} ${row.reason}`} facets={[{ id: "kind", label: "Kind", options: ["user", "device", "computer"].map((value) => ({ value, label: value })), value: (row) => row.kind }, { id: "access", label: "Access", options: ["allow", "read", "deny"].map((value) => ({ value, label: value })), value: (row) => row.access }]} onOpen={(row) => setId(row.id)} emptyTitle="No exceptions" emptyBody="Add one from a policy when a person, drive, or computer should differ from the default." />
      </section>
      <Sheet open={Boolean(open)} onOpenChange={(next) => { if (!next) setId(""); }}>
        <SheetContent>
          {open ? (
            <>
              <SheetHeader>
                <SheetTitle>{open.kind} exception</SheetTitle>
                <SheetDescription>{open.policyName}</SheetDescription>
              </SheetHeader>
              <div className="space-y-2 text-sm">
                <p>{open.target}</p>
                <p>{open.reason}</p>
                <p className="note">Owner {open.owner}. Until {open.expiresAt ? open.expiresAt.slice(0, 10) : "no expiry"}. {open.scanExempt ? "Scan exempt. " : ""}{open.encryptionExempt ? "Encryption exempt." : ""}</p>
                <div className="flex flex-wrap gap-2">
                  <Button variant="outline" asChild><Link href={`/policy/simulate?policyId=${encodeURIComponent(open.policyId)}`}>Simulate policy</Link></Button>
                  <Button variant="outline" asChild><Link href={`/policies#policy-${open.policyId}`}>Edit policy</Link></Button>
                </div>
                <form method="post" action="/api/v1/exceptions/delete">
                  <input type="hidden" name="tenantId" value={tenantId} />
                  <input type="hidden" name="policyId" value={open.policyId} />
                  <input type="hidden" name="exceptionId" value={open.id} />
                  <Button variant="destructive" type="submit" disabled={readOnly}>{readOnly ? "Remove exception (read only)" : "Remove exception"}</Button>
                </form>
              </div>
            </>
          ) : null}
        </SheetContent>
      </Sheet>
    </div>
  );
}

export type ReviewRecord = {
  id: string; person: string; upn: string; sourceLabel: string; access: string; decision: string; reason: string; reviewer: string; groupOwner: string;
};

export function ReviewBoard({ rows, tenantId, campaignId, openCampaign, readOnly }: { rows: ReviewRecord[]; tenantId: string; campaignId: string; openCampaign: boolean; readOnly: boolean }) {
  const [id, setId] = useState("");
  const open = rows.find((row) => row.id === id) || null;
  const columns = useMemo<ColumnDef<ReviewRecord, unknown>[]>(() => [
    { accessorKey: "person", header: "Person" },
    { accessorKey: "sourceLabel", header: "From" },
    { accessorKey: "access", header: "Access" },
    { accessorKey: "decision", header: "Decision", cell: ({ row }) => <Badge variant={tone(row.original.decision === "pending" ? "pending" : row.original.decision)}>{row.original.decision}</Badge> },
  ], []);
  return (
    <>
      <section className="card">
        <OpsTable data={rows} columns={columns} getRowId={(row) => row.id} search={(row) => `${row.person} ${row.upn} ${row.sourceLabel} ${row.access} ${row.decision}`} facets={[{ id: "decision", label: "Decision", options: ["pending", "certified", "revoked"].map((value) => ({ value, label: value })), value: (row) => row.decision }]} onOpen={(row) => setId(row.id)} emptyTitle="Nobody to review" emptyBody="Nobody has USB storage access right now." />
      </section>
      <Sheet open={Boolean(open)} onOpenChange={(next) => { if (!next) setId(""); }}>
        <SheetContent>
          {open ? (
            <>
              <SheetHeader>
                <SheetTitle>{open.person || "Anyone signed in"}</SheetTitle>
                <SheetDescription>{open.upn || "No user principal name"}</SheetDescription>
              </SheetHeader>
              <div className="space-y-3 text-sm">
                <p>{open.sourceLabel} · {open.access}</p>
                {open.groupOwner ? <p className="note">Group owner {open.groupOwner}</p> : null}
                {openCampaign && open.decision === "pending" && !readOnly ? (
                  <div className="space-y-3">
                    <form className="space-y-2" method="post" action="/api/v1/reviews/decide">
                      <input type="hidden" name="tenantId" value={tenantId} />
                      <input type="hidden" name="campaignId" value={campaignId} />
                      <input type="hidden" name="itemId" value={open.id} />
                      <input type="hidden" name="decision" value="certified" />
                      <Input name="reason" required minLength={3} placeholder="Reason" aria-label={`Reason to certify ${open.person}`} />
                      <Button type="submit">Certify</Button>
                    </form>
                    <form className="space-y-2" method="post" action="/api/v1/reviews/decide">
                      <input type="hidden" name="tenantId" value={tenantId} />
                      <input type="hidden" name="campaignId" value={campaignId} />
                      <input type="hidden" name="itemId" value={open.id} />
                      <input type="hidden" name="decision" value="revoked" />
                      <input type="hidden" name="denyUser" value="1" />
                      <Input name="reason" required minLength={3} placeholder="Reason" aria-label={`Reason to revoke ${open.person}`} />
                      <Button variant="destructive" type="submit">Revoke</Button>
                    </form>
                  </div>
                ) : <p className="note">{readOnly ? "Read only. Auditor sessions cannot certify or revoke." : open.reviewer || open.reason || "Waiting"}</p>}
              </div>
            </>
          ) : null}
        </SheetContent>
      </Sheet>
    </>
  );
}

export type DeadLetter = { id: string; at: string; type: string; attempt: number };

export function DeadLetterTable({ rows }: { rows: DeadLetter[] }) {
  const [id, setId] = useState("");
  const open = rows.find((row) => row.id === id) || null;
  const columns = useMemo<ColumnDef<DeadLetter, unknown>[]>(() => [
    { accessorKey: "at", header: "When" },
    { accessorKey: "type", header: "Type" },
    { accessorKey: "attempt", header: "Attempts" },
  ], []);
  return (
    <>
      <OpsTable data={rows} columns={columns} getRowId={(row) => row.id} search={(row) => `${row.type} ${row.at}`} facets={[{ id: "type", label: "Type", options: [...new Set(rows.map((row) => row.type))].filter(Boolean).map((value) => ({ value, label: value })), value: (row) => row.type }]} onOpen={(row) => setId(row.id)} emptyTitle="No dead letters" emptyBody="Failed SIEM deliveries will stay here until you replay them." />
      <Sheet open={Boolean(open)} onOpenChange={(next) => { if (!next) setId(""); }}>
        <SheetContent>
          {open ? (
            <>
              <SheetHeader>
                <SheetTitle>{open.type || "Dead letter"}</SheetTitle>
                <SheetDescription>{open.at || "No timestamp"}</SheetDescription>
              </SheetHeader>
              <p className="text-sm">Attempt {open.attempt}. Replay sends every dead letter for this organization. There is no per-letter replay.</p>
            </>
          ) : null}
        </SheetContent>
      </Sheet>
    </>
  );
}
