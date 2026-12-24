"use client";

import type { ColumnDef } from "@tanstack/react-table";
import Link from "next/link";
import { useMemo, useState } from "react";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { DropdownMenuItem } from "../ui/dropdown-menu";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "../ui/sheet";
import { OpsTable } from "./ops-table";
import { QuickActions } from "../QuickActions";

export type PolicyRecord = { id: string; name: string; scope: string; priority: number; rules: number; exceptions: number; archived: boolean };

export function PoliciesTable({ rows, tenantId, readOnly }: { rows: PolicyRecord[]; tenantId: string; readOnly: boolean }) {
  const [id, setId] = useState("");
  const open = rows.find((row) => row.id === id) || null;
  const columns = useMemo<ColumnDef<PolicyRecord, unknown>[]>(() => [
    { accessorKey: "name", header: "Policy" },
    { accessorKey: "scope", header: "Scope" },
    { accessorKey: "priority", header: "Order" },
    { accessorKey: "rules", header: "Rules" },
    { accessorKey: "exceptions", header: "Exceptions" },
    { id: "state", header: "State", accessorFn: (row) => row.archived ? "Archived" : "Active", cell: ({ row }) => <Badge variant={row.original.archived ? "secondary" : "default"}>{row.original.archived ? "Archived" : "Active"}</Badge> },
  ], []);
  return (
    <>
      <OpsTable data={rows} columns={columns} getRowId={(row) => row.id} search={(row) => `${row.name} ${row.scope}`} facets={[{ id: "state", label: "State", options: [{ value: "Active", label: "Active" }, { value: "Archived", label: "Archived" }], value: (row) => row.archived ? "Archived" : "Active" }]} onOpen={(row) => setId(row.id)} menuItems={(row) => readOnly || row.archived ? null : (
        <>
          <DropdownMenuItem asChild>
            <form method="post" action="/api/v1/quick/policy" onClick={(event) => event.stopPropagation()}>
              <input type="hidden" name="tenantId" value={tenantId} />
              <input type="hidden" name="policyId" value={row.id} />
              <input type="hidden" name="action" value="allow" />
              <button className="w-full text-left" type="submit">Allow</button>
            </form>
          </DropdownMenuItem>
          <DropdownMenuItem asChild>
            <form method="post" action="/api/v1/quick/policy" onClick={(event) => event.stopPropagation()}>
              <input type="hidden" name="tenantId" value={tenantId} />
              <input type="hidden" name="policyId" value={row.id} />
              <input type="hidden" name="action" value="block" />
              <button className="w-full text-left" type="submit">Block</button>
            </form>
          </DropdownMenuItem>
        </>
      )} emptyTitle="No policy yet" emptyBody="Use a template to create the first one." />
      <Sheet open={Boolean(open)} onOpenChange={(next) => { if (!next) setId(""); }}>
        <SheetContent>
          {open ? (
            <>
              <SheetHeader>
                <SheetTitle>{open.name}</SheetTitle>
                <SheetDescription>{open.scope} · order {open.priority}</SheetDescription>
              </SheetHeader>
              <div className="space-y-3 text-sm">
                <p>{open.rules} peripheral rules · {open.exceptions} exceptions</p>
                <div className="flex flex-wrap gap-2">
                  <Button variant="outline" asChild><Link href={`/policy/simulate?policyId=${encodeURIComponent(open.id)}`}>Simulate policy</Link></Button>
                  <Button variant="outline" asChild><a href={`#policy-${open.id}`}>Edit policy</a></Button>
                  <QuickActions tenantId={tenantId} readOnly={readOnly} kind="policy" policyId={open.id} />
                </div>
                {!open.archived && open.scope !== "All computers" ? (
                  <form method="post" action="/api/v1/policies/archive">
                    <input type="hidden" name="tenantId" value={tenantId} />
                    <input type="hidden" name="policyId" value={open.id} />
                    <Button variant="outline" type="submit" disabled={readOnly}>{readOnly ? "Archive policy (read only)" : "Archive policy"}</Button>
                  </form>
                ) : null}
              </div>
            </>
          ) : null}
        </SheetContent>
      </Sheet>
    </>
  );
}
