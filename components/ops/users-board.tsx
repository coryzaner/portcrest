"use client";

import type { ColumnDef } from "@tanstack/react-table";
import { useRouter } from "next/navigation";
import { useMemo, useState } from "react";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { OpsTable } from "./ops-table";

export type ConsoleUserRow = {
  memberId: string;
  name: string;
  email: string;
  upn: string;
  source: string;
  role: string;
  canApprove: boolean;
  status: string;
  createdAt: string;
  lastSeenAt: string;
};

export function UsersBoard({ tenantId, users }: { tenantId: string; users: ConsoleUserRow[] }) {
  const router = useRouter();
  const [error, setError] = useState("");
  const [ok, setOk] = useState("");
  const [busy, setBusy] = useState("");

  async function saveRole(memberId: string, email: string, role: string) {
    setError("");
    setOk("");
    setBusy(memberId);
    const response = await fetch("/api/v1/users/role", {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify({ tenantId, memberId, email, role }),
    });
    const payload = await response.json().catch(() => ({})) as { error?: string };
    setBusy("");
    if (!response.ok) {
      setError(payload.error || "The role change failed.");
      return;
    }
    setOk("Role saved.");
    router.refresh();
  }

  const columns = useMemo<ColumnDef<ConsoleUserRow, unknown>[]>(() => [
    {
      accessorKey: "name",
      header: "Person",
      cell: ({ row }) => (
        <span>
          {row.original.name || row.original.email || row.original.memberId}
          <span className="note block">{row.original.upn || row.original.email || row.original.memberId}</span>
        </span>
      ),
    },
    { accessorKey: "source", header: "Source", cell: ({ row }) => <Badge variant="secondary">{row.original.source}</Badge> },
    { accessorKey: "role", header: "Role" },
    {
      accessorKey: "canApprove",
      header: "USB approval",
      cell: ({ row }) => row.original.canApprove ? "Can approve" : "Cannot approve",
    },
    { accessorKey: "status", header: "Status" },
    {
      accessorKey: "lastSeenAt",
      header: "Created / updated",
      cell: ({ row }) => (row.original.lastSeenAt || row.original.createdAt || "—").replace("T", " ").slice(0, 16),
    },
    {
      id: "manage",
      header: "Manage",
      cell: ({ row }) => (
        <div className="flex flex-wrap gap-1">
          {(["viewer", "approver", "operator", "admin"] as const).map((role) => (
            <Button key={role} type="button" variant="outline" size="sm" disabled={busy === row.original.memberId || row.original.role === role} onClick={() => { void saveRole(row.original.memberId, row.original.email || row.original.upn, role); }}>
              {role}
            </Button>
          ))}
        </div>
      ),
    },
  ], [busy]);

  return (
    <div className="stack">
      <div>
        <h1>Users</h1>
        <p className="lede">Console and directory people in this organization. Administrators can grant Admin, Approver, Operator, or Viewer access. Sign-in still comes from the host, Microsoft Entra, or SCIM. This console does not keep a separate local password.</p>
      </div>
      {error ? <p className="error" role="alert">{error}</p> : null}
      {ok ? <p className="okbox" role="status">{ok}</p> : null}
      <section className="card stack">
        <h2>Add or update a console user</h2>
        <form className="fields" onSubmit={async (event) => {
          event.preventDefault();
          const form = new FormData(event.currentTarget);
          await saveRole(String(form.get("memberId") || ""), String(form.get("email") || ""), String(form.get("role") || "viewer"));
        }}>
          <label className="field">Member ID or directory ID<input name="memberId" required /></label>
          <label className="field">Email or UPN<input name="email" type="email" /></label>
          <label className="field">Role
            <select name="role" defaultValue="viewer">
              <option value="viewer">Viewer</option>
              <option value="approver">Approver</option>
              <option value="operator">Operator</option>
              <option value="admin">Admin</option>
            </select>
          </label>
          <div><Button type="submit">Save user role</Button></div>
        </form>
        <p className="note">Role assignments stay in this organization. Directory group sync is unchanged. Scoped site or group limits remain on Access / Roles.</p>
      </section>
      <section className="card">
        <h2 id="users-table-caption">People in this organization</h2>
        <OpsTable
          data={users}
          columns={columns}
          getRowId={(row) => row.memberId}
          search={(row) => `${row.name} ${row.email} ${row.upn} ${row.memberId} ${row.source} ${row.role} ${row.status}`}
          facets={[
            { id: "role", label: "Role", options: ["admin", "approver", "operator", "viewer", "auditor", "manager", "requester"].map((value) => ({ value, label: value })), value: (row) => row.role },
            { id: "source", label: "Source", options: [...new Set(users.map((row) => row.source))].map((value) => ({ value, label: value })), value: (row) => row.source },
          ]}
          emptyTitle="No users yet"
          emptyBody="Sync a directory, provision people with SCIM, or add a console member ID above."
          pageSize={12}
        />
      </section>
    </div>
  );
}
