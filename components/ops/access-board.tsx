"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { Button } from "../ui/button";

type Assignment = {
  id: string;
  memberId: string;
  email: string;
  role: string;
  scope: { kind: string; siteIds: string[]; groupIds: string[] };
  assignedBy: string;
  updatedAt: string;
};

export function AccessBoard({ tenantId, assignments }: { tenantId: string; assignments: Assignment[] }) {
  const router = useRouter();
  const [error, setError] = useState("");
  const [ok, setOk] = useState("");

  async function post(path: string, body: Record<string, unknown>) {
    setError("");
    setOk("");
    const response = await fetch(path, { method: "POST", headers: { "content-type": "application/json", accept: "application/json" }, body: JSON.stringify({ tenantId, ...body }) });
    const payload = await response.json().catch(() => ({})) as { error?: string };
    if (!response.ok) { setError(payload.error || "The role assignment failed."); return false; }
    router.refresh();
    return true;
  }

  return (
    <div className="stack">
      <div>
        <h1>Access / Roles</h1>
        <p className="lede">Built-in roles are viewer, approver, operator, and admin. Existing administrators keep admin access after upgrade. Scope can limit a role to sites or groups when those identifiers are known.</p>
      </div>
      {error ? <p className="error" role="alert">{error}</p> : null}
      {ok ? <p className="okbox" role="status">{ok}</p> : null}
      <section className="card stack">
        <h2>Assign a role</h2>
        <form className="fields" onSubmit={async (event) => {
          event.preventDefault();
          const form = new FormData(event.currentTarget);
          const saved = await post("/api/v1/rbac/assignments", {
            memberId: form.get("memberId"),
            email: form.get("email"),
            role: form.get("role"),
            scope: {
              kind: form.get("scopeKind"),
              siteIds: String(form.get("siteIds") || "").split(",").map((item) => item.trim()).filter(Boolean),
              groupIds: String(form.get("groupIds") || "").split(",").map((item) => item.trim()).filter(Boolean),
            },
          });
          if (saved) setOk("Role assignment saved.");
        }}>
          <label className="field">Member ID<input name="memberId" required /></label>
          <label className="field">Email<input name="email" type="email" /></label>
          <label className="field">Role
            <select name="role" defaultValue="viewer">
              <option value="viewer">Viewer</option>
              <option value="approver">Approver</option>
              <option value="operator">Operator</option>
              <option value="admin">Admin</option>
            </select>
          </label>
          <label className="field">Scope
            <select name="scopeKind" defaultValue="tenant">
              <option value="tenant">Entire organization</option>
              <option value="site">Selected sites</option>
              <option value="group">Selected groups</option>
            </select>
          </label>
          <label className="field">Site IDs<input name="siteIds" placeholder="optional, comma separated" /></label>
          <label className="field">Group IDs<input name="groupIds" placeholder="optional, comma separated" /></label>
          <div><Button type="submit">Save assignment</Button></div>
        </form>
      </section>
      <section className="card stack">
        <h2>Current assignments</h2>
        {assignments.length === 0 ? <p className="note">No extra assignments yet. Sign-in roles and existing administrators still apply.</p> : (
          <table>
            <thead><tr><th>Person</th><th>Role</th><th>Scope</th><th>Updated</th><th></th></tr></thead>
            <tbody>
              {assignments.map((row) => (
                <tr key={row.id}>
                  <td>{row.email || row.memberId}{row.email ? <span className="note"> · {row.memberId}</span> : null}</td>
                  <td>{row.role}</td>
                  <td>{row.scope.kind === "site" ? "Selected sites" : row.scope.kind === "group" ? "Selected groups" : "Entire organization"}{row.scope.siteIds.length ? ` · ${row.scope.siteIds.join(", ")}` : ""}{row.scope.groupIds.length ? ` · ${row.scope.groupIds.join(", ")}` : ""}</td>
                  <td>{row.updatedAt.replace("T", " ").slice(0, 16)}</td>
                  <td><Button type="button" variant="outline" size="sm" onClick={() => { void post("/api/v1/rbac/assignments/delete", { memberId: row.memberId }); }}>Remove</Button></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </div>
  );
}
