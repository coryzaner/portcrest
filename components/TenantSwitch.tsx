"use client";

import { useState } from "react";

export function TenantSwitch({ tenants, current, canCreate = false }: { tenants: { id: string; name: string }[]; current: string; canCreate?: boolean }) {
  const [creating, setCreating] = useState(false);
  const [name, setName] = useState("");
  return (
    <div className="stack">
      <form method="post" action="/api/v1/tenants/select">
        <label className="mb-1 block text-xs text-muted-foreground" htmlFor="org">Organization</label>
        <select id="org" name="tenantId" className="sidebar-input" defaultValue={current} onChange={(event) => {
          if (event.currentTarget.value === "__new__") {
            setCreating(true);
            event.currentTarget.value = current;
            return;
          }
          event.currentTarget.form?.requestSubmit();
        }}>
          {tenants.map((tenant) => <option key={tenant.id} value={tenant.id}>{tenant.name}</option>)}
          {canCreate ? <option value="__new__">New organization…</option> : null}
        </select>
      </form>
      {creating ? (
        <form className="flex flex-col gap-2" method="post" action="/api/v1/tenants" onSubmit={(event) => {
          if (!window.confirm(`Create organization “${name}”?`)) event.preventDefault();
        }}>
          <label className="text-xs text-muted-foreground" htmlFor="new-org">New organization</label>
          <input id="new-org" name="name" className="sidebar-input" type="text" placeholder="Client name" maxLength={80} required value={name} onChange={(event) => setName(event.target.value)} />
          <button className="button" type="submit">Create and set up</button>
        </form>
      ) : null}
    </div>
  );
}
