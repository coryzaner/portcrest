"use client";

import { useState } from "react";
import { Button } from "../ui/button";

export function AddToPolicy({ tenantId, policies, device, readOnly }: {
  tenantId: string;
  policies: { id: string; name: string }[];
  device: { vendorId: string; productId: string; serial: string; className: string; name: string };
  readOnly: boolean;
}) {
  const [open, setOpen] = useState(false);
  const [policyId, setPolicyId] = useState(policies[0]?.id || "");
  const [action, setAction] = useState("allow");
  const [error, setError] = useState("");
  const [done, setDone] = useState("");
  if (readOnly || policies.length === 0) return null;
  if (!open) return <Button type="button" variant="outline" size="sm" onClick={() => setOpen(true)}>Add to policy</Button>;
  return (
    <form className="stack" onSubmit={async (event) => {
      event.preventDefault();
      setError("");
      const response = await fetch("/api/v1/policies/add-device", {
        method: "POST",
        headers: { "content-type": "application/json", accept: "application/json" },
        body: JSON.stringify({ tenantId, policyId, action, ...device }),
      });
      const payload = await response.json().catch(() => ({})) as { error?: string; already?: boolean };
      if (!response.ok) { setError(payload.error || "Could not add this device."); return; }
      setDone(payload.already ? "Already on that policy." : "Added to the policy.");
    }}>
      <label className="field">Policy
        <select value={policyId} onChange={(event) => setPolicyId(event.target.value)}>
          {policies.map((policy) => <option key={policy.id} value={policy.id}>{policy.name}</option>)}
        </select>
      </label>
      <label className="field">Action
        <select value={action} onChange={(event) => setAction(event.target.value)}>
          <option value="allow">Allow</option>
          <option value="read_only">Read-Only</option>
          <option value="block">Block</option>
        </select>
      </label>
      <p className="note">{device.name || "USB device"} · {device.vendorId}:{device.productId} {device.serial} · {device.className}</p>
      {error ? <p className="error">{error}</p> : null}
      {done ? <p className="note">{done}</p> : null}
      <div className="row">
        <Button type="submit" size="sm">Save</Button>
        <Button type="button" variant="outline" size="sm" onClick={() => setOpen(false)}>Cancel</Button>
      </div>
    </form>
  );
}
