"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { Button } from "./ui/button";

export function EndpointPolicyForm({ tenantId, endpointId, currentPolicyId, policies, readOnly }: {
  tenantId: string;
  endpointId: string;
  currentPolicyId: string;
  policies: { id: string; name: string; mode: string }[];
  readOnly: boolean;
}) {
  const router = useRouter();
  const [policyId, setPolicyId] = useState(currentPolicyId);
  const [error, setError] = useState("");
  const [saved, setSaved] = useState("");
  const [busy, setBusy] = useState(false);
  return (
    <form className="stack" onSubmit={async (event) => {
      event.preventDefault();
      if (readOnly) return;
      setBusy(true);
      setError("");
      setSaved("");
      try {
        const response = await fetch("/api/v1/endpoints/policy", {
          method: "POST",
          headers: { "content-type": "application/json", accept: "application/json" },
          body: JSON.stringify({ tenantId, endpointId, policyId }),
        });
        const payload = await response.json().catch(() => ({})) as { error?: string };
        if (!response.ok) { setError(payload.error || "Could not assign that policy."); return; }
        setSaved("Policy saved. This computer will pick it up on the next check-in.");
        router.refresh();
      } catch {
        setError("Could not assign that policy. Check the console and try again.");
      } finally {
        setBusy(false);
      }
    }}>
      <label className="field">Policy for this computer
        <select value={policyId} onChange={(event) => setPolicyId(event.target.value)} disabled={readOnly || busy}>
          <option value="">Use automatic matching (groups / Intune / everyone)</option>
          {policies.map((policy) => <option key={policy.id} value={policy.id}>{policy.name} · {policy.mode}</option>)}
        </select>
      </label>
      <p className="note">Assigning a policy here applies it to this endpoint only. Leave automatic matching selected to keep group and Intune rules.</p>
      {error ? <p className="error">{error}</p> : null}
      {saved ? <p className="okbox">{saved}</p> : null}
      <div><Button type="submit" disabled={readOnly || busy}>{readOnly ? "Assign policy (read only)" : busy ? "Saving…" : "Apply policy to this endpoint"}</Button></div>
    </form>
  );
}
