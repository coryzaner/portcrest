"use client";

import { useState } from "react";
import { Button } from "./ui/button";

export function BreakGlassForm({ tenantId, endpoints, readOnly }: { tenantId: string; endpoints: { id: string; hostname: string }[]; readOnly: boolean }) {
  const [token, setToken] = useState("");
  const [error, setError] = useState("");
  return (
    <section className="card stack">
      <h2>Offline break-glass unlock</h2>
      <p className="note">Issue a time-boxed Ed25519 code for one computer. The person types it into the tray when the laptop has no internet. A reason and ticket are required.</p>
      <form className="fields" onSubmit={async (event) => {
        event.preventDefault();
        setError("");
        setToken("");
        const form = new FormData(event.currentTarget);
        const response = await fetch("/api/v1/breakglass/issue", {
          method: "POST",
          headers: { "content-type": "application/json", accept: "application/json" },
          body: JSON.stringify({
            tenantId,
            endpointId: form.get("endpointId"),
            minutes: Number(form.get("minutes") || 60),
            reason: form.get("reason"),
            ticket: form.get("ticket"),
          }),
        });
        const payload = await response.json().catch(() => ({})) as { error?: string; token?: string };
        if (!response.ok || !payload.token) { setError(payload.error || "The code could not be issued."); return; }
        setToken(payload.token);
      }}>
        <label className="field">Computer
          <select name="endpointId" disabled={readOnly} required>
            {endpoints.map((endpoint) => <option key={endpoint.id} value={endpoint.id}>{endpoint.hostname}</option>)}
          </select>
        </label>
        <label className="field">Duration
          <select name="minutes" defaultValue="60" disabled={readOnly}>
            <option value="15">15 minutes</option>
            <option value="60">1 hour</option>
            <option value="240">4 hours</option>
            <option value="1440">24 hours</option>
          </select>
        </label>
        <label className="field">Reason<input name="reason" required minLength={3} disabled={readOnly} /></label>
        <label className="field">Ticket<input name="ticket" required minLength={2} disabled={readOnly} /></label>
        <div><Button type="submit" disabled={readOnly || endpoints.length === 0}>Issue break-glass code</Button></div>
      </form>
      {error ? <p className="error" role="alert">{error}</p> : null}
      {token ? <p className="okbox">Give this code to the person at the computer. It is shown once: <span className="mono">{token}</span></p> : null}
    </section>
  );
}
