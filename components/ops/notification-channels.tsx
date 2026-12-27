"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { Button } from "../ui/button";

type Channel = {
  id: string;
  name: string;
  kind: string;
  enabled: boolean;
  events: string[];
  urlMasked: string;
  urlSet: boolean;
  secretSet: boolean;
  secretMasked: string;
  emailTo: string;
  smtpHost: string;
  smtpPort: number;
  smtpFrom: string;
};

type Delivery = {
  id: string;
  channelId: string;
  eventType: string;
  statusCode: number;
  latencyMs: number;
  error: string;
  createdAt: string;
};

const EVENTS = [
  ["exception.requested", "Exception requested"],
  ["exception.approved", "Exception approved"],
  ["exception.denied", "Exception denied"],
  ["exception.ended", "Exception ended or expired"],
  ["policy.updated", "Policy updated"],
  ["policy.rolled_back", "Policy rolled back"],
] as const;

export function NotificationChannels({ tenantId, channels, deliveries }: { tenantId: string; channels: Channel[]; deliveries: Delivery[] }) {
  const router = useRouter();
  const [error, setError] = useState("");
  const [ok, setOk] = useState("");

  async function post(path: string, body: Record<string, unknown>) {
    setError("");
    setOk("");
    const response = await fetch(path, { method: "POST", headers: { "content-type": "application/json", accept: "application/json" }, body: JSON.stringify({ tenantId, ...body }) });
    const payload = await response.json().catch(() => ({})) as { error?: string; channel?: { url?: string; secret?: string } };
    if (!response.ok) { setError(payload.error || "The notification request failed."); return null; }
    if (payload.channel && (payload.channel.url || payload.channel.secret)) { setError("The server returned a secret. The save was not accepted."); return null; }
    router.refresh();
    return payload;
  }

  return (
    <section className="card stack" id="notifications">
      <div>
        <h2>Approval notifications</h2>
        <p className="lede">Channels stay off until you enable them. PortCrest makes no outbound notification request while every channel is disabled.</p>
      </div>
      {error ? <p className="error" role="alert">{error}</p> : null}
      {ok ? <p className="okbox" role="status">{ok}</p> : null}
      <form className="fields" onSubmit={async (event) => {
        event.preventDefault();
        const form = new FormData(event.currentTarget);
        const saved = await post("/api/v1/notifications/channels", {
          name: form.get("name"),
          kind: form.get("kind"),
          url: form.get("url"),
          secret: form.get("secret"),
          enabled: form.get("enabled") === "on",
          events: EVENTS.map(([id]) => id).filter((id) => form.get(id) === "on"),
          emailTo: form.get("emailTo"),
          smtpHost: form.get("smtpHost"),
          smtpPort: form.get("smtpPort"),
          smtpUser: form.get("smtpUser"),
          smtpPass: form.get("smtpPass"),
          smtpFrom: form.get("smtpFrom"),
          clearSigningSecret: form.get("clearSigningSecret") === "on",
          clearSmtpPassword: form.get("clearSmtpPassword") === "on",
        });
        if (saved) {
          setOk("Notification channel saved. Secrets stay masked on the next read.");
          event.currentTarget.reset();
        }
      }}>
        <label className="field">Name<input name="name" defaultValue="Approvals" /></label>
        <label className="field">Channel
          <select name="kind" defaultValue="webhook">
            <option value="teams">Microsoft Teams</option>
            <option value="slack">Slack</option>
            <option value="webhook">Generic signed webhook</option>
            <option value="email">Email (optional)</option>
          </select>
        </label>
        <label className="field">HTTPS webhook URL<input name="url" placeholder="https://hooks.example/portcrest" autoComplete="off" /></label>
        <label className="field">Signing secret<input name="secret" type="password" autoComplete="new-password" /></label>
        <label className="check"><input type="checkbox" name="clearSigningSecret" /> Clear the saved signing secret</label>
        <label className="check"><input type="checkbox" name="enabled" /> Enable this channel</label>
        {EVENTS.map(([id, label]) => <label className="check" key={id}><input type="checkbox" name={id} defaultChecked /> {label}</label>)}
        <p className="note">Email is optional. Store SMTP details if you use them, and provide a webhook relay URL for delivery. SMTP passwords are write-only.</p>
        <label className="field">Email recipient<input name="emailTo" /></label>
        <label className="field">SMTP host (optional)<input name="smtpHost" /></label>
        <label className="field">SMTP port<input name="smtpPort" type="number" defaultValue={587} /></label>
        <label className="field">SMTP user<input name="smtpUser" /></label>
        <label className="field">SMTP password<input name="smtpPass" type="password" autoComplete="new-password" /></label>
        <label className="check"><input type="checkbox" name="clearSmtpPassword" /> Clear the saved SMTP password</label>
        <label className="field">SMTP from<input name="smtpFrom" /></label>
        <div><Button type="submit">Save channel</Button></div>
      </form>
      {channels.length === 0 ? <p className="note">No notification channels are configured.</p> : (
        <table>
          <thead><tr><th>Name</th><th>Kind</th><th>Status</th><th>Destination</th><th></th></tr></thead>
          <tbody>
            {channels.map((channel) => (
              <tr key={channel.id}>
                <td>{channel.name}</td>
                <td>{channel.kind}</td>
                <td>{channel.enabled ? "Enabled" : "Off"}</td>
                <td className="mono">{channel.urlMasked || "not set"}</td>
                <td className="row">
                  <Button type="button" variant="outline" size="sm" disabled={!channel.enabled} onClick={async () => { const result = await post("/api/v1/notifications/test", { id: channel.id }); if (result) setOk("Test notification sent."); }}>Send test</Button>
                  <Button type="button" variant="outline" size="sm" onClick={() => { void post("/api/v1/notifications/channels/delete", { id: channel.id }); }}>Delete</Button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <h3>Delivery history</h3>
      {deliveries.length === 0 ? <p className="note">No deliveries yet.</p> : (
        <table>
          <thead><tr><th>When</th><th>Event</th><th>Status</th><th>Latency</th><th>Error</th></tr></thead>
          <tbody>
            {deliveries.map((row) => (
              <tr key={row.id}>
                <td>{row.createdAt.replace("T", " ").slice(0, 19)}</td>
                <td>{row.eventType}</td>
                <td>{row.statusCode || "—"}</td>
                <td>{row.latencyMs} ms</td>
                <td>{row.error || "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}
