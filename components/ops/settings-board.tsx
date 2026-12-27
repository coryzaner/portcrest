"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { Button } from "../ui/button";
import { CopyButton } from "../CopyButton";

type RoleMap = { group: string; role: string };
type SsoView = {
  oidc: { enabled: boolean; issuer: string; clientId: string; clientSecretSet: boolean; clientSecretMasked: string; groupClaim: string; roleMaps: RoleMap[]; redirectUri: string };
  saml: { enabled: boolean; metadataUrl: string; metadataXml: string; certificate: string; emailAttribute: string; groupAttribute: string; roleMaps: RoleMap[]; entityId: string; acsUrl: string };
  scim: { baseUrl: string; tokens: { id: string; createdAt: string; lastUsedAt: string; revokedAt: string; active: boolean }[] };
};

export function SettingsBoard({ tenantId, readOnly, sso, pinSet = false, patchStorage, retentionDays = 90 }: { tenantId: string; readOnly: boolean; sso: SsoView; pinSet?: boolean; patchStorage?: { backend: string; label: string; configured: boolean; cdn: string; health: string }; retentionDays?: number }) {
  const [retention, setRetention] = useState(retentionDays);
  const router = useRouter();
  const [error, setError] = useState("");
  const [ok, setOk] = useState("");
  const [token, setToken] = useState("");
  async function post(path: string, body: Record<string, unknown>) {
    setError("");
    setOk("");
    const response = await fetch(path, { method: "POST", headers: { "content-type": "application/json", accept: "application/json" }, body: JSON.stringify({ tenantId, ...body }) });
    const payload = await response.json().catch(() => ({})) as { error?: string; token?: string; oidc?: { clientSecret?: string } };
    if (!response.ok) { setError(payload.error || "The settings request failed."); return null; }
    if (payload.oidc && payload.oidc.clientSecret) { setError("The server returned a secret. The save was not accepted."); return null; }
    router.refresh();
    return payload;
  }
  return (
    <div className="stack">
      <div>
        <h1>Settings</h1>
        <p className="lede">Authentication and provisioning for this organization. Secrets are write-only after save.</p>
      </div>
      {error ? <p className="error" role="alert">{error}</p> : null}
      {ok ? <p className="okbox" role="status">{ok}</p> : null}

      <section className="card stack" id="sso">
        <h2>Authentication & Provisioning</h2>
        <p className="note">Generic OIDC works with Entra ID, Okta, Auth0, Keycloak, Google Workspace, Ping, and Authentik.</p>
        <form className="fields" onSubmit={async (event) => {
          event.preventDefault();
          const form = new FormData(event.currentTarget);
          const saved = await post("/api/v1/settings/oidc", {
            enabled: form.get("enabled") === "on",
            issuer: form.get("issuer"),
            clientId: form.get("clientId"),
            clientSecret: form.get("clientSecret"),
            groupClaim: form.get("groupClaim"),
            roleMaps: [
              { group: form.get("adminGroup"), role: "admin" },
              { group: form.get("operatorGroup"), role: "approver" },
              { group: form.get("auditorGroup"), role: "auditor" },
              { group: form.get("viewerGroup"), role: "requester" },
            ],
          });
          if (saved) setOk("OIDC settings saved.");
        }}>
          <label className="check"><input name="enabled" type="checkbox" defaultChecked={sso.oidc.enabled} disabled={readOnly} /> Enable generic OIDC</label>
          <label className="field">Issuer / discovery URL<input name="issuer" defaultValue={sso.oidc.issuer} placeholder="https://login.example.com" disabled={readOnly} /></label>
          <label className="field">Client ID<input name="clientId" defaultValue={sso.oidc.clientId} disabled={readOnly} /></label>
          <label className="field">Client secret<input name="clientSecret" type="password" placeholder={sso.oidc.clientSecretSet ? "Leave blank to keep the saved secret" : "Write-only"} disabled={readOnly} autoComplete="new-password" /></label>
          <label className="field">Group claim name<input name="groupClaim" defaultValue={sso.oidc.groupClaim || "groups"} disabled={readOnly} /></label>
          <label className="field">Admin group<input name="adminGroup" defaultValue={sso.oidc.roleMaps.find((row) => row.role === "admin")?.group || ""} disabled={readOnly} /></label>
          <label className="field">Operator group<input name="operatorGroup" defaultValue={sso.oidc.roleMaps.find((row) => row.role === "approver")?.group || ""} disabled={readOnly} /></label>
          <label className="field">Auditor group<input name="auditorGroup" defaultValue={sso.oidc.roleMaps.find((row) => row.role === "auditor")?.group || ""} disabled={readOnly} /></label>
          <label className="field">Viewer group<input name="viewerGroup" defaultValue={sso.oidc.roleMaps.find((row) => row.role === "requester")?.group || ""} disabled={readOnly} /></label>
          <div className="row">
            <p className="note">Callback URI: <span className="mono">{sso.oidc.redirectUri}</span></p>
            <CopyButton text={sso.oidc.redirectUri} label="Copy callback URI" />
          </div>
          {sso.oidc.clientSecretSet ? <p className="note">Client secret: {sso.oidc.clientSecretMasked}</p> : null}
          <div className="row">
            <Button type="submit" disabled={readOnly}>Save OIDC</Button>
            <Button type="button" variant="outline" disabled={readOnly} onClick={async () => {
              const result = await post("/api/v1/settings/oidc/test", {});
              if (result) setOk("OIDC discovery succeeded.");
            }}>Test discovery</Button>
          </div>
        </form>
      </section>

      <section className="card stack">
        <h2>SAML 2.0</h2>
        <form className="fields" onSubmit={async (event) => {
          event.preventDefault();
          const form = new FormData(event.currentTarget);
          const saved = await post("/api/v1/settings/saml", {
            enabled: form.get("enabled") === "on",
            metadataUrl: form.get("metadataUrl"),
            metadataXml: form.get("metadataXml"),
            certificate: form.get("certificate"),
            emailAttribute: form.get("emailAttribute"),
            groupAttribute: form.get("groupAttribute"),
            roleMaps: [
              { group: form.get("adminGroup"), role: "admin" },
              { group: form.get("operatorGroup"), role: "approver" },
              { group: form.get("auditorGroup"), role: "auditor" },
              { group: form.get("viewerGroup"), role: "requester" },
            ],
          });
          if (saved) setOk("SAML settings saved.");
        }}>
          <label className="check"><input name="enabled" type="checkbox" defaultChecked={sso.saml.enabled} disabled={readOnly} /> Enable SAML 2.0</label>
          <div className="row"><p className="note">SP Entity ID: <span className="mono">{sso.saml.entityId}</span></p><CopyButton text={sso.saml.entityId} label="Copy Entity ID" /></div>
          <div className="row"><p className="note">ACS URL: <span className="mono">{sso.saml.acsUrl}</span></p><CopyButton text={sso.saml.acsUrl} label="Copy ACS URL" /></div>
          <label className="field">IdP metadata URL<input name="metadataUrl" defaultValue={sso.saml.metadataUrl} disabled={readOnly} /></label>
          <label className="field">IdP metadata XML<textarea name="metadataXml" defaultValue={sso.saml.metadataXml} rows={4} disabled={readOnly} /></label>
          <label className="field">X.509 signing certificate<textarea name="certificate" defaultValue={sso.saml.certificate} rows={4} disabled={readOnly} /></label>
          <label className="field">Email attribute<input name="emailAttribute" defaultValue={sso.saml.emailAttribute} disabled={readOnly} /></label>
          <label className="field">Group attribute<input name="groupAttribute" defaultValue={sso.saml.groupAttribute} disabled={readOnly} /></label>
          <label className="field">Admin group<input name="adminGroup" defaultValue={sso.saml.roleMaps.find((row) => row.role === "admin")?.group || ""} disabled={readOnly} /></label>
          <label className="field">Operator group<input name="operatorGroup" defaultValue={sso.saml.roleMaps.find((row) => row.role === "approver")?.group || ""} disabled={readOnly} /></label>
          <label className="field">Auditor group<input name="auditorGroup" defaultValue={sso.saml.roleMaps.find((row) => row.role === "auditor")?.group || ""} disabled={readOnly} /></label>
          <label className="field">Viewer group<input name="viewerGroup" defaultValue={sso.saml.roleMaps.find((row) => row.role === "requester")?.group || ""} disabled={readOnly} /></label>
          <div><Button type="submit" disabled={readOnly}>Save SAML</Button></div>
        </form>
      </section>

      <section className="card stack">
        <h2>Patch CDN / Storage</h2>
        <p>Active backend: <strong>{patchStorage?.label || "Local / NFS"}</strong>. Health: {patchStorage?.health || "ok"}.</p>
        <p className="note">{patchStorage?.backend === "r2" ? `Cloudflare R2 is selected${patchStorage.cdn ? ` with CDN ${patchStorage.cdn}` : ""}.` : "Packages are cached under PATCH_STORAGE_DIR (default /var/lib/usb-control/patches). Bind-mount that directory for NFS or SAN storage."}</p>
      </section>

      <section className="card stack">
        <h2>Uninstall protection PIN</h2>
        <p className="note">{pinSet ? "A PIN is set. Saving a new PIN rotates it. The PIN is stored only as a hash." : "No uninstall PIN is set. After you save one, Windows stop and uninstall ask for it."}</p>
        <form className="fields" onSubmit={async (event) => {
          event.preventDefault();
          const form = new FormData(event.currentTarget);
          const saved = await post("/api/v1/settings/pin", { pin: form.get("pin") });
          if (saved) setOk("Uninstall PIN saved.");
        }}>
          <label className="field">New PIN<input name="pin" type="password" minLength={6} maxLength={64} disabled={readOnly} autoComplete="new-password" /></label>
          <div><Button type="submit" disabled={readOnly}>Save uninstall PIN</Button></div>
        </form>
      </section>

      <section className="card stack">
        <h2>Raw event retention</h2>
        <p className="note">Daily rollups stay after raw events are pruned. Choose 7 to 3650 days.</p>
        <label className="field">Keep raw events (days)
          <input type="number" min={7} max={3650} value={retention} disabled={readOnly} onChange={(event) => setRetention(Number(event.target.value))} />
        </label>
        <div className="row">
          <Button type="button" disabled={readOnly} onClick={async () => {
            const result = await post("/api/v1/settings/retention", { days: retention });
            if (result) setOk("Retention saved.");
          }}>Save retention</Button>
          <Button type="button" variant="outline" disabled={readOnly} onClick={async () => {
            const result = await post("/api/v1/events/prune", {});
            if (result) setOk("Old raw events were pruned.");
          }}>Prune now</Button>
        </div>
      </section>

      <section className="card stack">
        <h2>SCIM 2.0 provisioning</h2>
        <div className="row"><p className="note">Base URL: <span className="mono">{sso.scim.baseUrl}</span></p><CopyButton text={sso.scim.baseUrl} label="Copy SCIM URL" /></div>
        {token ? <p className="okbox">New SCIM token (shown once): <span className="mono">{token}</span></p> : null}
        <div className="row">
          <Button type="button" disabled={readOnly} onClick={async () => {
            const result = await post("/api/v1/settings/scim/token", {});
            if (result?.token) setToken(result.token);
          }}>Generate / rotate SCIM token</Button>
        </div>
        <table>
          <thead><tr><th>Created</th><th>Last used</th><th>Status</th><th></th></tr></thead>
          <tbody>
            {sso.scim.tokens.map((row) => (
              <tr key={row.id}>
                <td>{row.createdAt.replace("T", " ").slice(0, 16)}</td>
                <td>{row.lastUsedAt ? row.lastUsedAt.replace("T", " ").slice(0, 16) : "never"}</td>
                <td>{row.active ? "Active" : "Revoked"}</td>
                <td>{row.active ? <Button type="button" variant="outline" size="sm" disabled={readOnly} onClick={() => { void post("/api/v1/settings/scim/revoke", { id: row.id }); }}>Revoke</Button> : null}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
    </div>
  );
}
