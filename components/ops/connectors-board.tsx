"use client";

import { useMemo, useState, type ReactNode } from "react";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { CopyButton } from "../CopyButton";
import { DeadLetterTable } from "./queues";
import { SiemDestinations, type DestinationView } from "./siem-destinations";
import { SignatureUpdates, type SignatureBoard } from "./signature-updates";
import { AdConnectorForm, type AdConnectorView } from "./ad-connector-form";
import {
  ActiveDirectoryIcon, ClamavIcon, DefenderIcon, IntuneIcon, MicrosoftIcon, PurviewIcon, SiemIcon, WebhookIcon,
} from "./connector-icons";

export type ConnectorBadge = "Connected" | "Ready" | "Not configured" | "Needs sync" | "No labels synced";

export type ConnectorsView = {
  microsoft: {
    badge: ConnectorBadge;
    configured: boolean;
    tenantId: string;
    consented: boolean;
    lastSyncAt: string;
    capabilities: { id: string; label: string; ready: boolean }[];
  };
  purview: { badge: ConnectorBadge; source: string; syncedAt: string; warning: string; labelCount: number; permission: string };
  siem: {
    badge: ConnectorBadge;
    destinations: DestinationView[];
    pending: number;
    retrying: number;
    dead: number;
    sent: number;
    lastSuccess: string;
    deadLetters: { id: string; attempt: number; type: string; at: string }[];
  };
  ad: AdConnectorView & { badge: ConnectorBadge; lastSyncAt: string; windowsIdentity: { reporting: number; enrolled: number } };
  clamav: { badge: ConnectorBadge; activeVersion: string; lastSyncAt: string; autoSync: boolean; synced: number; stale: number; enrolled: number };
  intune: { badge: ConnectorBadge; devices: number; lastSyncAt: string };
  defender: { badge: ConnectorBadge; reporting: number; windows: number };
  approvalWebhook: { badge: ConnectorBadge; configured: boolean };
};

const CATEGORIES = [
  ["all", "All"],
  ["identity", "Identity & Cloud"],
  ["protection", "Data Protection"],
  ["siem", "SIEM & Alerting"],
  ["endpoint", "Endpoint Security"],
] as const;

function tone(badge: ConnectorBadge) {
  if (badge === "Connected") return "default" as const;
  if (badge === "Ready" || badge === "Needs sync" || badge === "No labels synced") return "warning" as const;
  return "secondary" as const;
}

function stamp(value: string) {
  return value ? value.replace("T", " ").slice(0, 16) : "none yet";
}

function Card({ id, category, icon, title, badge, summary, hidden, children }: {
  id: string;
  category: string;
  icon: ReactNode;
  title: string;
  badge: ConnectorBadge;
  summary: string;
  hidden: boolean;
  children: ReactNode;
}) {
  if (hidden) return null;
  return (
    <article className="card stack" id={id} data-category={category}>
      <div className="spread">
        <div className="row">
          <span className="inline-flex h-10 w-10 items-center justify-center rounded-lg border border-border bg-[#0d192b] text-primary">{icon}</span>
          <div>
            <h2 className="text-base font-semibold">{title}</h2>
            <p className="note">{summary}</p>
          </div>
        </div>
        <Badge variant={tone(badge)}>{badge}</Badge>
      </div>
      {children}
    </article>
  );
}

export function ConnectorsBoard({
  tenantId, readOnly, canAdmin, entraConfigured, redirectUri, permissions, consent, detail, synced, view, signatures,
}: {
  tenantId: string;
  readOnly: boolean;
  canAdmin: boolean;
  entraConfigured: boolean;
  redirectUri: string;
  permissions: string[];
  consent?: string;
  detail?: string;
  synced?: string;
  view: ConnectorsView;
  signatures: SignatureBoard;
}) {
  const [category, setCategory] = useState<(typeof CATEGORIES)[number][0]>("all");
  const hide = useMemo(() => (value: string) => category !== "all" && category !== value, [category]);
  const admin = canAdmin && !readOnly;
  return (
    <div className="stack">
      <div>
        <h1>Connectors</h1>
        <p className="lede">Connect identity, data protection, SIEM, and endpoint security from one place. Microsoft Graph uses a single admin consent for Azure, Entra ID, Intune, and Purview. Generic OIDC, SAML, and SCIM are on <a href="/settings">Settings</a>.</p>
      </div>
      {consent === "ok" ? <p className="okbox">Microsoft admin consent succeeded. The directory ID was saved{synced === "1" ? " and directory sync ran." : ". Sync now if groups have not appeared yet."} Purview labels use the same consent.</p> : null}
      {consent === "error" ? <p className="error">{detail || "Microsoft admin consent did not complete."}</p> : null}
      <div className="row" role="tablist" aria-label="Connector categories">
        {CATEGORIES.map(([value, label]) => (
          <Button key={value} type="button" variant={category === value ? "default" : "outline"} onClick={() => setCategory(value)}>{label}</Button>
        ))}
      </div>

      <Card id="microsoft" category="identity" hidden={hide("identity")} icon={<MicrosoftIcon />} title="Microsoft 365 / Azure" badge={view.microsoft.badge} summary="One admin consent covers Entra ID sign-in, directory devices and users, Intune, and Purview labels.">
        {!entraConfigured ? <p className="error">Microsoft Entra is not configured on this server yet. Set ENTRA_CLIENT_ID and the Graph client secret before granting consent.</p> : (
          <>
            <p>A tenant administrator grants every Graph application permission PortCrest uses on Microsoft’s consent screen. PortCrest never asks you to paste a client secret here.</p>
            <p className="note">Permissions requested: {permissions.join(", ")}.</p>
            {redirectUri ? (
              <div className="row">
                <p className="note">Register this redirect URI on the Entra app: <span className="mono">{redirectUri}</span></p>
                <CopyButton text={redirectUri} label="Copy redirect URI" />
              </div>
            ) : <p className="note">Set ENTRA_REDIRECT_URI or ENTRA_CONSENT_REDIRECT_URI so Microsoft can return to this console.</p>}
            {admin ? <a className="button" href="/api/v1/auth/entra/consent">Grant Microsoft Admin Consent</a> : <p className="note">Granting Microsoft admin consent is limited to administrators.</p>}
          </>
        )}
        {view.microsoft.tenantId ? <p>Saved directory ID: <span className="mono">{view.microsoft.tenantId}</span></p> : <p className="note">No Entra directory ID is saved yet.</p>}
        <ul className="note">
          {view.microsoft.capabilities.map((item) => <li key={item.id}>{item.label}: {item.ready ? "included in this consent" : "waiting for Entra configuration"}</li>)}
        </ul>
        <p className="note">Last directory sync: {stamp(view.microsoft.lastSyncAt)}</p>
        <form method="post" action="/api/v1/directory/sync">
          <input type="hidden" name="tenantId" value={tenantId} />
          <input type="hidden" name="next" value="/connectors" />
          <Button type="submit" disabled={!admin}>{admin ? "Sync now" : "Sync now (read only)"}</Button>
        </form>
      </Card>

      <Card id="purview" category="protection" hidden={hide("protection")} icon={<PurviewIcon />} title="Microsoft Purview" badge={view.purview.badge} summary="Sensitivity labels for DLP rules. This card uses the same Microsoft admin consent as Azure and Entra ID.">
        <p>{view.purview.labelCount} label{view.purview.labelCount === 1 ? "" : "s"} stored. Last sync: {stamp(view.purview.syncedAt)}.</p>
        {view.purview.warning ? <p className="error">{view.purview.warning}</p> : null}
        <p className="note">Required application permission: <span className="mono">{view.purview.permission}</span>. Do not start a second consent flow.</p>
        <div className="row">
          <form method="post" action="/api/v1/purview/sync">
            <input type="hidden" name="tenantId" value={tenantId} />
            <input type="hidden" name="next" value="/connectors" />
            <Button type="submit" disabled={!admin}>{admin ? "Sync now" : "Sync now (read only)"}</Button>
          </form>
          <a className="button ghost" href="/dlp">Open DLP label mappings</a>
        </div>
      </Card>

      <Card id="intune" category="identity" hidden={hide("identity")} icon={<IntuneIcon />} title="Microsoft Intune" badge={view.intune.badge} summary="Managed-device and compliance state from the same Microsoft Graph consent.">
        <p>{view.intune.devices} Intune device{view.intune.devices === 1 ? "" : "s"} in the last directory snapshot. Last sync: {stamp(view.intune.lastSyncAt)}.</p>
        <p className="note">Intune is not a separate consent. Grant Microsoft admin consent above, then sync the directory.</p>
      </Card>

      <Card id="ad" category="identity" hidden={hide("identity")} icon={<ActiveDirectoryIcon />} title="Active Directory" badge={view.ad.badge} summary="On-prem LDAPS group sync and Windows domain identity reported by enrolled computers.">
        <p className="note">Windows agents report domain groups from the signed-in session token (WTS / AD). {view.ad.windowsIdentity.reporting} of {view.ad.windowsIdentity.enrolled} enrolled computers have reported AD groups.</p>
        {view.ad.badge === "Not configured" ? <p className="note">Not configured. Save an LDAPS URL, bind account, and base DN. Environment variables AD_LDAPS_URL, AD_BIND_DN, and AD_BIND_PASSWORD still work when tenant settings are empty.</p> : <p className="note">Connector source: {view.ad.source}. Last directory sync: {stamp(view.ad.lastSyncAt)}.</p>}
        {view.ad.passwordSet ? <p className="note">Bind password: {view.ad.passwordMasked}</p> : null}
        <AdConnectorForm tenantId={tenantId} readOnly={!admin} value={view.ad} />
      </Card>

      <Card id="siem" category="siem" hidden={hide("siem")} icon={<SiemIcon />} title="SIEM" badge={view.siem.badge} summary="Syslog, Microsoft Sentinel, Splunk, and HTTPS webhooks for the audit stream.">
        <SiemDestinations tenantId={tenantId} readOnly={!admin} destinations={view.siem.destinations} />
        <section className="grid stats">
          <article className="card stat"><strong>{view.siem.pending}</strong><span>Pending</span></article>
          <article className="card stat"><strong>{view.siem.retrying}</strong><span>Retrying</span></article>
          <article className="card stat"><strong>{view.siem.dead}</strong><span>Dead</span></article>
          <article className="card stat"><strong>{view.siem.sent}</strong><span>Sent</span></article>
        </section>
        <p className="note">Last success {stamp(view.siem.lastSuccess)}.</p>
        <div className="row">
          <form method="post" action="/api/v1/siem/retry"><input type="hidden" name="tenantId" value={tenantId} /><Button type="submit" disabled={!admin}>{admin ? "Replay dead letters" : "Replay dead letters (read only)"}</Button></form>
          <form method="post" action="/api/v1/siem/test"><input type="hidden" name="tenantId" value={tenantId} /><Button variant="outline" type="submit" disabled={!admin}>{admin ? "Send a test event" : "Send a test event (read only)"}</Button></form>
        </div>
        <section>
          <h3>Dead letters</h3>
          <DeadLetterTable rows={view.siem.deadLetters} />
        </section>
      </Card>

      <Card id="webhook" category="siem" hidden={hide("siem")} icon={<WebhookIcon />} title="Approval webhook" badge={view.approvalWebhook.badge} summary="Optional HTTPS webhook for Teams and Slack approval cards. The console does not send mail.">
        <p className="note">{view.approvalWebhook.configured ? "USBC_APPROVAL_WEBHOOK_URL is set on this server. Approval notices can be delivered." : "Not configured. Set USBC_APPROVAL_WEBHOOK_URL on the server to deliver approval notices. The URL is not shown here."}</p>
      </Card>

      <Card id="clamav" category="endpoint" hidden={hide("endpoint")} icon={<ClamavIcon />} title="ClamAV" badge={view.clamav.badge} summary="Signature feed for removable-media scans. Enrolled computers pull bundles from this server.">
        <p>Active bundle: {view.clamav.activeVersion || "none"}. Last update: {stamp(view.clamav.lastSyncAt)}. Automatic sync: {view.clamav.autoSync ? "on" : "off"}.</p>
        <SignatureUpdates tenantId={tenantId} readOnly={!admin} board={signatures} />
      </Card>

      <Card id="defender" category="endpoint" hidden={hide("endpoint")} icon={<DefenderIcon />} title="Microsoft Defender" badge={view.defender.badge} summary="Windows agents scan with Defender when it is the active antivirus. This is endpoint telemetry, not a second Graph consent.">
        <p>{view.defender.reporting} computer{view.defender.reporting === 1 ? "" : "s"} reported Defender. {view.defender.windows} Windows computer{view.defender.windows === 1 ? "" : "s"} enrolled.</p>
        <p className="note">If Defender is off or another product owns protection, the agent uses ClamAV when it is installed. Scan results stay on AV Scans.</p>
        <a className="button ghost" href="/scans">Open scan logs</a>
      </Card>
    </div>
  );
}
