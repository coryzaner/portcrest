import { ConnectorsBoard } from "../../components/ops/connectors-board";
import { CONSENT_PERMISSIONS, consentRedirectUri, entraAppConfigured } from "../../src/entra-consent";
import { consoleLock, loadConsole, ready } from "../lib/context";

export default async function ConnectorsPage({ searchParams }: { searchParams: Promise<{ consent?: string; detail?: string; synced?: string }> }) {
  const ctx = await loadConsole();
  if (!ready(ctx)) return null;
  const locked = consoleLock(ctx, "operator");
  if (locked) return <p className="lede">{locked}</p>;
  const query = await searchParams;
  const view = ctx.service.connectorsView(ctx.tenant.id, ctx.viewer.stage);
  const signatures = ctx.service.signatureView(ctx.tenant.id);
  const readOnly = ctx.viewer.role === "auditor";
  return (
    <ConnectorsBoard
      tenantId={ctx.tenant.id}
      readOnly={readOnly}
      canAdmin={ctx.viewer.role === "admin" || ctx.viewer.mode !== "entra"}
      entraConfigured={entraAppConfigured()}
      redirectUri={consentRedirectUri()}
      permissions={CONSENT_PERMISSIONS}
      consent={query.consent}
      detail={query.detail}
      synced={query.synced}
      view={view}
      signatures={signatures}
    />
  );
}

// Settings for OIDC, SAML, and SCIM live on /settings.
