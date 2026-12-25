import { DlpBoard } from "../../components/ops/dlp-board";
import { ConnectorStatusPill } from "../../components/ops/connector-status-pill";
import { entraAppConfigured } from "../../src/entra-consent";
import { consoleLock, loadConsole, ready } from "../lib/context";

export default async function DlpPage() {
  const ctx = await loadConsole();
  if (!ready(ctx)) return null;
  const locked = consoleLock(ctx, "operator");
  if (locked) return <p className="lede">{locked}</p>;
  const view = ctx.service.dlpView(ctx.tenant.id);
  const connectors = ctx.service.connectorsView(ctx.tenant.id, ctx.viewer.stage);
  return (
    <div className="stack">
      <ConnectorStatusPill label="Microsoft Purview" badge={connectors.purview.badge} />
      <DlpBoard tenantId={ctx.tenant.id} readOnly={ctx.viewer.role === "auditor"} entraConfigured={entraAppConfigured()} policies={view.policies} events={view.events} purview={view.purview} />
    </div>
  );
}
