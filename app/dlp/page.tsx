import { DlpBoard } from "../../components/ops/dlp-board";
import { entraAppConfigured } from "../../src/entra-consent";
import { consoleLock, loadConsole, ready } from "../lib/context";

export default async function DlpPage() {
  const ctx = await loadConsole();
  if (!ready(ctx)) return null;
  const locked = consoleLock(ctx, "operator");
  if (locked) return <p className="lede">{locked}</p>;
  const view = ctx.service.dlpView(ctx.tenant.id);
  return <DlpBoard tenantId={ctx.tenant.id} readOnly={ctx.viewer.role === "auditor"} entraConfigured={entraAppConfigured()} policies={view.policies} events={view.events} purview={view.purview} />;
}
