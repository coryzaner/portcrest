import { ScansBoard } from "../../components/ops/scans-board";
import { consoleLock, loadConsole, ready } from "../lib/context";

export default async function ScansPage() {
  const ctx = await loadConsole();
  if (!ready(ctx)) return null;
  const locked = consoleLock(ctx, "operator");
  if (locked) return <p className="lede">{locked}</p>;
  const view = ctx.service.scanView(ctx.tenant.id);
  return (
    <ScansBoard
      tenantId={ctx.tenant.id}
      readOnly={ctx.viewer.role === "auditor"}
      kpis={view.kpis}
      rows={view.rows}
      exceptions={view.exceptions}
      policies={view.policies}
      signatures={view.signatures}
    />
  );
}
