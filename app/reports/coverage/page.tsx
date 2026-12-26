import { CoverageBoard } from "../../../components/ops/coverage-board";
import { consoleLock, loadConsole, ready } from "../../lib/context";

export default async function CoveragePage() {
  const ctx = await loadConsole();
  if (!ready(ctx)) return null;
  const locked = consoleLock(ctx, "operator");
  if (locked) return <p className="lede">{locked}</p>;
  return <CoverageBoard tenantId={ctx.tenant.id} readOnly={ctx.viewer.role === "auditor"} report={ctx.service.coverageView(ctx.tenant.id)} />;
}
