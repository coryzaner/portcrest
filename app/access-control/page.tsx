import { AccessBoard } from "../../components/ops/access-board";
import { consoleLock, loadConsole, ready } from "../lib/context";

export default async function AccessControlPage() {
  const ctx = await loadConsole();
  if (!ready(ctx)) return null;
  const locked = consoleLock(ctx, "operator");
  if (locked) return <p className="lede">{locked}</p>;
  if (!ctx.access.permissions.includes("rbac:manage")) {
    return <p className="lede">Missing permission: rbac:manage</p>;
  }
  const pack = ctx.service.listRoleAssignments(ctx.tenant.id);
  return <AccessBoard tenantId={ctx.tenant.id} assignments={pack.assignments} />;
}
