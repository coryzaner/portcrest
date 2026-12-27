import { UsersBoard } from "../../components/ops/users-board";
import { consoleLock, loadConsole, ready } from "../lib/context";

export default async function UsersPage() {
  const ctx = await loadConsole();
  if (!ready(ctx)) return null;
  const locked = consoleLock(ctx, "operator");
  if (locked) return <p className="lede">{locked}</p>;
  if (!ctx.access.permissions.includes("rbac:manage")) {
    return <p className="lede">Missing permission: rbac:manage</p>;
  }
  const pack = ctx.service.listConsoleUsers(ctx.tenant.id, {
    label: ctx.viewer.label,
    kind: ctx.viewer.kind,
    memberId: ctx.viewer.memberId,
    email: ctx.viewer.email,
    stage: ctx.viewer.stage,
    role: ctx.viewer.role,
  });
  return <UsersBoard tenantId={ctx.tenant.id} users={pack.users} />;
}
