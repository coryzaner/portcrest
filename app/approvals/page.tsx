import { ApprovalsBoard, type ApprovalRecord } from "../../components/ops/queues";
import { NotificationChannels } from "../../components/ops/notification-channels";
import { consoleLock, loadConsole, ready } from "../lib/context";

export default async function ApprovalsPage() {
  const ctx = await loadConsole();
  if (!ready(ctx)) return null;
  const locked = consoleLock(ctx, "approvals");
  if (locked) return <p className="lede">{locked}</p>;
  const rows: ApprovalRecord[] = ctx.service.approvalsMine(ctx.tenant.id, { label: ctx.viewer.label, kind: ctx.viewer.kind, memberId: ctx.viewer.memberId, email: ctx.viewer.email, stage: ctx.viewer.stage, role: ctx.viewer.role }).map((row) => ({
    id: row.id, deviceName: row.deviceName, hostname: row.hostname, reason: row.reason, subjectUpn: row.subjectUpn || "", minutes: row.minutes, routeNote: row.routeNote || "", status: row.status, decidedAt: row.decidedAt || "",
  }));
  const canManage = ctx.access.permissions.includes("webhooks:manage");
  return (
    <div className="stack">
      <ApprovalsBoard rows={rows} tenantId={ctx.tenant.id} readOnly={!ctx.access.permissions.includes("approvals:decide")} />
      {canManage ? <NotificationChannels tenantId={ctx.tenant.id} channels={ctx.service.listNotifyChannels(ctx.tenant.id)} deliveries={ctx.service.listNotifyDeliveries(ctx.tenant.id)} /> : <p className="note">Notification channels stay off until an administrator enables them.</p>}
    </div>
  );
}
