import { SettingsBoard } from "../../components/ops/settings-board";
import { NotificationChannels } from "../../components/ops/notification-channels";
import { consoleLock, loadConsole, ready } from "../lib/context";
import { headers } from "next/headers";

export default async function SettingsPage() {
  const ctx = await loadConsole();
  if (!ready(ctx)) return null;
  const locked = consoleLock(ctx, "operator");
  if (locked) return <p className="lede">{locked}</p>;
  const headerList = await headers();
  const host = headerList.get("x-forwarded-host") || headerList.get("host") || "127.0.0.1:3000";
  const proto = headerList.get("x-forwarded-proto") || "http";
  const origin = `${proto}://${host}`;
  const sso = ctx.service.publicSso(ctx.tenant.id, origin);
  const pin = ctx.service.pinState(ctx.tenant.id);
  const canWebhooks = ctx.access.permissions.includes("webhooks:manage");
  return (
    <div className="stack">
      <SettingsBoard tenantId={ctx.tenant.id} readOnly={ctx.viewer.role !== "admin" && ctx.viewer.mode === "entra"} sso={sso} pinSet={pin.tenant.pinSet} patchStorage={ctx.service.patchStorageCard()} retentionDays={ctx.service.eventRetention(ctx.tenant.id).days} />
      {canWebhooks ? <NotificationChannels tenantId={ctx.tenant.id} channels={ctx.service.listNotifyChannels(ctx.tenant.id)} deliveries={ctx.service.listNotifyDeliveries(ctx.tenant.id)} /> : null}
    </div>
  );
}
