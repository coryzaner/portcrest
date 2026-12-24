import { ExceptionsBoard, type ExceptionRecord } from "../../components/ops/queues";
import { consoleLock, loadConsole, ready } from "../lib/context";
import { completePolicy } from "../../src/policy";

export default async function ExceptionsPage() {
  const ctx = await loadConsole();
  if (!ready(ctx)) return null;
  const locked = consoleLock(ctx, "operator");
  if (locked) return <p className="lede">{locked}</p>;
  const now = Date.now();
  const rows: ExceptionRecord[] = ctx.service.policies(ctx.tenant.id).policies.flatMap((policy) => completePolicy(policy.document).exceptions.map((item) => {
    const expires = Date.parse(item.expiresAt || "");
    const target = item.kind === "user" ? (item.upn || item.sid) : item.kind === "computer" ? (item.hostname || item.endpointId) : `${item.vendorId}:${item.productId}:${item.serial}`;
    return {
      id: item.id, policyId: policy.id, policyName: policy.name, kind: item.kind, access: item.access, target, owner: item.owner, reason: item.reason,
      expiresAt: item.expiresAt, scanExempt: item.scanExempt, encryptionExempt: item.encryptionExempt,
      status: item.expiresAt && Number.isFinite(expires) && expires < now ? "expired" : "active",
    };
  }));
  return <ExceptionsBoard rows={rows} tenantId={ctx.tenant.id} readOnly={ctx.viewer.role === "auditor"} />;
}
