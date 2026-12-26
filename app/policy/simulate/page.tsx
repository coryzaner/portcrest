import { Simulator } from "../../../components/Simulator";
import { consoleLock, loadConsole, ready } from "../../lib/context";

export default async function SimulatePage({ searchParams }: { searchParams: Promise<{ policyId?: string }> }) {
  const ctx = await loadConsole();
  if (!ready(ctx)) return null;
  const locked = consoleLock(ctx, "operator");
  if (locked) return <p className="lede">{locked}</p>;
  const query = await searchParams;
  const policies = ctx.service.activePolicies(ctx.tenant.id);
  const directory = ctx.store.getDirectory(ctx.tenant.id);
  const selected = policies.some((policy) => policy.id === query.policyId) ? query.policyId || "" : policies[0]?.id || "";
  return (
    <div className="stack">
      <div>
        <h1>Policy simulator</h1>
        <p className="lede">See the decision, the winning rule, and the precedence trace before you change a policy. This does not change enforcement. It records that a simulation ran.</p>
      </div>
      <Simulator
        tenantId={ctx.tenant.id}
        policies={policies.map((policy) => ({ id: policy.id, name: policy.name }))}
        users={(directory?.users || []).map((user) => ({ upn: user.upn, name: user.name, riskLevel: user.riskLevel || "" }))}
        endpoints={ctx.service.endpoints(ctx.tenant.id).filter((row) => !row.revoked && !row.archived).map((row) => ({ id: row.id, hostname: row.hostname }))}
        devices={ctx.service.devices(ctx.tenant.id).map((row) => ({ vendorId: row.vendorId, productId: row.productId, serial: row.serial, className: row.className, name: row.name, encrypted: row.encrypted }))}
        policyId={selected}
      />
    </div>
  );
}
