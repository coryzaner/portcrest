import Link from "next/link";
import { PolicyWizard } from "../../../components/PolicyWizard";
import { consoleLock, loadConsole, ready } from "../../lib/context";
import { emptyPolicy } from "../../../src/policy";

export default async function NewPolicyPage() {
  const ctx = await loadConsole();
  if (!ready(ctx)) return null;
  const locked = consoleLock(ctx, "operator");
  if (locked) return <p className="lede">{locked}</p>;
  const directory = ctx.store.getDirectory(ctx.tenant.id);
  const groups = (directory?.groups || []).map((group) => ({ id: group.id, name: group.name, source: group.source }));
  const readOnly = ctx.viewer.role === "auditor";
  const document = emptyPolicy();
  document.scope = { kind: "all", groupIds: [] };
  try {
    const baseline = ctx.service.baselinePolicy(ctx.tenant.id);
    if (baseline.document.jit.approverGroupId) document.jit.approverGroupId = baseline.document.jit.approverGroupId;
  } catch {
    // An organization with no policy yet still gets a usable default document.
  }
  return (
    <div className="stack">
      <div>
        <p className="note"><Link href="/policies">Policies</Link></p>
        <h1>Create policy</h1>
        <p className="lede">Name the policy, choose who it applies to, then save. Nothing is stored until you click Save policy.</p>
      </div>
      <article className="card stack">
        <PolicyWizard
          readOnly={readOnly}
          tenantId={ctx.tenant.id}
          policyId=""
          name="New policy"
          priority={100}
          document={document}
          groups={groups}
          users={(directory?.users || []).map((user) => ({ upn: user.upn, sid: user.sid, name: user.name }))}
          computers={ctx.service.endpoints(ctx.tenant.id).map((row) => ({ id: row.id, hostname: row.hostname, agentVersion: row.agentVersion, online: row.online, lastSeenAt: row.lastSeenAt, revoked: row.revoked }))}
          owner={ctx.viewer.label || "Admin"}
          labels={ctx.service.purviewLabels(ctx.tenant.id).labels}
        />
      </article>
    </div>
  );
}
