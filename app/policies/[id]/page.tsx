import Link from "next/link";
import { notFound } from "next/navigation";
import { PolicyWizard } from "../../../components/PolicyWizard";
import { PolicyHistory } from "../../../components/ops/policy-history";
import { consoleLock, loadConsole, ready } from "../../lib/context";
import { completePolicy } from "../../../src/policy";
import { policyMode, scopeLabel } from "../../lib/text";

export default async function PolicyDetailPage({ params, searchParams }: { params: Promise<{ id: string }>; searchParams: Promise<{ added?: string }> }) {
  const ctx = await loadConsole();
  if (!ready(ctx)) return null;
  const locked = consoleLock(ctx, "operator");
  if (locked) return <p className="lede">{locked}</p>;
  const { id } = await params;
  const query = await searchParams;
  const policy = ctx.service.policies(ctx.tenant.id).policies.find((item) => item.id === id);
  if (!policy) notFound();
  const directory = ctx.store.getDirectory(ctx.tenant.id);
  const groups = (directory?.groups || []).map((group) => ({ id: group.id, name: group.name, source: group.source }));
  const readOnly = !ctx.access.permissions.includes("policy:write");
  const versions = ctx.service.listPolicyVersions(ctx.tenant.id, policy.id);
  const mode = policyMode(policy.document.storage.defaultAccess);
  const endpoints = ctx.service.endpoints(ctx.tenant.id).filter((row) => !row.revoked && row.expectedPolicyId === policy.id);
  const { templates } = ctx.service.policies(ctx.tenant.id);
  const liveAll = ctx.service.activePolicies(ctx.tenant.id).filter((item) => item.document.scope.kind === "all");
  const lastBaseline = policy.document.scope.kind === "all" && liveAll.length <= 1 && liveAll.some((item) => item.id === policy.id);
  return (
    <div className="stack">
      <div>
        <p className="note"><Link href="/policies">Policies</Link></p>
        <h1>{policy.name}</h1>
        <p className="lede">{mode.label}. {mode.detail} {scopeLabel(policy.document.scope.kind)}.</p>
      </div>
      {query.added === "1" ? <p className="okbox">Saved. A USB drive is a drive exception. A security key or dock stays on the peripheral list.</p> : null}
      <section className="card stack">
        <h2>Endpoints using this policy</h2>
        {endpoints.length === 0 ? <p className="note">No computers currently use this policy.</p> : (
          <ul className="stack p-0 m-0 list-none">
            {endpoints.map((endpoint) => <li key={endpoint.id}><Link href={`/endpoints/${encodeURIComponent(endpoint.id)}`}>{endpoint.hostname}</Link>{endpoint.assignedPolicyId === policy.id ? " · assigned directly" : " · matched automatically"}</li>)}
          </ul>
        )}
      </section>
      <PolicyHistory tenantId={ctx.tenant.id} policyId={policy.id} currentVersion={policy.version} versions={versions} canRollback={!readOnly} />
      <article className="card stack">
        <div className="spread">
          <h2>Edit this policy</h2>
          <span className="pill quiet">{policy.archived ? "Archived · " : ""}{mode.label}</span>
        </div>
        {!policy.archived ? (
          lastBaseline ? (
            <p className="note">This is the only all-computers policy. Add another policy before archiving it, so computers still have a fallback.</p>
          ) : (
            <form method="post" action="/api/v1/policies/archive">
              <input type="hidden" name="tenantId" value={ctx.tenant.id} />
              <input type="hidden" name="policyId" value={policy.id} />
              <button className="button ghost small" type="submit" disabled={readOnly}>{readOnly ? "Archive policy (read only)" : "Archive policy"}</button>
            </form>
          )
        ) : null}
        <p><Link href={`/policy/simulate?policyId=${encodeURIComponent(policy.id)}`}>Test this policy</Link></p>
        <div className="templates">
          {templates.map((template) => (
            <form key={template.id} method="post" action="/api/v1/policies/template">
              <input type="hidden" name="tenantId" value={ctx.tenant.id} />
              <input type="hidden" name="policyId" value={policy.id} />
              <input type="hidden" name="templateId" value={template.id} />
              <button className="button ghost small" type="submit">{template.name}</button>
            </form>
          ))}
        </div>
        <PolicyWizard readOnly={readOnly} tenantId={ctx.tenant.id} policyId={policy.id} name={policy.name} priority={policy.priority} document={completePolicy(policy.document)} groups={groups} users={(directory?.users || []).map((user) => ({ upn: user.upn, sid: user.sid, name: user.name }))} computers={ctx.service.endpoints(ctx.tenant.id).map((row) => ({ id: row.id, hostname: row.hostname, agentVersion: row.agentVersion, online: row.online, lastSeenAt: row.lastSeenAt, revoked: row.revoked }))} owner={ctx.viewer.label || "Admin"} labels={ctx.service.purviewLabels(ctx.tenant.id).labels} />
      </article>
    </div>
  );
}
