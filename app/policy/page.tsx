import Link from "next/link";
import { QuickActions } from "../../components/QuickActions";
import { PurviewLabelsPanel } from "../../components/ops/purview-labels";
import { Button } from "../../components/ui/button";
import { entraAppConfigured } from "../../src/entra-consent";
import { consoleLock, loadConsole, ready } from "../lib/context";
import { policyMode, scopeLabel } from "../lib/text";

export default async function PolicyPage({ searchParams }: { searchParams: Promise<{ applied?: string; added?: string }> }) {
  const ctx = await loadConsole();
  if (!ready(ctx)) return null;
  const locked = consoleLock(ctx, "operator");
  if (locked) return <p className="lede">{locked}</p>;
  const query = await searchParams;
  const { policies, templates } = ctx.service.policies(ctx.tenant.id);
  const endpoints = ctx.service.endpoints(ctx.tenant.id).filter((row) => !row.revoked);
  const appliedName = templates.find((template) => template.id === query.applied)?.name;
  const baseline = [...policies].reverse().find((policy) => policy.document.scope.kind === "all") || policies[policies.length - 1];
  const readOnly = ctx.viewer.role === "auditor";
  return (
    <div className="stack">
      <div className="spread">
        <div>
          <h1>Policies</h1>
          <p className="lede">Each policy says what USB storage can do: Dry-Run / Audit, Allow, Read-Only, or Block. Open a policy to edit it, or assign one directly from an endpoint page.</p>
        </div>
        <form method="post" action="/api/v1/policies">
          <input type="hidden" name="tenantId" value={ctx.tenant.id} />
          <input type="hidden" name="name" value="New policy" />
          <Button type="submit" disabled={readOnly}>{readOnly ? "Create policy (read only)" : "Create policy wizard"}</Button>
        </form>
      </div>
      {appliedName ? <p className="okbox">Applied “{appliedName}”. The approved list was kept.</p> : null}
      <PurviewLabelsPanel tenantId={ctx.tenant.id} readOnly={readOnly} entraConfigured={entraAppConfigured()} state={ctx.service.purviewLabels(ctx.tenant.id)} />
      <p className="note">USB policies use the DLP rules on each policy. Open <Link href="/dlp">DLP</Link> to attach a synced Purview label by name and GUID. Matching uses the GUID first and the label name as a fallback.</p>
      <section className="templates">
        {templates.map((template) => (
          <article className="template" key={template.id}>
            <h2>{template.name}</h2>
            <p>{template.plain}</p>
            <form method="post" action="/api/v1/policies/template">
              <input type="hidden" name="tenantId" value={ctx.tenant.id} />
              <input type="hidden" name="policyId" value={baseline?.id || ""} />
              <input type="hidden" name="templateId" value={template.id} />
              <Button type="submit" disabled={!baseline || readOnly}>{readOnly ? "Read only" : "Use this starting point"}</Button>
            </form>
          </article>
        ))}
      </section>
      {policies.length === 0 ? (
        <div className="empty"><h2>No policy yet</h2><p>Create a policy or use a starting point above.</p></div>
      ) : (
        <section className="stack">
          {policies.map((policy) => {
            const mode = policyMode(policy.document.storage.defaultAccess);
            const assigned = endpoints.filter((endpoint) => endpoint.expectedPolicyId === policy.id);
            return (
              <article className="card stack" key={policy.id}>
                <div className="spread">
                  <div>
                    <h2>{policy.name}</h2>
                    <p className="note">{mode.detail}</p>
                  </div>
                  <span className={mode.id === "block" ? "pill stop" : mode.id === "audit" ? "pill wait" : "pill"}>{policy.archived ? "Archived · " : ""}{mode.label}</span>
                </div>
                <p>{scopeLabel(policy.document.scope.kind)} · {assigned.length} endpoint{assigned.length === 1 ? "" : "s"} using this policy</p>
                {assigned.length ? <p className="note">{assigned.slice(0, 8).map((endpoint) => endpoint.hostname).join(", ")}{assigned.length > 8 ? "…" : ""}</p> : <p className="note">No computers currently resolve to this policy.</p>}
                <div className="row">
                  <Link className="button" href={`/policies/${encodeURIComponent(policy.id)}`}>Edit policy</Link>
                  <Link href={`/policy/simulate?policyId=${encodeURIComponent(policy.id)}`}>Test this policy</Link>
                  <QuickActions tenantId={ctx.tenant.id} readOnly={readOnly} kind="policy" policyId={policy.id} />
                </div>
              </article>
            );
          })}
        </section>
      )}
    </div>
  );
}
