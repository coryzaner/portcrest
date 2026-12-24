"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { PolicyEditor } from "./PolicyEditor";
import { PurviewLabelPicker, type PurviewLabelOption } from "./ops/purview-labels";
import { Button } from "./ui/button";
import { clampWizardStep, POLICY_WIZARD_STEPS } from "../src/policy-wizard";
import type { AccessException, PolicyDocument, StorageAccess } from "../src/types";

type Group = { id: string; name: string; source?: string };
type Person = { upn: string; sid: string; name: string };
type Computer = { id: string; hostname: string };

export function PolicyWizard({ tenantId, policyId, name, priority, document, groups, users, computers, owner, readOnly = false, labels = [] }: {
  tenantId: string;
  policyId: string;
  name: string;
  priority: number;
  document: PolicyDocument;
  groups: Group[];
  users: Person[];
  computers: Computer[];
  owner: string;
  readOnly?: boolean;
  labels?: PurviewLabelOption[];
}) {
  const router = useRouter();
  const [step, setStep] = useState(1);
  const [title, setTitle] = useState(name);
  const [doc, setDoc] = useState(document);
  const [assignIds, setAssignIds] = useState<string[]>([]);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const current = POLICY_WIZARD_STEPS[clampWizardStep(step) - 1];
  async function save() {
    if (readOnly) { setError("Read only. Auditor sessions cannot change policy."); return; }
    setBusy(true);
    setError("");
    const response = await fetch("/api/v1/policies/save", {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify({ tenantId, policyId, name: title, priority, document: doc }),
    });
    const payload = await response.json().catch(() => ({})) as { error?: string };
    if (!response.ok) { setBusy(false); setError(payload.error || "Could not save."); return; }
    for (const endpointId of assignIds) {
      await fetch("/api/v1/endpoints/policy", {
        method: "POST",
        headers: { "content-type": "application/json", accept: "application/json" },
        body: JSON.stringify({ tenantId, endpointId, policyId }),
      });
    }
    setBusy(false);
    router.refresh();
  }
  return (
    <div className="stack">
      <ol className="row" style={{ listStyle: "none", padding: 0 }}>
        {POLICY_WIZARD_STEPS.map((item) => (
          <li key={item.id}>
            <button className={item.id === step ? "button small" : "button ghost small"} type="button" onClick={() => setStep(item.id)}>
              {item.id}. {item.title}
            </button>
          </li>
        ))}
      </ol>
      <p className="note">Step {current.id} of {POLICY_WIZARD_STEPS.length}: {current.title}</p>
      {step === 1 ? (
        <section className="card stack">
          <label className="field">Policy name<input value={title} disabled={readOnly} onChange={(event) => setTitle(event.target.value)} /></label>
          <label className="field">Default USB storage action
            <select value={doc.storage.defaultAccess} disabled={readOnly} onChange={(event) => setDoc({ ...doc, storage: { ...doc.storage, defaultAccess: event.target.value as StorageAccess } })}>
              <option value="write">Allow</option>
              <option value="read">Read-Only</option>
              <option value="audit">Dry-Run / Audit</option>
              <option value="block">Block</option>
            </select>
          </label>
        </section>
      ) : null}
      {step === 2 ? (
        <section className="card stack">
          <h3>Device and exception rules</h3>
          <p className="note">{(doc.usb.rules || []).length} peripheral rules · {(doc.exceptions || []).length} exceptions. Use the advanced editor below for full rule details.</p>
          <ul>
            {(doc.usb.rules || []).slice(0, 8).map((rule) => <li key={rule.id}>{rule.action} · {rule.vendorId}:{rule.productId} {rule.serial}</li>)}
            {(doc.exceptions || []).slice(0, 8).map((item: AccessException) => <li key={item.id}>{item.kind} · {item.access} · {item.reason}</li>)}
          </ul>
        </section>
      ) : null}
      {step === 3 ? (
        <section className="card stack">
          <label className="check"><input type="checkbox" checked={Boolean(doc.scan.forceBeforeMount)} disabled={readOnly} onChange={(event) => setDoc({ ...doc, scan: { ...doc.scan, forceBeforeMount: event.target.checked } })} /> Require an antivirus scan before a USB drive is mounted</label>
          <label className="check"><input type="checkbox" checked={doc.dlp.enabled} disabled={readOnly} onChange={(event) => setDoc({ ...doc, dlp: { ...doc.dlp, enabled: event.target.checked } })} /> Inspect files with DLP before a USB transfer</label>
          {(doc.dlp.rules || []).filter((rule) => rule.kind === "purview-label").map((rule, index) => (
            <div key={rule.id || index} className="stack">
              <p>{rule.name || "Purview label"}</p>
              <PurviewLabelPicker labels={labels} labelName={rule.labelName} labelGuid={rule.labelGuid} disabled={readOnly} onChange={(next) => {
                setDoc({ ...doc, dlp: { ...doc.dlp, rules: doc.dlp.rules.map((item) => item.id === rule.id ? { ...item, ...next } : item) } });
              }} />
            </div>
          ))}
        </section>
      ) : null}
      {step === 4 ? (
        <section className="card stack">
          <h3>Assign endpoints</h3>
          {computers.length === 0 ? <p className="note">No enrolled computers yet.</p> : computers.map((computer) => (
            <label className="check" key={computer.id}>
              <input type="checkbox" checked={assignIds.includes(computer.id)} disabled={readOnly} onChange={(event) => setAssignIds(event.target.checked ? [...assignIds, computer.id] : assignIds.filter((id) => id !== computer.id))} />
              {computer.hostname}
            </label>
          ))}
          <div><Button type="button" disabled={readOnly || busy} onClick={() => { void save(); }}>{busy ? "Saving…" : "Save policy"}</Button></div>
        </section>
      ) : null}
      {error ? <p className="error">{error}</p> : null}
      <div className="row">
        <Button type="button" variant="outline" disabled={step <= 1} onClick={() => setStep(clampWizardStep(step - 1))}>Back</Button>
        <Button type="button" disabled={step >= 4} onClick={() => setStep(clampWizardStep(step + 1))}>Next</Button>
      </div>
      <details className="card">
        <summary>Advanced policy editor</summary>
        <PolicyEditor readOnly={readOnly} tenantId={tenantId} policyId={policyId} name={title} priority={priority} document={doc} groups={groups} users={users} computers={computers} owner={owner} />
      </details>
    </div>
  );
}
