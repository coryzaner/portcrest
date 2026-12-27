"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { PolicyEditor } from "./PolicyEditor";
import { PurviewLabelPicker, type PurviewLabelOption } from "./ops/purview-labels";
import { Button } from "./ui/button";
import { ASSIGNED_ONLY_GROUP } from "../src/policy";
import { clampWizardStep, POLICY_WIZARD_STEPS } from "../src/policy-wizard";
import type { AccessException, PolicyDocument, StorageAccess, USBRule } from "../src/types";
import type { CompoundRule } from "../src/compound";

function emptyPosture() {
  return { enabled: false, outdatedOs: "off" as const, outdatedAgent: "off" as const, missingAv: "off" as const, staleSignatures: "off" as const, missingEncryption: "off" as const, intuneNoncompliant: "off" as const, missingCriticalPatches: "off" as const, missingImportantPatches: "off" as const, criticalPatchOverdueDays: 7, rebootPending: "off" as const };
}
function emptyReview() {
  return { required: false, cadenceDays: 0 as const, reviewerRole: "approver", owner: "" };
}
function emptyInspect() {
  return { magicBytes: "off" as const, authenticode: "off" as const, trustedPublishers: [] as string[] };
}
function postureLabel(key: string) {
  return ({ outdatedOs: "Out-of-date OS", outdatedAgent: "Outdated PortCrest agent", missingAv: "Missing or disabled AV", staleSignatures: "Stale Defender or ClamAV definitions", missingEncryption: "Missing disk encryption", intuneNoncompliant: "Non-compliant Intune device", missingCriticalPatches: "Missing critical OS patches", missingImportantPatches: "Missing important OS patches", rebootPending: "Reboot pending after patches" } as Record<string, string>)[key] || key;
}

function CompoundRuleBuilder({ doc, readOnly, onChange }: { doc: PolicyDocument; readOnly: boolean; onChange: (doc: PolicyDocument) => void }) {
  const [user, setUser] = useState("");
  const [group, setGroup] = useState("");
  const [endpoint, setEndpoint] = useState("");
  const [serial, setSerial] = useState("");
  const [posture, setPosture] = useState("");
  const [action, setAction] = useState("block");
  const compound = doc.compound || { conflict: "deny-overrides" as const, rules: [] };
  return (
    <div className="stack">
      <h3>Compound user, endpoint, and device rules</h3>
      <p className="note">A compound rule matches only when every filled clause matches. Empty clauses are ignored. Deny-overrides is the default: a matching block beats a matching allow.</p>
      <label className="field">Conflict resolution
        <select value={compound.conflict} disabled={readOnly} onChange={(event) => onChange({ ...doc, compound: { ...compound, conflict: event.target.value === "priority" ? "priority" : "deny-overrides" } })}>
          <option value="deny-overrides">Deny-overrides / most restrictive wins</option>
          <option value="priority">Explicit priority order</option>
        </select>
      </label>
      <div className="fields">
        <label className="field">User UPN<input value={user} disabled={readOnly} onChange={(event) => setUser(event.target.value)} placeholder="alex@example.com" /></label>
        <label className="field">User group ID<input value={group} disabled={readOnly} onChange={(event) => setGroup(event.target.value)} /></label>
        <label className="field">Endpoint ID or hostname<input value={endpoint} disabled={readOnly} onChange={(event) => setEndpoint(event.target.value)} /></label>
        <label className="field">USB serial<input value={serial} disabled={readOnly} onChange={(event) => setSerial(event.target.value)} /></label>
        <label className="field">Patch posture flag<input value={posture} disabled={readOnly} onChange={(event) => setPosture(event.target.value)} placeholder="critical-patches-overdue" /></label>
        <label className="field">Action
          <select value={action} disabled={readOnly} onChange={(event) => setAction(event.target.value)}>
            <option value="block">Block</option>
            <option value="allow">Allow</option>
            <option value="audit">Audit</option>
          </select>
        </label>
      </div>
      <Button type="button" disabled={readOnly} onClick={() => {
        const rule: CompoundRule = { id: `cmp_${Date.now()}`, action: action === "allow" || action === "audit" ? action : "block", readOnly: action === "read", priority: 100, comment: "", users: user ? [user] : [], userSids: [], userGroupIds: group ? [group] : [], endpointIds: endpoint ? [endpoint] : [], endpointGroupIds: [], posture: posture ? [posture] : [], vendorId: "", productId: "", serial, class: serial ? "storage" : "" };
        onChange({ ...doc, compound: { ...compound, rules: [...compound.rules, rule] } });
      }}>Add compound rule</Button>
      <ul className="stack p-0 m-0 list-none">
        {compound.rules.map((rule) => (
          <li key={rule.id} className="spread">
            <span>{rule.action} · {rule.users.join(", ") || "any user"} · {rule.endpointIds.join(", ") || "any computer"} · {rule.serial || "any device"}</span>
            <Button type="button" variant="outline" size="sm" disabled={readOnly} onClick={() => onChange({ ...doc, compound: { ...compound, rules: compound.rules.filter((item) => item.id !== rule.id) } })}>Remove</Button>
          </li>
        ))}
      </ul>
    </div>
  );
}

function RuleBuilder({ doc, readOnly, onChange, owner }: { doc: PolicyDocument; readOnly: boolean; onChange: (doc: PolicyDocument) => void; owner: string }) {
  const [klass, setKlass] = useState("storage");
  const [action, setAction] = useState("block");
  const [vendorId, setVendorId] = useState("");
  const [productId, setProductId] = useState("");
  const [serial, setSerial] = useState("");
  return (
    <div className="stack">
      <div className="fields">
        <label className="field">Device class
          <select value={klass} disabled={readOnly} onChange={(event) => setKlass(event.target.value)}>
            <option value="storage">Mass Storage</option>
            <option value="mtp">MTP/Phones</option>
            <option value="bluetooth">Bluetooth</option>
            <option value="printer">Printers</option>
            <option value="camera">Cameras</option>
            <option value="usbNetwork">Network/USB-Ethernet</option>
            <option value="hid">HID</option>
            <option value="">Specific VID/PID or serial</option>
          </select>
        </label>
        <label className="field">Action
          <select value={action} disabled={readOnly} onChange={(event) => setAction(event.target.value)}>
            <option value="block">Block</option>
            <option value="read">Read-Only</option>
            <option value="allow">Allow</option>
            <option value="approval">Require Approval</option>
          </select>
        </label>
        <label className="field">Vendor ID<input value={vendorId} disabled={readOnly} onChange={(event) => setVendorId(event.target.value)} placeholder="046d" /></label>
        <label className="field">Product ID<input value={productId} disabled={readOnly} onChange={(event) => setProductId(event.target.value)} placeholder="c52b" /></label>
        <label className="field">Serial<input value={serial} disabled={readOnly} onChange={(event) => setSerial(event.target.value)} /></label>
      </div>
      <Button type="button" disabled={readOnly} onClick={() => {
        const rule: USBRule = { id: `rule_${Date.now()}`, action: action === "allow" || action === "read" ? "allow" : "block", vendorId, productId, serial, class: klass, comment: action === "approval" ? "require-approval" : action, readOnly: action === "read" };
        const next = { ...doc, usb: { ...doc.usb, rules: [...doc.usb.rules, rule] } };
        if (action === "approval") next.jit = { ...doc.jit, enabled: true };
        onChange(next);
      }}>Add rule</Button>
      <ul className="stack p-0 m-0 list-none">
        {doc.usb.rules.map((rule) => (
          <li key={rule.id} className="spread">
            <span>{rule.comment === "require-approval" ? "Require Approval" : rule.readOnly ? "Read-Only" : rule.action} · {rule.class || "any class"} · {rule.vendorId || "*"}:{rule.productId || "*"} {rule.serial}</span>
            <Button type="button" variant="outline" size="sm" disabled={readOnly} onClick={() => onChange({ ...doc, usb: { ...doc.usb, rules: doc.usb.rules.filter((item) => item.id !== rule.id) } })}>Remove</Button>
          </li>
        ))}
        {(doc.exceptions || []).map((item: AccessException) => <li key={item.id}>{item.kind} · {item.access} · {item.reason} · {item.owner || owner}</li>)}
      </ul>
    </div>
  );
}

type Group = { id: string; name: string; source?: string };
type Person = { upn: string; sid: string; name: string };
type Computer = { id: string; hostname: string; agentVersion?: string; online?: boolean; lastSeenAt?: string; revoked?: boolean };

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
  const assignedOnly = doc.scope.kind === "groups" && doc.scope.groupIds.length === 1 && doc.scope.groupIds[0] === ASSIGNED_ONLY_GROUP;
  const assignable = computers.filter((computer) => !computer.revoked);
  const scopeChoice = assignedOnly ? "assigned" : doc.scope.kind === "groups" ? "groups" : doc.scope.kind === "all" ? "all" : doc.scope.kind;
  function setScope(choice: string) {
    if (choice === "all") setDoc({ ...doc, scope: { kind: "all", groupIds: [] } });
    else if (choice === "assigned") setDoc({ ...doc, scope: { kind: "groups", groupIds: [ASSIGNED_ONLY_GROUP] } });
    else if (choice === "groups") setDoc({ ...doc, scope: { kind: "groups", groupIds: doc.scope.groupIds.filter((id) => id !== ASSIGNED_ONLY_GROUP) } });
    else setDoc({ ...doc, scope: { kind: choice as PolicyDocument["scope"]["kind"], groupIds: [] } });
  }
  async function save() {
    if (readOnly) { setError("Read only. Auditor sessions cannot change policy."); return; }
    if (doc.scope.kind === "groups" && doc.scope.groupIds.length === 0) {
      setError("Pick at least one Entra group, or apply the policy to all computers.");
      return;
    }
    if (assignedOnly && assignIds.length === 0) {
      setError("Tick at least one computer, or apply the policy to all computers.");
      return;
    }
    setBusy(true);
    setError("");
    let id = policyId;
    if (!id) {
      const created = await fetch("/api/v1/policies", {
        method: "POST",
        headers: { "content-type": "application/json", accept: "application/json" },
        body: JSON.stringify({ tenantId, name: title, priority, document: doc }),
      });
      const payload = await created.json().catch(() => ({})) as { error?: string; policy?: { id: string } };
      if (!created.ok || !payload.policy?.id) { setBusy(false); setError(payload.error || "Could not save."); return; }
      id = payload.policy.id;
    } else {
      const response = await fetch("/api/v1/policies/save", {
        method: "POST",
        headers: { "content-type": "application/json", accept: "application/json" },
        body: JSON.stringify({ tenantId, policyId: id, name: title, priority, document: doc }),
      });
      const payload = await response.json().catch(() => ({})) as { error?: string };
      if (!response.ok) { setBusy(false); setError(payload.error || "Could not save."); return; }
    }
    for (const endpointId of assignIds) {
      await fetch("/api/v1/endpoints/policy", {
        method: "POST",
        headers: { "content-type": "application/json", accept: "application/json" },
        body: JSON.stringify({ tenantId, endpointId, policyId: id }),
      });
    }
    setBusy(false);
    router.push(`/policies/${encodeURIComponent(id)}`);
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
          <label className="field">Which computers
            <select value={scopeChoice} disabled={readOnly} onChange={(event) => setScope(event.target.value)}>
              <option value="all">All computers</option>
              <option value="groups">Only these Entra or Active Directory groups</option>
              <option value="assigned">Only computers I assign in step 4</option>
              <option value="intune-enrolled">Only computers enrolled in Intune</option>
              <option value="not-intune">Only computers not in Intune</option>
              <option value="intune-compliant">Only computers Intune marks compliant</option>
            </select>
          </label>
          {scopeChoice === "groups" ? (
            <div className="checks">
              {groups.length === 0 ? <p className="note">Sync the directory to see groups.</p> : null}
              {groups.map((group) => (
                <label className="check" key={group.id}>
                  <input type="checkbox" checked={doc.scope.groupIds.includes(group.id)} disabled={readOnly} onChange={(event) => {
                    const groupIds = event.target.checked ? [...doc.scope.groupIds, group.id] : doc.scope.groupIds.filter((id) => id !== group.id);
                    setDoc({ ...doc, scope: { kind: "groups", groupIds } });
                  }} />
                  {group.name} <span>{group.source === "ad" ? "Active Directory" : "Entra"}</span>
                </label>
              ))}
            </div>
          ) : null}
        </section>
      ) : null}
      {step === 2 ? (
        <section className="card stack">
          <h3>Device and exception rules</h3>
          <p className="note">Add peripheral rules and posture conditions here before saving. Require Approval blocks the device until a just-in-time request is approved.</p>
          <RuleBuilder doc={doc} readOnly={readOnly} onChange={setDoc} owner={owner} />
          <CompoundRuleBuilder doc={doc} readOnly={readOnly} onChange={setDoc} />
          <h3>Endpoint posture</h3>
          <label className="check"><input type="checkbox" checked={Boolean(doc.posture?.enabled)} disabled={readOnly} onChange={(event) => setDoc({ ...doc, posture: { ...(doc.posture || emptyPosture()), enabled: event.target.checked } })} /> Restrict removable media when posture checks fail</label>
          {(["outdatedOs", "outdatedAgent", "missingAv", "staleSignatures", "missingEncryption", "intuneNoncompliant", "missingCriticalPatches", "missingImportantPatches", "rebootPending"] as const).map((key) => (
            <label className="field" key={key}>{postureLabel(key)}
              <select value={doc.posture?.[key] || "off"} disabled={readOnly} onChange={(event) => setDoc({ ...doc, posture: { ...(doc.posture || emptyPosture()), [key]: event.target.value as "off" | "block" | "read" } })}>
                <option value="off">Leave unchanged</option>
                <option value="read">Read-only</option>
                <option value="block">Block</option>
              </select>
            </label>
          ))}
          <label className="field">Critical patches overdue after (days)
            <input type="number" min={1} max={365} disabled={readOnly} value={doc.posture?.criticalPatchOverdueDays || 7} onChange={(event) => setDoc({ ...doc, posture: { ...(doc.posture || emptyPosture()), criticalPatchOverdueDays: Number(event.target.value) || 7 } })} />
          </label>
          <p className="note">Compound rules can also match posture flags such as <code>critical-patches-overdue</code>, <code>missing-critical-patches</code>, and <code>reboot-pending</code>.</p>
          <h3>Periodic access reviews</h3>
          <label className="check"><input type="checkbox" checked={Boolean(doc.review?.required)} disabled={readOnly} onChange={(event) => setDoc({ ...doc, review: { ...(doc.review || emptyReview()), required: event.target.checked, cadenceDays: event.target.checked ? (doc.review?.cadenceDays || 90) : 0 } })} /> Require periodic access reviews</label>
          <label className="field">Cadence
            <select value={String(doc.review?.cadenceDays || 0)} disabled={readOnly} onChange={(event) => setDoc({ ...doc, review: { ...(doc.review || emptyReview()), cadenceDays: Number(event.target.value) as 0 | 90 | 180 | 365, required: event.target.value !== "0" } })}>
              <option value="0">None</option>
              <option value="90">Quarterly / 90 days</option>
              <option value="180">Semi-annual / 180 days</option>
              <option value="365">Annual / 365 days</option>
            </select>
          </label>
          <label className="field">Reviewer role<input value={doc.review?.reviewerRole || "approver"} disabled={readOnly} onChange={(event) => setDoc({ ...doc, review: { ...(doc.review || emptyReview()), reviewerRole: event.target.value } })} /></label>
          <label className="field">Review owner<input value={doc.review?.owner || owner} disabled={readOnly} onChange={(event) => setDoc({ ...doc, review: { ...(doc.review || emptyReview()), owner: event.target.value } })} /></label>
        </section>
      ) : null}
      {step === 3 ? (
        <section className="card stack">
          <label className="check"><input type="checkbox" checked={Boolean(doc.scan.forceBeforeMount)} disabled={readOnly} onChange={(event) => setDoc({ ...doc, scan: { ...doc.scan, forceBeforeMount: event.target.checked } })} /> Require an antivirus scan before a USB drive is mounted</label>
          <label className="check"><input type="checkbox" checked={doc.dlp.enabled} disabled={readOnly} onChange={(event) => setDoc({ ...doc, dlp: { ...doc.dlp, enabled: event.target.checked } })} /> Inspect files with DLP before a USB transfer</label>
          <label className="check"><input type="checkbox" checked={doc.dlp.secretsPack !== false} disabled={readOnly} onChange={(event) => setDoc({ ...doc, dlp: { ...doc.dlp, secretsPack: event.target.checked } })} /> Secrets pack (cloud keys, tokens, private keys, JWTs, database URLs)</label>
          <label className="check"><input type="checkbox" checked={doc.dlp.piiPack !== false} disabled={readOnly} onChange={(event) => setDoc({ ...doc, dlp: { ...doc.dlp, piiPack: event.target.checked } })} /> PII / PCI / HIPAA pack (cards with Luhn, IBAN with mod-97, SSN, passport, license, MRN, date of birth)</label>
          <label className="check"><input type="checkbox" checked={Boolean(doc.removable.requireEncryption)} disabled={readOnly} onChange={(event) => setDoc({ ...doc, removable: { ...doc.removable, requireEncryption: event.target.checked } })} /> Require BitLocker To Go, LUKS, or hardware-encrypted removable storage</label>
          <label className="field">Unencrypted drive
            <select value={doc.removable.unencryptedAction || "block"} disabled={readOnly} onChange={(event) => setDoc({ ...doc, removable: { ...doc.removable, unencryptedAction: event.target.value === "readOnly" ? "readOnly" : "block" } })}>
              <option value="block">Block writes and reads</option>
              <option value="readOnly">Allow read-only</option>
            </select>
          </label>
          <label className="check"><input type="checkbox" checked={Boolean(doc.forensics?.enabled)} disabled={readOnly} onChange={(event) => setDoc({ ...doc, forensics: { ...(doc.forensics || { enabled: false, shadowCopy: false, maxFileBytes: 8 << 20, retentionFiles: 200, retentionBytes: 64 << 20 }), enabled: event.target.checked } })} /> Log SHA-256, filename, size, user, serial, and time for files written to allowed removable media</label>
          <label className="check"><input type="checkbox" checked={Boolean(doc.forensics?.shadowCopy)} disabled={readOnly} onChange={(event) => setDoc({ ...doc, forensics: { ...(doc.forensics || { enabled: false, shadowCopy: false, maxFileBytes: 8 << 20, retentionFiles: 200, retentionBytes: 64 << 20 }), shadowCopy: event.target.checked } })} /> Keep a bounded local shadow copy</label>
          <label className="field">Magic-byte file type check
            <select value={doc.inspect?.magicBytes || "off"} disabled={readOnly} onChange={(event) => setDoc({ ...doc, inspect: { ...(doc.inspect || emptyInspect()), magicBytes: event.target.value as "off" | "audit" | "block" } })}>
              <option value="off">Off</option>
              <option value="audit">Alert on extension spoofing</option>
              <option value="block">Block extension spoofing</option>
            </select>
          </label>
          <label className="field">Authenticode signature check
            <select value={doc.inspect?.authenticode || "off"} disabled={readOnly} onChange={(event) => setDoc({ ...doc, inspect: { ...(doc.inspect || emptyInspect()), authenticode: event.target.value as "off" | "audit" | "block" } })}>
              <option value="off">Off</option>
              <option value="audit">Alert on unsigned or invalid signatures</option>
              <option value="block">Require a valid signature</option>
            </select>
          </label>
          <label className="field">Trusted publishers
            <input value={(doc.inspect?.trustedPublishers || []).join(", ")} disabled={readOnly} onChange={(event) => setDoc({ ...doc, inspect: { ...(doc.inspect || emptyInspect()), trustedPublishers: event.target.value.split(",").map((item) => item.trim()).filter(Boolean) } })} placeholder="CN=Example Publisher" />
          </label>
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
          <p className="note">{assignedOnly ? "This policy applies only to the computers you tick." : "Ticked computers are assigned this policy directly. Other computers still follow the scope from step 1."}</p>
          {assignable.length === 0 ? <p className="note">No enrolled computers yet.</p> : assignable.map((computer) => (
            <label className="check" key={computer.id}>
              <input type="checkbox" checked={assignIds.includes(computer.id)} disabled={readOnly} onChange={(event) => setAssignIds(event.target.checked ? [...assignIds, computer.id] : assignIds.filter((id) => id !== computer.id))} />
              {computer.hostname} <span className="note">{computer.agentVersion || "no agent version"} · {computer.online ? "Online" : "Not seen recently"}{computer.lastSeenAt ? ` · ${computer.lastSeenAt.replace("T", " ").slice(0, 16)}` : ""}</span>
            </label>
          ))}
        </section>
      ) : null}
      {error ? <p className="error" role="alert">{error}</p> : null}
      <div className="row">
        <Button type="button" variant="outline" disabled={step <= 1} onClick={() => setStep(clampWizardStep(step - 1))}>Back</Button>
        {step >= 4 ? (
          <Button type="button" disabled={readOnly || busy} onClick={() => { void save(); }}>{busy ? "Saving…" : "Save & finish"}</Button>
        ) : (
          <Button type="button" onClick={() => setStep(clampWizardStep(step + 1))}>Next</Button>
        )}
      </div>
      {policyId ? (
        <details className="card">
          <summary>Advanced policy editor</summary>
          <PolicyEditor readOnly={readOnly} tenantId={tenantId} policyId={policyId} name={title} priority={priority} document={doc} groups={groups} users={users} computers={computers} owner={owner} />
        </details>
      ) : (
        <p className="note">The advanced editor opens after this policy is saved.</p>
      )}
    </div>
  );
}
