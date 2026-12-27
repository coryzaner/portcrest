"use client";

import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { PRECEDENCE } from "../src/access";
import { ruleInputError } from "../src/policy";
import type { AccessException, DynamicRule, DynamicTarget, ExceptionAccess, ExceptionKind, PolicyDocument, StorageAccess } from "../src/types";
import { globPatternError } from "../src/glob";
import { cidrError } from "../src/cidr";

type Group = { id: string; name: string; source?: string };
type Person = { upn: string; sid: string; name: string };
type Computer = { id: string; hostname: string };

const ACTIONS = [
  ["block", "Block"],
  ["allow", "Allow"],
  ["audit", "Record only"],
] as const;

const ACCESS = [
  ["allow", "Allow"],
  ["read", "Read-only"],
  ["deny", "Deny"],
] as const;

export function PolicyEditor({ tenantId, policyId, name, priority, document, groups, users, computers, owner, readOnly = false }: {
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
}) {
  const [doc, setDoc] = useState(document);
  const [title, setTitle] = useState(name);
  const [rank, setRank] = useState(priority);
  const [error, setError] = useState("");
  const [saved, setSaved] = useState(true);
  const [justSaved, setJustSaved] = useState(false);
  const [draft, setDraft] = useState(blankDraft(owner));
  const [groupId, setGroupId] = useState(groups[0]?.id || "");
  const [groupAccess, setGroupAccess] = useState<"read" | "write">("write");
  const router = useRouter();
  function patch(next: PolicyDocument) { setDoc(next); setSaved(false); setJustSaved(false); }
  useEffect(() => {
    const onBefore = (event: BeforeUnloadEvent) => {
      if (!saved) { event.preventDefault(); event.returnValue = ""; }
    };
    window.addEventListener("beforeunload", onBefore);
    return () => window.removeEventListener("beforeunload", onBefore);
  }, [saved]);
  const days = Math.max(1, Math.round((doc.scan?.maxSignatureAgeHours || 72) / 24));
  return (
    <form className="stack" onSubmit={async (event) => {
      if (readOnly) { event.preventDefault(); setError("Read only. Auditor sessions cannot change policy."); return; }
      event.preventDefault();
      setError("");
      const response = await fetch("/api/v1/policies/save", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ tenantId, policyId, name: title, priority: rank, document: doc }),
      });
      const payload = await response.json().catch(() => ({})) as { error?: string };
      if (!response.ok) { setError(payload.error || "Could not save."); setJustSaved(false); return; }
      setSaved(true);
      setJustSaved(true);
      router.refresh();
    }}>
      {readOnly ? <p className="error">Read only. Auditor sessions cannot change this policy.</p> : null}
      <fieldset disabled={readOnly} className="stack m-0 min-w-0 max-w-full border-0 p-0">
      <div className="fields">
        <label className="field">Policy name<input value={title} onChange={(event) => setTitle(event.target.value)} /></label>
        <label className="field">Order <span>Lower numbers are checked first. Use a small number for a group and 100 for everyone.</span>
          <input type="number" min={1} max={1000} value={rank} onChange={(event) => setRank(Number(event.target.value))} />
        </label>
      </div>
      <label className="field">Who can use USB storage
        <select value={doc.storage.defaultAccess} onChange={(event) => patch({ ...doc, storage: { ...doc.storage, defaultAccess: event.target.value as StorageAccess } })}>
          <option value="audit">Dry-Run / Audit</option>
          <option value="write">Allow</option>
          <option value="read">Read-Only</option>
          <option value="block">Block</option>
        </select>
      </label>
      <p className="note">A group below can allow read-only or read and write. An exception for one person, one drive, or one computer is checked first. {PRECEDENCE}</p>
      <div className="stack">
        {(doc.storage.groups || []).length === 0 ? <p className="note">No group has storage access yet.</p> : (
          <table>
            <thead><tr><th>Group</th><th>Access</th><th></th></tr></thead>
            <tbody>
              {doc.storage.groups.map((group) => (
                <tr key={group.id}>
                  <td>{groups.find((item) => item.id === group.groupId)?.name || group.groupId}</td>
                  <td>{group.access === "write" ? "Read and write" : "Read-only"}</td>
                  <td><button className="button ghost small" type="button" onClick={() => patch({ ...doc, storage: { ...doc.storage, groups: doc.storage.groups.filter((item) => item.id !== group.id) } })}>Remove</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        <div className="fields">
          <label className="field">Group
            <select value={groupId} onChange={(event) => setGroupId(event.target.value)}>
              {groups.map((group) => <option key={group.id} value={group.id}>{group.name}</option>)}
            </select>
          </label>
          <label className="field">Access
            <select value={groupAccess} onChange={(event) => setGroupAccess(event.target.value === "read" ? "read" : "write")}>
              <option value="write">Read and write</option>
              <option value="read">Read-only</option>
            </select>
          </label>
          <div className="field" style={{ alignSelf: "end" }}><button className="button ghost" type="button" onClick={() => {
            if (!groupId || doc.storage.groups.some((group) => group.groupId === groupId)) return;
            patch({ ...doc, storage: { ...doc.storage, groups: [...doc.storage.groups, { id: `grp_${Date.now().toString(36)}`, groupId, access: groupAccess }] } });
          }}>Add group</button></div>
        </div>
      </div>
      <section className="card stack">
        <h3>Exceptions</h3>
        <p className="note">Each exception needs an owner and a reason. Leave the end date filled in unless you explicitly choose no expiry. A drive exception can skip the scan, and that choice is written to the log.</p>
        {(doc.exceptions || []).length === 0 ? <p className="note">No exceptions yet.</p> : (
          <table>
            <thead><tr><th>Kind</th><th>Access</th><th>Who or what</th><th>Owner</th><th>Until</th><th></th></tr></thead>
            <tbody>
              {doc.exceptions.map((item) => (
                <tr key={item.id}>
                  <td>{kindLabel(item.kind)}{item.scanExempt ? <div className="note">Scan exempt</div> : null}</td>
                  <td>{accessLabel(item.access)}</td>
                  <td>{exceptionLabel(item, groups)}<div className="note">{item.reason}</div></td>
                  <td>{item.owner}</td>
                  <td>{item.expiresAt ? item.expiresAt.slice(0, 10) : "No expiry"}</td>
                  <td><button className="button ghost small" type="button" onClick={() => patch({ ...doc, exceptions: doc.exceptions.filter((row) => row.id !== item.id) })}>Remove</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        <div className="fields">
          <label className="field">Kind
            <select value={draft.kind} onChange={(event) => setDraft({ ...draft, kind: event.target.value as ExceptionKind, scanExempt: false })}>
              <option value="user">One person</option>
              <option value="device">One drive</option>
              <option value="computer">One computer</option>
            </select>
          </label>
          <label className="field">Access
            <select value={draft.access} onChange={(event) => setDraft({ ...draft, access: event.target.value as ExceptionAccess })}>
              {ACCESS.map(([value, label]) => <option key={value} value={value}>{label}</option>)}
            </select>
          </label>
          <label className="field">Owner<input value={draft.owner} onChange={(event) => setDraft({ ...draft, owner: event.target.value })} /></label>
          <label className="field">Reason<input value={draft.reason} onChange={(event) => setDraft({ ...draft, reason: event.target.value })} /></label>
          <label className="field">End date<input type="date" value={draft.expiresAt} disabled={draft.noExpiry} onChange={(event) => setDraft({ ...draft, expiresAt: event.target.value })} /></label>
          <label className="check"><input type="checkbox" checked={draft.noExpiry} onChange={(event) => setDraft({ ...draft, noExpiry: event.target.checked })} /> No expiry</label>
        </div>
        {draft.kind === "user" ? (
          <label className="field">Person
            <input list="usb-people" value={draft.upn} onChange={(event) => setDraft({ ...draft, upn: event.target.value })} placeholder="user@example.com" />
          </label>
        ) : null}
        {draft.kind === "device" ? (
          <div className="stack">
            <div className="fields">
              <label className="field">Vendor<input value={draft.vendorId} onChange={(event) => setDraft({ ...draft, vendorId: event.target.value })} placeholder="1a2b" /></label>
              <label className="field">Product<input value={draft.productId} onChange={(event) => setDraft({ ...draft, productId: event.target.value })} placeholder="1001" /></label>
              <label className="field">Serial<input value={draft.serial} onChange={(event) => setDraft({ ...draft, serial: event.target.value })} /></label>
            </div>
            <p className="note">Leave the limits empty to allow any signed-in person, or pick the people and groups who may use this drive.</p>
            <div className="checks">
              {users.map((user) => (
                <label className="check" key={user.upn}><input type="checkbox" checked={draft.limitUsers.includes(user.upn)} onChange={(event) => setDraft({ ...draft, limitUsers: toggle(draft.limitUsers, user.upn, event.target.checked) })} />{user.name} · {user.upn}</label>
              ))}
              {groups.map((group) => (
                <label className="check" key={group.id}><input type="checkbox" checked={draft.limitGroupIds.includes(group.id)} onChange={(event) => setDraft({ ...draft, limitGroupIds: toggle(draft.limitGroupIds, group.id, event.target.checked) })} />{group.name}</label>
              ))}
            </div>
            <label className="check"><input type="checkbox" checked={draft.scanExempt} onChange={(event) => setDraft({ ...draft, scanExempt: event.target.checked })} /> Scan exempt. This is logged. The drive is not scanned before it is used.</label>
            <label className="check"><input type="checkbox" checked={draft.encryptionExempt} onChange={(event) => setDraft({ ...draft, encryptionExempt: event.target.checked })} /> Encryption exempt. Administrators only. This drive can be used when encrypted storage is required.</label>
          </div>
        ) : null}
        {draft.kind === "computer" ? (
          <label className="field">Computer
            <select value={draft.endpointId} onChange={(event) => {
              const computer = computers.find((item) => item.id === event.target.value);
              setDraft({ ...draft, endpointId: event.target.value, hostname: computer?.hostname || "" });
            }}>
              <option value="">Choose a computer</option>
              {computers.map((computer) => <option key={computer.id} value={computer.id}>{computer.hostname}</option>)}
            </select>
          </label>
        ) : null}
        <datalist id="usb-people">{users.map((user) => <option key={user.upn} value={user.upn}>{user.name}</option>)}</datalist>
        <div><button className="button ghost" type="button" onClick={() => {
          if (draft.reason.trim().length < 3 || !draft.owner.trim()) { setError("An exception needs an owner and a short reason."); return; }
          if (draft.kind === "user" && !draft.upn.trim()) { setError("A person exception needs an email."); return; }
          if (draft.kind === "device" && ruleInputError({ vendorId: draft.vendorId, productId: draft.productId, serial: draft.serial })) { setError("A drive exception needs a vendor, product, and serial."); return; }
          if (draft.kind === "computer" && !draft.endpointId) { setError("A computer exception needs a computer."); return; }
          const row: AccessException = {
            id: `ex_${Date.now().toString(36)}`,
            kind: draft.kind,
            access: draft.access,
            upn: draft.kind === "user" ? draft.upn.trim() : "",
            sid: "",
            vendorId: draft.kind === "device" ? draft.vendorId.trim() : "",
            productId: draft.kind === "device" ? draft.productId.trim() : "",
            serial: draft.kind === "device" ? draft.serial.trim() : "",
            limitGroupIds: draft.kind === "device" ? draft.limitGroupIds : [],
            limitUsers: draft.kind === "device" ? draft.limitUsers : [],
            endpointId: draft.kind === "computer" ? draft.endpointId : "",
            hostname: draft.kind === "computer" ? draft.hostname : "",
            scanExempt: draft.kind === "device" && draft.scanExempt,
            encryptionExempt: draft.kind === "device" && draft.encryptionExempt,
            owner: draft.owner.trim(),
            reason: draft.reason.trim(),
            expiresAt: draft.noExpiry ? "" : new Date(`${draft.expiresAt}T23:59:59.000Z`).toISOString(),
            createdAt: new Date().toISOString(),
            expiryNoted: false,
          };
          patch({ ...doc, exceptions: [...doc.exceptions, row] });
          setDraft(blankDraft(owner));
          setError("");
        }}>Add exception</button></div>
        <p className="note">Time-boxed access for one person is a temporary exception. Open Temporary access to approve one.</p>
      </section>
      <div className="checks">
        <label className="check"><input type="checkbox" checked={doc.removable.blockExecution} onChange={(event) => patch({ ...doc, removable: { ...doc.removable, blockExecution: event.target.checked } })} /> Stop programs from running off USB drives</label>
        <label className="check"><input type="checkbox" checked={doc.removable.readOnly} onChange={(event) => patch({ ...doc, removable: { ...doc.removable, readOnly: event.target.checked } })} /> USB drives are read-only</label>
        <label className="check"><input type="checkbox" checked={doc.removable.requireEncryption} onChange={(event) => patch({ ...doc, removable: { ...doc.removable, requireEncryption: event.target.checked } })} /> Only encrypted USB drives can be written. A temporary grant does not bypass this.</label>
        <label className="field">When encryption cannot be determined
          <select value={doc.removable.encryptionUnknown || "readOnly"} onChange={(event) => patch({ ...doc, removable: { ...doc.removable, encryptionUnknown: event.target.value === "block" ? "block" : "readOnly" } })}>
            <option value="readOnly">Read-only</option>
            <option value="block">Block</option>
          </select>
        </label>
      </div>
      <div className="fields">
        <label className="field">Signature age limit (days)
          <input type="number" min={1} max={30} value={days} onChange={(event) => patch({ ...doc, scan: { ...doc.scan, maxSignatureAgeHours: Math.max(1, Math.min(30, Number(event.target.value) || 3)) * 24 } })} />
        </label>
        <label className="check"><input type="checkbox" checked={Boolean(doc.scan.forceBeforeMount)} onChange={(event) => patch({ ...doc, scan: { ...doc.scan, forceBeforeMount: event.target.checked } })} /> Require an open-source antivirus scan before a USB drive is mounted. A failed, timed out, or stale scan leaves the drive blocked.</label>
        <label className="check"><input type="checkbox" checked={doc.scan.yaraEnabled} onChange={(event) => patch({ ...doc, scan: { ...doc.scan, yaraEnabled: event.target.checked } })} /> Also run YARA rules</label>
      </div>
      {doc.scan.yaraEnabled ? (
        <label className="field">YARA rules
          <textarea value={doc.scan.yaraRules} onChange={(event) => patch({ ...doc, scan: { ...doc.scan, yaraRules: event.target.value } })} rows={6} />
        </label>
      ) : null}
      <div className="fields">
        {([
          ["keyboard", "New keyboards"],
          ["mtp", "Phones and cameras (MTP)"],
          ["usbNetwork", "USB network adapters"],
          ["adb", "Android debugging"],
          ["printer", "Printers"],
          ["camera", "Cameras"],
        ] as const).map(([key, label]) => (
          <label className="field" key={key}>{label}
            <select value={doc.channels[key]} onChange={(event) => patch({ ...doc, channels: { ...doc.channels, [key]: event.target.value } })}>
              {ACTIONS.map(([value, text]) => <option key={value} value={value}>{text}</option>)}
            </select>
          </label>
        ))}
      </div>
      <label className="field">Which computers
        <select value={doc.scope.kind} onChange={(event) => patch({ ...doc, scope: { ...doc.scope, kind: event.target.value as PolicyDocument["scope"]["kind"] } })}>
          <option value="all">All computers</option>
          <option value="groups">Only these Entra or Active Directory groups</option>
          <option value="intune-enrolled">Only computers enrolled in Intune</option>
          <option value="not-intune">Only computers not in Intune</option>
          <option value="intune-compliant">Only computers Intune marks compliant</option>
        </select>
      </label>
      {doc.scope.kind === "groups" ? (
        <div className="checks">
          {groups.length === 0 ? <p className="note">Sync the directory to see groups.</p> : null}
          {groups.map((group) => (
            <label className="check" key={group.id}>
              <input type="checkbox" checked={doc.scope.groupIds.includes(group.id)} onChange={(event) => {
                const groupIds = event.target.checked ? [...doc.scope.groupIds, group.id] : doc.scope.groupIds.filter((id) => id !== group.id);
                patch({ ...doc, scope: { ...doc.scope, groupIds } });
              }} />
              {group.name} <span>{group.source === "ad" ? "Active Directory" : "Entra"}</span>
            </label>
          ))}
        </div>
      ) : null}
      <DynamicTargetEditor target={doc.dynamicTarget} groups={groups} onChange={(dynamicTarget) => patch({ ...doc, dynamicTarget })} />
      <DynamicRulesEditor rules={doc.dynamicRules || []} onChange={(dynamicRules) => patch({ ...doc, dynamicRules })} onError={setError} />
      <section className="card stack">
        <h3>Peripheral rules</h3>
        <p className="note">A serial match beats a vendor and product match, which beats a device class. Block beats record, which beats allow. Read-only applies to storage.</p>
        {(doc.usb.rules || []).length === 0 ? <p className="note">No peripheral rules yet.</p> : (
          <table>
            <thead><tr><th>Action</th><th>Class</th><th>Match</th><th>Read-only</th><th>IDs</th><th></th></tr></thead>
            <tbody>
              {doc.usb.rules.map((rule) => (
                <tr key={rule.id}>
                  <td>{rule.action}</td>
                  <td>{rule.class || "any"}</td>
                  <td>{rule.match === "prefix" ? "Prefix" : "Exact"}</td>
                  <td>{rule.readOnly ? "Yes" : "No"}</td>
                  <td className="mono">{[rule.vendorId, rule.productId, rule.serial].filter(Boolean).join(":")}</td>
                  <td><button className="button ghost small" type="button" onClick={() => patch({ ...doc, usb: { ...doc.usb, rules: doc.usb.rules.filter((item) => item.id !== rule.id) } })}>Remove</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        <PeripheralRule onAdd={(rule) => {
          const problem = ruleInputError(rule);
          if (problem) { setError(problem); return; }
          patch({ ...doc, usb: { ...doc.usb, rules: [...doc.usb.rules, { ...rule, id: `rule_${Date.now().toString(36)}`, comment: rule.comment || "Peripheral" }] } });
          setError("");
        }} />
      </section>
      <section className="card stack">
        <h3>Risk</h3>
        <label className="check"><input type="checkbox" checked={doc.risk.enabled} onChange={(event) => patch({ ...doc, risk: { ...doc.risk, enabled: event.target.checked } })} /> Block USB access from user risk and device compliance</label>
        <div className="fields">
          <label className="field">Block at user risk
            <select value={doc.risk.blockUserRiskAt} onChange={(event) => patch({ ...doc, risk: { ...doc.risk, blockUserRiskAt: event.target.value === "medium" ? "medium" : "high" } })}>
              <option value="high">High</option>
              <option value="medium">Medium and high</option>
            </select>
          </label>
          <label className="field">Unknown risk
            <select value={doc.risk.unknownRisk} onChange={(event) => patch({ ...doc, risk: { ...doc.risk, unknownRisk: event.target.value === "allow" || event.target.value === "block" ? event.target.value : "readOnly" } })}>
              <option value="readOnly">Read-only</option>
              <option value="block">Block</option>
              <option value="allow">Allow the rest of the policy</option>
            </select>
          </label>
          <label className="check"><input type="checkbox" checked={doc.risk.blockNoncompliantDevice} onChange={(event) => patch({ ...doc, risk: { ...doc.risk, blockNoncompliantDevice: event.target.checked } })} /> Block noncompliant computers</label>
        </div>
      </section>
      <label className="check"><input type="checkbox" checked={doc.jit.enabled} onChange={(event) => patch({ ...doc, jit: { ...doc.jit, enabled: event.target.checked } })} /> People can request temporary access when something is blocked</label>
      <div className="fields">
        <label className="field">Longest temporary access (minutes)
          <input type="number" min={15} max={1440} value={doc.jit.maxMinutes} onChange={(event) => patch({ ...doc, jit: { ...doc.jit, maxMinutes: Number(event.target.value) } })} />
        </label>
        <label className="field">Approval route
          <select value={doc.jit.approval || "security"} onChange={(event) => patch({ ...doc, jit: { ...doc.jit, approval: event.target.value === "manager" || event.target.value === "manager-then-security" ? event.target.value : "security" } })}>
            <option value="security">Security approvers</option>
            <option value="manager">The person's manager</option>
            <option value="manager-then-security">Manager, then security</option>
          </select>
        </label>
        <label className="field">Who can approve
          <select value={doc.jit.approverGroupId} onChange={(event) => patch({ ...doc, jit: { ...doc.jit, approverGroupId: event.target.value } })}>
            <option value="">Any admin in this console</option>
            {groups.map((group) => <option key={group.id} value={group.id}>{group.name} · {group.source === "ad" ? "Active Directory" : "Entra"}</option>)}
          </select>
        </label>
      </div>
      {error ? <p className="error">{error}</p> : null}
      {!saved ? <p className="note">Unsaved changes.</p> : null}
      {justSaved ? <p className="note">Saved. Computers pick this up the next time the agent checks in.</p> : null}
      <div><button className="button" type="submit">Save policy</button></div>
      </fieldset>
    </form>
  );
}

function blankDraft(owner: string) {
  const date = new Date(Date.now() + 90 * 86400000);
  return {
    kind: "user" as ExceptionKind,
    access: "allow" as ExceptionAccess,
    upn: "",
    vendorId: "",
    productId: "",
    serial: "",
    endpointId: "",
    hostname: "",
    limitUsers: [] as string[],
    limitGroupIds: [] as string[],
    scanExempt: false,
    encryptionExempt: false,
    owner,
    reason: "",
    expiresAt: date.toISOString().slice(0, 10),
    noExpiry: false,
  };
}

function toggle(values: string[], value: string, on: boolean) {
  return on ? [...values, value] : values.filter((item) => item !== value);
}

function kindLabel(kind: ExceptionKind) {
  if (kind === "device") return "Drive";
  if (kind === "computer") return "Computer";
  return "Person";
}

function accessLabel(access: ExceptionAccess) {
  if (access === "read") return "Read-only";
  if (access === "deny") return "Deny";
  return "Allow";
}

function PeripheralRule({ onAdd }: { onAdd: (rule: PolicyDocument["usb"]["rules"][number]) => void }) {
  const [vendorId, setVendorId] = useState("");
  const [productId, setProductId] = useState("");
  const [serial, setSerial] = useState("");
  const [kind, setKind] = useState("");
  const [action, setAction] = useState<"allow" | "block" | "audit">("block");
  const [match, setMatch] = useState<"exact" | "prefix">("exact");
  const [readOnly, setReadOnly] = useState(false);
  return (
    <div className="fields">
      <label className="field">Action
        <select value={action} onChange={(event) => setAction(event.target.value === "allow" || event.target.value === "audit" ? event.target.value : "block")}>
          <option value="block">Block</option>
          <option value="allow">Allow</option>
          <option value="audit">Record only</option>
        </select>
      </label>
      <label className="field">Class<input value={kind} onChange={(event) => setKind(event.target.value)} placeholder="storage" /></label>
      <label className="field">Vendor<input value={vendorId} onChange={(event) => setVendorId(event.target.value)} placeholder="1a2b" /></label>
      <label className="field">Product<input value={productId} onChange={(event) => setProductId(event.target.value)} placeholder="1001" /></label>
      <label className="field">Serial<input value={serial} onChange={(event) => setSerial(event.target.value)} /></label>
      <label className="field">Serial match
        <select value={match} onChange={(event) => setMatch(event.target.value === "prefix" ? "prefix" : "exact")}>
          <option value="exact">Exact</option>
          <option value="prefix">Prefix</option>
        </select>
      </label>
      <label className="check"><input type="checkbox" checked={readOnly} onChange={(event) => setReadOnly(event.target.checked)} /> Read-only</label>
      <div className="field" style={{ alignSelf: "end" }}><button className="button ghost" type="button" onClick={() => onAdd({ id: "", action, vendorId, productId, serial, class: kind, comment: "", match, readOnly })}>Add rule</button></div>
    </div>
  );
}

const DEVICE_TYPES = [
  ["any", "Any device"],
  ["mass_storage", "USB storage"],
  ["bluetooth", "Bluetooth"],
  ["hid", "Keyboard / pointer"],
  ["audio", "Audio"],
  ["video", "Camera"],
  ["network", "Network"],
  ["mtp_ptp", "Phone / camera"],
  ["printer", "Printer"],
  ["smartcard", "Smart card"],
  ["hub", "Hub"],
] as const;

function splitList(value: string): string[] {
  return value.split(",").map((item) => item.trim()).filter(Boolean);
}

function DynamicTargetEditor({ target, groups, onChange }: { target?: DynamicTarget; groups: Group[]; onChange: (target: DynamicTarget) => void }) {
  const current: DynamicTarget = target || { enabled: false, matchMode: "all", hostnamePatterns: [], ipCidrs: [], osPatterns: [], domainPatterns: [], tags: [], groupIds: [] };
  const cidrProblem = current.ipCidrs.map(cidrError).find(Boolean);
  const patternProblem = [...current.hostnamePatterns, ...current.osPatterns, ...current.domainPatterns].map(globPatternError).find(Boolean);
  return (
    <section className="card stack">
      <h3>Dynamic computer targeting</h3>
      <p className="note">Optional. Existing group and Intune targeting still apply. Manual assignment on a computer stays highest precedence.</p>
      <label className="check"><input type="checkbox" checked={current.enabled} onChange={(event) => onChange({ ...current, enabled: event.target.checked })} /> Match computers automatically</label>
      <label className="field">Match mode
        <select value={current.matchMode} onChange={(event) => onChange({ ...current, matchMode: event.target.value === "any" ? "any" : "all" })}>
          <option value="all">All filled criteria</option>
          <option value="any">Any filled criterion</option>
        </select>
      </label>
      <div className="fields">
        <label className="field">Hostname patterns<input value={current.hostnamePatterns.join(", ")} onChange={(event) => onChange({ ...current, hostnamePatterns: splitList(event.target.value) })} placeholder="ENG-*, LAB-*" /></label>
        <label className="field">IP addresses or CIDRs<input value={current.ipCidrs.join(", ")} onChange={(event) => onChange({ ...current, ipCidrs: splitList(event.target.value) })} placeholder="192.168.68.0/24" /></label>
        <label className="field">OS patterns<input value={current.osPatterns.join(", ")} onChange={(event) => onChange({ ...current, osPatterns: splitList(event.target.value) })} placeholder="Windows*" /></label>
        <label className="field">Domain patterns<input value={current.domainPatterns.join(", ")} onChange={(event) => onChange({ ...current, domainPatterns: splitList(event.target.value) })} placeholder="corp.example" /></label>
        <label className="field">Tags<input value={current.tags.join(", ")} onChange={(event) => onChange({ ...current, tags: splitList(event.target.value) })} placeholder="office, lab" /></label>
      </div>
      {groups.length ? (
        <div className="checks">
          {groups.map((group) => (
            <label className="check" key={`dyn-${group.id}`}>
              <input type="checkbox" checked={current.groupIds.includes(group.id)} onChange={(event) => {
                const groupIds = event.target.checked ? [...current.groupIds, group.id] : current.groupIds.filter((id) => id !== group.id);
                onChange({ ...current, groupIds });
              }} />
              {group.name}
            </label>
          ))}
        </div>
      ) : null}
      {cidrProblem || patternProblem ? <p className="error">{cidrProblem || patternProblem}</p> : null}
    </section>
  );
}

function DynamicRulesEditor({ rules, onChange, onError }: { rules: DynamicRule[]; onChange: (rules: DynamicRule[]) => void; onError: (message: string) => void }) {
  const [name, setName] = useState("Mass storage");
  const [action, setAction] = useState<DynamicRule["action"]>("block");
  const [deviceType, setDeviceType] = useState<DynamicRule["deviceType"]>("mass_storage");
  const [namePattern, setNamePattern] = useState("");
  const [ipCidrs, setIpCidrs] = useState("");
  const [hostnamePatterns, setHostnamePatterns] = useState("");
  return (
    <section className="card stack">
      <h3>Dynamic device and context rules</h3>
      <p className="note">Explicit block wins. Use wildcards * and ? only. CIDRs are IPv4 or IPv6.</p>
      {rules.length === 0 ? <p className="note">No dynamic rules yet.</p> : (
        <table>
          <thead><tr><th>Name</th><th>Action</th><th>Device</th><th>Priority</th><th></th></tr></thead>
          <tbody>
            {rules.map((rule) => (
              <tr key={rule.id}>
                <td>{rule.name}{rule.enabled ? "" : " · off"}</td>
                <td>{rule.action}</td>
                <td>{rule.deviceType}</td>
                <td>{rule.priority}</td>
                <td><button className="button ghost small" type="button" onClick={() => onChange(rules.filter((item) => item.id !== rule.id))}>Remove</button></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <div className="fields">
        <label className="field">Rule name<input value={name} onChange={(event) => setName(event.target.value)} /></label>
        <label className="field">Action
          <select value={action} onChange={(event) => setAction(event.target.value === "allow" || event.target.value === "read_only" ? event.target.value : "block")}>
            <option value="allow">Allow</option>
            <option value="read_only">Read-Only</option>
            <option value="block">Block</option>
          </select>
        </label>
        <label className="field">Device type
          <select value={deviceType} onChange={(event) => setDeviceType(event.target.value as DynamicRule["deviceType"])}>
            {DEVICE_TYPES.map(([value, label]) => <option key={value} value={value}>{label}</option>)}
          </select>
        </label>
        <label className="field">Name pattern<input value={namePattern} onChange={(event) => setNamePattern(event.target.value)} placeholder="Kingston*" /></label>
        <label className="field">Hostname patterns<input value={hostnamePatterns} onChange={(event) => setHostnamePatterns(event.target.value)} placeholder="ENG-*" /></label>
        <label className="field">IP CIDRs<input value={ipCidrs} onChange={(event) => setIpCidrs(event.target.value)} placeholder="192.168.68.0/24" /></label>
      </div>
      <div><button className="button ghost" type="button" onClick={() => {
        if (namePattern && globPatternError(namePattern)) { onError(globPatternError(namePattern) || ""); return; }
        for (const cidr of splitList(ipCidrs)) {
          const problem = cidrError(cidr);
          if (problem) { onError(problem); return; }
        }
        onChange([...rules, {
          id: `dyn_${Date.now().toString(36)}`,
          name: name || "Dynamic rule",
          priority: 100,
          action,
          enabled: true,
          deviceType,
          namePattern,
          vendorPattern: "",
          productPattern: "",
          serialPattern: "",
          userPatterns: [],
          groupIds: [],
          hostnamePatterns: splitList(hostnamePatterns),
          ipCidrs: splitList(ipCidrs),
          tags: [],
        }]);
        onError("");
      }}>Add dynamic rule</button></div>
    </section>
  );
}

function exceptionLabel(item: AccessException, groups: Group[]) {
  if (item.kind === "user") return item.upn || item.sid;
  if (item.kind === "computer") return item.hostname || item.endpointId;
  const limits = [
    ...item.limitUsers,
    ...item.limitGroupIds.map((id) => groups.find((group) => group.id === id)?.name || "Group"),
  ];
  return `${item.vendorId}:${item.productId}:${item.serial}${limits.length ? ` · ${limits.join(", ")}` : ""}`;
}
