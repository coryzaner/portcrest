"use client";

import { useState, useTransition, type ReactNode } from "react";
import { useRouter } from "next/navigation";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import { directoryEvidence, enrolledEndpoints, exactPerson, type DirectoryEvidence, type EndpointEvidence, type IdentitySource } from "../../src/onboarding-progress";

const STEPS = [
  ["Identity", "Choose how you identify people"],
  ["Access policy", "Review a person's effective access"],
  ["Endpoint", "Enroll and inspect a real computer"],
  ["USB device", "Optionally register an approved device"],
  ["Review", "Check evidence and remaining tasks"],
] as const;
const SOURCES: { value: IdentitySource; title: string; description: string }[] = [
  { value: "entra", title: "Microsoft Entra ID", description: "Cloud groups and Intune-managed devices." },
  { value: "ad", title: "Active Directory", description: "On-premises groups using LDAPS." },
  { value: "local", title: "Local accounts", description: "Use endpoint-based USB control without a directory connector." },
];
type DevicePick = { vendorId: string; productId: string; serial: string; name: string };
type Preview = { source: string; person: { name: string; upn: string } | null; preview: { access: string; reason: string; scan: string } };
type Ad = { mode: string; ok: boolean; tls: string; steps: { id: string; label: string; done: boolean }[] };
type DeviceInput = { vendorId: string; productId: string; serial: string; className: string; owner: string; policyId: string; encryption: boolean; scanException: boolean; reason: string };
type Result = { preview?: { rule?: { vendorId: string; productId: string; serial: string } }; scanExceptionId?: string };
const EMPTY_DEVICE: DeviceInput = { vendorId: "", productId: "", serial: "", className: "storage", owner: "", policyId: "", encryption: false, scanException: false, reason: "" };

function Status({ kind, children }: { kind: "default" | "warning" | "outline" | "secondary"; children: ReactNode }) {
  return <Badge variant={kind}>{children}</Badge>;
}
function dateLabel(value: string) {
  return value ? new Date(value).toLocaleString() : "Not available";
}

export function OnboardingBoard({ tenantId, tenantName, readOnly, snapshot, endpoints, devices, policies, downloadsReady = false, adBaseDn, connectorStatus = "" }: {
  tenantId: string; tenantName: string; readOnly: boolean; snapshot: DirectoryEvidence; endpoints: EndpointEvidence[]; devices: DevicePick[]; policies: { id: string; name: string }[]; downloadsReady?: boolean; adBaseDn: string; connectorStatus?: string;
}) {
  const router = useRouter();
  const [refreshing, startRefresh] = useTransition();
  const [step, setStep] = useState(0);
  const [source, setSource] = useState<IdentitySource>("entra");
  const [adUrl, setAdUrl] = useState("");
  const [baseDn, setBaseDn] = useState(adBaseDn);
  const [bindDn, setBindDn] = useState("");
  const [adCheck, setAdCheck] = useState<Ad | null>(null);
  const [policyId, setPolicyId] = useState(policies[0]?.id || "");
  const [upn, setUpn] = useState("");
  const [preview, setPreview] = useState<Preview | null>(null);
  const [previewAt, setPreviewAt] = useState("");
  const [previewSnapshot, setPreviewSnapshot] = useState<string | undefined>(undefined);
  const [selected, setSelected] = useState("");
  const [device, setDevice] = useState<DeviceInput>({ ...EMPTY_DEVICE, policyId: policies[0]?.id || "" });
  const [reviewDevice, setReviewDevice] = useState(false);
  const [confirmedDevice, setConfirmedDevice] = useState(false);
  const [registered, setRegistered] = useState<Result | null>(null);
  const [uncertainDevice, setUncertainDevice] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const directory = directoryEvidence(source, snapshot);
  const real = enrolledEndpoints(endpoints);
  const chosenPolicy = policies.find((policy) => policy.id === policyId);
  const previewOK = Boolean(preview && exactPerson(upn, preview.person?.upn) && previewSnapshot === snapshot?.syncedAt);
  const skipped = step === 0 && directory === "unverified" || step === 1 && !previewOK || step === 2 && real.length === 0 || step === 3 && !registered;
  const identityStatus = connectorStatus === "not_configured" ? "Not configured" : connectorStatus === "failing" ? "Failing" : connectorStatus === "connected" ? "Connected" : directory === "local" ? "Local selected" : directory === "sample" || connectorStatus === "sample" ? "Sample only" : directory === "evidence" ? "Live data observed" : "Not verified";
  const accessStatus = previewOK ? "Preview checked" : "Not verified";
  const endpointStatus = real.length ? `${real.length} enrolled` : "Not enrolled";
  const deviceStatus = registered ? "Rule created" : "Optional · not registered";
  const statuses = [identityStatus, accessStatus, endpointStatus, deviceStatus, "Review"];
  const badges = [directory === "evidence", previewOK && snapshot?.source === "live", real.length > 0, Boolean(registered)];

  function go(next: number) {
    if (busy) return;
    setStep(Math.min(STEPS.length - 1, Math.max(0, next)));
    setError("");
  }
  function changeSource(value: IdentitySource) { setSource(value); setPreview(null); setPreviewAt(""); }
  function changeDevice<K extends keyof DeviceInput>(key: K, value: DeviceInput[K]) {
    setDevice((previous) => ({ ...previous, [key]: value }));
    setReviewDevice(false);
    setConfirmedDevice(false);
  }
  async function request(path: string, body?: unknown) {
    setError("");
    setBusy(true);
    try {
      const response = await fetch(path, body === undefined ? { cache: "no-store" } : { method: "POST", headers: { "content-type": "application/json", accept: "application/json" }, body: JSON.stringify(body) });
      const payload = await response.json().catch(() => null);
      if (!response.ok || !payload) { setError(payload?.error || "The request did not complete."); return null; }
      return payload;
    } catch { setError("The connection was interrupted. Check the console and try again."); return null; }
    finally { setBusy(false); }
  }
  function refresh() { setError(""); startRefresh(() => router.refresh()); }
  const draftPolicy = policies.find((policy) => policy.id === device.policyId);
  const validDevice = /^([0-9a-f]{1,4})$/i.test(device.vendorId.trim()) && /^([0-9a-f]{1,4})$/i.test(device.productId.trim()) && /^[A-Za-z0-9._-]{1,64}$/.test(device.serial.trim()) && device.owner.trim().length >= 2 && Boolean(draftPolicy) && (!device.scanException || device.reason.trim().length >= 3);
  return (
    <div className="stack">
      <div className="spread">
        <div><h1>Onboarding wizard</h1><p className="lede">Set up USB Control for {tenantName}, one step at a time. Review real evidence before moving into enforcement.</p></div>
        <Status kind="outline">Step {step + 1} of {STEPS.length}</Status>
      </div>
      {readOnly ? <p className="note">Read-only setup. You can inspect and preview; an administrator must register devices or change policies.</p> : null}
      <nav aria-label="Onboarding progress" className="grid gap-2 grid-cols-1 md:grid-cols-5">
        {STEPS.map(([title, subtitle], index) => (
          <button key={title} type="button" aria-current={step === index ? "step" : undefined} disabled={busy || index > step} onClick={() => go(index)} className={`card text-left flex flex-col gap-2 ${step === index ? "border-primary ring-1 ring-primary" : "opacity-85"}`}>
            <div className="row"><Status kind={step === index ? "default" : "outline"}>{index + 1}</Status><strong>{title}</strong></div>
            <span className="note">{subtitle}</span>
            <Status kind={badges[index] ? "default" : "secondary"}>{statuses[index]}</Status>
          </button>
        ))}
      </nav>
      {error ? <p className="error" role="alert">{error}</p> : null}

      {step === 0 ? <section className="card stack">
        <div><h2>Choose your identity source</h2><p className="note">Select the primary source for this walkthrough. This does not modify the organization's directory configuration.</p></div>
        <fieldset className="grid stats border-0 p-0 m-0">
          <legend className="sr-only">Identity source</legend>
          {SOURCES.map((item) => <label className="card stack" key={item.value}><div className="row"><input type="radio" name="identity-source" value={item.value} checked={source === item.value} onChange={() => changeSource(item.value)} /><strong>{item.title}</strong></div><span className="note">{item.description}</span></label>)}
        </fieldset>
        {source !== "local" ? <>
          <section className="card stack">
            <div className="spread"><h3>Directory evidence</h3><Status kind={directory === "evidence" ? "default" : "warning"}>{identityStatus}</Status></div>
            <p className="note">{snapshot ? `Snapshot: ${snapshot.source} · Read ${dateLabel(snapshot.syncedAt)}.` : "No saved directory snapshot."} This view checks returned records, not live consent or all Graph permissions.</p>
            {snapshot ? <p>{source === "entra" ? `${snapshot.entraGroups} Entra groups · ${snapshot.intuneDevices} Intune devices` : `${snapshot.adGroups} AD groups · ${snapshot.adUsers} AD identities`}</p> : null}
            {directory === "sample" ? <p className="note">Sample directory data is useful for a demo. It is not evidence of a live connection.</p> : null}
            <div className="row"><a href="/directory" target="_blank" rel="noopener noreferrer" className="button">Open directory configuration ↗</a><Button type="button" variant="outline" disabled={refreshing || busy} onClick={refresh}>{refreshing ? "Refreshing…" : "Refresh evidence"}</Button></div>
          </section>
          {source === "ad" ? <section className="stack">
            <h3>Optional LDAPS settings check</h3>
            <p className="note">Checks URL and naming format only; it does not bind to a directory. Connector credentials belong on the server, not in this form.</p>
            <form className="fields" onSubmit={async (event) => { event.preventDefault(); setAdCheck(null); const body = await request("/api/v1/onboarding/ad", { tenantId, url: adUrl, baseDn, bindDn }) as Ad | null; if (body) setAdCheck(body); }}>
              <label className="field">LDAPS URL<input type="text" value={adUrl} placeholder="ldaps://directory.example:636" onChange={(e) => { setAdUrl(e.target.value); setAdCheck(null); }} required /></label>
              <label className="field">Base DN<input value={baseDn} placeholder="DC=corp,DC=example" onChange={(e) => { setBaseDn(e.target.value); setAdCheck(null); }} required /></label>
              <label className="field">Read-only bind account DN<input value={bindDn} placeholder="CN=usb-reader,OU=Service,DC=corp,DC=example" onChange={(e) => { setBindDn(e.target.value); setAdCheck(null); }} required /></label>
              <div className="field"><span>Check</span><Button type="submit" variant="outline" disabled={busy}>Validate settings</Button></div>
            </form>
            {adCheck ? <p role="status" className="note">{adCheck.mode === "demo" ? "Sample validation only; no connection opened." : adCheck.ok ? "Settings passed the format check only." : "Settings did not pass the format check."} {adCheck.tls}</p> : null}
          </section> : null}
        </> : <p className="okbox">Local identity selected. Enroll a computer and review the policy on that computer; directory sync is not required for this walkthrough.</p>}
      </section> : null}

      {step === 1 ? <section className="card stack">
        <h2>Review the access policy</h2>
        <p className="note">Select an existing tenant policy. A preview does not apply or assign the policy and does not test a real USB operation.</p>
        {!policies.length ? <p className="error">No policies found. Create a policy before checking access.</p> : null}
        <div className="row"><a href="/policy" className="button" target="_blank" rel="noopener noreferrer">Open policies ↗</a><Button type="button" variant="outline" disabled={refreshing || busy} onClick={refresh}>Refresh policies</Button></div>
        {source === "local" ? <div className="fields"><label className="field">Baseline policy<select value={policyId} onChange={(e) => setPolicyId(e.target.value)}><option value="" disabled>Select a policy</option>{policies.map((policy) => <option key={policy.id} value={policy.id}>{policy.name}</option>)}</select></label><p className="note">The directory preview cannot verify a real local account. Review your baseline policy, then test the local account after pilot enrollment.</p></div> : <>
          <form className="fields" onSubmit={async (event) => {
            event.preventDefault(); setPreview(null); setPreviewAt("");
            const params = new URLSearchParams({ wizard: "users", tenant: tenantId, source, upn: upn.trim(), policyId });
            const body = await request(`/api/v1/onboarding/preview?${params}`) as Preview | null;
            if (body && exactPerson(upn, body.person?.upn)) { setPreview(body); setPreviewAt(new Date().toISOString()); setPreviewSnapshot(snapshot?.syncedAt); }
            else if (body) setError("That exact account was not found in the selected directory. Check the UPN and sync the directory.");
          }}>
            <label className="field">Policy<select value={policyId} onChange={(e) => { setPolicyId(e.target.value); setPreview(null); setPreviewAt(""); }} required><option value="" disabled>Select a policy</option>{policies.map((policy) => <option key={policy.id} value={policy.id}>{policy.name}</option>)}</select></label>
            <label className="field">User principal name (UPN)<input value={upn} onChange={(e) => { setUpn(e.target.value); setPreview(null); setPreviewAt(""); }} placeholder="person@example.com" required /></label>
            <div className="field"><span>Read-only</span><Button type="submit" disabled={busy || !chosenPolicy || !upn.trim()}>Preview effective access</Button></div>
          </form>
          {previewOK && preview?.person ? <div className="card stack"><div className="spread"><strong>{preview.person.name} ({preview.person.upn})</strong><Status kind="outline">{snapshot?.source === "sample" ? "Sample preview" : "Read-only preview"}</Status></div><p>Access: <strong>{preview.preview.access}</strong> · Scan: {preview.preview.scan}</p><p className="note">{preview.preview.reason}</p></div> : null}
        </>}
      </section> : null}

      {step === 2 ? <section className="card stack">
        <h2>Enroll a pilot computer</h2>
        <p>Create a one-time token and use the Windows setup on a designated test computer. Keep USB enforcement off during first enrollment and connectivity checks.</p>
        <div className="row">{downloadsReady ? <form method="post" action="/api/v1/setup/download"><input type="hidden" name="tenantId" value={tenantId} /><button className="button" type="submit">Download PortCrest Setup · 24 hours</button></form> : <p className="note">Windows setup package has not yet been built on this server.</p>}<a href="/setup" target="_blank" rel="noopener noreferrer">Open enrollment ↗</a><a href="/endpoints" target="_blank" rel="noopener noreferrer">View endpoints ↗</a><Button type="button" variant="outline" onClick={refresh} disabled={refreshing}>{refreshing ? "Checking…" : "Refresh endpoints"}</Button></div>
        <div className="spread"><h3>Registered computers in {tenantName}</h3><Status kind={real.length ? "default" : "warning"}>{endpointStatus}</Status></div>
        {real.length ? <ul className="stack p-0 m-0 list-none">{real.map((endpoint) => <li key={endpoint.id} className="card stack"><div className="spread"><strong>{endpoint.hostname} · {endpoint.os}</strong><Status kind={endpoint.online ? "default" : "warning"}>{endpoint.online ? "Recently seen" : "Stale"}</Status></div><p className="note">Last server contact: {dateLabel(endpoint.lastSeenAt)} · Policy sync: {endpoint.syncStatus}</p></li>)}</ul> : <p className="note">No non-sample, active endpoint has registered in this tenant yet. A created token by itself is not enrollment.</p>}
        <p className="note">Sample and revoked devices are excluded. Recent contact is not proof of a successful dry-run or an applied policy.</p>
      </section> : null}

      {step === 3 ? <section className="card stack">
        <h2>Register an approved USB device (optional)</h2>
        <p className="note">This step creates an allow rule in a selected policy. Skip it for the initial pilot. Only use an approved device serial and a named owner.</p>
        {readOnly ? <p className="note">An administrator is required to change policy rules.</p> : null}
        {registered ? <p className="okbox" role="status">Rule returned successfully for {registered.preview?.rule?.vendorId}:{registered.preview?.rule?.productId} · {registered.preview?.rule?.serial}. It is not evidence the rule reached a computer.</p> : <>
          {uncertainDevice ? <p className="error">A registration was attempted but its result was not verified. Open Policies and check for this serial before attempting another write.</p> : null}
          <fieldset disabled={readOnly || busy || uncertainDevice} className="stack m-0 min-w-0 border-0 p-0">
            <form className="fields" onSubmit={(e) => { e.preventDefault(); if (validDevice) { setReviewDevice(true); setConfirmedDevice(false); } }}>
              <label className="field">Recently observed on real endpoints<select value={selected} onChange={(e) => { const id = e.target.value; setSelected(id); const pick = devices[Number(id)]; if (id !== "" && pick) { setDevice((prev) => ({ ...prev, vendorId: pick.vendorId, productId: pick.productId, serial: pick.serial })); setReviewDevice(false); setConfirmedDevice(false); } }}><option value="">Enter device details manually</option>{devices.map((pick, index) => <option key={index} value={index}>{pick.name} · {pick.serial}</option>)}</select></label>
              <label className="field">Policy<select value={device.policyId} onChange={(e) => changeDevice("policyId", e.target.value)} required><option value="" disabled>Select a policy</option>{policies.map((policy) => <option key={policy.id} value={policy.id}>{policy.name}</option>)}</select></label>
              <label className="field">Vendor ID (hex)<input value={device.vendorId} onChange={(e) => changeDevice("vendorId", e.target.value)} required /></label>
              <label className="field">Product ID (hex)<input value={device.productId} onChange={(e) => changeDevice("productId", e.target.value)} required /></label>
              <label className="field">Serial number<input value={device.serial} onChange={(e) => changeDevice("serial", e.target.value)} required /></label>
              <label className="field">Device class<input value={device.className} onChange={(e) => changeDevice("className", e.target.value)} required /></label>
              <label className="field">Named owner<input value={device.owner} onChange={(e) => changeDevice("owner", e.target.value)} required /></label>
              <label className="check"><input type="checkbox" checked={device.encryption} onChange={(e) => changeDevice("encryption", e.target.checked)} /> Require encryption across the selected policy (not just this device)</label>
              <label className="check"><input type="checkbox" checked={device.scanException} onChange={(e) => changeDevice("scanException", e.target.checked)} /> Add an audited serial-specific scan exception (weakens scan protection)</label>
              {device.scanException ? <label className="field">Exception justification<input value={device.reason} onChange={(e) => changeDevice("reason", e.target.value)} required /></label> : null}
              <div className="field"><span>Review</span><Button type="submit" disabled={!validDevice}>Review proposed rule</Button></div>
            </form>
            {reviewDevice && validDevice ? <div className="card stack"><h3>Confirm the policy change</h3><p><strong>Allow</strong> {device.vendorId}:{device.productId} · {device.serial} ({device.className}) for {device.owner} in <strong>{draftPolicy?.name}</strong>.</p><p className="note">Encryption: {device.encryption ? "Enable enforcement across policy" : "Leave policy setting unchanged"}. Scan: {device.scanException ? "Create an exception for this serial" : "Leave scan policy unchanged"}.</p><label className="check"><input type="checkbox" checked={confirmedDevice} onChange={(e) => setConfirmedDevice(e.target.checked)} /> I reviewed the scope and want to create this rule.</label><Button type="button" disabled={!confirmedDevice || busy} onClick={async () => { if (!confirmedDevice || readOnly || !validDevice) return; const body = await request("/api/v1/onboarding/device", { tenantId, ...device }); if (body?.result?.preview?.rule?.serial === device.serial.trim()) { setRegistered(body.result as Result); setReviewDevice(false); } else { setUncertainDevice(true); } }}>Register device and add allow rule</Button></div> : null}
          </fieldset>
        </>}
      </section> : null}

      {step === 4 ? <section className="card stack">
        <h2>Review your onboarding evidence</h2>
        <p className="note">The wizard does not mark the organization production-ready. Review items with evidence and address outstanding checks before enabling enforcement.</p>
        <div className="stack">
          <div className="card spread"><div><strong>Identity · {SOURCES.find((item) => item.value === source)?.title}</strong><p className="note">{identityStatus}{snapshot ? ` · Snapshot ${dateLabel(snapshot.syncedAt)}` : ""}</p></div><Button type="button" variant="outline" onClick={() => go(0)}>Review</Button></div>
          <div className="card spread"><div><strong>Access · {chosenPolicy?.name || "No policy selected"}</strong><p className="note">{previewOK ? `${preview?.person?.upn} · ${preview?.preview.access} · checked ${dateLabel(previewAt)}${snapshot?.source === "sample" ? " · sample only" : ""}` : "No verified user preview."}</p></div><Button type="button" variant="outline" onClick={() => go(1)}>Review</Button></div>
          <div className="card spread"><div><strong>Endpoint enrollment</strong><p className="note">{real.length ? `${real.length} non-sample, non-revoked registered computer(s). Inspect policy sync and dry-run separately.` : "No real endpoint verified."}</p></div><Button type="button" variant="outline" onClick={() => go(2)}>Review</Button></div>
          <div className="card spread"><div><strong>Optional device rule</strong><p className="note">{registered ? `Rule created for ${registered.preview?.rule?.serial}; verify policy sync.` : uncertainDevice ? "Registration result uncertain; inspect the selected policy." : "No rule created in this walkthrough."}</p></div><Button type="button" variant="outline" onClick={() => go(3)}>Review</Button></div>
        </div>
        <div className="row"><a href="/" className="button">Return to dashboard</a><a href="/endpoints">Review enrolled computers</a></div>
      </section> : null}

      <div className="card spread">
        <Button type="button" variant="outline" onClick={() => go(step - 1)} disabled={step === 0 || busy}>Back</Button>
        <span className="note">Steps can be revisited. Skipped checks remain unverified.</span>
        {step < STEPS.length - 1 ? <Button type="button" onClick={() => go(step + 1)} disabled={busy}>{step === 3 && !registered ? "Skip optional device" : skipped ? "Continue without verification" : "Continue"}</Button> : <Status kind="outline">Review reached</Status>}
      </div>
    </div>
  );
}
