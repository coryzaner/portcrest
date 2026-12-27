"use client";

import { useState } from "react";

type Trace = { tier: string; matched: boolean; id: string; detail: string };
type Result = { decision: { action: string; readOnly: boolean; reason: string }; tier: string; winningRuleId: string; exceptionId: string; grantId: string; trace: Trace[]; policyId?: string; policyName?: string; policySource?: string; policyMatch?: string[]; ruleName?: string };

export function Simulator({ tenantId, policies, users, endpoints, devices, policyId }: {
  tenantId: string;
  policies: { id: string; name: string }[];
  users: { upn: string; name: string; riskLevel: string }[];
  endpoints: { id: string; hostname: string }[];
  devices: { vendorId: string; productId: string; serial: string; className: string; name: string; encrypted?: boolean | null }[];
  policyId: string;
}) {
  const [policy, setPolicy] = useState(policyId);
  const [upn, setUpn] = useState("");
  const [endpointId, setEndpointId] = useState(endpoints[0]?.id || "");
  const [deviceIndex, setDeviceIndex] = useState("0");
  const [vendorId, setVendorId] = useState("");
  const [productId, setProductId] = useState("");
  const [serial, setSerial] = useState("");
  const [kind, setKind] = useState("storage");
  const [hostname, setHostname] = useState("");
  const [ipAddress, setIpAddress] = useState("");
  const [tags, setTags] = useState("");
  const [deviceName, setDeviceName] = useState("");
  const [groupIds, setGroupIds] = useState("");
  const [result, setResult] = useState<Result | null>(null);
  const [error, setError] = useState("");
  const picked = devices[Number(deviceIndex)] ;
  return (
    <form className="card stack" onSubmit={async (event) => {
      event.preventDefault();
      setError("");
      const device = picked && deviceIndex !== "custom" ? { vendorId: picked.vendorId, productId: picked.productId, serial: picked.serial, class: picked.className, encrypted: picked.encrypted } : { vendorId, productId, serial, class: kind };
      const response = await fetch("/api/v1/policy/simulate", {
        method: "POST",
        headers: { "content-type": "application/json", accept: "application/json" },
        body: JSON.stringify({ tenantId, policyId: policy, endpointId, user: { upn, groupIds: groupIds.split(",").map((item) => item.trim()).filter(Boolean) }, device: { ...device, name: deviceName || (device as { name?: string }).name }, hostname, ipAddress, tags: tags.split(",").map((item) => item.trim()).filter(Boolean) }),
      });
      const payload = await response.json() as Result & { error?: string };
      if (!response.ok) { setError(payload.error || "Could not simulate."); return; }
      setResult(payload);
    }}>
      <div className="fields">
        <label className="field">Policy
          <select value={policy} onChange={(event) => setPolicy(event.target.value)}>{policies.map((item) => <option key={item.id} value={item.id}>{item.name}</option>)}</select>
        </label>
        <label className="field">Person
          <input list="sim-people" value={upn} onChange={(event) => setUpn(event.target.value)} placeholder="user@example.com" />
        </label>
        <label className="field">Computer
          <select value={endpointId} onChange={(event) => setEndpointId(event.target.value)}>{endpoints.map((item) => <option key={item.id} value={item.id}>{item.hostname}</option>)}</select>
        </label>
        <label className="field">Seen device
          <select value={deviceIndex} onChange={(event) => setDeviceIndex(event.target.value)}>
            {devices.map((item, index) => <option key={`${item.serial}-${index}`} value={String(index)}>{item.name || "USB"} · {item.vendorId && item.productId ? `${item.vendorId}:${item.productId}` : (item.vendorId || item.productId || item.className || "USB device")}</option>)}
            <option value="custom">Type a device</option>
          </select>
        </label>
      </div>
      <div className="fields">
        <label className="field">Hostname<input value={hostname} onChange={(event) => setHostname(event.target.value)} placeholder="ENG-LAPTOP-01" /></label>
        <label className="field">IP address<input value={ipAddress} onChange={(event) => setIpAddress(event.target.value)} placeholder="192.168.68.10" /></label>
        <label className="field">Tags<input value={tags} onChange={(event) => setTags(event.target.value)} placeholder="office, lab" /></label>
        <label className="field">Device name<input value={deviceName} onChange={(event) => setDeviceName(event.target.value)} placeholder="Kingston DataTraveler" /></label>
        <label className="field">User groups<input value={groupIds} onChange={(event) => setGroupIds(event.target.value)} placeholder="group id, group id" /></label>
      </div>
      {deviceIndex === "custom" ? (
        <div className="fields">
          <label className="field">Vendor<input value={vendorId} onChange={(event) => setVendorId(event.target.value)} placeholder="1a2b" /></label>
          <label className="field">Product<input value={productId} onChange={(event) => setProductId(event.target.value)} placeholder="1001" /></label>
          <label className="field">Serial<input value={serial} onChange={(event) => setSerial(event.target.value)} /></label>
          <label className="field">Class<input value={kind} onChange={(event) => setKind(event.target.value)} /></label>
        </div>
      ) : null}
      <datalist id="sim-people">{users.map((user) => <option key={user.upn} value={user.upn}>{user.name} {user.riskLevel ? `· ${user.riskLevel}` : ""}</option>)}</datalist>
      <div><button className="button" type="submit">Show the decision</button></div>
      {error ? <p className="error">{error}</p> : null}
      {result ? (
        <div className="stack">
          <p><strong>{result.decision.action}</strong> · {result.decision.reason}{result.decision.readOnly ? " · read-only" : ""}</p>
          <p className="note">Policy {result.policyName || result.policyId || "none"} ({result.policySource || "selected"}{(result.policyMatch || []).length ? ` · ${(result.policyMatch || []).join(", ")}` : ""}). Winning rule {result.ruleName || result.winningRuleId || "none"}.</p>
          <p className="note">Tier {result.tier}. Winning rule {result.winningRuleId || "none"}. Exception {result.exceptionId || "none"}. Grant {result.grantId || "none"}.</p>
          <table>
            <thead><tr><th>Tier</th><th>Matched</th><th>Id</th><th>Detail</th></tr></thead>
            <tbody>
              {result.trace.map((step) => (
                <tr key={step.tier}><td>{step.tier}</td><td>{step.matched ? "Yes" : "No"}</td><td className="mono">{step.id}</td><td>{step.detail}</td></tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
    </form>
  );
}
