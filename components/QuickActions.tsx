export function QuickActions({ tenantId, readOnly, kind, device, endpointId, policyId }: {
  tenantId: string;
  readOnly: boolean;
  kind: "device" | "endpoint" | "policy";
  device?: { vendorId: string; productId: string; serial: string; className: string; name: string };
  endpointId?: string;
  policyId?: string;
}) {
  if (readOnly) return <span className="note">Read only</span>;
  const action = kind === "device" ? "/api/v1/quick/device" : kind === "endpoint" ? "/api/v1/quick/endpoint" : "/api/v1/quick/policy";
  return (
    <div className="row">
      <form method="post" action={action}>
        <input type="hidden" name="tenantId" value={tenantId} />
        {device ? <>
          <input type="hidden" name="vendorId" value={device.vendorId} />
          <input type="hidden" name="productId" value={device.productId} />
          <input type="hidden" name="serial" value={device.serial} />
          <input type="hidden" name="className" value={device.className} />
          <input type="hidden" name="name" value={device.name} />
        </> : null}
        {endpointId ? <input type="hidden" name="endpointId" value={endpointId} /> : null}
        {policyId ? <input type="hidden" name="policyId" value={policyId} /> : null}
        <input type="hidden" name="action" value="allow" />
        <button className="button small" type="submit">Allow</button>
      </form>
      <form method="post" action={action}>
        <input type="hidden" name="tenantId" value={tenantId} />
        {device ? <>
          <input type="hidden" name="vendorId" value={device.vendorId} />
          <input type="hidden" name="productId" value={device.productId} />
          <input type="hidden" name="serial" value={device.serial} />
          <input type="hidden" name="className" value={device.className} />
          <input type="hidden" name="name" value={device.name} />
        </> : null}
        {endpointId ? <input type="hidden" name="endpointId" value={endpointId} /> : null}
        {policyId ? <input type="hidden" name="policyId" value={policyId} /> : null}
        <input type="hidden" name="action" value="block" />
        <button className="button ghost small" type="submit">Block</button>
      </form>
    </div>
  );
}
