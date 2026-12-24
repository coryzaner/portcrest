"use client";

import { useState } from "react";
import { Button } from "./ui/button";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "./ui/sheet";

export type GrantDevice = {
  endpointId: string;
  vendorId: string;
  productId: string;
  serial: string;
  className: string;
  name: string;
};

export function GrantPanel({ tenantId, device, disabled }: { tenantId: string; device: GrantDevice | null; disabled?: boolean }) {
  const [open, setOpen] = useState(false);
  const storage = device && (device.className === "storage" || device.className === "volume");
  const stable = Boolean(device?.serial);
  return (
    <>
      <Button type="button" variant="outline" size="sm" disabled={disabled || !storage || !stable} onClick={() => setOpen(true)}>
        Temporary access
      </Button>
      <Sheet open={open} onOpenChange={setOpen}>
        <SheetContent>
          <SheetHeader>
            <SheetTitle>Temporary USB storage access</SheetTitle>
            <SheetDescription>Read-only for 30 minutes unless you change it. A reason is required. This grant is limited to this serial number.</SheetDescription>
          </SheetHeader>
          {device ? (
            <form className="stack" method="post" action="/api/v1/grants/issue">
              <input type="hidden" name="tenantId" value={tenantId} />
              <input type="hidden" name="endpointId" value={device.endpointId} />
              <input type="hidden" name="vendorId" value={device.vendorId} />
              <input type="hidden" name="productId" value={device.productId} />
              <input type="hidden" name="serial" value={device.serial} />
              <input type="hidden" name="className" value={device.className} />
              <input type="hidden" name="name" value={device.name} />
              <label className="field">Person
                <input name="subjectUpn" type="email" required placeholder="user@example.com" />
              </label>
              <label className="field">Reason
                <input name="reason" required minLength={3} placeholder="Why this person needs the drive" />
              </label>
              <label className="field">Minutes
                <select name="minutes" defaultValue="30" aria-label="Duration">
                  <option value="30">30</option>
                  <option value="60">60</option>
                  <option value="120">120</option>
                  <option value="240">240</option>
                </select>
              </label>
              <label className="field">Access
                <select name="access" defaultValue="read" aria-label="Access">
                  <option value="read">Read-only</option>
                  <option value="write">Read and write</option>
                </select>
              </label>
              <Button type="submit">Grant temporary access</Button>
            </form>
          ) : null}
        </SheetContent>
      </Sheet>
    </>
  );
}
