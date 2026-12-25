"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { Button } from "../ui/button";

export type AdConnectorView = {
  url: string;
  bindDn: string;
  passwordSet: boolean;
  passwordMasked: string;
  baseDn: string;
  source: string;
};

export function AdConnectorForm({ tenantId, readOnly, value }: { tenantId: string; readOnly: boolean; value: AdConnectorView }) {
  const router = useRouter();
  const [error, setError] = useState("");
  const [ok, setOk] = useState("");
  const [busy, setBusy] = useState(false);
  return (
    <form className="fields" onSubmit={async (event) => {
      event.preventDefault();
      setBusy(true);
      setError("");
      setOk("");
      const form = new FormData(event.currentTarget);
      try {
        const response = await fetch("/api/v1/connectors/ad", {
          method: "POST",
          headers: { "content-type": "application/json", accept: "application/json" },
          body: JSON.stringify({
            tenantId,
            url: form.get("url"),
            bindDn: form.get("bindDn"),
            password: form.get("password"),
            baseDn: form.get("baseDn"),
          }),
        });
        const payload = await response.json().catch(() => ({})) as { error?: string; connector?: { password?: string } };
        if (!response.ok) { setError(payload.error || "Could not save the Active Directory connector."); return; }
        if (payload.connector && "password" in payload.connector) { setError("The server returned a secret. The save was not accepted."); return; }
        setOk("Active Directory connector saved. The bind password is stored on the server and is not shown again.");
        router.refresh();
      } catch {
        setError("The console could not save the Active Directory connector.");
      } finally {
        setBusy(false);
      }
    }}>
      <label className="field">LDAPS URL
        <input name="url" defaultValue={value.url} placeholder="ldaps://dc.example:636" disabled={readOnly} />
      </label>
      <label className="field">Read-only bind DN
        <input name="bindDn" defaultValue={value.bindDn} placeholder="CN=usb-reader,OU=Service,DC=corp,DC=example" disabled={readOnly} />
      </label>
      <label className="field">Bind password
        <input name="password" type="password" placeholder={value.passwordSet ? "Leave blank to keep the saved password" : "Required for a live bind"} disabled={readOnly} autoComplete="new-password" />
      </label>
      <label className="field">Base DN
        <input name="baseDn" defaultValue={value.baseDn} placeholder="DC=corp,DC=example" disabled={readOnly} />
      </label>
      {error ? <p className="error" role="alert">{error}</p> : null}
      {ok ? <p className="okbox" role="status">{ok}</p> : null}
      <div className="field"><span>Save</span><Button type="submit" disabled={readOnly || busy}>{readOnly ? "Read only" : busy ? "Saving…" : "Save Active Directory connector"}</Button></div>
    </form>
  );
}
