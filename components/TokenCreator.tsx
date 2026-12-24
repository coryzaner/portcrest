"use client";

import { useState } from "react";
import { CopyButton } from "./CopyButton";

function safeGatewayHost(raw: string) {
  const host = raw.trim();
  return /^[a-zA-Z0-9.-]+$/.test(host) ? host : "";
}

export function TokenCreator({ tenantId, originHint, gatewayHost = "" }: { tenantId: string; originHint: string; gatewayHost?: string }) {
  const [token, setToken] = useState("");
  const [error, setError] = useState("");
  const [expires, setExpires] = useState("");
  const [pending, setPending] = useState(false);
  const gateway = safeGatewayHost(gatewayHost);
  const gatewayURL = gateway ? `https://${gateway}:8444` : "";
  return (
    <div className="stack">
      <h2>Enroll one computer</h2>
      <p className="note">Use the direct TLS gateway for a self-hosted lab. A browser console behind an interactive login such as Cloudflare Access is not an agent endpoint.</p>
      {gatewayURL ? <div className="stack"><p>Gateway URL for the Windows wizard:</p><pre className="codebox">{gatewayURL}</pre><CopyButton text={gatewayURL} label="Copy gateway URL" /><p className="note">Use the CA certificate supplied by your administrator (ca.crt). The wizard switches the enrollment port 8444 to the agent port 8443 after enrollment. Never copy the CA private key or bypass TLS validation.</p></div> : <p className="note">Set a certificate-matching USBC_GATEWAY_HOST on the server to display the direct gateway. For a hosted deployment use only its designated machine-authenticated HTTPS enrollment endpoint, not a browser login URL.</p>}
      <p className="note">Console: {originHint}. Console access is separate from agent authentication.</p>
      <p className="note">Create an enrollment token · lasts 7 days</p>
      <button className="button" type="button" disabled={pending} onClick={async () => {
        setError("");
        setPending(true);
        try {
          const response = await fetch("/api/v1/tokens", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ tenantId, label: "Enrollment" }) });
          const payload = await response.json() as { token?: string; expiresAt?: string; error?: string };
          if (!response.ok || !payload.token) { setError(payload.error || "Could not create a token."); return; }
          setToken(payload.token);
          setExpires(payload.expiresAt || "");
        } catch { setError("Could not create a token. Check the connection and try again."); }
        finally { setPending(false); }
      }}>{pending ? "Creating token..." : "Create an enrollment token"}</button>
      {error ? <p className="error">{error}</p> : null}
      {token ? (
        <div className="stack">
          <p>Copy this token into the wizard if you are not using the Download button. It is shown once and expires {expires ? expires.replace("T", " ").replace("Z", " UTC") : "in 7 days"}.</p>
          <div className="row"><CopyButton text={token} label="Copy one-time token" /><button className="button" type="button" onClick={() => setToken("")}>Hide token</button></div>
          <p className="note">Do not put the token in screenshots, command history, or logs. The Download button above bakes a separate 24-hour token into the setup executable.</p>
        </div>
      ) : <p className="note">The token enrolls one computer. After that, the agent uses its own certificate. Prefer Download when you want zero-touch enrollment.</p>}
    </div>
  );
}

