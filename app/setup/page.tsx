import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { headers } from "next/headers";
import { TokenCreator } from "../../components/TokenCreator";
import { consoleLock, loadConsole, ready } from "../lib/context";

export default async function SetupPage() {
  const ctx = await loadConsole();
  if (!ready(ctx)) return null;
  const locked = consoleLock(ctx, "operator");
  if (locked) return <p className="lede">{locked}</p>;
  const host = (await headers()).get("x-forwarded-host") || (await headers()).get("host") || "127.0.0.1:3000";
  const proto = (await headers()).get("x-forwarded-proto") || "http";
  const downloadsReady = existsSync(path.join(process.cwd(), "public/downloads/PortCrest-Setup.exe"));
  let preconfigured = false;
  try { preconfigured = JSON.parse(readFileSync(path.join(process.cwd(), "public/downloads/setup-info.json"), "utf8")).preconfigured === true; } catch { /* missing build metadata */ }
  return (
    <div className="stack">
      <div>
        <h1>Set up a computer for {ctx.tenant.name}</h1>
        <p className="lede">Start by verifying enrollment and policy connectivity before enabling enforcement.</p>
      </div>
      <section className="steps">
        <article className="step"><em>Step 1</em><h2>Download</h2><p className="note">Windows x64 pilot wizard or your managed deployment package.</p></article>
        <article className="step"><em>Step 2</em><h2>Create a token</h2><p className="note">One token enrolls one computer. Console tokens last 7 days. Download tokens last 24 hours. Neither can be used twice.</p></article>
        <article className="step"><em>Step 3</em><h2>Verify the endpoint</h2><p className="note">Check the actual endpoint, signed policy, inventory and heartbeat before enabling device restrictions.</p></article>
      </section>
      <section className="card stack">
        <h2>Client updates</h2>
        <p>Server release {ctx.service.updatePolicy(ctx.tenant.id).serverVersion}. After a computer is enrolled, the portal pushes usbcontrol-agent.exe and PortCrest-Tray.exe over the mTLS gateway. Use PortCrest Setup only for the first install.</p>
        <p className="note">Automatic updates: {ctx.service.updatePolicy(ctx.tenant.id).autoUpdateEnabled ? "on" : "off"}. Rollout: {ctx.service.updatePolicy(ctx.tenant.id).paused ? "paused" : "active"}. Target {ctx.service.updatePolicy(ctx.tenant.id).targetVersion}.</p>
        {ctx.viewer.role === "admin" || ctx.viewer.mode !== "entra" ? (
          <div className="row">
            <form method="post" action="/api/v1/updates/policy">
              <input type="hidden" name="tenantId" value={ctx.tenant.id} />
              <input type="hidden" name="autoUpdateEnabled" value={ctx.service.updatePolicy(ctx.tenant.id).autoUpdateEnabled ? "0" : "1"} />
              <button className="button" type="submit">{ctx.service.updatePolicy(ctx.tenant.id).autoUpdateEnabled ? "Turn automatic updates off" : "Turn automatic updates on"}</button>
            </form>
            <form method="post" action="/api/v1/updates/policy">
              <input type="hidden" name="tenantId" value={ctx.tenant.id} />
              <input type="hidden" name="paused" value={ctx.service.updatePolicy(ctx.tenant.id).paused ? "0" : "1"} />
              <button className="button" type="submit">{ctx.service.updatePolicy(ctx.tenant.id).paused ? "Resume rollouts" : "Pause rollouts"}</button>
            </form>
            <form method="post" action="/api/v1/endpoints/update">
              <input type="hidden" name="tenantId" value={ctx.tenant.id} />
              <button className="button" type="submit">Update all outdated endpoints</button>
            </form>
          </div>
        ) : <p className="note">Client update controls are limited to administrators and approvers.</p>}
      </section>
      <section className="card stack">
        <h2>PortCrest Setup · Windows x64</h2>
        <p>Download and open PortCrest Setup. Windows asks for administrator rights, then the installer enrolls this computer, starts the agent service, and adds the tray icon. USB enforcement stays in dry-run.</p>
        {downloadsReady ? <div className="row"><form method="post" action="/api/v1/setup/download"><input type="hidden" name="tenantId" value={ctx.tenant.id} /><button className="button" type="submit">Download PortCrest Setup (.exe) · token lasts 24 hours</button></form><a href="/downloads/SHA256SUMS.txt">SHA-256 checksums</a></div> : <p className="note">Windows setup package has not yet been built on this server.</p>}
        {downloadsReady && <p className="note">{preconfigured ? "Gateway and public CA are preconfigured. The download includes a short-lived enrollment token that expires in 24 hours." : "Generic download: specify the gateway and trusted public CA in the wizard. A signed-in admin download still includes a short-lived enrollment token that expires in 24 hours."}</p>}
        <p className="note">Unsigned lab build. Production distribution requires Authenticode signing and verified installation, upgrade and rollback. Do not disable endpoint security to run a lab build.</p>
      </section>
      <section className="card">
        <TokenCreator tenantId={ctx.tenant.id} originHint={`${proto}://${host}`} gatewayHost={process.env.USBC_GATEWAY_HOST || ""} />
      </section>
      {ctx.viewer.role === "admin" ? (
        <section className="card">
          <h2>Unused enrollment tokens</h2>
          <p className="note">Console tokens last 7 days. Download tokens last 24 hours. Revoke a token that was copied too widely.</p>
          <table>
            <thead><tr><th>Label</th><th>Created by</th><th>Expires</th><th></th></tr></thead>
            <tbody>
              {ctx.service.listTokens(ctx.tenant.id).filter((row) => row.unused).map((row) => (
                <tr key={row.id}>
                  <td>{row.label}</td>
                  <td>{row.createdBy || "—"}</td>
                  <td>{row.expiresAt.replace("T", " ").replace("Z", " UTC")}</td>
                  <td>
                    <form method="post" action="/api/v1/tokens/revoke">
                      <input type="hidden" name="tenantId" value={ctx.tenant.id} />
                      <input type="hidden" name="tokenId" value={row.id} />
                      <button className="button ghost small" type="submit">Revoke</button>
                    </form>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      ) : null}
    </div>
  );
}

