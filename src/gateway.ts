import http from "node:http";
import https from "node:https";
import tls from "node:tls";
import { ensureAuthority } from "./certs.js";
import { agentGatewayPath, handle } from "./http.js";
import { BodyTooLargeError, bodyLimit, readLimited } from "./limit.js";
import { startBackground } from "./worker.js";

const httpPort = Number(process.env.USBC_HTTP_PORT || 8787);
const enrollPort = Number(process.env.USBC_ENROLL_PORT || 8444);
const agentPort = Number(process.env.USBC_AGENT_PORT || 8443);
const bind = process.env.USBC_BIND || "127.0.0.1";

function fingerprintOf(socket: unknown): string | undefined {
  const tlsSocket = socket as tls.TLSSocket;
  if (!tlsSocket?.authorized || typeof tlsSocket.getPeerCertificate !== "function") return undefined;
  const cert = tlsSocket.getPeerCertificate();
  const printed = cert?.fingerprint256 || "";
  const normalized = printed.replace(/:/g, "").toLowerCase();
  return /^[0-9a-f]{64}$/.test(normalized) ? normalized : undefined;
}

function serve(tlsOn: boolean) {
  return async (req: http.IncomingMessage, res: http.ServerResponse) => {
    try {
      const path = req.url || "/";
      const pathname = path.split("?")[0];
      const deviceKey = Boolean(req.headers["x-portcrest-signature"]);
      const enroll = pathname === "/api/v1/enroll" || pathname === "/api/agent/enroll";
      if (!tlsOn && agentGatewayPath(pathname) && !deviceKey && !enroll) {
        res.writeHead(404, { "content-type": "application/json", "cache-control": "private, no-store" });
        res.end(JSON.stringify({ error: "Agents connect through the certificate gateway." }));
        return;
      }
      if (tlsOn && agentGatewayPath(pathname) && !enroll && !fingerprintOf(req.socket)) {
        res.writeHead(401, { "content-type": "application/json", "cache-control": "private, no-store" });
        res.end(JSON.stringify({ error: "A client certificate is required." }));
        return;
      }
      const host = req.headers.host || "127.0.0.1";
      const cap = bodyLimit(path.split("?")[0]);
      const declared = Number(req.headers["content-length"] || 0);
      if (Number.isFinite(declared) && declared > cap) {
        req.destroy();
        res.writeHead(413, { "content-type": "application/json", "cache-control": "private, no-store" });
        res.end(JSON.stringify({ error: "That upload is too large." }));
        return;
      }
      const body = await readLimited(req, cap);
      const headers = new Headers();
      for (const [key, value] of Object.entries(req.headers)) {
        if (value === undefined) continue;
        if (key.toLowerCase() === "x-usbc-client-cert") continue;
        headers.set(key, Array.isArray(value) ? value.join(", ") : value);
      }
      const request = new Request(`https://${host}${req.url || "/"}`, {
        method: req.method,
        headers,
        body: req.method === "GET" || req.method === "HEAD" ? undefined : new Uint8Array(body),
      });
      const response = await handle(request, { clientCertFingerprint: fingerprintOf(req.socket), clientIp: req.socket.remoteAddress || "", mtls: tlsOn });
      const out = new Headers();
      response.headers.forEach((value, key) => {
        if (key.toLowerCase() !== "set-cookie") out.set(key, value);
      });
      const cookies = response.headers.getSetCookie?.() || [];
      res.writeHead(response.status, [...out.entries(), ...cookies.map((cookie) => ["set-cookie", cookie] as [string, string])]);
      res.end(Buffer.from(await response.arrayBuffer()));
    } catch (error) {
      if (error instanceof BodyTooLargeError) {
        req.destroy();
        if (!res.headersSent) {
          res.writeHead(413, { "content-type": "application/json", "cache-control": "private, no-store" });
          res.end(JSON.stringify({ error: error.message }));
        }
        return;
      }
      const message = error instanceof Error ? error.message : "error";
      res.writeHead(500, { "content-type": "application/json", "cache-control": "private, no-store" });
      res.end(JSON.stringify({ error: message }));
    }
  };
}

const authority = await ensureAuthority();
const tlsOptions = {
  cert: authority.certPem,
  key: authority.keyPem,
  ca: authority.caPem,
  requestCert: true,
  rejectUnauthorized: false,
};
http.createServer(serve(false)).listen(httpPort, process.env.USBC_HTTP_BIND || "127.0.0.1");
https.createServer(tlsOptions, serve(true)).listen(enrollPort, bind);
https.createServer(tlsOptions, serve(true)).listen(agentPort, bind);
console.log(`console http://127.0.0.1:${httpPort}`);
console.log(`agent https://${bind}:${agentPort} (enroll and agent; a client certificate is required after enroll)`);
console.log(`enroll https://${bind}:${enrollPort}`);
console.log(`ca ${authority.dir}/ca.crt`);
startBackground();
