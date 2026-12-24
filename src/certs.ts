import { execFile } from "node:child_process";
import { randomBytes } from "node:crypto";
import { chmodSync, mkdirSync, readFileSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import { loadProduct } from "./product.js";

const exec = promisify(execFile);

export type Authority = { dir: string; caPem: string; certPem: string; keyPem: string };

let cached: Authority | undefined;

export function tlsDir(): string {
  if (process.env.USBC_TLS_DIR) return process.env.USBC_TLS_DIR;
  if (process.env.DATA_DIR) return path.join(process.env.DATA_DIR, "tls");
  return path.join(tmpdir(), "usb-control-tls");
}

export async function ensureAuthority(): Promise<Authority> {
  if (cached && existsSync(path.join(cached.dir, "ca.crt"))) return cached;
  const dir = tlsDir();
  mkdirSync(dir, { recursive: true });
  const caKey = path.join(dir, "ca.key");
  const caCrt = path.join(dir, "ca.crt");
  const serverKey = path.join(dir, "server.key");
  const serverCrt = path.join(dir, "server.crt");
  if (!existsSync(caCrt) || !existsSync(caKey)) {
    const cn = loadProduct().name.replace(/[^A-Za-z0-9 ._-]/g, "").slice(0, 40) || "Device Guard";
    const passout = process.env.USBC_CA_PASSPHRASE ? ["-passout", "env:USBC_CA_PASSPHRASE"] : ["-nodes"];
    await exec("openssl", ["req", "-new", "-x509", "-days", "3650", ...passout, "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-keyout", caKey, "-out", caCrt, "-subj", `/CN=${cn} Agent CA`]);
    chmodSync(caKey, 0o600);
  }
  if (!existsSync(serverCrt) || !existsSync(serverKey)) {
    const csr = path.join(dir, "server.csr");
    const ext = path.join(dir, "server.ext");
    writeFileSync(ext, "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n");
    await exec("openssl", ["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", serverKey]);
    chmodSync(serverKey, 0o600);
    await exec("openssl", ["req", "-new", "-key", serverKey, "-out", csr, "-subj", "/CN=localhost"]);
    const passin = process.env.USBC_CA_PASSPHRASE ? ["-passin", "env:USBC_CA_PASSPHRASE"] : [];
    await exec("openssl", ["x509", "-req", "-in", csr, "-CA", caCrt, "-CAkey", caKey, ...passin, "-CAcreateserial", "-out", serverCrt, "-days", "825", "-sha256", "-extfile", ext]);
  }
  cached = { dir, caPem: readFileSync(caCrt, "utf8"), certPem: readFileSync(serverCrt, "utf8"), keyPem: readFileSync(serverKey, "utf8") };
  return cached;
}

export async function signCsr(csrPem: string): Promise<{ certPem: string; fingerprint: string; caPem: string }> {
  if (typeof csrPem !== "string" || csrPem.length > 16_000 || !csrPem.includes("BEGIN CERTIFICATE REQUEST")) {
    throw new Error("The enrollment request did not include a certificate request.");
  }
  const authority = await ensureAuthority();
  const dir = path.join(authority.dir, "issued");
  mkdirSync(dir, { recursive: true });
  const id = randomBytes(8).toString("hex");
  const csrPath = path.join(dir, `${id}.csr`);
  const certPath = path.join(dir, `${id}.crt`);
  const ext = path.join(dir, `${id}.ext`);
  writeFileSync(csrPath, csrPem, { mode: 0o600 });
  writeFileSync(ext, "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n");
  const passin = process.env.USBC_CA_PASSPHRASE ? ["-passin", "env:USBC_CA_PASSPHRASE"] : [];
  await exec("openssl", ["x509", "-req", "-in", csrPath, "-CA", path.join(authority.dir, "ca.crt"), "-CAkey", path.join(authority.dir, "ca.key"), ...passin, "-CAcreateserial", "-out", certPath, "-days", "825", "-sha256", "-extfile", ext]);
  const certPem = readFileSync(certPath, "utf8");
  const { stdout } = await exec("openssl", ["x509", "-in", certPath, "-noout", "-fingerprint", "-sha256"]);
  const fingerprint = stdout.split("=").pop()?.trim().replace(/:/g, "").toLowerCase() || "";
  if (!/^[0-9a-f]{64}$/.test(fingerprint)) throw new Error("Could not fingerprint the new certificate.");
  return { certPem, fingerprint, caPem: authority.caPem };
}
