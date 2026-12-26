import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";
import { lookup } from "node:dns/promises";
import { isBlockedAddress } from "./signatures.js";
import { isIP } from "node:net";

export type PatchProxySettings = {
  url: string;
  tokenSealed: string;
  tokenSet: boolean;
};

export function secretKey(env: NodeJS.ProcessEnv = process.env): string {
  return (env.PATCH_CDN_HMAC_KEY || env.USBC_AUDIT_KEY || env.USBC_SESSION_SECRET || "").trim();
}

export function encryptSecret(plain: string, keyMaterial: string): string {
  if (!plain) return "";
  const key = createHash("sha256").update(keyMaterial || "portcrest-patch-proxy").digest();
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  const encrypted = Buffer.concat([cipher.update(plain, "utf8"), cipher.final()]);
  return `v1.${iv.toString("base64url")}.${cipher.getAuthTag().toString("base64url")}.${encrypted.toString("base64url")}`;
}

export function decryptSecret(sealed: string, keyMaterial: string): string {
  if (!sealed) return "";
  const parts = sealed.split(".");
  if (parts.length !== 4 || parts[0] !== "v1") return "";
  const key = createHash("sha256").update(keyMaterial || "portcrest-patch-proxy").digest();
  const decipher = createDecipheriv("aes-256-gcm", key, Buffer.from(parts[1], "base64url"));
  decipher.setAuthTag(Buffer.from(parts[2], "base64url"));
  return Buffer.concat([decipher.update(Buffer.from(parts[3], "base64url")), decipher.final()]).toString("utf8");
}

export function publicProxySettings(settings: PatchProxySettings) {
  const host = hostOf(settings.url);
  return {
    url: settings.url,
    host,
    tokenSet: Boolean(settings.tokenSet || settings.tokenSealed),
    tokenMasked: settings.tokenSet || settings.tokenSealed ? "••••••••" : "",
    active: Boolean(settings.url),
    badge: settings.url ? `Single-URL OT Egress Proxy active (\`${host}\`)` : "",
  };
}

export function validateUpstreamUrl(raw: string): URL {
  let url: URL;
  try {
    url = new URL(String(raw || "").trim());
  } catch {
    throw new Error("Enter a valid HTTPS installer URL.");
  }
  if (url.protocol !== "https:") throw new Error("Installer downloads must use HTTPS.");
  if (url.username || url.password) throw new Error("Installer URLs cannot include a username or password.");
  const host = url.hostname.replace(/^\[|\]$/g, "").toLowerCase();
  if (!host || host === "localhost" || host.endsWith(".localhost")) throw new Error("That installer host is not allowed.");
  if (host === "metadata.google.internal" || host === "metadata.internal" || host.endsWith(".metadata.google.internal")) {
    throw new Error("That installer host is not allowed.");
  }
  if (isIP(host) && isPrivatePatchAddress(host)) throw new Error("That installer address is not allowed.");
  url.hash = "";
  return url;
}

export function isPrivatePatchAddress(raw: string): boolean {
  const ip = raw.toLowerCase().replace(/^\[|\]$/g, "").split("%")[0];
  if (isBlockedAddress(ip)) return true;
  if (isIP(ip) === 4) {
    const [a, b] = ip.split(".").map((part) => Number(part));
    if (a === 10 || a === 127) return true;
    if (a === 192 && b === 168) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    return false;
  }
  if (isIP(ip) === 6 || ip.includes(":")) {
    const compact = ip.replace(/^0+/, "");
    if (ip === "::1" || ip.startsWith("fc") || ip.startsWith("fd") || ip.startsWith("fe80:")) return true;
    if (compact.startsWith("fc") || compact.startsWith("fd")) return true;
  }
  return false;
}

export async function assertPublicPatchUrl(
  raw: string,
  lookupImpl: (hostname: string) => Promise<Array<{ address: string }>> = async (hostname) => lookup(hostname, { all: true, verbatim: true }),
): Promise<URL> {
  const url = validateUpstreamUrl(raw);
  const host = url.hostname.replace(/^\[|\]$/g, "");
  if (isIP(host)) {
    if (isPrivatePatchAddress(host)) throw new Error("That installer address is not allowed.");
    return url;
  }
  const records = await lookupImpl(host);
  if (!records.length || records.some((record) => isPrivatePatchAddress(record.address))) {
    throw new Error("That installer host resolved to a blocked address.");
  }
  return url;
}

export function validateProxyBase(raw: string): string {
  const url = validateUpstreamUrl(raw);
  return url.origin;
}

export function upstreamFetchUrl(proxyBase: string, vendorUrl: string): string {
  const base = validateProxyBase(proxyBase);
  const vendor = validateUpstreamUrl(vendorUrl);
  return `${base}/fetch?url=${encodeURIComponent(vendor.href)}`;
}

export function upstreamHealthUrl(proxyBase: string): string {
  return `${validateProxyBase(proxyBase)}/health`;
}

export function hostOf(raw: string): string {
  try {
    return new URL(raw).hostname;
  } catch {
    return "";
  }
}

export async function fetchVendorInstaller(input: {
  vendorUrl: string;
  proxyUrl?: string;
  proxyToken?: string;
  maxBytes: number;
}): Promise<Buffer> {
  const vendor = await assertPublicPatchUrl(input.vendorUrl);
  const headers: Record<string, string> = { accept: "application/octet-stream,*/*" };
  let target = vendor.href;
  if (input.proxyUrl) {
    await assertPublicPatchUrl(validateProxyBase(input.proxyUrl));
    target = upstreamFetchUrl(input.proxyUrl, vendor.href);
    if (input.proxyToken) headers.authorization = `Bearer ${input.proxyToken}`;
  }
  const response = await fetch(target, { headers, redirect: "error" });
  if (!response.ok) throw new Error("The installer could not be downloaded.");
  const length = Number(response.headers.get("content-length") || 0);
  if (length > input.maxBytes) throw new Error("That package is larger than the configured upload limit.");
  const bytes = Buffer.from(await response.arrayBuffer());
  if (bytes.length > input.maxBytes) throw new Error("That package is larger than the configured upload limit.");
  return bytes;
}

export async function testUpstreamProxy(proxyUrl: string, token = ""): Promise<{ ok: boolean; status: number; detail: string }> {
  await assertPublicPatchUrl(validateProxyBase(proxyUrl));
  const health = upstreamHealthUrl(proxyUrl);
  const headers: Record<string, string> = {};
  if (token) headers.authorization = `Bearer ${token}`;
  try {
    const response = await fetch(health, { headers, redirect: "error" });
    return { ok: response.ok, status: response.status, detail: response.ok ? "Upstream proxy health check passed." : `Upstream proxy returned HTTP ${response.status}.` };
  } catch (error) {
    return { ok: false, status: 0, detail: error instanceof Error ? error.message : "Upstream proxy health check failed." };
  }
}
