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
  const embedded = embeddedPatchIPv4(ip);
  if (embedded) return isPrivatePatchIPv4(embedded);
  if (isIP(ip) === 4) return isPrivatePatchIPv4(ip);
  if (isIP(ip) === 6 || ip.includes(":")) {
    const full = expandPatchIPv6(ip);
    if (!full) return true;
    if (full.startsWith("0064ff9b") || full.startsWith("00000000000000000000ffff")) return true;
    const first = Number.parseInt(full.slice(0, 4), 16);
    if (full === "00000000000000000000000000000001") return true;
    if (Number.isFinite(first) && ((first & 0xfe00) === 0xfc00 || (first & 0xffc0) === 0xfe80)) return true;
  }
  return false;
}

function isPrivatePatchIPv4(ip: string): boolean {
  if (isBlockedAddress(ip)) return true;
  const [a, b] = ip.split(".").map((part) => Number(part));
  if (a === 10 || a === 127) return true;
  if (a === 192 && b === 168) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  return false;
}

function embeddedPatchIPv4(ip: string): string | undefined {
  const dotted = /^(?:::ffff:|64:ff9b:(?::|0:){0,4})(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(ip);
  if (dotted && isIP(dotted[1]) === 4) return dotted[1];
  const full = expandPatchIPv6(ip);
  if (!full) return undefined;
  if (full.startsWith("00000000000000000000ffff")) return hexToPatchIPv4(full.slice(24));
  if (full.startsWith("0064ff9b0000000000000000")) return hexToPatchIPv4(full.slice(24));
  if (full.startsWith("0064ff9b0001")) {
    // RFC 6052 /48: 64:ff9b:1:XXXX:XX00:00YY:... with the u octet at bits 64-71.
    return hexToPatchIPv4(full.slice(12, 16) + full.slice(18, 22));
  }
  return undefined;
}

function hexToPatchIPv4(hex: string): string {
  const bytes = hex.padStart(8, "0").slice(-8);
  return [0, 2, 4, 6].map((index) => Number.parseInt(bytes.slice(index, index + 2), 16)).join(".");
}

function expandPatchIPv6(ip: string): string | undefined {
  if (!ip.includes(":")) return undefined;
  const [head, tail] = ip.split("::");
  const left = head ? head.split(":").filter(Boolean) : [];
  const right = tail ? tail.split(":").filter(Boolean) : [];
  const last = right.length ? right[right.length - 1] : left[left.length - 1];
  if (last && last.includes(".")) {
    const mapped = last.split(".").map((part) => Number(part));
    if (mapped.length !== 4 || mapped.some((part) => !Number.isInteger(part) || part < 0 || part > 255)) return undefined;
    const hex = mapped.map((part) => part.toString(16).padStart(2, "0")).join("");
    if (right.length) right[right.length - 1] = hex.slice(0, 4);
    else left[left.length - 1] = hex.slice(0, 4);
    const second = hex.slice(4);
    if (right.length) right.push(second);
    else left.push(second);
  }
  const missing = Math.max(0, 8 - left.length - right.length);
  const parts = ip.includes("::") ? [...left, ...Array(missing).fill("0"), ...right] : ip.split(":");
  if (parts.length !== 8) return undefined;
  return parts.map((part) => part.padStart(4, "0")).join("");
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

export type PatchDownloadHooks = {
  fetch?: typeof fetch;
  lookup?: (hostname: string) => Promise<Array<{ address: string }>>;
};

let downloadHooks: PatchDownloadHooks = {};

export function setPatchDownloadHooks(hooks: PatchDownloadHooks | null) {
  downloadHooks = hooks || {};
}

function downloadFetch(): typeof fetch {
  return downloadHooks.fetch || fetch;
}

function downloadLookup(): ((hostname: string) => Promise<Array<{ address: string }>>) | undefined {
  return downloadHooks.lookup;
}

async function assertDownloadUrl(raw: string): Promise<URL> {
  const lookupImpl = downloadLookup();
  return lookupImpl ? assertPublicPatchUrl(raw, lookupImpl) : assertPublicPatchUrl(raw);
}

export function looksLikeInstaller(bytes: Buffer): boolean {
  if (bytes.length < 2) return false;
  if (bytes[0] === 0x4d && bytes[1] === 0x5a) return true;
  return bytes.length >= 8 && bytes[0] === 0xd0 && bytes[1] === 0xcf && bytes[2] === 0x11 && bytes[3] === 0xe0;
}

export async function fetchVendorPage(input: {
  vendorUrl: string;
  proxyUrl?: string;
  proxyToken?: string;
  maxBytes: number;
}): Promise<{ bytes: Buffer; contentType: string; finalUrl: string }> {
  const vendor = await assertDownloadUrl(input.vendorUrl);
  const headers: Record<string, string> = {
    accept: "application/octet-stream,text/html,*/*",
    "user-agent": "PortCrest-Package-Library/1.0",
  };
  if (input.proxyUrl) {
    await assertDownloadUrl(validateProxyBase(input.proxyUrl));
    const target = upstreamFetchUrl(input.proxyUrl, vendor.href);
    if (input.proxyToken) headers.authorization = `Bearer ${input.proxyToken}`;
    const response = await downloadFetch()(target, { headers, redirect: "error" });
    return readDownloadResponse(response, input.maxBytes, vendor.href);
  }
  let current = vendor.href;
  for (let hop = 0; hop < 6; hop += 1) {
    await assertDownloadUrl(current);
    const response = await downloadFetch()(current, { headers, redirect: "manual" });
    if (response.status >= 300 && response.status < 400) {
      const location = response.headers.get("location");
      if (!location) throw new Error("The installer download redirected without a Location header.");
      current = new URL(location, current).href;
      continue;
    }
    return readDownloadResponse(response, input.maxBytes, current);
  }
  throw new Error("The installer download redirected too many times.");
}

async function readDownloadResponse(response: Response, maxBytes: number, finalUrl: string): Promise<{ bytes: Buffer; contentType: string; finalUrl: string }> {
  if (!response.ok) throw new Error("The installer could not be downloaded.");
  const length = Number(response.headers.get("content-length") || 0);
  if (length > maxBytes) throw new Error("That package is larger than the configured upload limit.");
  const bytes = Buffer.from(await response.arrayBuffer());
  if (bytes.length > maxBytes) throw new Error("That package is larger than the configured upload limit.");
  return { bytes, contentType: String(response.headers.get("content-type") || ""), finalUrl };
}

export async function fetchVendorInstaller(input: {
  vendorUrl: string;
  proxyUrl?: string;
  proxyToken?: string;
  maxBytes: number;
}): Promise<Buffer> {
  const page = await fetchVendorPage(input);
  if (!looksLikeInstaller(page.bytes)) throw new Error("The vendor download was not a Windows installer.");
  return page.bytes;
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
