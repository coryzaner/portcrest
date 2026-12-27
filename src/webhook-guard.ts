import { lookup } from "node:dns/promises";
import { isIP } from "node:net";

export type LookupImpl = (hostname: string) => Promise<Array<{ address: string }>>;

const BLOCKED_HOSTS = new Set(["localhost", "metadata.google.internal", "metadata.internal", "metadata"]);

export function validateWebhookUrl(raw: string): URL {
  let url: URL;
  try {
    url = new URL(String(raw || "").trim());
  } catch {
    throw new Error("Enter a valid HTTPS webhook URL.");
  }
  if (url.protocol !== "https:") throw new Error("Webhook URLs must use HTTPS.");
  if (url.username || url.password) throw new Error("Webhook URLs cannot include a username or password.");
  const host = url.hostname.replace(/^\[|\]$/g, "").replace(/\.+$/, "").toLowerCase();
  if (!host || BLOCKED_HOSTS.has(host) || host.endsWith(".localhost") || host.endsWith(".local") || host.endsWith(".internal")) {
    throw new Error("That webhook host is not allowed.");
  }
  if (isIP(host) && isBlockedWebhookAddress(host)) throw new Error("That webhook address is not allowed.");
  url.hash = "";
  return url;
}

export type ResolvedWebhook = { url: URL; address: string; family: 4 | 6 };

export async function assertPublicWebhookUrl(raw: string, lookupImpl: LookupImpl = defaultLookup): Promise<URL> {
  return (await resolvePublicWebhook(raw, lookupImpl)).url;
}

export async function resolvePublicWebhook(raw: string, lookupImpl: LookupImpl = defaultLookup): Promise<ResolvedWebhook> {
  const url = validateWebhookUrl(raw);
  const host = url.hostname.replace(/^\[|\]$/g, "");
  if (isIP(host)) {
    if (isBlockedWebhookAddress(host)) throw new Error("That webhook address is not allowed.");
    return { url, address: host, family: isIP(host) === 6 ? 6 : 4 };
  }
  const records = await lookupImpl(host);
  if (!records.length || records.some((record) => isBlockedWebhookAddress(record.address))) {
    throw new Error("That webhook host resolved to a blocked address.");
  }
  const chosen = records.find((record) => isIP(record.address) === 4) || records[0];
  return { url, address: chosen.address, family: isIP(chosen.address) === 6 ? 6 : 4 };
}

export function isBlockedWebhookAddress(raw: string): boolean {
  const ip = raw.toLowerCase().replace(/^\[|\]$/g, "").split("%")[0];
  const mapped = mappedIPv4(ip);
  if (mapped) return isBlockedIPv4(mapped);
  if (isIP(ip) === 4) return isBlockedIPv4(ip);
  if (isIP(ip) === 6 || ip.includes(":")) return isBlockedIPv6(ip);
  return true;
}

function isBlockedIPv4(ip: string): boolean {
  const parts = ip.split(".").map((part) => Number(part));
  if (parts.length !== 4 || parts.some((part) => !Number.isInteger(part) || part < 0 || part > 255)) return true;
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 192 && b === 0) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a >= 224) return true;
  if (ip === "168.63.129.16" || ip === "100.100.100.200") return true;
  return false;
}

function isBlockedIPv6(ip: string): boolean {
  const full = expandIPv6(ip);
  if (!full) return true;
  if (/^0+$/.test(full) || full === "00000000000000000000000000000001") return true;
  if (full.startsWith("ff")) return true;
  const first = Number.parseInt(full.slice(0, 4), 16);
  if ((first & 0xfe00) === 0xfc00) return true;
  if ((first & 0xffc0) === 0xfe80) return true;
  if ((first & 0xffc0) === 0xfec0) return true;
  if (full.startsWith("2002")) return true;
  const mapped = mappedFromExpanded(full);
  if (mapped) return isBlockedIPv4(mapped);
  return false;
}

function mappedIPv4(ip: string): string | undefined {
  const dotted = /^(?:::ffff:|64:ff9b:(?::|0:){0,4})(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(ip);
  if (dotted && isIP(dotted[1]) === 4) return dotted[1];
  const full = expandIPv6(ip);
  return full ? mappedFromExpanded(full) : undefined;
}

function mappedFromExpanded(full: string): string | undefined {
  if (full.startsWith("00000000000000000000ffff")) return hexToIPv4(full.slice(24));
  if (full.startsWith("0064ff9b0000000000000000")) return hexToIPv4(full.slice(24));
  return undefined;
}

function hexToIPv4(hex: string): string {
  const bytes = hex.padStart(8, "0").slice(-8);
  return [0, 2, 4, 6].map((index) => Number.parseInt(bytes.slice(index, index + 2), 16)).join(".");
}

function expandIPv6(ip: string): string | undefined {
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

async function defaultLookup(hostname: string): Promise<Array<{ address: string }>> {
  return lookup(hostname, { all: true, verbatim: true });
}
