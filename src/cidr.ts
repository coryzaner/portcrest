export type ParsedIp = { family: 4 | 6; bytes: number[] };

const MAX_CIDR = 64;

export function cidrError(value: string): string | null {
  const parsed = parseCidr(value);
  return parsed ? null : "Enter an IPv4 or IPv6 address or CIDR block.";
}

export function parseIp(value: string): ParsedIp | null {
  const text = stripObservedIp(value);
  if (!text || text.length > MAX_CIDR) return null;
  if (text.includes(":")) {
    const mapped = ipv4Mapped(text);
    if (mapped) return parseIpv4(mapped);
    return parseIpv6(text);
  }
  return parseIpv4(text);
}

export function observedClientIp(value: string): string {
  const parsed = parseIp(value);
  if (!parsed) return "";
  if (parsed.family === 4) return parsed.bytes.join(".");
  return stripObservedIp(value);
}

function stripObservedIp(value: string): string {
  let text = (value || "").trim();
  if (text.startsWith("[") && text.includes("]")) text = text.slice(1, text.indexOf("]"));
  if (/^\d{1,3}(?:\.\d{1,3}){3}:\d+$/.test(text)) text = text.slice(0, text.lastIndexOf(":"));
  return text;
}

function ipv4Mapped(text: string): string {
  const lower = text.toLowerCase();
  const marker = ":ffff:";
  const at = lower.lastIndexOf(marker);
  if (at < 0) return "";
  const tail = text.slice(at + marker.length);
  return tail.includes(".") ? tail : "";
}

export function parseCidr(value: string): { ip: ParsedIp; prefix: number } | null {
  const text = (value || "").trim();
  if (!text || text.length > MAX_CIDR) return null;
  const slash = text.lastIndexOf("/");
  const host = slash >= 0 ? text.slice(0, slash) : text;
  const ip = parseIp(host);
  if (!ip) return null;
  const max = ip.family === 4 ? 32 : 128;
  if (slash < 0) return { ip, prefix: max };
  const prefixText = text.slice(slash + 1);
  if (!/^\d{1,3}$/.test(prefixText)) return null;
  const prefix = Number(prefixText);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > max) return null;
  return { ip, prefix };
}

export function ipInCidr(address: string, cidr: string): boolean {
  const ip = parseIp(address);
  const block = parseCidr(cidr);
  if (!ip || !block || ip.family !== block.ip.family) return false;
  return prefixMatch(ip.bytes, block.ip.bytes, block.prefix);
}

export function ipInAnyCidr(address: string, cidrs: string[] | undefined): boolean {
  if (!address || !cidrs || cidrs.length === 0) return false;
  return cidrs.some((cidr) => ipInCidr(address, cidr));
}

export function anyIpInCidrs(addresses: string[] | undefined, cidrs: string[] | undefined): boolean {
  if (!addresses || !cidrs || cidrs.length === 0) return false;
  return addresses.some((address) => ipInAnyCidr(address, cidrs));
}

function parseIpv4(text: string): ParsedIp | null {
  const parts = text.split(".");
  if (parts.length !== 4) return null;
  const bytes: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    if (part.length > 1 && part.startsWith("0")) return null;
    const value = Number(part);
    if (value > 255) return null;
    bytes.push(value);
  }
  return { family: 4, bytes };
}

function parseIpv6(text: string): ParsedIp | null {
  if (text.includes(".")) {
    const last = text.lastIndexOf(":");
    if (last < 0) return null;
    const v4 = parseIpv4(text.slice(last + 1));
    if (!v4) return null;
    const head = text.slice(0, last + 1) + "0:0";
    const parsed = parseIpv6(head);
    if (!parsed) return null;
    parsed.bytes[12] = v4.bytes[0];
    parsed.bytes[13] = v4.bytes[1];
    parsed.bytes[14] = v4.bytes[2];
    parsed.bytes[15] = v4.bytes[3];
    return parsed;
  }
  const halves = text.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  if (left.some((part) => part === "") || right.some((part) => part === "")) return null;
  const fill = 8 - left.length - right.length;
  if (halves.length === 1 && left.length !== 8) return null;
  if (halves.length === 2 && fill < 1) return null;
  const groups = halves.length === 2 ? [...left, ...Array(fill).fill("0"), ...right] : left;
  if (groups.length !== 8) return null;
  const bytes: number[] = [];
  for (const group of groups) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(group)) return null;
    const value = Number.parseInt(group, 16);
    bytes.push((value >> 8) & 0xff, value & 0xff);
  }
  return { family: 6, bytes };
}

function prefixMatch(left: number[], right: number[], prefix: number): boolean {
  let bits = prefix;
  for (let i = 0; i < left.length && bits > 0; i++) {
    const take = Math.min(8, bits);
    const mask = take === 8 ? 0xff : (0xff << (8 - take)) & 0xff;
    if ((left[i] & mask) !== (right[i] & mask)) return false;
    bits -= take;
  }
  return true;
}
