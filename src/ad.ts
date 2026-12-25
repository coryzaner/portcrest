import { Client } from "ldapts";
import { isSampleBase } from "./seed.js";
import type { DirectoryGroup, DirectoryUser } from "./store.js";

const NESTED_RULE = "1.2.840.113556.1.4.1941";
const SECURITY_GROUP = "2147483648";

export type AdBind = { url: string; bindDn: string; password: string };

export function envAdBind(): AdBind {
  return {
    url: (process.env.AD_LDAPS_URL || "").trim(),
    bindDn: (process.env.AD_BIND_DN || "").trim(),
    password: process.env.AD_BIND_PASSWORD || "",
  };
}

export function resolveAdBind(stored?: Partial<AdBind> | null): AdBind {
  const env = envAdBind();
  return {
    url: (stored?.url || env.url).trim(),
    bindDn: (stored?.bindDn || env.bindDn).trim(),
    password: stored?.password || env.password,
  };
}

export function adConfigured(bind: AdBind = envAdBind()): boolean {
  return bind.url.startsWith("ldaps://") && Boolean(bind.bindDn && bind.password);
}

/** Preview, a missing connector, and the sample base DNs never open a socket. */
export function adMode(stage: "preview" | "production", baseDn: string, bind?: AdBind): "sample" | "live" {
  if (stage === "preview") return "sample";
  if (!adConfigured(bind || envAdBind())) return "sample";
  if (isSampleBase(baseDn)) return "sample";
  return "live";
}

export function expandGroupMembers<T extends { id: string; memberIds: string[] }>(groups: T[]): T[] {
  const byId = new Map(groups.map((group) => [group.id, group]));
  const memo = new Map<string, string[]>();
  function walk(id: string, stack: Set<string>): string[] {
    const cached = memo.get(id);
    if (cached) return cached;
    if (stack.has(id)) return [];
    const group = byId.get(id);
    if (!group) return [];
    stack.add(id);
    const members: string[] = [];
    for (const member of group.memberIds) {
      if (byId.has(member)) members.push(...walk(member, stack));
      else members.push(member);
    }
    stack.delete(id);
    const unique = [...new Set(members)];
    memo.set(id, unique);
    return unique;
  }
  return groups.map((group) => ({ ...group, memberIds: walk(group.id, new Set()) }));
}

export function sidToString(raw: Buffer): string {
  if (raw.length < 8 || raw[0] !== 1) return "";
  const count = raw[1];
  if (raw.length < 8 + count * 4) return "";
  let authority = 0n;
  for (let index = 2; index < 8; index++) authority = (authority << 8n) + BigInt(raw[index]);
  const parts = ["S", String(raw[0]), authority.toString()];
  for (let index = 0; index < count; index++) parts.push(String(raw.readUInt32LE(8 + index * 4)));
  return parts.join("-");
}

export function sidFromText(value: string): string {
  const textValue = value.trim();
  if (textValue.startsWith("S-1-")) return textValue;
  if (!textValue) return "";
  return sidToString(Buffer.from(textValue, "base64"));
}

export function ldapFilterEscape(value: string): string {
  return value.replace(/[\\*()\0]/g, (char) => `\\${char.charCodeAt(0).toString(16).padStart(2, "0")}`);
}

/** Directory membership only. Agent-reported group names are stored as hints and are not used here. */
export function matchingGroupIds(groups: DirectoryGroup[], endpoint: { hostname: string; entraDeviceId: string; reportedAdGroups?: string[] }): string[] {
  const host = endpoint.hostname.toLowerCase();
  const ids: string[] = [];
  for (const group of groups) {
    const members = group.memberIds.map((value) => value.toLowerCase());
    if (group.source !== "ad") {
      if (endpoint.entraDeviceId && members.includes(endpoint.entraDeviceId.toLowerCase())) ids.push(group.id);
      continue;
    }
    if (host && members.includes(host)) ids.push(group.id);
  }
  return ids;
}

/** Read-only LDAPS search. The bind password is never logged. */
export async function readAdGroups(baseDn: string, bind: AdBind = envAdBind()): Promise<DirectoryGroup[]> {
  const url = bind.url;
  const bindDn = bind.bindDn;
  const password = bind.password;
  assertLdaps(url);
  if (!bindDn || !password) throw new Error("Set AD_BIND_DN and AD_BIND_PASSWORD for the read-only directory account.");
  if (!/^[A-Za-z0-9=, \-_.]+$/.test(baseDn) || !/(^|,)(DC|OU|CN)=/i.test(baseDn)) {
    throw new Error("The Active Directory base DN looks like DC=corp,DC=example.");
  }
  const client = new Client({
    url,
    timeout: 12_000,
    connectTimeout: 8_000,
    tlsOptions: { rejectUnauthorized: true, minVersion: "TLSv1.2" },
  });
  try {
    await client.bind(bindDn, password);
    const found = await client.search(baseDn, {
      scope: "sub",
      filter: `(&(objectCategory=group)(groupType:1.2.840.113556.1.4.803:=${SECURITY_GROUP}))`,
      attributes: ["cn", "description", "distinguishedName", "objectSid", "sAMAccountName"],
      explicitBufferAttributes: ["objectSid"],
      sizeLimit: 50,
      timeLimit: 15,
      paged: { pageSize: 50 },
    });
    const groups: DirectoryGroup[] = [];
    for (const entry of found.searchEntries.slice(0, 50)) {
      const dn = text(entry.distinguishedName) || entry.dn;
      const sid = bufferSid(entry.objectSid);
      const sam = text(entry.sAMAccountName);
      const members = await nestedMembers(client, dn);
      groups.push({
        id: sid || dn,
        name: text(entry.cn) || sam || "Active Directory group",
        description: text(entry.description),
        memberIds: members,
        source: "ad",
        sam,
      });
    }
    return groups;
  } catch (error) {
    throw sanitize(error);
  } finally {
    await client.unbind().catch(() => undefined);
  }
}

/** People, not groups. A failed user search must not discard a group sync that already succeeded. */
export async function readAdUsers(baseDn: string, bind: AdBind = envAdBind()): Promise<DirectoryUser[]> {
  const url = bind.url;
  const bindDn = bind.bindDn;
  const password = bind.password;
  assertLdaps(url);
  if (!bindDn || !password) throw new Error("Set AD_BIND_DN and AD_BIND_PASSWORD for the read-only directory account.");
  if (!/^[A-Za-z0-9=, \-_.]+$/.test(baseDn) || !/(^|,)(DC|OU|CN)=/i.test(baseDn)) {
    throw new Error("The Active Directory base DN looks like DC=corp,DC=example.");
  }
  const client = new Client({
    url,
    timeout: 12_000,
    connectTimeout: 8_000,
    tlsOptions: { rejectUnauthorized: true, minVersion: "TLSv1.2" },
  });
  try {
    await client.bind(bindDn, password);
    const found = await client.search(baseDn, {
      scope: "sub",
      filter: "(&(objectCategory=person)(objectClass=user))",
      attributes: ["userPrincipalName", "objectSid", "sAMAccountName", "displayName", "mail"],
      explicitBufferAttributes: ["objectSid"],
      sizeLimit: 500,
      timeLimit: 20,
      paged: { pageSize: 200 },
    });
    const users: DirectoryUser[] = [];
    for (const entry of found.searchEntries.slice(0, 500)) {
      const sid = bufferSid(entry.objectSid);
      const upn = text(entry.userPrincipalName) || text(entry.mail).toLowerCase();
      const sam = text(entry.sAMAccountName);
      if (!sid && !upn && !sam) continue;
      users.push({
        id: sid || upn || sam,
        upn,
        sid,
        name: text(entry.displayName) || sam || upn,
        sam,
      });
    }
    return users;
  } catch (error) {
    throw sanitize(error);
  } finally {
    await client.unbind().catch(() => undefined);
  }
}

async function nestedMembers(client: Client, groupDn: string): Promise<string[]> {
  const found = await client.search(dnParent(groupDn), {
    scope: "sub",
    filter: `(&(memberOf:${NESTED_RULE}:=${ldapFilterEscape(groupDn)}))`,
    attributes: ["objectSid", "sAMAccountName", "dNSHostName", "mail", "cn"],
    explicitBufferAttributes: ["objectSid"],
    sizeLimit: 200,
    timeLimit: 15,
    paged: { pageSize: 200 },
  });
  const ids = new Set<string>();
  for (const entry of found.searchEntries.slice(0, 200)) {
    const sid = bufferSid(entry.objectSid);
    const sam = text(entry.sAMAccountName);
    const host = text(entry.dNSHostName).split(".")[0];
    const mail = text(entry.mail).toLowerCase();
    if (sid) ids.add(sid);
    if (sam) ids.add(sam);
    if (host) ids.add(host);
    if (mail) ids.add(mail);
  }
  return [...ids];
}

function dnParent(dn: string): string {
  const parts = dn.split(",");
  return parts.length > 1 ? parts.slice(1).join(",") : dn;
}

function assertLdaps(url: string) {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new Error("AD_LDAPS_URL must be an LDAPS address, such as ldaps://dc.example:636.");
  }
  if (parsed.protocol !== "ldaps:") throw new Error("AD_LDAPS_URL must use ldaps://. Plain LDAP is not used.");
  if (parsed.username || parsed.password) throw new Error("Put the bind account in AD_BIND_DN and AD_BIND_PASSWORD.");
}

function text(value: unknown): string {
  if (typeof value === "string") return value;
  if (Array.isArray(value)) return text(value[0]);
  if (Buffer.isBuffer(value)) return value.toString("utf8");
  return "";
}

function bufferSid(value: unknown): string {
  const raw = Array.isArray(value) ? value[0] : value;
  if (Buffer.isBuffer(raw)) return sidToString(raw);
  if (typeof raw === "string" && raw.startsWith("S-1-")) return raw;
  return "";
}

function sanitize(error: unknown): Error {
  const message = error instanceof Error ? error.message : "Active Directory could not be reached.";
  const cleaned = message.replace(/password[=:]\s*\S+/gi, "password=(hidden)").slice(0, 240);
  return new Error(cleaned.startsWith("AD_") || cleaned.startsWith("The Active") || cleaned.startsWith("Set AD_") || cleaned.startsWith("Put the") ? cleaned : `Active Directory lookup failed. ${cleaned}`);
}
