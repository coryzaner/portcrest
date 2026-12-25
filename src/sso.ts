import { createHash, randomBytes } from "node:crypto";
import { lookup } from "node:dns/promises";
import { isIP } from "node:net";
import { fetch as undiciFetch } from "undici";
import { isBlockedAddress, signatureDispatcher } from "./signatures.js";

export type ConsoleMapRole = "admin" | "approver" | "auditor" | "requester";

export type GroupRoleMap = { group: string; role: ConsoleMapRole };

export type OidcConfig = {
  enabled: boolean;
  issuer: string;
  clientId: string;
  clientSecret: string;
  groupClaim: string;
  roleMaps: GroupRoleMap[];
  updatedAt: string;
};

export type SamlConfig = {
  enabled: boolean;
  metadataUrl: string;
  metadataXml: string;
  certificate: string;
  emailAttribute: string;
  groupAttribute: string;
  roleMaps: GroupRoleMap[];
  updatedAt: string;
};

export type PublicOidcConfig = Omit<OidcConfig, "clientSecret"> & { clientSecretSet: boolean; clientSecretMasked: string; redirectUri: string };
export type PublicSamlConfig = SamlConfig & { entityId: string; acsUrl: string };

export type ScimTokenRecord = {
  id: string;
  hash: string;
  createdAt: string;
  lastUsedAt: string;
  revokedAt: string;
};

export type PublicScimToken = {
  id: string;
  createdAt: string;
  lastUsedAt: string;
  revokedAt: string;
  active: boolean;
};

export function emptyOidc(): OidcConfig {
  return { enabled: false, issuer: "", clientId: "", clientSecret: "", groupClaim: "groups", roleMaps: [], updatedAt: "" };
}

export function emptySaml(): SamlConfig {
  return { enabled: false, metadataUrl: "", metadataXml: "", certificate: "", emailAttribute: "email", groupAttribute: "groups", roleMaps: [], updatedAt: "" };
}

export function publicOidc(config: OidcConfig, origin: string): PublicOidcConfig {
  const { clientSecret, ...rest } = config;
  return {
    ...rest,
    clientSecretSet: Boolean(clientSecret),
    clientSecretMasked: clientSecret ? "••••••••" : "",
    redirectUri: `${origin.replace(/\/$/, "")}/api/v1/auth/oidc/callback`,
  };
}

export function publicSaml(config: SamlConfig, origin: string): PublicSamlConfig {
  const base = origin.replace(/\/$/, "");
  return { ...config, entityId: `${base}/api/v1/auth/saml/metadata`, acsUrl: `${base}/api/v1/auth/saml/acs` };
}

export function hashScimToken(token: string): string {
  return createHash("sha256").update(token).digest("hex");
}

export function mintScimToken(): string {
  return `scim_${randomBytes(24).toString("base64url")}`;
}

export function publicScimToken(row: ScimTokenRecord): PublicScimToken {
  return { id: row.id, createdAt: row.createdAt, lastUsedAt: row.lastUsedAt, revokedAt: row.revokedAt, active: !row.revokedAt };
}

export function mapGroupRole(groups: string[], maps: GroupRoleMap[]): ConsoleMapRole {
  const wanted = new Set(groups.map((item) => item.trim().toLowerCase()).filter(Boolean));
  for (const role of ["admin", "approver", "auditor", "requester"] as ConsoleMapRole[]) {
    if (maps.some((item) => item.role === role && wanted.has(item.group.trim().toLowerCase()))) return role;
  }
  return "requester";
}

export function normalizeRoleMaps(input: unknown): GroupRoleMap[] {
  if (!Array.isArray(input)) return [];
  return input.map((row) => {
    const item = row as { group?: string; role?: string };
    const role: ConsoleMapRole = item.role === "admin" || item.role === "approver" || item.role === "auditor" ? item.role : "requester";
    return { group: String(item.group || "").trim().slice(0, 120), role };
  }).filter((row) => row.group);
}

const OIDC_DISCOVERY_MAX_BYTES = 256 * 1024;

export function oidcDiscoveryBlocked(address: string): boolean {
  if (isBlockedAddress(address)) return true;
  const ip = address.toLowerCase().replace(/^\[|\]$/g, "").split("%")[0];
  if (isIP(ip) === 4) {
    const [a, b] = ip.split(".").map((part) => Number(part));
    return a === 10 || (a === 192 && b === 168) || (a === 172 && b >= 16 && b <= 31) || (a === 100 && b >= 64 && b <= 127);
  }
  if (ip.includes(":")) {
    const first = ip.startsWith("::") ? 0 : Number.parseInt(ip.split(":")[0] || "0", 16);
    return Number.isFinite(first) && first >= 0xfc00 && first <= 0xfdff;
  }
  return false;
}

export async function assertOidcDiscoveryUrl(raw: string): Promise<URL> {
  let url: URL;
  try {
    url = new URL(raw.trim());
  } catch {
    throw new Error("The issuer must be an https discovery URL.");
  }
  if (url.protocol !== "https:") throw new Error("The issuer must be an https discovery URL.");
  if (url.username || url.password) throw new Error("The issuer URL cannot include a username or password.");
  const host = url.hostname.replace(/^\[|\]$/g, "").replace(/\.+$/, "").toLowerCase();
  if (!host || host === "localhost" || host.endsWith(".localhost") || host === "metadata.google.internal" || host.endsWith(".metadata.google.internal")) {
    throw new Error("That issuer host is not allowed.");
  }
  const addresses = isIP(host) ? [host] : (await lookup(host, { all: true, verbatim: true })).map((row) => row.address);
  if (addresses.length === 0 || addresses.some((address) => oidcDiscoveryBlocked(address))) {
    throw new Error("That issuer address is not allowed.");
  }
  url.hostname = host;
  url.hash = "";
  (url as URL & { pinnedAddresses?: string[] }).pinnedAddresses = addresses;
  return url;
}

async function pinnedDiscoveryFetch(target: URL): Promise<Response> {
  const pinned = (target as URL & { pinnedAddresses?: string[] }).pinnedAddresses;
  const host = target.hostname.replace(/^\[|\]$/g, "");
  const addresses = pinned && pinned.length ? pinned : isIP(host) ? [host] : (await lookup(host, { all: true, verbatim: true })).map((row) => row.address);
  if (addresses.length === 0 || addresses.some((address) => oidcDiscoveryBlocked(address))) {
    throw new Error("That issuer address is not allowed.");
  }
  return undiciFetch(target, {
    redirect: "manual",
    signal: AbortSignal.timeout(5000),
    dispatcher: signatureDispatcher(addresses),
  }) as unknown as Response;
}

export async function discoverOidc(issuer: string): Promise<{ issuer: string; authorization_endpoint: string; token_endpoint: string; jwks_uri: string }> {
  const base = issuer.replace(/\/$/, "");
  let current = await assertOidcDiscoveryUrl(`${base}/.well-known/openid-configuration`);
  for (let hop = 0; hop < 3; hop += 1) {
    const response = await pinnedDiscoveryFetch(current);
    if (response.status >= 300 && response.status < 400) {
      const location = response.headers.get("location");
      if (!location) throw new Error("Discovery redirected without a location.");
      current = await assertOidcDiscoveryUrl(new URL(location, current).toString());
      continue;
    }
    if (!response.ok) throw new Error(`Discovery returned ${response.status}.`);
    const raw = await readCappedText(response, OIDC_DISCOVERY_MAX_BYTES);
    const body = JSON.parse(raw) as { issuer?: string; authorization_endpoint?: string; token_endpoint?: string; jwks_uri?: string };
    if (!body.authorization_endpoint || !body.token_endpoint) throw new Error("Discovery did not return authorization and token endpoints.");
    return {
      issuer: body.issuer || base,
      authorization_endpoint: body.authorization_endpoint,
      token_endpoint: body.token_endpoint,
      jwks_uri: body.jwks_uri || "",
    };
  }
  throw new Error("Discovery redirected too many times.");
}

async function readCappedText(response: Response, maxBytes: number): Promise<string> {
  const reader = response.body?.getReader();
  if (!reader) {
    const text = await response.text();
    if (Buffer.byteLength(text) > maxBytes) throw new Error("Discovery response is too large.");
    return text;
  }
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const step = await reader.read();
    if (step.done) break;
    total += step.value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      throw new Error("Discovery response is too large.");
    }
    chunks.push(step.value);
  }
  return Buffer.concat(chunks.map((chunk) => Buffer.from(chunk))).toString("utf8");
}
