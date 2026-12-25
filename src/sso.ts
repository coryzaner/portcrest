import { createHash, randomBytes } from "node:crypto";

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

export async function discoverOidc(issuer: string): Promise<{ issuer: string; authorization_endpoint: string; token_endpoint: string; jwks_uri: string }> {
  const base = issuer.replace(/\/$/, "");
  if (!/^https:\/\//i.test(base) && !/^http:\/\/(localhost|127\.0\.0\.1)/i.test(base)) {
    throw new Error("The issuer must be an https discovery URL.");
  }
  const response = await fetch(`${base}/.well-known/openid-configuration`, { signal: AbortSignal.timeout(5000) });
  if (!response.ok) throw new Error(`Discovery returned ${response.status}.`);
  const body = await response.json() as { issuer?: string; authorization_endpoint?: string; token_endpoint?: string; jwks_uri?: string };
  if (!body.authorization_endpoint || !body.token_endpoint) throw new Error("Discovery did not return authorization and token endpoints.");
  return {
    issuer: body.issuer || base,
    authorization_endpoint: body.authorization_endpoint,
    token_endpoint: body.token_endpoint,
    jwks_uri: body.jwks_uri || "",
  };
}
