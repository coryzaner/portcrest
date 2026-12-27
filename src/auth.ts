import { getIdentity } from "../cursor/identity.js";
import { sessionCookie, type EntraSession } from "./session.js";

export type ConsoleRole = "admin" | "approver" | "auditor" | "manager" | "requester" | "viewer" | "operator";

export type Viewer = {
  label: string;
  kind: "person" | "key";
  stage: "preview" | "production";
  simulated: boolean;
  mode: "platform" | "entra" | "demo";
  memberId: string;
  email: string;
  role: ConsoleRole;
  tid?: string;
  sid?: string;
};

type IdentityResult = {
  verified: boolean;
  reason?: string;
  simulated?: boolean;
  name?: string;
  email?: string;
  kind?: string;
  stage?: string;
  sub?: string;
};

const APP_ROLES = ["USBControl.Admin", "USBControl.Approver", "USBControl.Auditor", "USBControl.Manager"] as const;

export function allowAllTenantUsers(env: NodeJS.ProcessEnv = process.env): boolean {
  const value = (env.ENTRA_ALLOW_ALL_TENANT_USERS || "").trim().toLowerCase();
  return value === "1" || value === "true" || value === "yes";
}

export function roleAllows(role: ConsoleRole, need: "admin" | "approver"): boolean {
  if (role === "admin") return true;
  if (need === "admin") return false;
  return role === "approver" || role === "operator";
}

function emailAllowlist(value: string | undefined): Set<string> {
  return new Set((value || "").split(/[,\s]+/).map((item) => item.trim().toLowerCase()).filter(Boolean));
}

/** Fail-closed Cloudflare Access roles. Unknown or empty emails stay requester. */
export function cloudflareAccessRole(email: string, env: NodeJS.ProcessEnv = process.env): ConsoleRole {
  const normalized = email.trim().toLowerCase();
  if (!normalized) return "requester";
  if (emailAllowlist(env.USBC_CF_ADMIN_EMAILS).has(normalized)) return "admin";
  if (emailAllowlist(env.USBC_CF_OPERATOR_EMAILS).has(normalized)) return "approver";
  return "requester";
}

export function primaryRole(roles: ConsoleRole[]): ConsoleRole {
  if (roles.includes("admin")) return "admin";
  if (roles.includes("operator")) return "operator";
  if (roles.includes("approver")) return "approver";
  if (roles.includes("manager")) return "manager";
  if (roles.includes("auditor")) return "auditor";
  if (roles.includes("viewer")) return "viewer";
  if (roles.includes("requester")) return "requester";
  return "requester";
}

/** Directories this server will accept. Defaults to ENTRA_TENANT_ID. */
export function allowedTenants(env: NodeJS.ProcessEnv = process.env): Set<string> {
  const list = new Set<string>();
  const primary = (env.ENTRA_TENANT_ID || "").trim();
  if (primary) list.add(primary);
  for (const item of (env.ENTRA_TENANT_ALLOWLIST || "").split(/[,\s]+/)) {
    if (item) list.add(item);
  }
  return list;
}

export function tenantAllowed(tid: string, env: NodeJS.ProcessEnv = process.env): boolean {
  return Boolean(tid) && allowedTenants(env).has(tid);
}

export function rolesFromClaim(claim: unknown): ConsoleRole[] {
  const list = Array.isArray(claim) ? claim.map(String) : typeof claim === "string" ? claim.split(/[ ,]+/) : [];
  const out: ConsoleRole[] = [];
  if (list.includes(APP_ROLES[0])) out.push("admin");
  if (list.includes(APP_ROLES[1])) out.push("approver");
  if (list.includes(APP_ROLES[2])) out.push("auditor");
  if (list.includes(APP_ROLES[3])) out.push("manager");
  return out;
}

export function primaryTenant(env: NodeJS.ProcessEnv = process.env): string {
  return (env.ENTRA_TENANT_ID || "").trim();
}

export function productionAuthConfigured(env: NodeJS.ProcessEnv = process.env): boolean {
  if (env.CURSOR_APP_ID || env.VERCEL) return true;
  const mode = (env.USBC_AUTH || "").toLowerCase();
  return mode === "entra" || mode === "cloudflare" || mode === "platform";
}

export function deployment(): "platform" | "entra" | "demo" | "cloudflare" | "unconfigured" {
  if (process.env.CURSOR_APP_ID || process.env.VERCEL) return "platform";
  const mode = (process.env.USBC_AUTH || "").toLowerCase();
  if (mode === "entra") return "entra";
  if (mode === "cloudflare") return "cloudflare";
  if (process.env.USBC_STAGE === "production" && !productionAuthConfigured()) return "unconfigured";
  return "demo";
}

export function sameOriginWrite(request: Request): boolean {
  const method = request.method.toUpperCase();
  if (method === "GET" || method === "HEAD" || method === "OPTIONS") return true;
  const site = request.headers.get("sec-fetch-site");
  if (site === "same-origin" || site === "none") return true;
  if (site) return false;
  const origin = request.headers.get("origin");
  if (!origin || origin === "null") return false;
  const configured = (process.env.USBC_PUBLIC_ORIGIN || "").replace(/\/$/, "");
  if (configured) return origin === configured;
  try {
    const host = new URL(origin).hostname;
    return host === "localhost" || host === "127.0.0.1" || host === "::1";
  } catch {
    return false;
  }
}

export async function resolveViewer(request: Request): Promise<Viewer | { error: string; status: number; entraLogin: boolean }> {
  const mode = deployment();
  const entra: EntraSession | undefined = sessionCookie(request);
  if (mode === "unconfigured") {
    return { error: "Production authentication is not configured. Set USBC_AUTH to entra, cloudflare, or platform.", status: 503, entraLogin: false };
  }
  if (mode === "cloudflare") {
    const { cloudflareAccessEnabled, verifyCloudflareAccessJwt } = await import("./cf-access.js");
    if (!cloudflareAccessEnabled()) {
      return { error: "Cloudflare Access is selected but CF_ACCESS_AUD and CF_ACCESS_TEAM_DOMAIN are not set.", status: 503, entraLogin: false };
    }
    const token = request.headers.get("cf-access-jwt-assertion") || "";
    if (!token) return { error: "Sign in through Cloudflare Access to open this console.", status: 401, entraLogin: false };
    try {
      const verified = await verifyCloudflareAccessJwt(token);
      return {
        label: verified.email || "Cloudflare Access user",
        kind: "person",
        stage: process.env.USBC_STAGE === "preview" ? "preview" : "production",
        simulated: false,
        mode: "platform",
        memberId: verified.email || "cf-access",
        email: verified.email,
        role: cloudflareAccessRole(verified.email),
      };
    } catch (error) {
      return { error: error instanceof Error ? error.message : "Cloudflare Access could not be verified.", status: 401, entraLogin: false };
    }
  }
  if (mode === "entra") {
    if (!entra) return { error: "Sign in with Microsoft to open this console.", status: 401, entraLogin: true };
    if (!tenantAllowed(entra.tid) || entra.roles.length === 0) {
      return { error: "This account is not allowed to open this console.", status: 403, entraLogin: true };
    }
    return {
      label: entra.name || entra.email || "Microsoft user",
      kind: "person",
      stage: process.env.USBC_STAGE === "preview" ? "preview" : "production",
      simulated: false,
      mode,
      memberId: entra.oid,
      email: entra.email,
      role: primaryRole(entra.roles),
      tid: entra.tid,
    };
  }
  const identity = await getIdentity(request) as IdentityResult;
  if (!identity.verified) {
    return { error: mode === "platform" ? "Sign in with the platform to open this console." : "Sign in to open this console.", status: 401, entraLogin: false };
  }
  const kind = identity.kind === "key" ? "key" : "person";
  return {
    label: kind === "key" ? "API key" : (identity.name || identity.email || "Signed-in admin"),
    kind,
    stage: identity.stage === "preview" ? "preview" : "production",
    simulated: Boolean(identity.simulated),
    mode,
    memberId: identity.sub || "user:dev",
    email: identity.email || entra?.email || "",
    role: "admin",
    tid: entra?.tid || "",
  };
}
