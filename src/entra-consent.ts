import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { primaryTenant } from "./auth.js";

export const CONSENT_PERMISSIONS = [
  "Group.Read.All",
  "GroupMember.Read.All",
  "User.Read.All",
  "Device.Read.All",
  "DeviceManagementManagedDevices.Read.All",
  "IdentityRiskyUser.Read.All",
  "InformationProtectionPolicy.Read.All",
];

export type ConsentState = { nonce: string; orgId: string; memberId: string; exp: number };

function secret(): string {
  const fromEnv = process.env.USBC_SESSION_SECRET || "";
  if (fromEnv.length >= 16) return fromEnv;
  return process.env.ENTRA_CLIENT_SECRET || "usb-control-consent-dev-secret";
}

export function entraAppConfigured(): boolean {
  return Boolean((process.env.ENTRA_GRAPH_CLIENT_ID || process.env.ENTRA_CLIENT_ID || "").trim());
}

export function entraClientId(): string {
  return (process.env.ENTRA_GRAPH_CLIENT_ID || process.env.ENTRA_CLIENT_ID || "").trim();
}

export function consentRedirectUri(request?: Request): string {
  const configured = (process.env.ENTRA_CONSENT_REDIRECT_URI || "").trim();
  if (configured) return configured;
  const signIn = (process.env.ENTRA_REDIRECT_URI || "").trim();
  if (signIn) {
    try {
      const url = new URL(signIn);
      url.pathname = "/api/v1/auth/entra/consent/callback";
      url.search = "";
      url.hash = "";
      return url.toString();
    } catch {
      // Fall through to the public origin or the request URL.
    }
  }
  const origin = (process.env.USBC_PUBLIC_ORIGIN || "").replace(/\/$/, "");
  if (origin) return `${origin}/api/v1/auth/entra/consent/callback`;
  if (request) return new URL("/api/v1/auth/entra/consent/callback", request.url).toString();
  return "";
}

export function consentAuthority(orgTenantId = ""): string {
  const org = orgTenantId.trim();
  if (/^[0-9a-fA-F-]{36}$/.test(org) && !org.startsWith("11111111-") && !org.startsWith("aaaaaaaa-")) return org;
  const primary = primaryTenant();
  if (primary) return primary;
  return "organizations";
}

export function signConsentState(orgId: string, memberId: string, now = Date.now()): string {
  const payload: ConsentState = { nonce: randomBytes(18).toString("base64url"), orgId, memberId, exp: now + 10 * 60_000 };
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const mac = createHmac("sha256", secret()).update(body).digest("base64url");
  return `${body}.${mac}`;
}

export function readConsentState(state: string, memberId: string, now = Date.now()): ConsentState {
  const [body, mac] = state.split(".");
  if (!body || !mac) throw new Error("The consent request was missing its security state.");
  const expected = createHmac("sha256", secret()).update(body).digest("base64url");
  const left = Buffer.from(mac);
  const right = Buffer.from(expected);
  if (left.length !== right.length || !timingSafeEqual(left, right)) throw new Error("The consent request did not match this admin session.");
  const parsed = JSON.parse(Buffer.from(body, "base64url").toString("utf8")) as ConsentState;
  if (!parsed.nonce || !parsed.orgId || parsed.memberId !== memberId || parsed.exp < now) {
    throw new Error("The consent request expired or belonged to another admin.");
  }
  return parsed;
}

export function buildAdminConsentUrl(input: { orgTenantId?: string; orgId: string; memberId: string; request?: Request }): { url: string; state: string; redirectUri: string } {
  if (!entraAppConfigured()) throw new Error("Microsoft Entra is not configured. Set ENTRA_CLIENT_ID before connecting a directory.");
  const redirectUri = consentRedirectUri(input.request);
  if (!redirectUri) throw new Error("Set ENTRA_REDIRECT_URI or ENTRA_CONSENT_REDIRECT_URI so Microsoft can return to this console.");
  const state = signConsentState(input.orgId, input.memberId);
  const url = new URL(`https://login.microsoftonline.com/${encodeURIComponent(consentAuthority(input.orgTenantId || ""))}/adminconsent`);
  url.searchParams.set("client_id", entraClientId());
  url.searchParams.set("redirect_uri", redirectUri);
  url.searchParams.set("state", state);
  return { url: url.toString(), state, redirectUri };
}

export function parseConsentCallback(params: URLSearchParams): { ok: true; tenant: string; state: string } | { ok: false; error: string; state: string } {
  const state = params.get("state") || "";
  const error = params.get("error") || "";
  if (error) {
    const detail = params.get("error_description") || error;
    return { ok: false, error: detail, state };
  }
  const consented = (params.get("admin_consent") || "").toLowerCase();
  const tenant = params.get("tenant") || "";
  if (consented !== "true") return { ok: false, error: "Microsoft did not confirm admin consent.", state };
  if (!/^[0-9a-fA-F-]{36}$/.test(tenant)) return { ok: false, error: "Microsoft did not return a directory ID.", state };
  return { ok: true, tenant, state };
}
