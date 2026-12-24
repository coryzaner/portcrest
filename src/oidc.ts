import { createHash, randomBytes, createPublicKey, createVerify } from "node:crypto";
import { primaryTenant, rolesFromClaim, tenantAllowed, type ConsoleRole } from "./auth.js";
import { sealSession, type EntraSession } from "./session.js";

type Pending = { verifier: string; nonce: string; created: number };
const pending = new Map<string, Pending>();

const SCOPES = "openid profile email User.Read";

export function entraConfigured(): boolean {
  return Boolean(process.env.ENTRA_CLIENT_ID && process.env.ENTRA_CLIENT_SECRET && process.env.ENTRA_REDIRECT_URI);
}

function prune() {
  const now = Date.now();
  for (const [state, row] of pending) {
    if (now - row.created > 10 * 60_000) pending.delete(state);
  }
}

export function startLogin(): { url: string; state: string; nonce: string } {
  if (!entraConfigured()) {
    throw new Error("Microsoft sign-in needs ENTRA_CLIENT_ID, ENTRA_CLIENT_SECRET, and ENTRA_REDIRECT_URI. The console still works with sample data.");
  }
  const tenant = primaryTenant();
  if (!tenant) throw new Error("Set ENTRA_TENANT_ID to the directory this console accepts.");
  prune();
  if (pending.size > 200) throw new Error("Too many sign-in attempts. Wait a minute and try again.");
  const state = randomBytes(24).toString("base64url");
  const nonce = randomBytes(24).toString("base64url");
  const verifier = randomBytes(32).toString("base64url");
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  pending.set(state, { verifier, nonce, created: Date.now() });
  const url = new URL(`https://login.microsoftonline.com/${encodeURIComponent(tenant)}/oauth2/v2.0/authorize`);
  url.searchParams.set("client_id", process.env.ENTRA_CLIENT_ID || "");
  url.searchParams.set("response_type", "code");
  url.searchParams.set("redirect_uri", process.env.ENTRA_REDIRECT_URI || "");
  url.searchParams.set("response_mode", "query");
  url.searchParams.set("scope", SCOPES);
  url.searchParams.set("state", state);
  url.searchParams.set("nonce", nonce);
  url.searchParams.set("code_challenge", challenge);
  url.searchParams.set("code_challenge_method", "S256");
  return { url: url.toString(), state, nonce };
}

export async function finishLogin(code: string, state: string, cookieState: string, cookieNonce: string): Promise<EntraSession> {
  const row = pending.get(state);
  pending.delete(state);
  if (!row || !cookieState || state !== cookieState || !cookieNonce || row.nonce !== cookieNonce || Date.now() - row.created > 10 * 60_000) {
    throw new Error("That sign-in expired. Start again.");
  }
  if (!code || code.length > 4000) throw new Error("Microsoft did not return a sign-in code.");
  const tenant = primaryTenant();
  const redirectUri = process.env.ENTRA_REDIRECT_URI || "";
  const body = new URLSearchParams({
    client_id: process.env.ENTRA_CLIENT_ID || "",
    client_secret: process.env.ENTRA_CLIENT_SECRET || "",
    grant_type: "authorization_code",
    code,
    redirect_uri: redirectUri,
    code_verifier: row.verifier,
    scope: SCOPES,
  });
  const response = await fetch(`https://login.microsoftonline.com/${encodeURIComponent(tenant)}/oauth2/v2.0/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body,
  });
  const payload = await response.json().catch(() => ({})) as { id_token?: string; error?: string };
  if (!response.ok || !payload.id_token) throw new Error(payload.error || "Microsoft sign-in did not complete.");
  return verifyIdToken(payload.id_token, row.nonce);
}

async function verifyIdToken(token: string, nonce: string): Promise<EntraSession> {
  const parts = token.split(".");
  if (parts.length !== 3) throw new Error("Microsoft returned an unreadable sign-in.");
  const header = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8")) as { alg?: string; kid?: string };
  if (header.alg !== "RS256" || !header.kid) throw new Error("Microsoft returned an unsupported sign-in.");
  const claims = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8")) as { aud?: string; iss?: string; exp?: number; tid?: string; oid?: string; name?: string; preferred_username?: string; nonce?: string; roles?: unknown };
  const now = Math.floor(Date.now() / 1000);
  if (!claims.exp || claims.exp < now - 60) throw new Error("That Microsoft sign-in expired.");
  if (claims.nonce !== nonce) throw new Error("That Microsoft sign-in did not match this browser.");
  if (claims.aud !== process.env.ENTRA_CLIENT_ID) throw new Error("That Microsoft sign-in was for a different app.");
  if (!claims.tid || !claims.oid) throw new Error("Microsoft did not include a directory or user id.");
  if (!tenantAllowed(claims.tid)) throw new Error("This console does not accept that Microsoft directory.");
  const claimed = rolesFromClaim(claims.roles);
  // A directory user with no app role gets the least-privilege requester role.
  const roles: ConsoleRole[] = claimed.length ? claimed : ["requester"];
  const issuer = `https://login.microsoftonline.com/${claims.tid}/v2.0`;
  if (claims.iss !== issuer) throw new Error("That Microsoft sign-in came from an unexpected directory.");
  const key = await jwk(header.kid, claims.tid);
  const verify = createVerify("RSA-SHA256");
  verify.update(`${parts[0]}.${parts[1]}`);
  const signature = Buffer.from(parts[2], "base64url");
  if (!verify.verify(key, signature)) throw new Error("That Microsoft sign-in could not be checked.");
  return { oid: claims.oid, name: claims.name || "", email: claims.preferred_username || "", tid: claims.tid, exp: now + 12 * 3600, roles };
}

const jwksCache = new Map<string, { keys: JsonWebKey & { kid?: string }[]; at: number }>();

async function jwk(kid: string, tid: string) {
  const cached = jwksCache.get(tid);
  const keys = cached && Date.now() - cached.at < 3600_000 ? cached.keys : await fetchKeys(tid);
  const found = keys.find((item) => item.kid === kid);
  if (!found) throw new Error("Microsoft signing key was not found.");
  return createPublicKey({ key: found, format: "jwk" });
}

async function fetchKeys(tid: string) {
  const response = await fetch(`https://login.microsoftonline.com/${encodeURIComponent(tid)}/discovery/v2.0/keys`);
  const payload = await response.json().catch(() => ({})) as { keys?: (JsonWebKey & { kid?: string })[] };
  if (!response.ok || !payload.keys) throw new Error("Microsoft signing keys could not be loaded.");
  jwksCache.set(tid, { keys: payload.keys, at: Date.now() });
  return payload.keys;
}

export function sessionValue(session: EntraSession): string {
  return sealSession(session);
}
