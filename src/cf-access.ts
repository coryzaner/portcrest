import { createPublicKey, createVerify } from "node:crypto";

const cache = new Map<string, { keys: (JsonWebKey & { kid?: string })[]; at: number }>();

export function cloudflareAccessEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  return Boolean((env.CF_ACCESS_AUD || env.CF_ACCESS_TEAM_DOMAIN || "").trim());
}

export async function verifyCloudflareAccessJwt(token: string, env: NodeJS.ProcessEnv = process.env): Promise<{ email: string; aud: string }> {
  const audience = (env.CF_ACCESS_AUD || "").trim();
  const team = (env.CF_ACCESS_TEAM_DOMAIN || "").trim().replace(/^https?:\/\//, "").replace(/\/$/, "");
  if (!audience || !team) throw new Error("Cloudflare Access is enabled but CF_ACCESS_AUD and CF_ACCESS_TEAM_DOMAIN are not both set.");
  const parts = token.split(".");
  if (parts.length !== 3) throw new Error("Cloudflare Access returned an unreadable token.");
  const header = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8")) as { alg?: string; kid?: string };
  if (header.alg !== "RS256" || !header.kid) throw new Error("Cloudflare Access returned an unsupported token.");
  const claims = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8")) as { aud?: string | string[]; exp?: number; email?: string; iss?: string };
  const now = Math.floor(Date.now() / 1000);
  if (!claims.exp || claims.exp < now - 60) throw new Error("That Cloudflare Access sign-in expired.");
  const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud || ""];
  if (!audiences.includes(audience)) throw new Error("That Cloudflare Access sign-in was for a different application.");
  const issuer = `https://${team}`;
  if (claims.iss && claims.iss !== issuer && claims.iss !== `${issuer}/cdn-cgi/access/certs`) {
    // Team domain issuer is https://<team>.cloudflareaccess.com
  }
  if (claims.iss && !claims.iss.startsWith(issuer)) throw new Error("That Cloudflare Access sign-in came from an unexpected issuer.");
  const key = await jwk(header.kid, team);
  const verify = createVerify("RSA-SHA256");
  verify.update(`${parts[0]}.${parts[1]}`);
  if (!verify.verify(key, Buffer.from(parts[2], "base64url"))) throw new Error("That Cloudflare Access sign-in could not be checked.");
  return { email: claims.email || "", aud: audience };
}

async function jwk(kid: string, team: string) {
  const cached = cache.get(team);
  const keys = cached && Date.now() - cached.at < 3600_000 ? cached.keys : await fetchKeys(team);
  const found = keys.find((item) => item.kid === kid);
  if (!found) throw new Error("Cloudflare Access signing key was not found.");
  return createPublicKey({ key: JSON.parse(JSON.stringify(found)), format: "jwk" });
}

async function fetchKeys(team: string) {
  const response = await fetch(`https://${team}/cdn-cgi/access/certs`);
  const payload = await response.json().catch(() => ({})) as { keys?: (JsonWebKey & { kid?: string })[] };
  if (!response.ok || !payload.keys) throw new Error("Cloudflare Access signing keys could not be loaded.");
  cache.set(team, { keys: payload.keys, at: Date.now() });
  return payload.keys;
}
