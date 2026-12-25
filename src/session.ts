import { createHmac, timingSafeEqual } from "node:crypto";

import type { ConsoleRole } from "./auth.js";
import { persistedSecret } from "./local-secret.js";

export type EntraSession = { oid: string; name: string; email: string; tid: string; exp: number; roles: ConsoleRole[] };

let memoryKey: string | undefined;

function key(): string {
  const fromEnv = process.env.USBC_SESSION_SECRET || "";
  if (fromEnv.length >= 16) return fromEnv;
  if (!memoryKey) memoryKey = persistedSecret("session-secret", fromEnv);
  return memoryKey;
}

export function sealSession(session: EntraSession): string {
  const body = Buffer.from(JSON.stringify(session)).toString("base64url");
  const mac = createHmac("sha256", key()).update(body).digest("base64url");
  return `${body}.${mac}`;
}

export function openSession(token: string | undefined): EntraSession | undefined {
  if (!token) return undefined;
  const [body, mac] = token.split(".");
  if (!body || !mac) return undefined;
  const expected = createHmac("sha256", key()).update(body).digest("base64url");
  const left = Buffer.from(mac);
  const right = Buffer.from(expected);
  if (left.length !== right.length || !timingSafeEqual(left, right)) return undefined;
  try {
    const parsed = JSON.parse(Buffer.from(body, "base64url").toString("utf8")) as EntraSession;
    if (!parsed.oid || !parsed.tid || !Array.isArray(parsed.roles) || parsed.roles.length === 0 || parsed.exp < Date.now() / 1000) return undefined;
    return parsed;
  } catch {
    return undefined;
  }
}

export function readCookie(header: string | null, name: string): string {
  if (!header) return "";
  for (const part of header.split(";")) {
    const [rawKey, ...rest] = part.trim().split("=");
    if (rawKey === name) return decodeURIComponent(rest.join("="));
  }
  return "";
}

export function sessionCookie(request: Request): EntraSession | undefined {
  return openSession(readCookie(request.headers.get("cookie"), "usbc_session"));
}

export function setCookie(name: string, value: string, request: Request, maxAge: number): string {
  const configured = process.env.USBC_PUBLIC_ORIGIN || "";
  const secure = new URL(request.url).protocol === "https:" || request.headers.get("x-forwarded-proto") === "https" || configured.startsWith("https://");
  return `${name}=${encodeURIComponent(value)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${secure ? "; Secure" : ""}`;
}
