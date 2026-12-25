import { randomBytes } from "node:crypto";
import { canonical } from "./canonical.js";
import { signBytes, verifyBytes } from "./signing.js";

export const BREAKGLASS_DURATIONS = [15, 60, 240, 1440] as const;
export type BreakGlassMinutes = (typeof BREAKGLASS_DURATIONS)[number];

export type BreakGlassClaims = {
  v: 2;
  kind: "break-glass";
  endpointId: string;
  exp: number;
  nonce: string;
  reason: string;
  ticket: string;
};

export function knownBreakGlassMinutes(value: number): BreakGlassMinutes {
  return (BREAKGLASS_DURATIONS as readonly number[]).includes(value) ? value as BreakGlassMinutes : 60;
}

export function issueBreakGlass(input: { endpointId: string; minutes: number; reason: string; ticket: string; now?: number; nonce?: string }): { token: string; claims: BreakGlassClaims } {
  const reason = input.reason.trim();
  const ticket = input.ticket.trim();
  if (!input.endpointId.trim()) throw new Error("A break-glass code needs a computer.");
  if (reason.length < 3) throw new Error("A break-glass code needs a reason.");
  if (ticket.length < 2) throw new Error("A break-glass code needs a ticket or change number.");
  const minutes = knownBreakGlassMinutes(input.minutes);
  const now = input.now ?? Math.floor(Date.now() / 1000);
  const claims: BreakGlassClaims = {
    v: 2,
    kind: "break-glass",
    endpointId: input.endpointId.trim(),
    exp: now + minutes * 60,
    nonce: input.nonce || randomBytes(16).toString("base64url"),
    reason: reason.slice(0, 180),
    ticket: ticket.slice(0, 80),
  };
  const payload = canonical(claims);
  const signature = signBytes(payload).toString("base64url");
  return { token: `v2.${Buffer.from(payload).toString("base64url")}.${signature}`, claims };
}

export function verifyBreakGlass(key: Buffer, endpointId: string, token: string, nowUnix: number): { ok: true; claims: BreakGlassClaims } | { ok: false; reason: string } {
  const parts = token.trim().split(".");
  if (parts.length !== 3 || parts[0] !== "v2") return { ok: false, reason: "That code is not complete." };
  let payload: Buffer;
  let signature: Buffer;
  try {
    payload = Buffer.from(parts[1], "base64url");
    signature = Buffer.from(parts[2], "base64url");
  } catch {
    return { ok: false, reason: "That code is not complete." };
  }
  if (!verifyBytes(payload, signature, key)) return { ok: false, reason: "That code does not match this computer." };
  let parsed: Partial<BreakGlassClaims>;
  try {
    parsed = JSON.parse(payload.toString("utf8")) as Partial<BreakGlassClaims>;
  } catch {
    return { ok: false, reason: "That code is not complete." };
  }
  if (parsed.v !== 2 || parsed.kind !== "break-glass" || !parsed.endpointId || !parsed.nonce || !parsed.exp) {
    return { ok: false, reason: "That code is not complete." };
  }
  if (parsed.endpointId !== endpointId) return { ok: false, reason: "That code does not match this computer." };
  if (nowUnix > parsed.exp) return { ok: false, reason: "That code has expired." };
  return { ok: true, claims: { v: 2, kind: "break-glass", endpointId: parsed.endpointId, exp: parsed.exp, nonce: parsed.nonce, reason: String(parsed.reason || ""), ticket: String(parsed.ticket || "") } };
}
