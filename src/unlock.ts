import { randomBytes } from "node:crypto";
import { canonical } from "./canonical.js";
import { canonicalId } from "./policy.js";
import { signBytes, verifyBytes } from "./signing.js";

export type UnlockClaims = {
  v: 1;
  endpointId: string;
  subjectUpn: string;
  subjectSid: string;
  vendorId: string;
  productId: string;
  serial: string;
  className: string;
  exp: number;
  nonce: string;
};

export type UnlockBinding = {
  endpointId: string;
  subjectUpn?: string;
  subjectSid?: string;
  vendorId: string;
  productId: string;
  serial: string;
  className: string;
};

function id(value: string): string {
  const parsed = canonicalId(value || "");
  return parsed.ok ? parsed.id : "";
}

function claimsOf(input: UnlockClaims): UnlockClaims {
  return {
    v: 1,
    endpointId: input.endpointId.trim(),
    subjectUpn: input.subjectUpn.trim().toLowerCase(),
    subjectSid: input.subjectSid.trim(),
    vendorId: id(input.vendorId),
    productId: id(input.productId),
    serial: input.serial.trim(),
    className: input.className.trim().toLowerCase(),
    exp: input.exp >>> 0,
    nonce: input.nonce.trim(),
  };
}

/** Ed25519 offline token. The private key stays on the server. */
export function issueToken(input: Omit<UnlockClaims, "v" | "nonce"> & { nonce?: string }): string {
  const claims = claimsOf({ ...input, v: 1, nonce: input.nonce || randomBytes(16).toString("base64url") });
  if (!claims.endpointId || !claims.nonce || (!claims.subjectUpn && !claims.subjectSid)) {
    throw new Error("An offline token needs a computer, a person, and a nonce.");
  }
  const payload = canonical(claims);
  const signature = signBytes(payload).toString("base64url");
  return `v1.${Buffer.from(payload).toString("base64url")}.${signature}`;
}

export function verifyToken(key: Buffer, binding: UnlockBinding, token: string, nowUnix: number): { ok: true; exp: number; nonce: string } | { ok: false; reason: string } {
  const parts = token.trim().split(".");
  if (parts.length !== 3 || parts[0] !== "v1") return { ok: false, reason: "That code is not complete." };
  let payload: Buffer;
  let signature: Buffer;
  try {
    payload = Buffer.from(parts[1], "base64url");
    signature = Buffer.from(parts[2], "base64url");
  } catch {
    return { ok: false, reason: "That code is not complete." };
  }
  if (!verifyBytes(payload, signature, key)) return { ok: false, reason: "That code does not match this computer or device." };
  let parsed: Partial<UnlockClaims>;
  try {
    parsed = JSON.parse(payload.toString("utf8")) as Partial<UnlockClaims>;
  } catch {
    return { ok: false, reason: "That code is not complete." };
  }
  const claims = claimsOf({
    v: 1,
    endpointId: String(parsed.endpointId || ""),
    subjectUpn: String(parsed.subjectUpn || ""),
    subjectSid: String(parsed.subjectSid || ""),
    vendorId: String(parsed.vendorId || ""),
    productId: String(parsed.productId || ""),
    serial: String(parsed.serial || ""),
    className: String(parsed.className || ""),
    exp: Number(parsed.exp) || 0,
    nonce: String(parsed.nonce || ""),
  });
  if (!claims.nonce || claims.exp <= 0) return { ok: false, reason: "That code is not complete." };
  if (nowUnix > claims.exp) return { ok: false, reason: "That code has expired." };
  const expected = claimsOf({
    v: 1,
    endpointId: binding.endpointId,
    subjectUpn: binding.subjectUpn || claims.subjectUpn,
    subjectSid: binding.subjectSid || claims.subjectSid,
    vendorId: binding.vendorId,
    productId: binding.productId,
    serial: binding.serial,
    className: binding.className,
    exp: claims.exp,
    nonce: claims.nonce,
  });
  if (
    claims.endpointId !== expected.endpointId ||
    claims.vendorId !== expected.vendorId ||
    claims.productId !== expected.productId ||
    claims.serial !== expected.serial ||
    claims.className !== expected.className ||
    claims.subjectUpn !== expected.subjectUpn ||
    claims.subjectSid !== expected.subjectSid
  ) {
    return { ok: false, reason: "That code does not match this computer or device." };
  }
  if (binding.subjectUpn && claims.subjectUpn !== binding.subjectUpn.trim().toLowerCase()) {
    return { ok: false, reason: "That code does not match this person." };
  }
  if (binding.subjectSid && claims.subjectSid !== binding.subjectSid.trim()) {
    return { ok: false, reason: "That code does not match this person." };
  }
  if (!claims.subjectUpn && !claims.subjectSid) return { ok: false, reason: "That code does not match this person." };
  return { ok: true, exp: claims.exp, nonce: claims.nonce };
}
