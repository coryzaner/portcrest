import { createHash, createPublicKey, timingSafeEqual, verify } from "node:crypto";

export const DEVICE_WINDOW_MS = 5 * 60_000;
const NONCE_LIMIT = 4096;

export type DeviceKeyRecord = {
  endpointId: string;
  publicKey: string;
  createdAt: string;
};

const nonces = new Map<string, number>();

export function deviceSigningPayload(method: string, path: string, query: string, timestamp: string, nonce: string, body: Buffer | string): Buffer {
  const bytes = typeof body === "string" ? Buffer.from(body) : body;
  const digest = createHash("sha256").update(bytes).digest("hex");
  return Buffer.from([method.toUpperCase(), path, query, timestamp, nonce, digest].join("\n"));
}

export function parseDevicePublicKey(raw: string): Buffer {
  const text = raw.trim();
  const buf = /^[0-9a-fA-F]{64}$/.test(text) ? Buffer.from(text, "hex") : Buffer.from(text, "base64");
  if (buf.length !== 32) throw new Error("The device public key must be 32 bytes.");
  return buf;
}

export function verifyDeviceSignature(input: {
  publicKey: string;
  method: string;
  path: string;
  query: string;
  timestamp: string;
  nonce: string;
  signature: string;
  body: Buffer | string;
  endpointId?: string;
  now?: number;
}): { ok: true } | { ok: false; reason: string } {
  const now = input.now ?? Date.now();
  const ts = Number(input.timestamp);
  if (!Number.isFinite(ts) || Math.abs(now - ts) > DEVICE_WINDOW_MS) return { ok: false, reason: "The device signature timestamp is outside the allowed window." };
  const nonce = input.nonce.trim();
  if (!/^[A-Za-z0-9._-]{8,80}$/.test(nonce)) return { ok: false, reason: "The device signature nonce is not valid." };
  pruneNonces(now);
  const nonceKey = `${input.endpointId || ""}:${nonce}`;
  if (nonces.has(nonceKey)) return { ok: false, reason: "That device signature nonce was already used." };
  let key: Buffer;
  try {
    key = parseDevicePublicKey(input.publicKey);
  } catch {
    return { ok: false, reason: "The device public key is not valid." };
  }
  let signature: Buffer;
  try {
    signature = Buffer.from(input.signature, "base64url");
    if (signature.length !== 64) signature = Buffer.from(input.signature, "base64");
  } catch {
    return { ok: false, reason: "The device signature is not valid." };
  }
  if (signature.length !== 64) return { ok: false, reason: "The device signature is not valid." };
  const payload = deviceSigningPayload(input.method, input.path, input.query, input.timestamp, nonce, input.body);
  const spki = Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), key]);
  const publicKey = createPublicKey({ key: spki, format: "der", type: "spki" });
  if (!verify(null, payload, publicKey, signature)) return { ok: false, reason: "The device signature was rejected." };
  nonces.set(nonceKey, now + DEVICE_WINDOW_MS);
  return { ok: true };
}

export function sameKey(left: string, right: string): boolean {
  try {
    const a = parseDevicePublicKey(left);
    const b = parseDevicePublicKey(right);
    return a.length === b.length && timingSafeEqual(a, b);
  } catch {
    return false;
  }
}

function pruneNonces(now: number) {
  for (const [key, exp] of nonces) {
    if (exp <= now) nonces.delete(key);
  }
  if (nonces.size > NONCE_LIMIT) {
    const extra = nonces.size - NONCE_LIMIT;
    let dropped = 0;
    for (const key of nonces.keys()) {
      nonces.delete(key);
      dropped += 1;
      if (dropped >= extra) break;
    }
  }
}

export function resetDeviceNonces() {
  nonces.clear();
}
