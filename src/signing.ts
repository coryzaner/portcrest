import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createPrivateKey, createPublicKey, randomBytes, sign, verify, type KeyObject } from "node:crypto";
import path from "node:path";
import { canonical } from "./canonical.js";
import { tlsDir } from "./certs.js";

const SEED_BYTES = 32;
const PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

type SigningKey = { seed: Buffer; privateKey: KeyObject; publicKey: Buffer };

let cached: SigningKey | undefined;

function keyFromSeed(seed: Buffer): SigningKey {
  if (seed.length !== SEED_BYTES) throw new Error("The signing key must be 32 bytes.");
  const pkcs8 = Buffer.concat([PKCS8_PREFIX, seed]);
  const privateKey = createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" });
  const spki = createPublicKey(privateKey).export({ format: "der", type: "spki" }) as Buffer;
  return { seed, privateKey, publicKey: spki.subarray(spki.length - 32) };
}

/** Server-side Ed25519 key. The seed never leaves this process. */
export function signingKey(): SigningKey {
  if (cached) return cached;
  const fromEnv = (process.env.USBC_SIGNING_KEY || "").trim();
  if (fromEnv) {
    cached = keyFromSeed(Buffer.from(fromEnv, "base64"));
    return cached;
  }
  const dir = tlsDir();
  mkdirSync(dir, { recursive: true });
  const file = path.join(dir, "signing.key");
  if (existsSync(file)) {
    cached = keyFromSeed(Buffer.from(readFileSync(file, "utf8").trim(), "base64"));
    chmodSync(file, 0o600);
    return cached;
  }
  const seed = randomBytes(SEED_BYTES);
  writeFileSync(file, seed.toString("base64"), { mode: 0o600 });
  chmodSync(file, 0o600);
  cached = keyFromSeed(seed);
  return cached;
}

export function publicKey(): string {
  return signingKey().publicKey.toString("base64");
}

export function publicKeyRaw(): Buffer {
  return signingKey().publicKey;
}

export function signBytes(message: Buffer | string): Buffer {
  const data = typeof message === "string" ? Buffer.from(message) : message;
  return sign(null, data, signingKey().privateKey);
}

export function verifyBytes(message: Buffer | string, signature: Buffer, key = publicKeyRaw()): boolean {
  if (key.length !== 32 || signature.length !== 64) return false;
  const data = typeof message === "string" ? Buffer.from(message) : message;
  const spki = Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), key]);
  const pub = createPublicKey({ key: spki, format: "der", type: "spki" });
  return verify(null, data, pub, signature);
}

export function signCanonical(value: unknown): { signed: string; signature: string; signingKey: string } {
  const signed = canonical(value);
  return { signed, signature: signBytes(signed).toString("base64"), signingKey: publicKey() };
}

export function verifyCanonical(signed: string, signature: string, key = publicKeyRaw()): boolean {
  const raw = Buffer.from(signature, "base64");
  if (raw.length !== 64) return false;
  return verifyBytes(signed, raw, key);
}
