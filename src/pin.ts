import { pbkdf2Sync, randomBytes, timingSafeEqual } from "node:crypto";

const ITERATIONS = 210_000;
const KEYLEN = 32;

export function hashPin(pin: string): string {
  const value = pin.trim();
  if (value.length < 6 || value.length > 64) throw new Error("The uninstall PIN must be 6 to 64 characters.");
  const salt = randomBytes(16);
  const hash = pbkdf2Sync(value, salt, ITERATIONS, KEYLEN, "sha256");
  return `pbkdf2$sha256$${ITERATIONS}$${salt.toString("base64url")}$${hash.toString("base64url")}`;
}

export function verifyPin(pin: string, stored: string): boolean {
  const parts = stored.split("$");
  if (parts.length !== 5 || parts[0] !== "pbkdf2" || parts[1] !== "sha256") return false;
  const iterations = Number(parts[2]);
  if (!Number.isFinite(iterations) || iterations < 10_000 || iterations > 1_000_000) return false;
  try {
    const salt = Buffer.from(parts[3], "base64url");
    const expected = Buffer.from(parts[4], "base64url");
    const actual = pbkdf2Sync(pin.trim(), salt, iterations, expected.length || KEYLEN, "sha256");
    if (actual.length !== expected.length) return false;
    return timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

export function publicPinState(hash: string | undefined): { pinSet: boolean } {
  return { pinSet: Boolean(hash) };
}
