import { signatureMaxBytes } from "./signatures.js";
import { patchMaxBytes } from "./patch-storage.js";

export const DEFAULT_BODY_LIMIT = 256 * 1024;
export const SENSITIVE_BODY_LIMIT = 32 * 1024;

const SENSITIVE = ["/api/v1/enroll", "/api/v1/agent/unlock"];

export function bodyLimit(pathname: string): number {
  if (pathname === "/api/v1/av/signatures/upload") return signatureMaxBytes();
  if (pathname === "/api/v1/patches/packages") return patchMaxBytes() + 64 * 1024;
  if (SENSITIVE.includes(pathname) || pathname.startsWith("/api/v1/auth/")) return SENSITIVE_BODY_LIMIT;
  return DEFAULT_BODY_LIMIT;
}

export type Limiter = {
  allow(key: string, now?: number): boolean;
  reset(): void;
};

export function createLimiter(limit: number, windowMs: number): Limiter {
  const buckets = new Map<string, number[]>();
  return {
    allow(key: string, now = Date.now()) {
      const recent = (buckets.get(key) || []).filter((at) => now - at < windowMs);
      if (recent.length >= limit) {
        buckets.set(key, recent);
        return false;
      }
      recent.push(now);
      buckets.set(key, recent);
      return true;
    },
    reset() {
      buckets.clear();
    },
  };
}

export const enrollLimiter = createLimiter(10, 60_000);
export const authLimiter = createLimiter(20, 60_000);
export const unlockLimiter = createLimiter(10, 60_000);

export class BodyTooLargeError extends Error {
  status = 413;
  constructor() {
    super("That upload is too large.");
  }
}

export async function readLimited(source: AsyncIterable<Uint8Array | string>, cap: number): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of source) {
    const buf = typeof chunk === "string" ? Buffer.from(chunk) : Buffer.from(chunk);
    total += buf.length;
    if (total > cap) throw new BodyTooLargeError();
    chunks.push(buf);
  }
  return Buffer.concat(chunks);
}
