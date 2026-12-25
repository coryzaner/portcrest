import { randomBytes } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";

export function secretsDir(env: NodeJS.ProcessEnv = process.env): string {
  if ((env.USBC_SECRETS_DIR || "").trim()) return path.resolve(env.USBC_SECRETS_DIR!.trim());
  if ((env.USBC_TLS_DIR || "").trim()) return path.join(path.resolve(env.USBC_TLS_DIR!.trim()), "secrets");
  if ((env.DATA_DIR || "").trim()) return path.join(path.resolve(env.DATA_DIR!.trim()), "secrets");
  return path.resolve("data", "secrets");
}

/** Shared process secret: env first, then a file both console and gateway can read. */
export function persistedSecret(fileName: string, envValue: string, dir = secretsDir()): string {
  const fromEnv = (envValue || "").trim();
  if (fromEnv.length >= 16) return fromEnv;
  const file = path.join(dir, fileName);
  try {
    const existing = readFileSync(file, "utf8").trim();
    if (existing.length >= 16) return existing;
  } catch {
    // Create the file below.
  }
  const generated = randomBytes(32).toString("base64url");
  try {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    writeFileSync(file, generated, { encoding: "utf8", mode: 0o600, flag: "wx" });
    return generated;
  } catch {
    try {
      const existing = readFileSync(file, "utf8").trim();
      if (existing.length >= 16) return existing;
    } catch {
      // Fall through to an in-memory key when the filesystem is read-only.
    }
    return generated;
  }
}
