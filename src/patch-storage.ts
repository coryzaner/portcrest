import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { createReadStream, existsSync, mkdirSync, readFileSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import path from "node:path";
import { Readable } from "node:stream";
import { assertStoredName } from "./patches.js";
import { r2ObjectUrl, signedR2Url } from "./r2.js";

export type PatchBackend = "local" | "r2";

export const DEFAULT_PATCH_STORAGE_DIR = "/var/lib/usb-control/patches";

export function patchMaxBytes(env: NodeJS.ProcessEnv = process.env): number {
  const mb = Number(env.PATCH_MAX_PACKAGE_MB || 512);
  const safe = Number.isFinite(mb) ? Math.max(1, Math.min(mb, 2048)) : 512;
  return Math.round(safe * 1024 * 1024);
}

export function patchPackageDir(env: NodeJS.ProcessEnv = process.env): string {
  return env.PATCH_STORAGE_DIR || env.PATCH_PACKAGE_DIR || DEFAULT_PATCH_STORAGE_DIR;
}

export function patchBackend(env: NodeJS.ProcessEnv = process.env): PatchBackend {
  return env.PATCH_STORAGE_BACKEND === "r2" ? "r2" : "local";
}

export function localPackagePath(dir: string, storedName: string): string {
  const name = assertStoredName(storedName);
  const root = path.resolve(dir);
  const full = path.resolve(root, name);
  if (full !== path.join(root, name) || !full.startsWith(root + path.sep)) {
    throw new Error("That package path was rejected.");
  }
  return full;
}

export function sha256Buffer(bytes: Buffer): string {
  return createHash("sha256").update(bytes).digest("hex");
}

export async function putPackageBytes(input: { backend: PatchBackend; dir: string; storedName: string; bytes: Buffer; env?: NodeJS.ProcessEnv }): Promise<{ sha256: string; size: number; storedName: string }> {
  const storedName = assertStoredName(input.storedName);
  const sha256 = sha256Buffer(input.bytes);
  if (input.backend === "local") {
    mkdirSync(input.dir, { recursive: true });
    const dest = localPackagePath(input.dir, storedName);
    const partial = `${dest}.partial`;
    writeFileSync(partial, input.bytes, { mode: 0o600 });
    const written = sha256Buffer(readFileSync(partial));
    if (written !== sha256) {
      unlinkSync(partial);
      throw new Error("The cached package hash did not match.");
    }
    writeFileSync(dest, input.bytes, { mode: 0o600 });
    if (existsSync(partial)) unlinkSync(partial);
    return { sha256, size: input.bytes.length, storedName };
  }
  await putR2Object(storedName, input.bytes, input.env || process.env);
  return { sha256, size: input.bytes.length, storedName };
}

export async function getPackageBytes(input: { backend: PatchBackend; dir: string; storedName: string; env?: NodeJS.ProcessEnv }): Promise<Buffer> {
  const storedName = assertStoredName(input.storedName);
  if (input.backend === "local") return readFileSync(localPackagePath(input.dir, storedName));
  return getR2Object(storedName, input.env || process.env);
}

export function openPackageFile(input: { backend: PatchBackend; dir: string; storedName: string }): { path: string; size: number } {
  if (input.backend !== "local") throw new Error("Streaming is available for local package storage.");
  const file = localPackagePath(input.dir, input.storedName);
  const info = statSync(file);
  return { path: file, size: info.size };
}

export async function deletePackageBytes(input: { backend: PatchBackend; dir: string; storedName: string; env?: NodeJS.ProcessEnv }): Promise<void> {
  const storedName = assertStoredName(input.storedName);
  if (input.backend === "local") {
    const file = localPackagePath(input.dir, storedName);
    if (existsSync(file)) unlinkSync(file);
    return;
  }
  await deleteR2Object(storedName, input.env || process.env);
}

export { signedR2Url };

export function hmacSecret(env: NodeJS.ProcessEnv = process.env): string {
  return (env.PATCH_CDN_HMAC_KEY || env.USBC_SESSION_SECRET || env.USBC_AUDIT_KEY || "").trim();
}

export function cdnDownloadUrl(input: { baseUrl: string; storedName: string; sha256: string; expiresAt: number; secret: string }): string {
  const storedName = assertStoredName(input.storedName);
  const base = input.baseUrl.replace(/\/$/, "");
  const payload = `${storedName}\n${input.sha256}\n${input.expiresAt}`;
  const sig = createHmac("sha256", input.secret).update(payload).digest("hex");
  return `${base}/${storedName}?exp=${input.expiresAt}&sha256=${input.sha256}&sig=${sig}`;
}

export function localDownloadUrl(input: { origin: string; storedName: string; sha256: string; expiresAt: number; secret: string }): string {
  return cdnDownloadUrl({
    baseUrl: `${input.origin.replace(/\/$/, "")}/api/v1/patches/download`,
    storedName: input.storedName,
    sha256: input.sha256,
    expiresAt: input.expiresAt,
    secret: input.secret,
  });
}

export function verifyCdnDownload(input: { storedName: string; sha256: string; expiresAt: number; sig: string; secret: string; now?: number }): boolean {
  if (!input.secret || (input.now || Math.floor(Date.now() / 1000)) > input.expiresAt) return false;
  const expected = createHmac("sha256", input.secret).update(`${assertStoredName(input.storedName)}\n${input.sha256}\n${input.expiresAt}`).digest("hex");
  const left = Buffer.from(expected);
  const right = Buffer.from(String(input.sig || ""));
  return left.length === right.length && timingSafeEqual(left, right);
}

export function parseByteRange(header: string | null, size: number): { start: number; end: number } | null {
  if (!header) return null;
  const match = /^bytes=(\d*)-(\d*)$/.exec(header.trim());
  if (!match) return null;
  let start = match[1] ? Number(match[1]) : NaN;
  let end = match[2] ? Number(match[2]) : NaN;
  if (!match[1] && match[2]) {
    const suffix = Number(match[2]);
    if (!Number.isFinite(suffix) || suffix <= 0) return null;
    start = Math.max(0, size - suffix);
    end = size - 1;
  } else {
    if (!Number.isFinite(start) || start < 0) return null;
    if (!Number.isFinite(end)) end = size - 1;
  }
  if (start >= size || end < start) return null;
  return { start, end: Math.min(end, size - 1) };
}

export function streamPackageResponse(input: { file: string; size: number; sha256: string; storedName: string; rangeHeader: string | null }): Response {
  const range = parseByteRange(input.rangeHeader, input.size);
  const start = range?.start ?? 0;
  const end = range?.end ?? input.size - 1;
  const stream = createReadStream(input.file, { start, end });
  const headers: Record<string, string> = {
    "content-type": "application/octet-stream",
    "content-disposition": `attachment; filename="${input.storedName}"`,
    "accept-ranges": "bytes",
    "content-length": String(end - start + 1),
    "x-usbc-sha256": input.sha256,
    "cache-control": "private, no-store",
  };
  if (range) headers["content-range"] = `bytes ${start}-${end}/${input.size}`;
  return new Response(Readable.toWeb(stream) as ReadableStream, { status: range ? 206 : 200, headers });
}

export function patchStorageStatus(env: NodeJS.ProcessEnv = process.env) {
  const backend = patchBackend(env);
  const directory = patchPackageDir(env);
  if (backend === "local") {
    return { backend, label: "Local / NFS", configured: true, cdn: env.USBC_PUBLIC_ORIGIN || "", health: "ok" as const, directory };
  }
  const configured = Boolean((env.R2_ACCOUNT_ID || env.R2_ENDPOINT) && env.R2_BUCKET && env.R2_ACCESS_KEY_ID && env.R2_SECRET_ACCESS_KEY);
  return {
    backend,
    label: "Cloudflare R2 CDN",
    configured,
    cdn: env.PATCH_CDN_BASE_URL || "",
    health: configured ? "ok" as const : "unconfigured" as const,
    directory,
  };
}

export function packageDownloadUrl(storedName: string, sha256: string, env: NodeJS.ProcessEnv = process.env, ttlSeconds = 300): { url: string; expiresAt: number; via: "cdn" | "r2" | "local" | "hmac" } {
  const expiresAt = Math.floor(Date.now() / 1000) + ttlSeconds;
  const secret = hmacSecret(env);
  if (patchBackend(env) === "local" && secret.length >= 16) {
    const origin = (env.USBC_PUBLIC_ORIGIN || "").replace(/\/$/, "");
    const url = origin
      ? localDownloadUrl({ origin, storedName, sha256, expiresAt, secret })
      : `/api/v1/patches/download/${assertStoredName(storedName)}?exp=${expiresAt}&sha256=${sha256}&sig=${createHmac("sha256", secret).update(`${assertStoredName(storedName)}\n${sha256}\n${expiresAt}`).digest("hex")}`;
    return { url, expiresAt, via: "hmac" };
  }
  if (patchBackend(env) === "r2" && env.PATCH_CDN_BASE_URL && secret.length >= 16) {
    return { url: cdnDownloadUrl({ baseUrl: env.PATCH_CDN_BASE_URL, storedName, sha256, expiresAt, secret }), expiresAt, via: "cdn" };
  }
  if (patchBackend(env) === "r2" && env.R2_BUCKET && env.R2_ACCESS_KEY_ID && env.R2_SECRET_ACCESS_KEY) {
    return {
      url: signedR2Url({
        method: "GET",
        accountId: env.R2_ACCOUNT_ID,
        endpoint: env.R2_ENDPOINT,
        bucket: env.R2_BUCKET,
        key: `packages/${assertStoredName(storedName)}`,
        accessKeyId: env.R2_ACCESS_KEY_ID,
        secretAccessKey: env.R2_SECRET_ACCESS_KEY,
        expiresSeconds: ttlSeconds,
      }),
      expiresAt,
      via: "r2",
    };
  }
  return { url: "", expiresAt, via: "local" };
}

async function putR2Object(storedName: string, bytes: Buffer, env: NodeJS.ProcessEnv): Promise<void> {
  const url = signedR2Url({
    method: "PUT",
    accountId: env.R2_ACCOUNT_ID,
    endpoint: env.R2_ENDPOINT,
    bucket: env.R2_BUCKET || "",
    key: `packages/${storedName}`,
    accessKeyId: env.R2_ACCESS_KEY_ID || "",
    secretAccessKey: env.R2_SECRET_ACCESS_KEY || "",
    expiresSeconds: 120,
  });
  const response = await fetch(url, { method: "PUT", body: new Uint8Array(bytes), headers: { "content-type": "application/octet-stream" } });
  if (!response.ok) throw new Error("The package could not be stored in Cloudflare R2.");
}

async function getR2Object(storedName: string, env: NodeJS.ProcessEnv): Promise<Buffer> {
  const url = signedR2Url({
    method: "GET",
    accountId: env.R2_ACCOUNT_ID,
    endpoint: env.R2_ENDPOINT,
    bucket: env.R2_BUCKET || "",
    key: `packages/${storedName}`,
    accessKeyId: env.R2_ACCESS_KEY_ID || "",
    secretAccessKey: env.R2_SECRET_ACCESS_KEY || "",
    expiresSeconds: 120,
  });
  const response = await fetch(url);
  if (!response.ok) throw new Error("The package could not be read from Cloudflare R2.");
  return Buffer.from(await response.arrayBuffer());
}

async function deleteR2Object(storedName: string, env: NodeJS.ProcessEnv): Promise<void> {
  const url = signedR2Url({
    method: "DELETE",
    accountId: env.R2_ACCOUNT_ID,
    endpoint: env.R2_ENDPOINT,
    bucket: env.R2_BUCKET || "",
    key: `packages/${storedName}`,
    accessKeyId: env.R2_ACCESS_KEY_ID || "",
    secretAccessKey: env.R2_SECRET_ACCESS_KEY || "",
    expiresSeconds: 120,
  });
  await fetch(url, { method: "DELETE" });
}

export function r2HealthUrl(env: NodeJS.ProcessEnv = process.env): string {
  if (patchBackend(env) !== "r2") return "";
  return r2ObjectUrl({ accountId: env.R2_ACCOUNT_ID, endpoint: env.R2_ENDPOINT, bucket: env.R2_BUCKET || "", key: "packages/" });
}
