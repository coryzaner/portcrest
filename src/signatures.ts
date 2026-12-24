import { execFile } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { lookup } from "node:dns/promises";
import { constants, existsSync, lstatSync, mkdirSync, mkdtempSync, openSync, readFileSync, realpathSync, renameSync, rmSync, writeSync, closeSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { isIP } from "node:net";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
import { Agent, fetch as undiciFetch, type RequestInit as UndiciInit } from "undici";
import type { Endpoint, Store } from "./store.js";

export const SIGNATURE_KIND = "av-signature";
export const DEFAULT_SIGNATURE_MAX_BYTES = 256 * 1024 * 1024;

const SAMPLE_TENANTS = new Set(["ten_lab", "ten_northwind"]);
const SAMPLE_DIRECTORIES = new Set(["11111111-2222-4333-8444-555555555555", "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"]);

export class SignatureError extends Error {
  constructor(public status: number, message: string) {
    super(message);
    this.name = "SignatureError";
  }
}

export type SignatureEngine = "clamav" | "yara";
export type SignatureSource = "url" | "upload" | "cli" | "online";

export const OFFICIAL_SIGNATURE_URLS: Record<SignatureEngine, string> = {
  clamav: "https://database.clamav.net/daily.cvd",
  yara: "",
};

export const CLAMAV_FALLBACK_URLS = [
  "https://database.clamav.net/daily.cvd",
  "https://database.clamav.net/daily.cld",
];

export function clamavUserAgent(): string {
  return "ClamAV/1.4.2 (USB Control; OS: linux-gnu, ARCH: x86_64, CPU: x86_64)";
}

export function signatureRequestHeaders(url: string): Record<string, string> {
  const headers: Record<string, string> = { accept: "application/octet-stream,*/*" };
  try {
    const host = new URL(url).hostname.toLowerCase();
    if (host === "database.clamav.net" || host.endsWith(".clamav.net")) headers["user-agent"] = clamavUserAgent();
    else headers["user-agent"] = "USBControl-SignatureSync/1.0";
  } catch {
    headers["user-agent"] = clamavUserAgent();
  }
  return headers;
}

export function officialSignatureUrl(engine: SignatureEngine): string {
  return OFFICIAL_SIGNATURE_URLS[engine] || "";
}

export function freshclamBinary(env: NodeJS.ProcessEnv = process.env): string {
  const configured = (env.USBC_FRESHCLAM || "").trim();
  if (configured) return existsSync(configured) ? configured : "";
  for (const candidate of ["/usr/bin/freshclam", "/usr/local/bin/freshclam"]) {
    if (existsSync(candidate)) return candidate;
  }
  for (const dir of (env.PATH || "").split(path.delimiter)) {
    if (!dir) continue;
    const candidate = path.join(dir, "freshclam");
    if (existsSync(candidate)) return candidate;
  }
  return "";
}

export async function downloadWithFreshclam(env: NodeJS.ProcessEnv = process.env): Promise<Buffer> {
  const binary = freshclamBinary(env);
  if (!binary) throw new SignatureError(502, "freshclam is not installed on this server.");
  const dir = mkdtempSync(path.join(tmpdir(), "usbc-freshclam-"));
  try {
    await execFileAsync(binary, [`--datadir=${dir}`, "--stdout"], { timeout: 120_000, maxBuffer: 2 * 1024 * 1024 });
    for (const name of ["daily.cvd", "daily.cld", "main.cvd", "main.cld"]) {
      const file = path.join(dir, name);
      if (existsSync(file)) return readFileSync(file);
    }
    throw new SignatureError(502, "freshclam finished but did not write a daily ClamAV database.");
  } catch (error) {
    if (error instanceof SignatureError) throw error;
    const detail = error instanceof Error ? error.message : "freshclam failed";
    throw new SignatureError(502, `freshclam could not update ClamAV signatures: ${detail}`);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

export type SignatureRecord = {
  id: string;
  tenantId: string;
  engine: SignatureEngine;
  version: string;
  publishedAt: string;
  importedAt: string;
  importedBy: string;
  source: SignatureSource;
  sha256: string;
  sizeBytes: number;
  active: boolean;
  fileName: string;
};

export type PublicSignature = Omit<SignatureRecord, "fileName"> & { ageHours: number };

export type AgentSignatureNotice = {
  id: string;
  engine: SignatureEngine;
  version: string;
  sha256: string;
  publishedAt: string;
  sizeBytes: number;
  path: string;
};

export type PinnedLookup = (hostname: string, options: { all?: boolean }, callback: (err: NodeJS.ErrnoException | null, address: string | { address: string; family: number }[], family?: number) => void) => void;

export class PinnedAgent extends Agent {
  pinnedLookup: PinnedLookup;
  constructor(addresses: string[]) {
    const pinnedLookup = pinnedConnectLookup(addresses);
    super({ connect: { lookup: pinnedLookup } });
    this.pinnedLookup = pinnedLookup;
  }
}

export type SignatureTransport = {
  lookup?: (hostname: string) => Promise<{ address: string }[]>;
  fetch?: (url: string, init: UndiciInit & { dispatcher?: PinnedAgent }) => Promise<DownloadResponse>;
};

export function signatureMaxBytes(env: NodeJS.ProcessEnv = process.env): number {
  const raw = Number(env.USBC_SIGNATURE_MAX_BYTES || DEFAULT_SIGNATURE_MAX_BYTES);
  if (!Number.isFinite(raw) || raw < 1024) return DEFAULT_SIGNATURE_MAX_BYTES;
  return Math.min(Math.floor(raw), 512 * 1024 * 1024);
}

export function signatureRoot(env: NodeJS.ProcessEnv = process.env): string {
  const configured = (env.USBC_SIGNATURE_STORE || "").trim();
  const root = configured ? path.resolve(configured) : path.resolve((env.DATA_DIR || "").trim() || "data", "signatures");
  return prepareStoreRoot(root);
}

export function allowInsecureSignatureHttp(env: NodeJS.ProcessEnv = process.env): boolean {
  const value = (env.USBC_SIGNATURE_ALLOW_HTTP || "").trim().toLowerCase();
  return value === "1" || value === "true" || value === "yes";
}

export function isDemoOrganization(tenant: { id: string; entraTenantId?: string }): boolean {
  return SAMPLE_TENANTS.has(tenant.id) || SAMPLE_DIRECTORIES.has(tenant.entraTenantId || "");
}

export function sha256Buffer(bytes: Buffer): string {
  return createHash("sha256").update(bytes).digest("hex");
}

export function simulatedBundle(url: string, engine: SignatureEngine): Buffer {
  return Buffer.from(`USB Control offline signature\nengine=${engine}\nsource=${url}\n`);
}

/** Rejects schemes, loopback, link-local, and cloud metadata targets before any socket is opened. */
export function validateSignatureUrl(raw: string, options: { allowHttp?: boolean } = {}): URL {
  let url: URL;
  try {
    url = new URL(raw.trim());
  } catch {
    throw new SignatureError(400, "Enter a valid signature URL.");
  }
  if (url.username || url.password) throw new SignatureError(400, "Signature URLs cannot include a username or password.");
  const scheme = url.protocol.replace(/:$/, "").toLowerCase();
  if (scheme === "http") {
    if (!options.allowHttp) throw new SignatureError(400, "Signature downloads must use HTTPS. HTTP is only allowed for an internal mirror when that option is turned on.");
  } else if (scheme !== "https") {
    throw new SignatureError(400, "That URL scheme is not allowed.");
  }
  const host = url.hostname.replace(/^\[|\]$/g, "").replace(/\.+$/, "").toLowerCase();
  if (!host || host === "localhost" || host.endsWith(".localhost") || host === "0" || /^\d+$/.test(host)) {
    throw new SignatureError(400, "That signature host is not allowed.");
  }
  if (host === "metadata.google.internal" || host === "metadata.internal" || host.endsWith(".metadata.google.internal")) {
    throw new SignatureError(400, "That signature host is not allowed.");
  }
  if (isIP(host) && isBlockedAddress(host)) throw new SignatureError(400, "That signature address is not allowed.");
  url.hostname = host;
  url.hash = "";
  return url;
}

export function isBlockedAddress(raw: string): boolean {
  const ip = raw.toLowerCase().replace(/^\[|\]$/g, "").split("%")[0];
  const dotted = embeddedDotted(ip);
  if (dotted) return isBlockedIPv4(dotted);
  if (isIP(ip) === 4) return isBlockedIPv4(ip);
  if (isIP(ip) === 6 || ip.includes(":")) return isBlockedIPv6(ip);
  return true;
}

function isBlockedIPv4(ip: string): boolean {
  if (ip === "168.63.129.16" || ip === "100.100.100.200") return true;
  const [a, b] = ip.split(".").map((part) => Number(part));
  if (a === 0 || a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a >= 224) return true;
  return false;
}

function isBlockedIPv6(ip: string): boolean {
  const full = expandIPv6(ip);
  if (full.length !== 32) return true;
  if (/^0+$/.test(full) || full === "00000000000000000000000000000001") return true;
  if (full.startsWith("ff")) return true;
  if (full === "fd000ec2000000000000000000000254") return true;
  const embedded = embeddedFromExpanded(full);
  if (embedded) return isBlockedIPv4(embedded);
  const first = Number.parseInt(full.slice(0, 4), 16);
  if (Number.isFinite(first) && first >= 0xfe80 && first <= 0xfebf) return true;
  return false;
}

function embeddedDotted(ip: string): string | undefined {
  const match = /^(?:::ffff:|64:ff9b:(?::|0:){0,4})(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(ip);
  if (!match || isIP(match[1]) !== 4) return undefined;
  return match[1];
}

function embeddedFromExpanded(full: string): string | undefined {
  if (full.startsWith("00000000000000000000ffff")) return hexToIPv4(full.slice(24));
  if (full.startsWith("0064ff9b0000000000000000")) return hexToIPv4(full.slice(24));
  if (full.startsWith("2002")) return hexToIPv4(full.slice(4, 12));
  return undefined;
}

function hexToIPv4(hex: string): string {
  const bytes = hex.padStart(8, "0").slice(-8);
  return [0, 2, 4, 6].map((index) => Number.parseInt(bytes.slice(index, index + 2), 16)).join(".");
}

function expandIPv6(ip: string): string {
  const [head, tail] = ip.split("::");
  const left = head ? head.split(":").filter(Boolean) : [];
  const right = tail ? tail.split(":").filter(Boolean) : [];
  const missing = Math.max(0, 8 - left.length - right.length);
  const parts = [...left, ...Array(missing).fill("0"), ...right];
  return parts.map((part) => part.padStart(4, "0")).join("");
}

export function safeFileName(filename: string): string {
  if (/[\\/\0]|\.\./.test(filename)) throw new SignatureError(400, "That signature file name is not allowed.");
  const normalized = filename.replaceAll("\\", "/");
  const base = path.posix.basename(normalized).replace(/[^A-Za-z0-9._-]/g, "");
  if (!base || base === "." || base === ".." || base.length > 80 || base.startsWith(".")) {
    throw new SignatureError(400, "That signature file name is not allowed.");
  }
  return base;
}

export function signatureExtension(filename: string): string {
  const base = safeFileName(filename).toLowerCase();
  if (base.endsWith(".tar.gz")) return ".tar.gz";
  return path.posix.extname(base);
}

export function extensionAllowed(engine: SignatureEngine, filename: string): boolean {
  const ext = signatureExtension(filename);
  if (engine === "yara") return [".yar", ".yara", ".zip", ".tar.gz", ".tgz"].includes(ext);
  return [".cvd", ".cld", ".zip", ".tar.gz", ".tgz"].includes(ext);
}

export function engineOf(value: unknown): SignatureEngine {
  return value === "yara" ? "yara" : "clamav";
}

export function bundlePath(root: string, tenantId: string, id: string): string {
  if (!/^[A-Za-z0-9_-]{1,80}$/.test(tenantId) || !/^[A-Za-z0-9_-]{1,80}$/.test(id)) {
    throw new SignatureError(400, "That signature path is not allowed.");
  }
  const base = realpathSync(root);
  const full = path.resolve(base, tenantId, `${id}.bin`);
  assertInsideStore(base, full);
  return full;
}

function prepareStoreRoot(root: string): string {
  const resolved = path.resolve(root);
  mkdirSync(path.dirname(resolved), { recursive: true, mode: 0o750 });
  let stat;
  try {
    stat = lstatSync(resolved);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    mkdirSync(resolved, { mode: 0o750 });
    stat = lstatSync(resolved);
  }
  if (stat.isSymbolicLink() || !stat.isDirectory()) throw new SignatureError(400, "That signature path is not allowed.");
  const real = realpathSync(resolved);
  if (path.relative(path.resolve(resolved), real) !== "") throw new SignatureError(400, "That signature path is not allowed.");
  return real;
}

function assertInsideStore(root: string, target: string): void {
  const relative = path.relative(root, path.resolve(target));
  if (!relative || relative.startsWith("..") || path.isAbsolute(relative)) throw new SignatureError(400, "That signature path is not allowed.");
  let cursor = root;
  for (const part of relative.split(path.sep)) {
    if (!part || part === "." || part === "..") throw new SignatureError(400, "That signature path is not allowed.");
    cursor = path.join(cursor, part);
    try {
      if (lstatSync(cursor).isSymbolicLink()) throw new SignatureError(400, "That signature path is not allowed.");
    } catch (error) {
      if (error instanceof SignatureError) throw error;
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      return;
    }
  }
}

export function writeBundleFile(tenantId: string, id: string, bytes: Buffer, env: NodeJS.ProcessEnv = process.env): void {
  if (bytes.length > signatureMaxBytes(env)) throw new SignatureError(413, "That signature bundle is too large.");
  const full = bundlePath(signatureRoot(env), tenantId, id);
  mkdirSync(path.dirname(full), { recursive: true, mode: 0o750 });
  assertInsideStore(signatureRoot(env), full);
  const temporary = path.join(path.dirname(full), `.partial-${randomBytes(16).toString("hex")}`);
  const flags = constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | (constants.O_NOFOLLOW || 0);
  const handle = openSync(temporary, flags, 0o600);
  try {
    writeSync(handle, bytes);
  } finally {
    closeSync(handle);
  }
  renameSync(temporary, full);
}

export function readBundleFile(tenantId: string, id: string, env: NodeJS.ProcessEnv = process.env): Buffer {
  return readFileSync(bundlePath(signatureRoot(env), tenantId, id));
}

export function removeBundleFile(tenantId: string, id: string, env: NodeJS.ProcessEnv = process.env): void {
  rmSync(bundlePath(signatureRoot(env), tenantId, id), { force: true });
}

export function verifyChecksum(bytes: Buffer, expected: string): string {
  const sum = sha256Buffer(bytes);
  const wanted = expected.trim().toLowerCase();
  if (wanted && !/^[0-9a-f]{64}$/.test(wanted)) throw new SignatureError(400, "Enter a SHA-256 checksum as 64 hex characters.");
  if (wanted && wanted !== sum) throw new SignatureError(400, "The SHA-256 checksum does not match this bundle.");
  return sum;
}

export function pinnedConnectLookup(addresses: string[]): PinnedLookup {
  const pinned = addresses.filter((address) => !isBlockedAddress(address)).map((address) => ({ address, family: address.includes(":") ? 6 : 4 }));
  return (_hostname, options, callback) => {
    if (pinned.length === 0) {
      const error = new Error("That signature address is not allowed.") as NodeJS.ErrnoException;
      error.code = "EBLOCKED";
      callback(error, "");
      return;
    }
    if (options.all) callback(null, pinned);
    else callback(null, pinned[0].address, pinned[0].family);
  };
}

export function signatureDispatcher(addresses: string[]): PinnedAgent {
  return new PinnedAgent(addresses);
}

export async function downloadSignature(raw: string, options: { allowHttp?: boolean; maxBytes?: number; timeoutMs?: number; transport?: SignatureTransport } = {}): Promise<Buffer> {
  const maxBytes = options.maxBytes || signatureMaxBytes();
  const timeoutMs = options.timeoutMs || 120_000;
  let current = validateSignatureUrl(raw, { allowHttp: options.allowHttp });
  const fetchImpl = options.transport?.fetch || ((url: string, init: UndiciInit) => undiciFetch(url, init) as Promise<DownloadResponse>);
  const lookupImpl = options.transport?.lookup || ((hostname: string) => lookup(hostname, { all: true, verbatim: true }));
  for (let hop = 0; hop < 3; hop += 1) {
    const addresses = await pinAddresses(current.hostname, lookupImpl);
    const dispatcher = signatureDispatcher(addresses);
    let response: DownloadResponse;
    try {
      response = await fetchImpl(current.toString(), {
        redirect: "manual",
        signal: AbortSignal.timeout(timeoutMs),
        dispatcher,
        headers: signatureRequestHeaders(current.toString()),
      });
    } catch (error) {
      const detail = error instanceof Error ? error.message : "network error";
      if (/abort|timeout/i.test(detail)) throw new SignatureError(504, `The signature download timed out after ${Math.round(timeoutMs / 1000)} seconds.`);
      throw new SignatureError(502, `The signature mirror could not be reached: ${detail}`);
    }
    if (response.status >= 300 && response.status < 400) {
      const location = response.headers.get("location");
      if (!location) throw new SignatureError(502, "The signature mirror redirected without a location.");
      current = validateSignatureUrl(new URL(location, current).toString(), { allowHttp: options.allowHttp });
      continue;
    }
    if (!response.ok) {
      const hint = response.status === 403
        ? " The official ClamAV mirror rejected the request. Retry with the ClamAV User-Agent, install freshclam on the server, or use an internal mirror."
        : "";
      throw new SignatureError(502, `The signature mirror returned HTTP ${response.status}.${hint}`);
    }
    return readCapped(response, maxBytes);
  }
  throw new SignatureError(502, "The signature mirror redirected too many times.");
}

async function pinAddresses(hostname: string, lookupImpl: (hostname: string) => Promise<{ address: string }[]>): Promise<string[]> {
  if (isIP(hostname)) {
    if (isBlockedAddress(hostname)) throw new SignatureError(400, "That signature address is not allowed.");
    return [hostname];
  }
  let records: { address: string }[] = [];
  try {
    records = await lookupImpl(hostname);
  } catch {
    throw new SignatureError(502, "The signature host could not be resolved.");
  }
  if (records.length === 0 || records.some((record) => isBlockedAddress(record.address))) {
    throw new SignatureError(400, "That signature address is not allowed.");
  }
  return records.map((record) => record.address);
}

type DownloadResponse = {
  status: number;
  ok: boolean;
  headers: { get(name: string): string | null };
  body?: { getReader(): { read(): Promise<{ done: boolean; value?: Uint8Array }>; cancel(): Promise<void> } } | null;
  arrayBuffer(): Promise<ArrayBuffer>;
};

async function readCapped(response: DownloadResponse, maxBytes: number): Promise<Buffer> {
  const reader = response.body?.getReader();
  if (!reader) {
    const bytes = Buffer.from(await response.arrayBuffer());
    if (bytes.length > maxBytes) throw new SignatureError(413, "That signature bundle is too large.");
    return bytes;
  }
  const chunks: Buffer[] = [];
  let total = 0;
  for (;;) {
    const step = await reader.read();
    if (step.done) break;
    const chunk = step.value ?? new Uint8Array();
    total += chunk.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      throw new SignatureError(413, "That signature bundle is too large.");
    }
    chunks.push(Buffer.from(chunk));
  }
  return Buffer.concat(chunks);
}

export function fileNameFromUrl(url: URL, engine: SignatureEngine): string {
  try {
    const base = safeFileName(decodeURIComponent(url.pathname.split("/").pop() || ""));
    if (extensionAllowed(engine, base)) return base;
  } catch {
    // Fall through to a fixed name when the URL has no usable file name.
  }
  return engine === "yara" ? "rules.yar" : "daily.cvd";
}

export function listSignatureRecords(store: Store, tenantId: string): SignatureRecord[] {
  return store.listRecords(tenantId, SIGNATURE_KIND).map((row) => normalizeRecord(row.id, row.tenantId, row.json)).filter((row): row is SignatureRecord => Boolean(row));
}

function normalizeRecord(id: string, tenantId: string, json: unknown): SignatureRecord | undefined {
  if (!json || typeof json !== "object") return undefined;
  const row = json as Partial<SignatureRecord>;
  if (row.tenantId !== tenantId || row.id !== id) return undefined;
  if (row.engine !== "clamav" && row.engine !== "yara") return undefined;
  if (row.source !== "url" && row.source !== "upload" && row.source !== "cli" && row.source !== "online") return undefined;
  if (!row.sha256 || !/^[0-9a-f]{64}$/.test(row.sha256)) return undefined;
  return {
    id,
    tenantId,
    engine: row.engine,
    version: String(row.version || "").slice(0, 80),
    publishedAt: String(row.publishedAt || ""),
    importedAt: String(row.importedAt || ""),
    importedBy: String(row.importedBy || "").slice(0, 80),
    source: row.source,
    sha256: row.sha256,
    sizeBytes: Number(row.sizeBytes) || 0,
    active: Boolean(row.active),
    fileName: String(row.fileName || "bundle.bin").slice(0, 80),
  };
}

export function ageHours(iso: string, now = Date.now()): number {
  const parsed = Date.parse(iso);
  if (!Number.isFinite(parsed)) return -1;
  return Math.max(0, Math.floor((now - parsed) / 3_600_000));
}

export function toPublic(row: SignatureRecord, now = Date.now()): PublicSignature {
  return {
    id: row.id,
    tenantId: row.tenantId,
    engine: row.engine,
    version: row.version,
    publishedAt: row.publishedAt,
    importedAt: row.importedAt,
    importedBy: row.importedBy,
    source: row.source,
    sha256: row.sha256,
    sizeBytes: row.sizeBytes,
    active: row.active,
    ageHours: ageHours(row.publishedAt, now),
  };
}

export function signatureBoard(rows: SignatureRecord[], endpoints: Endpoint[], now = Date.now()) {
  const history = rows.map((row) => toPublic(row, now)).sort((a, b) => b.importedAt.localeCompare(a.importedAt));
  const clamav = history.find((row) => row.active && row.engine === "clamav") || null;
  const yara = history.find((row) => row.active && row.engine === "yara") || null;
  const active = clamav || yara;
  const enrolled = endpoints.filter(trackedEndpoint);
  const engines = {
    clamav: engineSync(clamav, enrolled, "clamav"),
    yara: engineSync(yara, enrolled, "yara"),
  };
  let synced = 0;
  let stale = 0;
  const required = [clamav, yara].filter((row): row is PublicSignature => Boolean(row));
  for (const endpoint of enrolled) {
    const ready = required.length > 0 && required.every((row) => reportedHash(endpoint, row.engine) === row.sha256);
    if (ready) synced += 1;
    else stale += 1;
  }
  return { active, yara, history, synced, stale, enrolled: enrolled.length, engines };
}

function reportedHash(endpoint: Endpoint, engine: SignatureEngine): string {
  return engine === "yara" ? endpoint.appliedYaraSha256 || "" : endpoint.appliedSignatureSha256 || "";
}

function engineSync(active: PublicSignature | null, endpoints: Endpoint[], engine: SignatureEngine) {
  if (!active) return { active: false, synced: 0, stale: 0 };
  let synced = 0;
  let stale = 0;
  for (const endpoint of endpoints) {
    if (reportedHash(endpoint, engine) === active.sha256) synced += 1;
    else stale += 1;
  }
  return { active: true, synced, stale, sha256: active.sha256 };
}

export function agentNotices(rows: SignatureRecord[]): { signatures: AgentSignatureNotice | null; yaraSignatures: AgentSignatureNotice | null } {
  const active = rows.filter((row) => row.active);
  const clam = active.find((row) => row.engine === "clamav");
  const yara = active.find((row) => row.engine === "yara");
  const primary = clam || yara || null;
  const extra = clam && yara ? yara : null;
  return { signatures: primary ? notice(primary) : null, yaraSignatures: extra ? notice(extra) : null };
}

function notice(row: SignatureRecord): AgentSignatureNotice {
  return {
    id: row.id,
    engine: row.engine,
    version: row.version,
    sha256: row.sha256,
    publishedAt: row.publishedAt,
    sizeBytes: row.sizeBytes,
    path: `/api/v1/agent/signatures/${row.id}`,
  };
}

export function trackedEndpoint(endpoint: Endpoint): boolean {
  return !endpoint.revokedAt && (endpoint.intune !== "not_enrolled" || Boolean(endpoint.certFingerprint) || Boolean(endpoint.tokenHash));
}
