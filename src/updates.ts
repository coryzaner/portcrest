import { createHash } from "node:crypto";
import { existsSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import { loadProduct } from "./product.js";
import { signCanonical } from "./signing.js";

export const UPDATE_BINARY_PATHS = {
  agent: "/api/v1/agent/update/binary/agent",
  tray: "/api/v1/agent/update/binary/tray",
} as const;

export type UpdateBinaryName = "agent" | "tray";
export type RolloutMode = "auto" | "manual" | "paused";
export type UpdateStatus = "up_to_date" | "pending" | "downloading" | "applying" | "succeeded" | "failed" | "rolled_back";

export type UpdateBinaryMeta = {
  name: string;
  sha256: string;
  size: number;
  path: string;
};

export type UpdateManifestBody = {
  targetVersion: string;
  rolloutMode: RolloutMode;
  binaries: { agent: UpdateBinaryMeta; tray: UpdateBinaryMeta };
  minVersion?: string;
  forceUpdate?: boolean;
  requestedAt?: string;
  desiredVersion?: string;
  endpointId?: string;
};

export type SignedUpdateManifest = UpdateManifestBody & {
  signed: string;
  signature: string;
  signingKey: string;
};

type HashCache = { mtimeMs: number; size: number; sha256: string };
const hashCache = new Map<string, HashCache>();

const FILE_FOR: Record<UpdateBinaryName, string> = {
  agent: "usbcontrol-agent.exe",
  tray: "PortCrest-Tray.exe",
};

export function downloadsDir(cwd = process.cwd(), env: NodeJS.ProcessEnv = process.env): string {
  const configured = (env.PORTCREST_DOWNLOADS_DIR || "").trim();
  const candidates = [
    configured,
    "/var/lib/usb-control/downloads",
    path.join(cwd, "public/downloads"),
    path.join(cwd, ".next/standalone/public/downloads"),
  ].filter(Boolean);
  return candidates.find((candidate) => existsSync(candidate)) || configured || path.join(cwd, "public/downloads");
}

export function safeUpdateBinaryName(name: string): string {
  if (name === "agent" || name === "tray") return FILE_FOR[name];
  throw new Error("That update binary name was rejected.");
}

export function agentUpdatePath(pathname: string): string | undefined {
  const aliases: Record<string, string> = {
    "/v1/agent/update/manifest": "/api/v1/agent/update/manifest",
    "/gateway/v1/update/manifest": "/api/v1/agent/update/manifest",
    "/v1/agent/update/binary/agent": "/api/v1/agent/update/binary/agent",
    "/v1/agent/update/binary/tray": "/api/v1/agent/update/binary/tray",
    "/gateway/v1/update/binary/agent": "/api/v1/agent/update/binary/agent",
    "/gateway/v1/update/binary/tray": "/api/v1/agent/update/binary/tray",
  };
  if (pathname === "/api/v1/agent/update/manifest" || pathname.startsWith("/api/v1/agent/update/binary/")) return pathname;
  return aliases[pathname];
}

export function cachedSha256(file: string): { sha256: string; size: number; mtimeMs: number } {
  const stat = statSync(file);
  const hit = hashCache.get(file);
  if (hit && hit.mtimeMs === stat.mtimeMs && hit.size === stat.size) {
    return { sha256: hit.sha256, size: hit.size, mtimeMs: hit.mtimeMs };
  }
  const bytes = readFileSync(file);
  const sha256 = createHash("sha256").update(bytes).digest("hex");
  const next = { mtimeMs: stat.mtimeMs, size: stat.size, sha256 };
  hashCache.set(file, next);
  return next;
}

export function readUpdateBinary(name: string, dir = downloadsDir()): { fileName: string; bytes: Buffer; sha256: string; size: number } {
  const fileName = safeUpdateBinaryName(name);
  const file = path.join(dir, fileName);
  if (!existsSync(file)) throw new Error("The update binary is not available on this server.");
  const bytes = readFileSync(file);
  if (bytes.length < 64 || bytes[0] !== 0x4d || bytes[1] !== 0x5a) {
    throw new Error("The update binary on this server is not a Windows executable.");
  }
  const hashed = cachedSha256(file);
  return { fileName, bytes, sha256: hashed.sha256, size: hashed.size };
}

function binaryMeta(kind: UpdateBinaryName, dir: string): UpdateBinaryMeta {
  const fileName = FILE_FOR[kind];
  const file = path.join(dir, fileName);
  if (!existsSync(file)) {
    return { name: fileName, sha256: "", size: 0, path: UPDATE_BINARY_PATHS[kind] };
  }
  const hashed = cachedSha256(file);
  return { name: fileName, sha256: hashed.sha256, size: hashed.size, path: UPDATE_BINARY_PATHS[kind] };
}

export function rolloutMode(autoUpdateEnabled: boolean, paused: boolean): RolloutMode {
  if (paused) return "paused";
  return autoUpdateEnabled ? "auto" : "manual";
}

export function buildUpdateManifest(input: {
  tenantId: string;
  endpointId: string;
  autoUpdateEnabled: boolean;
  paused: boolean;
  targetVersion: string;
  desiredVersion: string;
  updateRequestedAt: string;
  minVersion: string;
  dir?: string;
}): UpdateManifestBody {
  const dir = input.dir || downloadsDir();
  const forceUpdate = Boolean(input.updateRequestedAt) || Boolean(input.desiredVersion);
  const body: UpdateManifestBody = {
    targetVersion: input.targetVersion || loadProduct().version,
    rolloutMode: rolloutMode(input.autoUpdateEnabled, input.paused),
    binaries: {
      agent: binaryMeta("agent", dir),
      tray: binaryMeta("tray", dir),
    },
    endpointId: input.endpointId,
  };
  if (input.minVersion) body.minVersion = input.minVersion;
  if (forceUpdate) {
    body.forceUpdate = true;
    body.desiredVersion = input.desiredVersion || body.targetVersion;
    if (input.updateRequestedAt) body.requestedAt = input.updateRequestedAt;
  }
  return body;
}

export function signUpdateManifest(body: UpdateManifestBody): SignedUpdateManifest {
  return { ...body, ...signCanonical(body) };
}

export function publicUpdateLabel(input: {
  agentVersion: string;
  trayVersion?: string;
  targetVersion: string;
  updateStatus?: string;
}): "Up to date" | "Update available" | "Updating" | "Failed" | "Rolled back" {
  const status = (input.updateStatus || "").toLowerCase();
  if (status === "failed") return "Failed";
  if (status === "rolled_back") return "Rolled back";
  if (status === "pending" || status === "downloading" || status === "applying") return "Updating";
  const agentCurrent = input.agentVersion === input.targetVersion;
  const trayCurrent = !input.trayVersion || input.trayVersion === input.targetVersion;
  if (agentCurrent && trayCurrent) return "Up to date";
  return "Update available";
}

export const UPDATE_STATUSES: UpdateStatus[] = ["up_to_date", "pending", "downloading", "applying", "succeeded", "failed", "rolled_back"];

export function normalizeUpdateStatus(value: string): UpdateStatus | "" {
  const status = value.trim().toLowerCase().replace(/-/g, "_");
  return (UPDATE_STATUSES as string[]).includes(status) ? status as UpdateStatus : "";
}
