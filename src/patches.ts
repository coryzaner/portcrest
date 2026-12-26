import { createHash, randomUUID } from "node:crypto";
import { csvCell } from "./csv.js";

export const PATCH_INVENTORY_KIND = "patch-inventory";
export const PATCH_PACKAGE_KIND = "patch-package";
export const PATCH_JOB_KIND = "patch-job";
export const PATCH_RESULT_KIND = "patch-job-result";
export const PATCH_EXEC_KIND = "patch-job-exec";
export const PATCH_SETTINGS_KIND = "patch-settings";

export const WINGET_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{1,127}$/;
export const PACKAGE_EXT = new Set([".msi", ".exe", ".msix", ".msixbundle"]);
export const STORED_NAME = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.(msi|exe|msix|msixbundle)$/;
export const INSTALL_ARG = /^[A-Za-z0-9_./:=+@%-]{1,128}$/;
const SHELL_NAMES = new Set(["cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe", "bash", "sh", "wscript", "cscript", "msiexec", "msiexec.exe"]);

export type PatchSeverity = "Critical" | "Important" | "Moderate" | "Low" | "Unknown";

export type InstalledApp = {
  name: string;
  version: string;
  publisher: string;
  installedAt: string;
  productCode: string;
  uninstall: string;
};

export type OsUpdate = {
  kb: string;
  title: string;
  severity: PatchSeverity;
  rebootRequired: boolean;
  publishedAt: string;
};

export type WingetUpgrade = {
  id: string;
  name: string;
  version: string;
  available: string;
};

export type PatchInventoryInput = {
  apps?: InstalledApp[];
  osUpdates?: OsUpdate[];
  winget?: WingetUpgrade[];
  rebootPending?: boolean;
  collectedAt?: string;
};

export type PatchInventory = {
  endpointId: string;
  hostname: string;
  apps: InstalledApp[];
  osUpdates: OsUpdate[];
  winget: WingetUpgrade[];
  rebootPending: boolean;
  collectedAt: string;
  missingCriticalPatches: number;
  missingImportantPatches: number;
  oldestCriticalPatchDays: number;
  outdatedApps: number;
};

export type PatchPosture = {
  missingCriticalPatches: number;
  missingImportantPatches: number;
  oldestCriticalPatchDays: number;
  rebootPending: boolean;
};

export type PatchPackage = {
  id: string;
  tenantId: string;
  name: string;
  originalName: string;
  storedName: string;
  extension: ".msi" | ".exe" | ".msix" | ".msixbundle";
  sha256: string;
  size: number;
  silentArgs: string[];
  successExitCodes: number[];
  createdAt: string;
  createdBy: string;
  catalogId?: string;
  sourceUrl?: string;
};

export type PatchJobTarget =
  | { kind: "endpoint"; endpointId: string }
  | { kind: "group"; groupId: string }
  | { kind: "ring"; ring: "Pilot" | "Broad" | "All" }
  | { kind: "all" };

export type MaintenanceWindow = { days: number[]; startHour: number; endHour: number };

export type PatchJob = {
  id: string;
  tenantId: string;
  kind: "scan" | "patch" | "package";
  mode: "winget" | "wua" | "package" | "scan";
  packageIds: string[];
  kbs: string[];
  packageId: string;
  target: PatchJobTarget;
  maintenance: MaintenanceWindow | null;
  status: "queued" | "running" | "completed" | "partial_failure" | "failed";
  createdAt: string;
  createdBy: string;
  ring: "Pilot" | "Broad" | "All" | "";
};

export type PatchSettings = {
  maxDeferHours: number;
  maxDeferrals: number;
  rebootDeferralHours: number[];
  rings: { Pilot: string[]; Broad: string[]; All: string[] };
};

export function defaultPatchSettings(): PatchSettings {
  return { maxDeferHours: 4, maxDeferrals: 3, rebootDeferralHours: [1, 4], rings: { Pilot: [], Broad: [], All: [] } };
}

export function assertWingetId(value: string): string {
  const id = String(value || "").trim();
  if (!WINGET_ID.test(id)) throw new Error("That winget package id was rejected.");
  return id;
}

export function parseInstallArgv(input: unknown): string[] {
  const raw = Array.isArray(input)
    ? input.map((item) => String(item))
    : String(input || "").trim() ? String(input).trim().split(/\s+/) : [];
  return assertSafeInstallArgv(raw);
}

export function assertSafeInstallArgv(args: string[]): string[] {
  if (args.length > 32) throw new Error("Use 32 silent install arguments or fewer.");
  const out: string[] = [];
  for (const item of args) {
    const arg = String(item || "").trim();
    if (!arg) continue;
    const lower = arg.toLowerCase();
    if (SHELL_NAMES.has(lower) || lower === "/c" || lower === "-c" || lower === "-command" || lower === "/k") {
      throw new Error("Silent install arguments cannot invoke a shell.");
    }
    if (!INSTALL_ARG.test(arg) || /[&|;<>$`]/.test(arg)) throw new Error("That install argument was rejected.");
    out.push(arg);
  }
  return out;
}

export function packageExtension(filename: string): ".msi" | ".exe" | ".msix" | ".msixbundle" {
  const lower = String(filename || "").trim().toLowerCase();
  if (lower.endsWith(".msi")) return ".msi";
  if (lower.endsWith(".msixbundle")) return ".msixbundle";
  if (lower.endsWith(".msix")) return ".msix";
  if (lower.endsWith(".exe")) return ".exe";
  throw new Error("Upload an .msi, .exe, .msix, or .msixbundle installer.");
}

export function packageFileName(id: string, extension: string): string {
  if (/[\\/]|\.\./.test(id)) throw new Error("That package id was rejected.");
  const ext = extension.startsWith(".") ? extension.toLowerCase() : `.${extension.toLowerCase()}`;
  if (!PACKAGE_EXT.has(ext)) throw new Error("That package type was rejected.");
  return `${randomUUID()}${ext}`;
}

export function assertStoredName(name: string): string {
  const value = String(name || "").trim().toLowerCase();
  if (!STORED_NAME.test(value) || value.includes("..") || value.includes("/") || value.includes("\\")) {
    throw new Error("That package file name was rejected.");
  }
  return value;
}

export function verifyPackageHash(bytes: Buffer, expected: string): boolean {
  const actual = createHash("sha256").update(bytes).digest("hex");
  const want = String(expected || "").trim().toLowerCase();
  return /^[0-9a-f]{64}$/.test(want) && actual === want;
}

function severityOf(value: string): PatchSeverity {
  const text = String(value || "").trim().toLowerCase();
  if (text === "critical") return "Critical";
  if (text === "important") return "Important";
  if (text === "moderate") return "Moderate";
  if (text === "low") return "Low";
  return "Unknown";
}

function clip(value: string, max: number): string {
  return String(value || "").trim().slice(0, max);
}

export function normalizeInventory(input: PatchInventoryInput, now = Date.now()): Omit<PatchInventory, "endpointId" | "hostname"> {
  const apps = (input.apps || []).slice(0, 2000).map((app) => ({
    name: clip(app.name, 180),
    version: clip(app.version, 80),
    publisher: clip(app.publisher, 180),
    installedAt: clip(app.installedAt, 40),
    productCode: clip(app.productCode, 80),
    uninstall: clip(app.uninstall, 260),
  })).filter((app) => app.name);
  const osUpdates = (input.osUpdates || []).slice(0, 500).map((row) => ({
    kb: clip(row.kb, 32).toUpperCase().replace(/^KB/, "KB"),
    title: clip(row.title, 240),
    severity: severityOf(row.severity),
    rebootRequired: Boolean(row.rebootRequired),
    publishedAt: clip(row.publishedAt, 40),
  })).filter((row) => row.kb || row.title);
  const winget = (input.winget || []).slice(0, 500).map((row) => ({
    id: clip(row.id, 128),
    name: clip(row.name, 180),
    version: clip(row.version, 80),
    available: clip(row.available, 80),
  })).filter((row) => row.id && WINGET_ID.test(row.id));
  const missingCritical = osUpdates.filter((row) => row.severity === "Critical");
  const oldest = missingCritical.reduce((max, row) => {
    const published = Date.parse(row.publishedAt);
    if (!Number.isFinite(published)) return max;
    return Math.max(max, Math.floor((now - published) / 86_400_000));
  }, 0);
  return {
    apps,
    osUpdates,
    winget,
    rebootPending: Boolean(input.rebootPending) || osUpdates.some((row) => row.rebootRequired),
    collectedAt: clip(input.collectedAt || new Date(now).toISOString(), 40),
    missingCriticalPatches: missingCritical.length,
    missingImportantPatches: osUpdates.filter((row) => row.severity === "Important").length,
    oldestCriticalPatchDays: oldest,
    outdatedApps: winget.length,
  };
}

export function patchPostureFlags(inventory: Pick<PatchInventory, "missingCriticalPatches" | "missingImportantPatches" | "oldestCriticalPatchDays" | "rebootPending">, options: { criticalOverdueDays?: number } = {}): string[] {
  const flags: string[] = [];
  if (inventory.missingCriticalPatches > 0) flags.push("missing-critical-patches");
  if (inventory.missingImportantPatches > 0) flags.push("missing-important-patches");
  const overdue = options.criticalOverdueDays ?? 7;
  if (inventory.missingCriticalPatches > 0 && inventory.oldestCriticalPatchDays > overdue) flags.push("critical-patches-overdue");
  if (inventory.rebootPending) flags.push("reboot-pending");
  return flags;
}

export function fleetPatchOverview(rows: { hostname: string; inventory: Pick<PatchInventory, "missingCriticalPatches" | "missingImportantPatches" | "outdatedApps" | "rebootPending"> }[]) {
  const endpoints = rows.length;
  const missingCritical = rows.filter((row) => row.inventory.missingCriticalPatches > 0).length;
  const missingImportant = rows.filter((row) => row.inventory.missingImportantPatches > 0).length;
  const outdated = rows.filter((row) => row.inventory.outdatedApps > 0).length;
  const pendingReboots = rows.filter((row) => row.inventory.rebootPending).length;
  const compliant = rows.filter((row) => row.inventory.missingCriticalPatches === 0 && row.inventory.missingImportantPatches === 0 && row.inventory.outdatedApps === 0).length;
  return {
    endpoints,
    missingCritical,
    missingImportant,
    outdatedApps: outdated,
    pendingReboots,
    compliancePercent: endpoints === 0 ? 100 : Math.round((compliant / endpoints) * 100),
  };
}

export function softwareInventoryRows(inventories: PatchInventory[]) {
  const rows: { hostname: string; endpointId: string; name: string; version: string; publisher: string; installedAt: string; productCode: string }[] = [];
  for (const inventory of inventories) {
    for (const app of inventory.apps) {
      rows.push({
        hostname: inventory.hostname,
        endpointId: inventory.endpointId,
        name: app.name,
        version: app.version,
        publisher: app.publisher,
        installedAt: app.installedAt,
        productCode: app.productCode,
      });
    }
  }
  return rows;
}

export function inventoryCsv(rows: { hostname: string; name: string; version: string; publisher: string; installedAt: string; productCode: string }[]): string {
  const header = ["hostname", "name", "version", "publisher", "installedAt", "productCode"];
  const lines = [header.join(",")];
  for (const row of rows) {
    lines.push([row.hostname, row.name, row.version, row.publisher, row.installedAt, row.productCode].map((value) => csvCell(value)).join(","));
  }
  return `${lines.join("\r\n")}\r\n`;
}

export function inMaintenanceWindow(window: MaintenanceWindow | null | undefined, now = new Date()): boolean {
  if (!window) return true;
  const days = window.days?.length ? window.days : [0, 1, 2, 3, 4, 5, 6];
  if (!days.includes(now.getDay())) return false;
  const hour = now.getHours();
  const start = Math.max(0, Math.min(23, Math.round(window.startHour)));
  const end = Math.max(0, Math.min(24, Math.round(window.endHour)));
  if (start === end) return true;
  if (start < end) return hour >= start && hour < end;
  return hour >= start || hour < end;
}

export function successExitCodes(input: unknown): number[] {
  const raw = Array.isArray(input) ? input : [0, 3010];
  const codes = raw.map((item) => Number(item)).filter((item) => Number.isInteger(item) && item >= 0 && item <= 65535);
  return codes.length ? [...new Set(codes)].slice(0, 16) : [0, 3010];
}
