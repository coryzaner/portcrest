import { allowedTenants } from "./auth.js";
import { adMode, readAdGroups, readAdUsers, sidFromText, type AdBind } from "./ad.js";
import { nowIso } from "./ids.js";
import { isSampleDirectory, sampleSnapshot } from "./seed.js";
import type { DirectoryGroup, DirectorySnapshot, DirectoryUser } from "./store.js";

export type GraphMode = "sample" | "live";

export function graphTenantAllowed(tenant: string): boolean {
  if (!tenant) return false;
  if (allowedTenants().has(tenant)) return true;
  return allowedTenants().size === 0 && /^[0-9a-fA-F-]{36}$/.test(tenant);
}

export function graphConfigured(): boolean {
  const id = process.env.ENTRA_GRAPH_CLIENT_ID || process.env.ENTRA_CLIENT_ID;
  const secret = process.env.ENTRA_GRAPH_CLIENT_SECRET || process.env.ENTRA_CLIENT_SECRET;
  return Boolean(id && secret);
}

export function graphMode(stage: "preview" | "production", entraTenantId: string): GraphMode {
  if (stage === "preview") return "sample";
  if (!graphConfigured()) return "sample";
  if (!entraTenantId || isSampleDirectory(entraTenantId)) return "sample";
  return "live";
}

export async function syncDirectory(entraTenantId: string, mode: GraphMode, adBaseDn = "", adBind?: AdBind): Promise<DirectorySnapshot> {
  if (mode === "sample") return sampleDirectory(entraTenantId);
  return liveMerge(entraTenantId, adBaseDn, adBind);
}

async function liveMerge(entraTenantId: string, adBaseDn: string, adBind?: AdBind): Promise<DirectorySnapshot> {
  const groups: DirectoryGroup[] = [];
  const users: DirectoryUser[] = [];
  let intuneDevices: DirectorySnapshot["intuneDevices"] = [];
  let entraError: Error | undefined;
  let adError: Error | undefined;
  if (entraTenantId && !isSampleDirectory(entraTenantId) && graphConfigured()) {
    try {
      const entra = await liveDirectory(entraTenantId);
      groups.push(...entra.groups);
      users.push(...(entra.users || []));
      intuneDevices = entra.intuneDevices;
    } catch (error) {
      entraError = error instanceof Error ? error : new Error("Microsoft Graph could not be reached.");
    }
  }
  if (adMode("production", adBaseDn, adBind) === "live") {
    try {
      groups.push(...await readAdGroups(adBaseDn, adBind));
    } catch (error) {
      adError = error instanceof Error ? error : new Error("Active Directory could not be reached.");
    }
    try {
      users.push(...await readAdUsers(adBaseDn, adBind));
    } catch {
      // Groups can still sync. People stay unresolved until a later sync returns users.
    }
  }
  if (groups.length === 0 && intuneDevices.length === 0 && users.length === 0 && (entraError || adError)) throw entraError || adError;
  return { source: "live", syncedAt: nowIso(), entraTenantId, groups, intuneDevices, users: dedupeUsers(users) };
}

function sampleDirectory(entraTenantId: string): DirectorySnapshot {
  return sampleSnapshot(entraTenantId);
}

async function liveDirectory(entraTenantId: string): Promise<DirectorySnapshot> {
  const token = await clientToken(entraTenantId);
  const groups = await graphGetAll<{ id: string; displayName?: string; description?: string }>(
    token,
    "https://graph.microsoft.com/v1.0/groups?$filter=securityEnabled%20eq%20true&$select=id,displayName,description&$top=100",
  );
  const mapped = [];
  for (const group of groups.slice(0, 50)) {
    const members = await graphGetAll<{ id: string }>(token, `https://graph.microsoft.com/v1.0/groups/${encodeURIComponent(group.id)}/members?$select=id&$top=200`);
    mapped.push({
      id: group.id,
      name: group.displayName || "Unnamed group",
      description: group.description || "",
      memberIds: members.map((member) => member.id),
      source: "entra" as const,
    });
  }
  let users: DirectoryUser[] = [];
  try {
    const people = await graphGetAll<{ id: string; userPrincipalName?: string; displayName?: string; onPremisesSecurityIdentifier?: string | null; onPremisesSamAccountName?: string | null }>(
      token,
      "https://graph.microsoft.com/v1.0/users?$select=id,userPrincipalName,displayName,onPremisesSecurityIdentifier,onPremisesSamAccountName&$top=100",
    );
    users = people.slice(0, 500).flatMap((person) => {
      const upn = (person.userPrincipalName || "").trim();
      const sid = sidFromText(person.onPremisesSecurityIdentifier || "");
      if (!person.id || (!upn && !sid)) return [];
      return [{ id: person.id, upn, sid, name: person.displayName || upn || person.id, objectId: person.id, sam: (person.onPremisesSamAccountName || "").trim() }];
    });
  } catch {
    users = [];
  }
  const risk = await readRiskyUsers(token);
  const riskById = new Map(risk.users.map((row) => [row.id.toLowerCase(), row]));
  for (const user of users) {
    if (risk.warning) {
      user.riskLevel = "unknown";
      user.riskState = "unknown";
      continue;
    }
    const found = riskById.get(user.id.toLowerCase()) || riskById.get(user.upn.toLowerCase());
    user.riskLevel = found?.riskLevel || "none";
    user.riskState = found?.riskState || "none";
  }
  for (const user of users.slice(0, 100)) {
    const manager = await readManager(token, user.objectId || user.id);
    if (!manager) continue;
    user.managerObjectId = manager.id;
    user.managerUpn = manager.upn;
  }
  const devices = await graphGetAll<{
    id: string;
    deviceName?: string;
    complianceState?: string;
    operatingSystem?: string;
    azureADDeviceId?: string;
    userPrincipalName?: string;
    enrolledDateTime?: string;
    lastSyncDateTime?: string;
  }>(token, "https://graph.microsoft.com/v1.0/deviceManagement/managedDevices?$select=id,deviceName,complianceState,operatingSystem,azureADDeviceId,userPrincipalName,enrolledDateTime,lastSyncDateTime&$top=100");
  return {
    source: "live",
    syncedAt: nowIso(),
    entraTenantId,
    groups: mapped,
    users,
    intuneDevices: devices.map((device) => ({
      id: device.id,
      name: device.deviceName || "Unnamed computer",
      compliance: compliance(device.complianceState),
      os: device.operatingSystem || "",
      entraDeviceId: device.azureADDeviceId || "",
      user: device.userPrincipalName || "",
      enrolledAt: device.enrolledDateTime || "",
      lastSync: device.lastSyncDateTime || "",
    })),
    riskStatus: risk.warning ? "unknown" : "ok",
    riskWarning: risk.warning,
  };
}

function dedupeUsers(users: DirectoryUser[]): DirectoryUser[] {
  const seen = new Set<string>();
  const out: DirectoryUser[] = [];
  for (const user of users) {
    const key = (user.sid || user.objectId || user.upn || user.id).toLowerCase();
    if (!key || seen.has(key)) continue;
    seen.add(key);
    out.push(user);
  }
  return out;
}

function compliance(value: string | undefined): "compliant" | "noncompliant" | "unknown" {
  const text = (value || "").toLowerCase();
  if (text === "compliant") return "compliant";
  if (text === "noncompliant") return "noncompliant";
  return "unknown";
}

export async function graphAccessToken(tenant: string): Promise<string> {
  return clientToken(tenant);
}

async function clientToken(tenant: string): Promise<string> {
  if (!graphTenantAllowed(tenant)) throw new Error("Directory sync stays on the Microsoft tenant configured for this server.");
  const body = new URLSearchParams({
    client_id: process.env.ENTRA_GRAPH_CLIENT_ID || process.env.ENTRA_CLIENT_ID || "",
    client_secret: process.env.ENTRA_GRAPH_CLIENT_SECRET || process.env.ENTRA_CLIENT_SECRET || "",
    scope: "https://graph.microsoft.com/.default",
    grant_type: "client_credentials",
  });
  const response = await fetch(`https://login.microsoftonline.com/${encodeURIComponent(tenant)}/oauth2/v2.0/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body,
  });
  const payload = await response.json().catch(() => ({})) as { access_token?: string; error?: string };
  if (!response.ok || !payload.access_token) {
    throw new Error(payload.error || `Microsoft Graph sign-in failed (${response.status}). Check admin consent for this tenant.`);
  }
  return payload.access_token;
}

async function graphGetAll<T>(token: string, firstUrl: string): Promise<T[]> {
  const out: T[] = [];
  let url: string | undefined = firstUrl;
  for (let page = 0; page < 5 && url; page++) {
    const response = await fetch(url, { headers: { authorization: `Bearer ${token}`, accept: "application/json" } });
    const payload = await response.json().catch(() => ({})) as { value?: T[]; "@odata.nextLink"?: string; error?: { code?: string; message?: string } };
    if (!response.ok) {
      const code = payload.error?.code || String(response.status);
      throw new Error(`Microsoft Graph returned ${code}. The app needs the application permissions listed in docs/ENTRA.md, with admin consent.`);
    }
    out.push(...(payload.value || []));
    url = graphNextLink(payload["@odata.nextLink"]);
  }
  return out;
}

export function graphNextLink(value: string | undefined): string | undefined {
  if (!value) return undefined;
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw new Error("Microsoft Graph returned a link this server will not follow.");
  }
  if (parsed.protocol !== "https:" || parsed.hostname !== "graph.microsoft.com") {
    throw new Error("Microsoft Graph returned a link this server will not follow.");
  }
  return parsed.toString();
}

export async function memberOfGroup(entraTenantId: string, groupId: string, memberId: string, mode: GraphMode, adBaseDn = "", email = ""): Promise<boolean> {
  if (!groupId) return false;
  const wanted = new Set([memberId, email].map((value) => value.trim().toLowerCase()).filter(Boolean));
  if (wanted.size === 0) return false;
  const directory = await syncDirectory(entraTenantId, mode, adBaseDn);
  const group = directory.groups.find((item) => item.id === groupId);
  return Boolean(group?.memberIds.some((id) => wanted.has(id.toLowerCase())));
}

export type RiskReading = { id: string; riskLevel: string; riskState: string };

/** Identity Protection. A missing permission or license is unknown, not a silent allow. */
export function interpretRiskyUsers(status: number, body: unknown): { users: RiskReading[]; warning: string } {
  if (status === 403 || status === 401) {
    return { users: [], warning: "Identity Protection risk is unknown. The app needs IdentityRiskyUser.Read.All, and the tenant needs the license that exposes risky users." };
  }
  if (status >= 400) {
    return { users: [], warning: "Identity Protection risk is unknown because Microsoft Graph did not return risky users." };
  }
  const rows = Array.isArray((body as { value?: unknown })?.value) ? (body as { value: unknown[] }).value : [];
  const users = rows.flatMap((row) => {
    const item = row as { id?: string; userPrincipalName?: string; riskLevel?: string; riskState?: string };
    const id = (item.id || item.userPrincipalName || "").trim();
    if (!id) return [];
    return [{ id, riskLevel: normalizeRisk(item.riskLevel), riskState: (item.riskState || "").trim().toLowerCase() || "unknown" }];
  });
  return { users, warning: "" };
}

export function interpretManager(status: number, body: unknown): { id: string; upn: string } | null {
  if (status === 404 || status >= 400) return null;
  const item = body as { id?: string; userPrincipalName?: string };
  if (!item?.id) return null;
  return { id: item.id, upn: (item.userPrincipalName || "").trim() };
}

function normalizeRisk(value: string | undefined): string {
  const text = (value || "").trim().toLowerCase();
  if (text === "low" || text === "medium" || text === "high" || text === "none" || text === "hidden") return text === "hidden" ? "unknown" : text;
  return "unknown";
}

export async function readRiskyUsers(token: string): Promise<{ users: RiskReading[]; warning: string }> {
  try {
    const response = await fetch("https://graph.microsoft.com/v1.0/identityProtection/riskyUsers?$select=id,userPrincipalName,riskLevel,riskState&$top=100", {
      headers: { authorization: `Bearer ${token}`, accept: "application/json" },
    });
    const body = await response.json().catch(() => ({}));
    return interpretRiskyUsers(response.status, body);
  } catch {
    return { users: [], warning: "Identity Protection risk is unknown because Microsoft Graph could not be reached." };
  }
}

export async function readManager(token: string, userId: string): Promise<{ id: string; upn: string } | null> {
  try {
    const response = await fetch(`https://graph.microsoft.com/v1.0/users/${encodeURIComponent(userId)}/manager?$select=id,userPrincipalName`, {
      headers: { authorization: `Bearer ${token}`, accept: "application/json" },
    });
    const body = await response.json().catch(() => ({}));
    return interpretManager(response.status, body);
  } catch {
    return null;
  }
}
