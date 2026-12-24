import { graphAccessToken, graphConfigured, graphMode, graphNextLink } from "./graph.js";
import { nowIso } from "./ids.js";
import { isSampleDirectory } from "./seed.js";

export const PURVIEW_GRAPH_PERMISSION = "InformationProtectionPolicy.Read.All";
export const PURVIEW_LABELS_URL = "https://graph.microsoft.com/v1.0/security/informationProtection/sensitivityLabels";
const PURVIEW_LABELS_BETA_URL = "https://graph.microsoft.com/beta/security/informationProtection/sensitivityLabels";

export type PurviewLabelSource = "graph" | "sample" | "custom";

export type PurviewLabel = {
  id: string;
  name: string;
  description: string;
  parentId: string;
  isActive: boolean;
  color: string;
  priority: number;
  syncedAt: string;
  source: PurviewLabelSource;
};

export type PurviewSnapshot = {
  source: "sample" | "live" | "unconfigured";
  syncedAt: string;
  warning: string;
  permission: string;
  labels: PurviewLabel[];
};

export type PurviewReading = {
  labels: PurviewLabel[];
  warning: string;
  permission: string;
};

const GUID = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;

export function isPurviewGuid(value: string): boolean {
  return GUID.test(value.trim());
}

export function samplePurviewLabels(syncedAt = nowIso()): PurviewLabel[] {
  const row = (id: string, name: string, description: string, priority: number, parentId = ""): PurviewLabel => ({
    id, name, description, parentId, isActive: true, color: "", priority, syncedAt, source: "sample",
  });
  return [
    row("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", "Public", "Approved for public release.", 0),
    row("11111111-2222-4333-8444-555555555555", "Confidential", "Internal business information.", 2),
    row("22222222-3333-4444-8555-666666666666", "Highly Confidential", "Restricted internal information.", 3),
  ];
}

export function parseSensitivityLabels(body: unknown, syncedAt = nowIso(), source: PurviewLabelSource = "graph"): PurviewLabel[] {
  const rows = Array.isArray((body as { value?: unknown })?.value) ? (body as { value: unknown[] }).value : Array.isArray(body) ? body : [];
  const out: PurviewLabel[] = [];
  const seen = new Set<string>();
  for (const row of rows) {
    const item = row as {
      id?: string;
      name?: string;
      displayName?: string;
      description?: string;
      tooltip?: string;
      color?: string;
      sensitivity?: number;
      priority?: number;
      isActive?: boolean;
      parentId?: string;
      parent?: { id?: string } | null;
    };
    const id = String(item.id || "").trim().toLowerCase();
    const name = String(item.name || item.displayName || "").trim();
    if (!isPurviewGuid(id) || !name || seen.has(id)) continue;
    seen.add(id);
    const parentId = String(item.parentId || item.parent?.id || "").trim().toLowerCase();
    const priority = Number.isFinite(item.sensitivity) ? Number(item.sensitivity) : Number.isFinite(item.priority) ? Number(item.priority) : 0;
    out.push({
      id,
      name: name.slice(0, 120),
      description: String(item.description || item.tooltip || "").trim().slice(0, 400),
      parentId: isPurviewGuid(parentId) ? parentId : "",
      isActive: item.isActive !== false,
      color: String(item.color || "").trim().slice(0, 32),
      priority,
      syncedAt,
      source,
    });
  }
  return out.sort((a, b) => a.priority - b.priority || a.name.localeCompare(b.name));
}

export function interpretPurviewLabels(status: number, body: unknown, syncedAt = nowIso()): PurviewReading {
  if (status === 401 || status === 403) {
    return {
      labels: [],
      permission: PURVIEW_GRAPH_PERMISSION,
      warning: `Microsoft Purview labels could not be read. Grant the application permission ${PURVIEW_GRAPH_PERMISSION} on the Entra app and complete admin consent.`,
    };
  }
  if (status === 404) {
    return {
      labels: [],
      permission: PURVIEW_GRAPH_PERMISSION,
      warning: "Microsoft Graph did not expose sensitivity labels for this tenant. Confirm Microsoft Purview Information Protection is enabled.",
    };
  }
  if (status >= 400) {
    return {
      labels: [],
      permission: PURVIEW_GRAPH_PERMISSION,
      warning: "Microsoft Graph did not return Purview sensitivity labels.",
    };
  }
  return { labels: parseSensitivityLabels(body, syncedAt, "graph"), warning: "", permission: PURVIEW_GRAPH_PERMISSION };
}

export function purviewMode(stage: "preview" | "production", entraTenantId: string): "sample" | "live" | "unconfigured" {
  if (stage === "preview" || !entraTenantId || isSampleDirectory(entraTenantId)) return "sample";
  if (!graphConfigured()) return "unconfigured";
  return graphMode(stage, entraTenantId) === "live" ? "live" : "sample";
}

export function unconfiguredPurviewSnapshot(): PurviewSnapshot {
  return {
    source: "unconfigured",
    syncedAt: "",
    permission: PURVIEW_GRAPH_PERMISSION,
    warning: `Microsoft Entra is not configured. Set ENTRA_CLIENT_ID and the Graph client secret, then grant ${PURVIEW_GRAPH_PERMISSION} with admin consent.`,
    labels: [],
  };
}

export async function fetchPurviewLabels(entraTenantId: string): Promise<PurviewReading> {
  const token = await graphAccessToken(entraTenantId);
  const syncedAt = nowIso();
  const first = await readLabelPages(token, PURVIEW_LABELS_URL, syncedAt);
  if (first.status !== 404) return interpretPurviewLabels(first.status, { value: first.rows }, syncedAt);
  const beta = await readLabelPages(token, PURVIEW_LABELS_BETA_URL, syncedAt);
  const reading = interpretPurviewLabels(beta.status, { value: beta.rows }, syncedAt);
  if (!reading.warning && reading.labels.length) {
    return { ...reading, warning: "Sensitivity labels were read from the Microsoft Graph beta endpoint because v1.0 did not list them." };
  }
  return reading;
}

async function readLabelPages(token: string, firstUrl: string, syncedAt: string): Promise<{ status: number; rows: unknown[] }> {
  const rows: unknown[] = [];
  let url: string | undefined = firstUrl;
  let status = 0;
  for (let page = 0; page < 5 && url; page++) {
    const response = await fetch(url, {
      headers: {
        authorization: `Bearer ${token}`,
        accept: "application/json",
        "user-agent": "USBControl/PortCrest",
      },
    });
    status = response.status;
    const payload = await response.json().catch(() => ({})) as { value?: unknown[]; "@odata.nextLink"?: string };
    if (!response.ok) return { status, rows: [] };
    rows.push(...(payload.value || []));
    url = graphNextLink(payload["@odata.nextLink"]);
  }
  void syncedAt;
  return { status: status || 200, rows };
}

export function mergePurviewLabels(synced: PurviewLabel[], custom: PurviewLabel[]): PurviewLabel[] {
  const customIds = new Set(custom.map((label) => label.id.toLowerCase()));
  return [...synced.filter((label) => !customIds.has(label.id.toLowerCase())), ...custom]
    .sort((a, b) => a.priority - b.priority || a.name.localeCompare(b.name));
}

export function normalizeCustomLabel(input: { id?: string; name?: string; description?: string; parentId?: string; isActive?: boolean; color?: string; priority?: number }, syncedAt = nowIso()): PurviewLabel {
  const id = String(input.id || "").trim().toLowerCase();
  const name = String(input.name || "").trim();
  if (!isPurviewGuid(id)) throw new Error("A custom Purview label needs a GUID.");
  if (name.length < 1 || name.length > 120) throw new Error("A custom Purview label needs a name.");
  const parentId = String(input.parentId || "").trim().toLowerCase();
  return {
    id,
    name,
    description: String(input.description || "").trim().slice(0, 400),
    parentId: isPurviewGuid(parentId) ? parentId : "",
    isActive: input.isActive !== false,
    color: String(input.color || "").trim().slice(0, 32),
    priority: Number.isFinite(input.priority) ? Number(input.priority) : 0,
    syncedAt,
    source: "custom",
  };
}
