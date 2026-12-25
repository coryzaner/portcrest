export type ScimUser = {
  id: string;
  userName: string;
  displayName: string;
  active: boolean;
  emails: { value: string; primary?: boolean }[];
  groups: string[];
  externalId: string;
  meta: { resourceType: "User"; created: string; lastModified: string };
};

export type ScimGroup = {
  id: string;
  displayName: string;
  members: { value: string; display?: string }[];
  externalId: string;
  meta: { resourceType: "Group"; created: string; lastModified: string };
};

export function scimList<T>(resources: T[], startIndex = 1, count = 100) {
  const start = Math.max(1, startIndex);
  const size = Math.max(0, Math.min(200, count));
  const slice = resources.slice(start - 1, start - 1 + size);
  return {
    schemas: ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
    totalResults: resources.length,
    startIndex: start,
    itemsPerPage: slice.length,
    Resources: slice,
  };
}

export function serviceProviderConfig() {
  return {
    schemas: ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
    patch: { supported: true },
    bulk: { supported: false, maxOperations: 0, maxPayloadSize: 0 },
    filter: { supported: true, maxResults: 200 },
    changePassword: { supported: false },
    sort: { supported: false },
    etag: { supported: false },
    authenticationSchemes: [{ type: "oauthbearertoken", name: "OAuth Bearer Token", description: "Tenant SCIM bearer token" }],
  };
}

export function scimSchemas() {
  return scimList([
    { id: "urn:ietf:params:scim:schemas:core:2.0:User", name: "User" },
    { id: "urn:ietf:params:scim:schemas:core:2.0:Group", name: "Group" },
  ]);
}

export function scimResourceTypes(base: string) {
  return scimList([
    { schemas: ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"], id: "User", name: "User", endpoint: "/Users", schema: "urn:ietf:params:scim:schemas:core:2.0:User", meta: { location: `${base}/ResourceTypes/User`, resourceType: "ResourceType" } },
    { schemas: ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"], id: "Group", name: "Group", endpoint: "/Groups", schema: "urn:ietf:params:scim:schemas:core:2.0:Group", meta: { location: `${base}/ResourceTypes/Group`, resourceType: "ResourceType" } },
  ]);
}

export function userFromBody(body: Record<string, unknown>, existing?: ScimUser): ScimUser {
  const now = new Date().toISOString();
  const emails = Array.isArray(body.emails) ? body.emails as { value?: string; primary?: boolean }[] : existing?.emails || [];
  const userName = String(body.userName || existing?.userName || emails[0]?.value || "").trim();
  return {
    id: existing?.id || "",
    userName,
    displayName: String(body.displayName || existing?.displayName || userName),
    active: body.active === undefined ? existing?.active !== false : body.active !== false && body.active !== "false",
    emails: emails.map((item) => ({ value: String(item.value || ""), primary: item.primary })),
    groups: existing?.groups || [],
    externalId: String(body.externalId || existing?.externalId || ""),
    meta: { resourceType: "User", created: existing?.meta.created || now, lastModified: now },
  };
}

export function groupFromBody(body: Record<string, unknown>, existing?: ScimGroup): ScimGroup {
  const now = new Date().toISOString();
  const members = Array.isArray(body.members) ? body.members as { value?: string; display?: string }[] : existing?.members || [];
  return {
    id: existing?.id || "",
    displayName: String(body.displayName || existing?.displayName || "").trim(),
    members: members.map((item) => ({ value: String(item.value || ""), display: item.display })),
    externalId: String(body.externalId || existing?.externalId || ""),
    meta: { resourceType: "Group", created: existing?.meta.created || now, lastModified: now },
  };
}

const UNSAFE_SCIM_KEYS = new Set(["__proto__", "constructor", "prototype"]);

function scimPathBlocked(path: string): boolean {
  return path.split(/[./[\]]+/).filter(Boolean).some((part) => UNSAFE_SCIM_KEYS.has(part));
}

function scimValueBlocked(value: unknown): boolean {
  if (!value || typeof value !== "object") return false;
  return Object.keys(value as Record<string, unknown>).some((key) => UNSAFE_SCIM_KEYS.has(key) || scimValueBlocked((value as Record<string, unknown>)[key]));
}

export function applyPatch<T extends Record<string, unknown>>(resource: T, body: Record<string, unknown>): T {
  const ops = Array.isArray(body.Operations) ? body.Operations as { op?: string; path?: string; value?: unknown }[] : [];
  const next = { ...resource };
  for (const op of ops) {
    const verb = (op.op || "").toLowerCase();
    const path = (op.path || "").replace(/^\//, "");
    if (path && scimPathBlocked(path)) throw new Error("That SCIM patch path is not allowed.");
    if (scimValueBlocked(op.value)) throw new Error("That SCIM patch path is not allowed.");
    if (verb === "replace" || verb === "add") {
      if (!path && op.value && typeof op.value === "object") Object.assign(next, op.value);
      else if (path) (next as Record<string, unknown>)[path] = op.value;
    }
    if (verb === "remove" && path) delete (next as Record<string, unknown>)[path];
  }
  return next;
}

export function bearerToken(header: string | null): string {
  const value = header || "";
  return value.toLowerCase().startsWith("bearer ") ? value.slice(7).trim() : "";
}
