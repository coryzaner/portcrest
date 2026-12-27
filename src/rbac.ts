import type { ConsoleRole } from "./auth.js";
import type { Membership, Store } from "./store.js";

export const PERMISSIONS = [
  "policy:read",
  "policy:write",
  "approvals:decide",
  "endpoints:manage",
  "patches:manage",
  "webhooks:manage",
  "audit:read",
  "rbac:manage",
] as const;

export type Permission = (typeof PERMISSIONS)[number];

export const BUILTIN_ROLES = ["viewer", "approver", "operator", "admin"] as const;
export type BuiltinRole = (typeof BUILTIN_ROLES)[number];

export type RoleScope = {
  kind: "tenant" | "site" | "group";
  siteIds: string[];
  groupIds: string[];
};

export type RoleAssignment = {
  id: string;
  tenantId: string;
  memberId: string;
  email: string;
  role: BuiltinRole;
  scope: RoleScope;
  assignedBy: string;
  createdAt: string;
  updatedAt: string;
};

export type EffectiveAccess = {
  role: ConsoleRole | BuiltinRole;
  builtin: BuiltinRole | "manager" | "requester" | "auditor";
  permissions: Permission[];
  scope: RoleScope;
  bootstrapAdmin: boolean;
};

const ROLE_PERMISSIONS: Record<BuiltinRole, Permission[]> = {
  viewer: ["policy:read", "audit:read"],
  approver: ["policy:read", "approvals:decide", "audit:read"],
  operator: ["policy:read", "policy:write", "approvals:decide", "endpoints:manage", "patches:manage", "audit:read"],
  admin: [...PERMISSIONS],
};

export const ROLE_ASSIGNMENT_KIND = "role-assignment";

export function isPermission(value: string): value is Permission {
  return (PERMISSIONS as readonly string[]).includes(value);
}

export function isBuiltinRole(value: string): value is BuiltinRole {
  return (BUILTIN_ROLES as readonly string[]).includes(value);
}

export function permissionsForRole(role: string): Permission[] {
  if (role === "admin") return [...ROLE_PERMISSIONS.admin];
  if (role === "operator") return [...ROLE_PERMISSIONS.operator];
  if (role === "approver" || role === "manager") return [...ROLE_PERMISSIONS.approver];
  if (role === "viewer" || role === "auditor") return [...ROLE_PERMISSIONS.viewer];
  return [];
}

export function builtinForRole(role: string): EffectiveAccess["builtin"] {
  if (role === "admin" || role === "operator" || role === "approver" || role === "viewer") return role;
  if (role === "manager" || role === "requester" || role === "auditor") return role;
  return "requester";
}

export function emptyScope(): RoleScope {
  return { kind: "tenant", siteIds: [], groupIds: [] };
}

export function normalizeScope(input: unknown): RoleScope {
  const row = input && typeof input === "object" ? input as Record<string, unknown> : {};
  const kind = row.kind === "site" || row.kind === "group" ? row.kind : "tenant";
  const siteIds = Array.isArray(row.siteIds) ? row.siteIds.map((item) => String(item).trim()).filter(Boolean).slice(0, 50) : [];
  const groupIds = Array.isArray(row.groupIds) ? row.groupIds.map((item) => String(item).trim()).filter(Boolean).slice(0, 50) : [];
  return { kind, siteIds, groupIds };
}

export function assignmentId(tenantId: string, memberId: string): string {
  return `rbac_${tenantId}_${memberId}`.replace(/[^A-Za-z0-9_-]/g, "_").slice(0, 120);
}

export function listAssignments(store: Store, tenantId: string): RoleAssignment[] {
  return store.listRecords(tenantId, ROLE_ASSIGNMENT_KIND).map((row) => row.json as RoleAssignment)
    .filter((row) => row && row.tenantId === tenantId)
    .sort((a, b) => a.email.localeCompare(b.email) || a.memberId.localeCompare(b.memberId));
}

export function getAssignment(store: Store, tenantId: string, memberId: string): RoleAssignment | undefined {
  return listAssignments(store, tenantId).find((row) => row.memberId === memberId);
}

export function resolveAccess(store: Store, input: { memberId: string; role?: string; email?: string }, tenantId: string): EffectiveAccess {
  const membership = store.membership(tenantId, input.memberId);
  const assignment = getAssignment(store, tenantId, input.memberId);
  const sessionAdmin = input.role === "admin";
  const membershipAdmin = membership?.role === "admin";
  if (sessionAdmin || membershipAdmin) {
    return {
      role: "admin",
      builtin: "admin",
      permissions: [...ROLE_PERMISSIONS.admin],
      scope: assignment?.scope || emptyScope(),
      bootstrapAdmin: true,
    };
  }
  const role = assignment?.role || membership?.role || input.role || "requester";
  return {
    role: role as EffectiveAccess["role"],
    builtin: builtinForRole(role),
    permissions: permissionsForRole(role),
    scope: assignment?.scope || emptyScope(),
    bootstrapAdmin: false,
  };
}

export function hasPermission(access: EffectiveAccess, permission: Permission): boolean {
  return access.permissions.includes(permission);
}

export type ScopeTarget = {
  endpointId?: string;
  hostname?: string;
  groupIds?: string[];
  policyGroupIds?: string[];
};

export function scopeIsTenantWide(scope: RoleScope): boolean {
  return scope.kind === "tenant" || (scope.siteIds.length === 0 && scope.groupIds.length === 0);
}

export function scopeAllows(scope: RoleScope, target?: ScopeTarget): boolean {
  if (scopeIsTenantWide(scope)) return true;
  if (!target) return false;
  const sites = scope.siteIds.map((item) => item.toLowerCase());
  const groups = scope.groupIds;
  const siteHit = Boolean(
    (target.endpointId && sites.includes(target.endpointId.toLowerCase()))
    || (target.hostname && sites.includes(target.hostname.toLowerCase())),
  );
  const targetGroups = [...(target.groupIds || []), ...(target.policyGroupIds || [])];
  const groupHit = groups.some((id) => targetGroups.includes(id));
  if (scope.kind === "site") return siteHit;
  if (scope.kind === "group") return groupHit;
  return siteHit || groupHit;
}

export function scopeDeniedMessage(): string {
  return "This role is limited to a site or group that does not include the requested target.";
}

export function missingPermissionMessage(permission: Permission): string {
  return `Missing permission: ${permission}`;
}

export function membershipRoleFor(role: BuiltinRole): Membership["role"] {
  if (role === "admin") return "admin";
  if (role === "approver" || role === "operator") return "approver";
  if (role === "viewer") return "auditor";
  return "requester";
}

export function publicAssignment(row: RoleAssignment) {
  return {
    id: row.id,
    memberId: row.memberId,
    email: row.email,
    role: row.role,
    scope: row.scope,
    assignedBy: row.assignedBy,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
  };
}
