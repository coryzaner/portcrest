import { getAssignment, permissionsForRole } from "./rbac.js";
import type { ScimUser } from "./scim.js";
import type { DirectorySnapshot, Membership, Store } from "./store.js";

export type ConsoleUser = {
  memberId: string;
  name: string;
  email: string;
  upn: string;
  source: string;
  role: string;
  canApprove: boolean;
  status: "active" | "inactive";
  createdAt: string;
  lastSeenAt: string;
};

export function canApproveUsb(role: string): boolean {
  return permissionsForRole(role).includes("approvals:decide");
}

export function listConsoleUsers(store: Store, tenantId: string): ConsoleUser[] {
  const directory = store.getDirectory(tenantId);
  const scimUsers = store.listRecords(tenantId, "scim-user").map((row) => row.json as ScimUser);
  const rows = new Map<string, ConsoleUser>();

  const upsert = (input: Partial<ConsoleUser> & { memberId: string }) => {
    const key = input.memberId.trim();
    if (!key) return;
    const current = rows.get(key) || {
      memberId: key,
      name: "",
      email: "",
      upn: "",
      source: "Console",
      role: "requester",
      canApprove: false,
      status: "active" as const,
      createdAt: "",
      lastSeenAt: "",
    };
    const next: ConsoleUser = {
      ...current,
      name: input.name || current.name || (key === "user:dev" ? "Signed-in administrator" : ""),
      email: input.email || current.email,
      upn: input.upn || current.upn,
      source: richerSource(current.source, input.source),
      role: input.role || current.role,
      status: input.status || current.status,
      createdAt: current.createdAt || input.createdAt || "",
      lastSeenAt: input.lastSeenAt || current.lastSeenAt,
    };
    next.canApprove = canApproveUsb(next.role);
    if (!next.name) next.name = next.email || next.upn || next.memberId;
    rows.set(key, next);
  };

  for (const user of directory?.users || []) {
    upsert({
      memberId: user.id,
      name: user.name,
      email: user.upn,
      upn: user.upn,
      source: directorySource(directory),
    });
    if (user.objectId && user.objectId !== user.id) {
      upsert({
        memberId: user.objectId,
        name: user.name,
        email: user.upn,
        upn: user.upn,
        source: directorySource(directory),
      });
    }
  }

  for (const user of scimUsers) {
    const email = user.emails.find((item) => item.primary)?.value || user.emails[0]?.value || user.userName;
    upsert({
      memberId: user.externalId || user.userName.toLowerCase(),
      name: user.displayName || user.userName,
      email,
      upn: user.userName,
      source: "SCIM",
      status: user.active ? "active" : "inactive",
      createdAt: user.meta?.created || "",
      lastSeenAt: user.meta?.lastModified || "",
    });
  }

  for (const membership of store.listTenantMemberships(tenantId)) {
    const assignment = getAssignment(store, tenantId, membership.memberId);
    upsert({
      memberId: membership.memberId,
      email: assignment?.email || "",
      source: membershipSource(membership),
      role: assignment?.role || membership.role,
      createdAt: assignment?.createdAt || "",
      lastSeenAt: assignment?.updatedAt || "",
    });
  }

  for (const assignment of store.listRecords(tenantId, "role-assignment")) {
    const row = assignment.json as { memberId?: string; email?: string; role?: string; createdAt?: string; updatedAt?: string };
    if (!row?.memberId) continue;
    upsert({
      memberId: row.memberId,
      email: row.email || "",
      role: row.role || "viewer",
      createdAt: row.createdAt || "",
      lastSeenAt: row.updatedAt || "",
    });
  }

  return [...rows.values()].sort((a, b) => (a.name || a.email || a.memberId).localeCompare(b.name || b.email || b.memberId));
}

function directorySource(directory: DirectorySnapshot | undefined): string {
  if (!directory) return "Directory";
  if (directory.source === "sample") return "Directory";
  return "Entra ID";
}

function membershipSource(membership: Membership): string {
  if (membership.memberId === "user:dev" || membership.memberId.startsWith("user:")) return "Local";
  if (membership.memberId.includes("@")) return "SCIM";
  return "Console";
}

function richerSource(current: string, incoming?: string): string {
  if (!incoming) return current;
  if (current === "Console" || current === "Local") return incoming === "Console" ? current : incoming;
  if (incoming === "SCIM") return "SCIM";
  return current || incoming;
}
