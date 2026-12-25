import type { ConsoleRole, Viewer } from "./auth.js";

export type AuthSourceInput = {
  mode: Viewer["mode"];
  simulated: boolean;
  cloudflareAccess?: boolean;
};

export type SignedInBadge = {
  name: string;
  email: string;
  roleLabel: string;
  sourceLabel: string;
  action: "sign-out" | "sign-in" | "none";
  actionHref: string;
  actionMethod: "post" | "get";
  actionLabel: string;
};

export function roleBadgeLabel(role: ConsoleRole | string): string {
  if (role === "admin") return "Admin";
  if (role === "approver") return "Operator";
  if (role === "auditor") return "Viewer";
  if (role === "manager") return "Manager";
  if (role === "requester") return "Requester";
  return "Viewer";
}

export function authSourceLabel(input: AuthSourceInput): string {
  if (input.simulated || input.mode === "demo") return "Local";
  if (input.cloudflareAccess) return "Cloudflare Access";
  if (input.mode === "entra") return "Entra ID";
  if (input.mode === "platform") return "Platform";
  return "Local";
}

export function signedInBadge(viewer: Viewer, options: { entraLogin?: boolean; cloudflareAccess?: boolean } = {}): SignedInBadge {
  const sourceLabel = authSourceLabel({ mode: viewer.mode, simulated: viewer.simulated, cloudflareAccess: options.cloudflareAccess });
  const entra = viewer.mode === "entra" && !viewer.simulated;
  const local = viewer.simulated || viewer.mode === "demo";
  if (entra) {
    return {
      name: viewer.label,
      email: viewer.email || "",
      roleLabel: roleBadgeLabel(viewer.role),
      sourceLabel,
      action: "sign-out",
      actionHref: "/api/v1/auth/entra/logout",
      actionMethod: "post",
      actionLabel: "Sign out",
    };
  }
  if (local) {
    const entraReady = Boolean(options.entraLogin);
    return {
      name: viewer.label,
      email: viewer.email || "",
      roleLabel: roleBadgeLabel(viewer.role),
      sourceLabel,
      action: entraReady ? "sign-in" : "none",
      actionHref: entraReady ? "/api/v1/auth/entra/start" : "",
      actionMethod: "get",
      actionLabel: entraReady ? "Sign in" : "",
    };
  }
  return {
    name: viewer.label,
    email: viewer.email || "",
    roleLabel: roleBadgeLabel(viewer.role),
    sourceLabel,
    action: "none",
    actionHref: "",
    actionMethod: "get",
    actionLabel: "",
  };
}
