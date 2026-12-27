import type { LucideIcon } from "lucide-react";
import { ChartLine, ClipboardCheck, Compass, FileChartColumn, FlaskConical, HardDrive, Inbox, KeyRound, LayoutDashboard, Monitor, Package, Plug, ScanSearch, Search, Settings, Shield, ShieldAlert, ShieldCheck, ShieldExclamationPoint, Usb, Users } from "lucide-react";

export type NavBadge = "approvals" | "dead";
export type NavItem = { href: string; label: string; icon: LucideIcon; badge?: NavBadge };
export type NavGroup = { id: string; label: string; items: NavItem[] };

export const NAV: NavGroup[] = [
  { id: "operate", label: "Operate", items: [
    { href: "/", label: "Dashboard", icon: LayoutDashboard },
    { href: "/approvals", label: "Approvals Queue", icon: Inbox, badge: "approvals" },
    { href: "/my-access", label: "My Access", icon: KeyRound },
    { href: "/access", label: "Temporary Access", icon: KeyRound },
    { href: "/investigations", label: "Investigations", icon: Search },
  ] },
  { id: "govern", label: "Govern", items: [
    { href: "/policies", label: "Policies", icon: Shield },
    { href: "/policy/simulate", label: "Policy Simulator", icon: FlaskConical },
    { href: "/exceptions", label: "Exceptions", icon: ShieldExclamationPoint },
    { href: "/scans", label: "AV Scans", icon: ScanSearch },
    { href: "/patches", label: "Patch Management", icon: Package },
    { href: "/dlp", label: "DLP", icon: ShieldAlert },
    { href: "/review", label: "Access Reviews", icon: ClipboardCheck },
  ] },
  { id: "assets", label: "Assets", items: [
    { href: "/endpoints", label: "Endpoints", icon: Monitor },
    { href: "/devices", label: "USB Devices", icon: Usb },
    { href: "/directory", label: "Directory", icon: Users },
    { href: "/onboarding", label: "Onboarding", icon: Compass },
    { href: "/setup", label: "Enrollment", icon: HardDrive },
  ] },
  { id: "admin", label: "Admin", items: [
    { href: "/connectors", label: "Connectors", icon: Plug, badge: "dead" },
    { href: "/settings", label: "Settings", icon: Settings },
    { href: "/users", label: "Users", icon: Users },
    { href: "/access-control", label: "Access / Roles", icon: ShieldCheck },
    { href: "/executive", label: "Executive Summary", icon: ChartLine },
    { href: "/reports", label: "Compliance & Reports", icon: FileChartColumn },
    { href: "/usage", label: "Usage", icon: ChartLine },
  ] },
];

export function visibleNav(role: string): NavGroup[] {
  if (role === "manager") return [{ id: "operate", label: "Operate", items: NAV[0].items.filter((item) => item.href === "/approvals" || item.href === "/my-access") }];
  if (role === "requester") return [{ id: "operate", label: "Operate", items: NAV[0].items.filter((item) => item.href === "/my-access") }];
  if (role !== "admin") {
    return NAV.map((group) => ({ ...group, items: group.items.filter((item) => item.href !== "/access-control" && item.href !== "/users") }));
  }
  return NAV;
}

export function requesterMayOpen(path: string): boolean {
  return path === "/my-access" || path.startsWith("/my-access/");
}

export function managerMayOpen(path: string): boolean {
  return path === "/approvals" || path.startsWith("/approvals/") || path === "/my-access" || path.startsWith("/my-access/");
}

export function isCurrent(path: string, href: string): boolean {
  if (href === "/") return path === "/";
  if (href === "/endpoints") return path === "/endpoints" || path.startsWith("/endpoints/") || path === "/computers" || path.startsWith("/computers/") || path === "/sync";
  if (href === "/usage") return path === "/usage" || path === "/insights";
  if (href === "/policies") return path === "/policies" || path.startsWith("/policies/") || path === "/policy";
  if (href === "/scans") return path === "/scans" || path === "/av-scans" || path.startsWith("/scans/") || path.startsWith("/av-scans/");
  if (href === "/connectors") return path === "/connectors" || path.startsWith("/connectors/") || path === "/integrations" || path.startsWith("/integrations/");
  return path === href || path.startsWith(`${href}/`);
}
