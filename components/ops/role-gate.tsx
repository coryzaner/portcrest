"use client";

import { usePathname } from "next/navigation";
import { managerMayOpen, requesterMayOpen } from "./nav";

export function RoleGate({ role, children }: { role: string; children: React.ReactNode }) {
  const path = usePathname() || "";
  if (role === "requester" && !requesterMayOpen(path)) {
    return <p className="lede">Your account can view and follow USB access requests made for you. Open My Access to see those requests.</p>;
  }
  if (role === "viewer" && (path === "/access-control" || path === "/users" || path.startsWith("/settings"))) {
    return <p className="lede">Missing permission: rbac:manage</p>;
  }
  if (role !== "admin" && (path === "/users" || path.startsWith("/users/"))) {
    return <p className="lede">Missing permission: rbac:manage</p>;
  }
  if (role === "manager" && !managerMayOpen(path)) {
    return <p className="lede">Your account can review USB requests from people who report to you.</p>;
  }
  return children;
}
