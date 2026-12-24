import type { Metadata } from "next";
import { headers } from "next/headers";
import "./globals.css";
import { loadConsole, ready } from "./lib/context";
import { Shell, SignedOut } from "../components/Shell";
import { PORTCREST_NAME, PORTCREST_VENDOR } from "../components/PortCrestBrand";
import { RoleGate } from "../components/ops/role-gate";

export const dynamic = "force-dynamic";

export async function generateMetadata(): Promise<Metadata> {
  const path = (await headers()).get("x-pathname") || "/";
  const ctx = await loadConsole();
  const organization = "tenant" in ctx ? ctx.tenant.name : PORTCREST_NAME;
  const { pageNameFor } = await import("./lib/page-names");
  return { title: `${pageNameFor(path)} · ${organization} · ${PORTCREST_NAME}`, description: "USB Control for enrolled computers." };
}

export default async function RootLayout({ children }: { children: React.ReactNode }) {
  const ctx = await loadConsole();
  const path = (await headers()).get("x-pathname") || "";
  if (!ready(ctx)) {
    return (
      <html lang="en">
        <body>
          <SignedOut product={ctx.product} message={ctx.viewer.error} entraLogin={"entraLogin" in ctx.viewer && Boolean(ctx.viewer.entraLogin)} createOrg={ctx.viewer.error === "No organization is set up yet."} />
        </body>
      </html>
    );
  }
  const headerList = await headers();
  const cloudflareAccess = Boolean(headerList.get("cf-access-authenticated-user-email") || headerList.get("cf-access-jwt-assertion"));
  const actor = { label: ctx.viewer.label, kind: ctx.viewer.kind, memberId: ctx.viewer.memberId, email: ctx.viewer.email, stage: ctx.viewer.stage, role: ctx.viewer.role };
  const requester = ctx.viewer.role === "requester";
  const counts = requester ? { approvals: 0, dead: 0 } : {
    approvals: ctx.service.approvalsMine(ctx.tenant.id, actor).filter((row) => row.status === "pending").length,
    dead: ctx.service.siemStatus(ctx.tenant.id).dead,
  };
  const endpoints = requester ? [] : ctx.service.endpoints(ctx.tenant.id).map((row) => ({ id: row.id, hostname: row.hostname }));
  const users = requester ? [] : (ctx.store.getDirectory(ctx.tenant.id)?.users || []).map((user) => ({ name: user.name, upn: user.upn }));
  return (
    <html lang="en">
      <body>
        <Shell product={ctx.product} viewer={ctx.viewer} tenants={ctx.tenants} tenant={ctx.tenant} path={path} counts={counts} endpoints={endpoints} users={users} entraLogin={ctx.entra} cloudflareAccess={cloudflareAccess}>
          <RoleGate role={ctx.viewer.role}>{children}</RoleGate>
        </Shell>
      </body>
    </html>
  );
}
