import { PortCrestBrand } from "./PortCrestBrand";
import type { Product } from "../src/product";
import type { Tenant } from "../src/store";
import type { Viewer } from "../src/auth";
import { Alert, AlertDescription, AlertTitle } from "./ui/alert";
import { Badge } from "./ui/badge";
import { Button } from "./ui/button";
import { Separator } from "./ui/separator";
import { HealthBadge } from "./HealthBadge";
import { TenantSwitch } from "./TenantSwitch";
import { SidebarNav } from "./ops/sidebar-nav";
import { Providers } from "./ops/providers";
import { TopBar } from "./ops/top-bar";
import { SignedInBadge } from "./ops/signed-in-badge";
import { signedInBadge } from "../src/viewer-badge";
import { ActionErrorBanner } from "./ops/action-error";

export function Shell({ product, viewer, tenants, tenant, path, counts, endpoints, users, entraLogin = false, cloudflareAccess = false, children }: {
  product: Product;
  viewer: Viewer;
  tenants: Tenant[];
  tenant: Tenant;
  path: string;
  counts: { approvals: number; dead: number };
  endpoints: { id: string; hostname: string }[];
  users: { name: string; upn: string }[];
  entraLogin?: boolean;
  cloudflareAccess?: boolean;
  children: React.ReactNode;
}) {
  const readOnly = viewer.role === "auditor" || viewer.role === "requester";
  const badge = signedInBadge(viewer, { entraLogin, cloudflareAccess });
  const body = <SidebarBody product={product} viewer={viewer} tenants={tenants} tenant={tenant} path={path} counts={counts} readOnly={readOnly} badge={badge} />;
  return (
    <Providers role={viewer.role} tenantId={tenant.id} endpoints={endpoints} users={users}>
      <div className="min-h-dvh bg-background text-foreground">
        <a href="#content" className="sr-only focus:not-sr-only focus:absolute focus:left-3 focus:top-3 focus:z-50 focus:rounded-md focus:bg-card focus:px-3 focus:py-2">Skip to content</a>
        <div className="mx-auto flex min-h-dvh w-full max-w-[1440px]">
          <aside className="sticky top-0 hidden h-dvh w-[16.5rem] shrink-0 overflow-y-auto border-r border-border bg-sidebar md:flex md:flex-col">{body}</aside>
          <div className="flex min-w-0 flex-1 flex-col">
            <TopBar tenantName={tenant.name} badge={badge}>{body}</TopBar>
            <main id="content" className="min-w-0 flex-1 overflow-x-hidden px-4 py-6 md:px-8">
              <div className="mx-auto flex w-full min-w-0 max-w-[1120px] flex-col gap-4">
                {viewer.simulated ? <Alert variant="warning"><AlertTitle>Simulated sign-in</AlertTitle><AlertDescription>This dev server treats you as {viewer.label}. A published console uses the host sign-in. A customer server can use Microsoft sign-in.</AlertDescription></Alert> : null}
                {(tenant.id === "ten_lab" || tenant.id === "ten_northwind") ? <Alert variant="warning"><AlertTitle>Sample organization</AlertTitle><AlertDescription>These computers, USB devices, and the directory are examples you can click through before a Microsoft tenant is connected.</AlertDescription></Alert> : null}
                {viewer.role === "requester" ? <Alert><AlertTitle>Requester</AlertTitle><AlertDescription>This session can view USB access requests made for this account. Operator pages, exports, and write actions stay closed.</AlertDescription></Alert> : readOnly ? <Alert><AlertTitle>USBControl.Auditor</AlertTitle><AlertDescription>This session is read only. Write actions are disabled here. The server still rejects them.</AlertDescription></Alert> : null}
                <ActionErrorBanner />
                {children}
              </div>
            </main>
          </div>
        </div>
      </div>
    </Providers>
  );
}

function SidebarBody({ product, viewer, tenants, tenant, path, counts, readOnly, badge }: {
  product: Product;
  viewer: Viewer;
  tenants: Tenant[];
  tenant: Tenant;
  path: string;
  counts: { approvals: number; dead: number };
  readOnly: boolean;
  badge: ReturnType<typeof signedInBadge>;
}) {
  return (
    <div className="flex min-h-full flex-col gap-5 p-4">
      <div className="border-b border-border px-1 pb-4">
        <PortCrestBrand />
      </div>
      <TenantSwitch tenants={tenants.map((item) => ({ id: item.id, name: item.name }))} current={tenant.id} canCreate={!readOnly} />
      <SidebarNav role={viewer.role} counts={counts} />
      <Separator />
      {readOnly ? <p className="text-xs text-muted-foreground">Organization setup is read only.</p> : null}
      <div className="mt-auto space-y-2">
        <HealthBadge />
        {readOnly ? <Badge variant="outline">Read only</Badge> : null}
        <SignedInBadge badge={badge} />
        <p className="text-xs text-muted-foreground">{product.name} · {product.version}</p>
      </div>
    </div>
  );
}

export function SignedOut({ product, message, entraLogin, createOrg = false }: { product: Product; message: string; entraLogin: boolean; createOrg?: boolean }) {
  return (
    <div className="mx-auto flex min-h-dvh max-w-lg items-center px-4">
      <div className="card stack w-full !p-8">
        <PortCrestBrand large />
        <h1 className="mt-2 text-xl">Welcome to PortCrest</h1>
        <p className="lede">{message}</p>
        {createOrg ? (
          <form className="stack" method="post" action="/api/v1/tenants">
            <label className="field">Organization name
              <input name="name" type="text" placeholder="Client name" maxLength={80} required />
            </label>
            <div><Button type="submit">Create and set up</Button></div>
          </form>
        ) : null}
        {entraLogin ? <Button asChild><a href="/api/v1/auth/entra/start">Sign in with Microsoft</a></Button> : createOrg ? null : <p className="note">Open this console from the host that signs you in. There is no separate password for this app.</p>}
        <p className="note">Device access governance · v{product.version}</p>
      </div>
    </div>
  );
}
