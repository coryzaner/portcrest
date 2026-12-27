import { cookies, headers } from "next/headers";
import { resolveViewer, type Viewer } from "../../src/auth";
import { entraConfigured } from "../../src/oidc";
import { loadProduct, type Product } from "../../src/product";
import { organizationFor } from "../../src/http";
import { Service } from "../../src/service";
import { storeFor, type Store, type Tenant } from "../../src/store";
import type { EffectiveAccess } from "../../src/rbac";

export type ConsoleReady = {
  viewer: Viewer;
  store: Store;
  service: Service;
  tenants: Tenant[];
  tenant: Tenant;
  product: Product;
  entra: boolean;
  access: EffectiveAccess;
};

export async function loadConsole(): Promise<ConsoleReady | { viewer: { error: string; status: number; entraLogin: boolean }; product: Product }> {
  const headerList = await headers();
  const jar = await cookies();
  const bag = new Headers();
  headerList.forEach((value, key) => bag.set(key, value));
  const request = new Request("http://localhost/", { headers: bag });
  const viewer = await resolveViewer(request);
  const product = loadProduct();
  if ("error" in viewer) return { viewer, product };
  let store: Store;
  try {
    store = await storeFor(viewer.stage);
  } catch (error) {
    const detail = error instanceof Error ? error.message : "";
    console.error(detail.replace(/postgres(?:ql)?:\/\/[^@\s]+@/gi, "postgres://***@"));
    return { viewer: { error: "The database is not available.", status: 503, entraLogin: false }, product };
  }
  const service = new Service(store);
  let tenants: Tenant[];
  try {
    const active = organizationFor(store, viewer, jar.get("usbc_tenant")?.value || "");
    tenants = store.listMemberships(viewer.memberId).map((row) => store.getTenant(row.tenantId)).filter((row): row is Tenant => Boolean(row)).sort((a, b) => a.name.localeCompare(b.name));
    const tenant = tenants.find((item) => item.id === active) || tenants[0];
    if (!tenant) return { viewer: { error: "No organization is set up yet.", status: 404, entraLogin: false }, product };
    const access = service.accessFor(tenant.id, { memberId: viewer.memberId, role: viewer.role, email: viewer.email });
    return { viewer, store, service, tenants, tenant, product, entra: entraConfigured(), access };
  } catch (error) {
    const message = error instanceof Error ? error.message : "No organization is set up yet.";
    return { viewer: { error: message, status: 404, entraLogin: false }, product };
  }
}

export function ready(value: ConsoleReady | { viewer: { error: string }; product: Product }): value is ConsoleReady {
  return "service" in value;
}

export function consoleLock(ctx: ConsoleReady, page: "operator" | "approvals" | "self" = "operator"): string | null {
  if (page === "self") return null;
  if ((ctx.access.role || ctx.viewer.role) === "requester") return "Your account can view and follow USB access requests made for you. Open My Access to see those requests.";
  if (page === "operator" && (ctx.access.role || ctx.viewer.role) === "manager") return "Your account can review USB requests from people who report to you.";
  return null;
}
