import { PatchesBoard } from "../../components/ops/patches-board";
import { consoleLock, loadConsole, ready } from "../lib/context";

export default async function PatchesPage() {
  const ctx = await loadConsole();
  if (!ready(ctx)) return null;
  const locked = consoleLock(ctx, "operator");
  if (locked) return <p className="lede">{locked}</p>;
  const overview = ctx.service.patchOverview(ctx.tenant.id);
  return (
    <PatchesBoard
      tenantId={ctx.tenant.id}
      readOnly={ctx.viewer.mode === "entra" && ctx.viewer.role !== "admin" && ctx.viewer.role !== "approver"}
      overview={overview}
      software={ctx.service.softwareInventory(ctx.tenant.id)}
      packages={ctx.service.patchPackages(ctx.tenant.id)}
      jobs={ctx.service.patchJobs(ctx.tenant.id)}
      storage={ctx.service.patchStorageCard()}
      proxy={ctx.service.publicPatchProxy(ctx.tenant.id)}
      catalog={ctx.service.packageLibrary(ctx.tenant.id).packages}
    />
  );
}
