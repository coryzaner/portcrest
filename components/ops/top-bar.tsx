"use client";

import { Menu, Search } from "lucide-react";
import Link from "next/link";
import { usePathname, useSearchParams } from "next/navigation";
import { Suspense, useEffect, useState } from "react";
import { pageNameFor } from "../../app/lib/page-names";
import { Button } from "../ui/button";
import { Sheet, SheetContent, SheetTitle } from "../ui/sheet";
import { useCommand } from "./providers";
import { SignedInBadge } from "./signed-in-badge";
import type { SignedInBadge as BadgeModel } from "../../src/viewer-badge";

function breadcrumb(path: string, view: string | null): string {
  if (path === "/usage" || path === "/insights") return view === "insights" || path === "/insights" ? "Usage / Insights" : "Usage";
  if (path.startsWith("/reports/")) return `Reports / ${pageNameFor(path)}`;
  return pageNameFor(path);
}

function rangeHref(path: string, range: string, view: string | null): string {
  if (path === "/executive") return `/executive?range=${range}`;
  if (path === "/usage" || path === "/insights") {
    const window = range === "24h" ? "1" : range === "7d" ? "7" : "30";
    return `/usage?view=${view === "insights" || path === "/insights" ? "insights" : ""}&window=${window}`.replace("view=&", "");
  }
  return `${path}?range=${range}`;
}

function HeaderCrumb({ path, tenantName }: { path: string; tenantName: string }) {
  const params = useSearchParams();
  return (
    <>
      <p className="truncate text-sm font-semibold text-foreground">{breadcrumb(path, params.get("view"))}</p>
      <p className="truncate text-xs text-muted-foreground">{tenantName}</p>
    </>
  );
}

function RangePills({ path }: { path: string }) {
  const params = useSearchParams();
  const applicable = path === "/usage" || path === "/insights" || path === "/executive" || path === "/reports";
  if (!applicable) return null;
  const current = params.get("range") || (params.get("window") === "1" ? "24h" : params.get("window") === "7" ? "7d" : "30d");
  return (
    <div className="range-pills" aria-label="Time range">
      {(["24h", "7d", "30d"] as const).map((range) => (
        <Link key={range} href={rangeHref(path, range, params.get("view"))} aria-current={current === range ? "true" : undefined}>{range}</Link>
      ))}
    </div>
  );
}

export function TopBar({ tenantName, badge, path, cloudflareAccess = false, children }: { tenantName: string; badge: BadgeModel; path: string; cloudflareAccess?: boolean; children: React.ReactNode }) {
  const [open, setOpen] = useState(false);
  const command = useCommand();
  const pathname = usePathname() || path;
  useEffect(() => { setOpen(false); }, [pathname]);
  return (
    <header className="sticky top-0 z-30 flex flex-wrap items-center gap-2 border-b border-border bg-background/95 px-4 py-3 backdrop-blur md:gap-3 md:px-8">
      <Sheet open={open} onOpenChange={setOpen}>
        <Button variant="outline" className="md:hidden" onClick={() => setOpen(true)}><Menu className="h-4 w-4" aria-hidden="true" /> Menu</Button>
        <SheetContent side="left" className="w-[min(20rem,100%)] p-0">
          <SheetTitle className="sr-only">Navigation</SheetTitle>
          {children}
        </SheetContent>
      </Sheet>
      <div className="min-w-0 flex-1">
        <Suspense fallback={<p className="truncate text-sm font-semibold text-foreground">{pageNameFor(pathname)}</p>}>
          <HeaderCrumb path={pathname} tenantName={tenantName} />
        </Suspense>
      </div>
      <Suspense fallback={null}><RangePills path={pathname} /></Suspense>
      <Button variant="outline" onClick={command.open}><Search className="h-4 w-4" aria-hidden="true" /> <span className="hidden sm:inline">Search</span> <kbd className="hidden rounded border border-border px-1 text-[10px] sm:inline">⌘K</kbd></Button>
      {cloudflareAccess || badge.sourceLabel === "Cloudflare Access" ? <span className="hidden rounded-full border border-[#22C55E] bg-[#12351f] px-2 py-0.5 text-xs text-[#bbf7d0] sm:inline">Cloudflare Access</span> : null}
      <SignedInBadge badge={badge} compact />
    </header>
  );
}
