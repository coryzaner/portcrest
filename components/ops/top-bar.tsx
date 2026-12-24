"use client";

import { Menu, Search } from "lucide-react";
import { useState } from "react";
import { Button } from "../ui/button";
import { Sheet, SheetContent, SheetTitle } from "../ui/sheet";
import { useCommand } from "./providers";
import { SignedInBadge } from "./signed-in-badge";
import type { SignedInBadge as BadgeModel } from "../../src/viewer-badge";

export function TopBar({ tenantName, badge, children }: { tenantName: string; badge: BadgeModel; children: React.ReactNode }) {
  const [open, setOpen] = useState(false);
  const command = useCommand();
  return (
    <header className="sticky top-0 z-30 flex items-center gap-2 border-b border-border bg-background/95 px-4 py-3 backdrop-blur md:px-8">
      <Sheet open={open} onOpenChange={setOpen}>
        <Button variant="outline" className="md:hidden" onClick={() => setOpen(true)}><Menu className="h-4 w-4" aria-hidden="true" /> Menu</Button>
        <SheetContent side="left" className="w-[min(20rem,100%)] p-0">
          <SheetTitle className="sr-only">Navigation</SheetTitle>
          {children}
        </SheetContent>
      </Sheet>
      <div className="min-w-0 flex-1"><p className="text-[10px] font-semibold uppercase tracking-[0.15em] text-muted-foreground">Workspace</p><p className="truncate text-sm font-semibold text-foreground">{tenantName}</p></div>
      <div className="hidden min-w-0 md:block"><SignedInBadge badge={badge} compact /></div>
      <Button variant="outline" onClick={command.open}><Search className="h-4 w-4" aria-hidden="true" /> Search <kbd className="hidden rounded border border-border px-1 text-[10px] sm:inline">Ctrl K</kbd></Button>
    </header>
  );
}
