"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { Badge } from "../ui/badge";
import { isCurrent, visibleNav } from "./nav";

export function SidebarNav({ role, counts }: { role: string; counts: { approvals: number; dead: number } }) {
  const path = usePathname() || "";
  const groups = visibleNav(role);
  return (
    <nav className="flex flex-col gap-3" aria-label="Console">
      {groups.map((group) => (
        <div key={group.id}>
          <p className="px-2 pb-1 text-[10px] font-semibold uppercase tracking-[0.15em] text-muted-foreground">{group.label}</p>
          <div className="flex flex-col gap-0.5">
            {group.items.map((item) => {
              const Icon = item.icon;
              const count = item.badge === "approvals" ? counts.approvals : item.badge === "dead" ? counts.dead : null;
              const current = isCurrent(path, item.href);
              return (
                <Link key={item.href} href={item.href} aria-current={current ? "page" : undefined} className={current ? "flex items-center gap-2.5 rounded-md border-l-2 border-primary bg-accent px-2.5 py-2 text-sm font-medium text-foreground no-underline" : "flex items-center gap-2.5 rounded-md border-l-2 border-transparent px-2.5 py-2 text-sm text-muted-foreground no-underline transition-colors hover:bg-accent hover:text-foreground"}>
                  <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                  <span className="min-w-0 flex-1 truncate">{item.label}</span>
                  {count !== null ? <Badge variant={count > 0 && item.badge === "dead" ? "destructive" : count > 0 ? "warning" : "secondary"}>{count}</Badge> : null}
                </Link>
              );
            })}
          </div>
        </div>
      ))}
    </nav>
  );
}
