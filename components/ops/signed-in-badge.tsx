import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import type { SignedInBadge as BadgeModel } from "../../src/viewer-badge";

function initials(name: string): string {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return "PC";
  return parts.slice(0, 2).map((part) => part[0]?.toUpperCase() || "").join("");
}

export function SignedInBadge({ badge, compact = false }: { badge: BadgeModel; compact?: boolean }) {
  return (
    <div className={compact ? "flex min-w-0 items-center gap-2" : "stack gap-2"} data-testid="signed-in-badge">
      <span className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-full border border-border bg-card text-xs font-semibold text-foreground" aria-hidden="true">{initials(badge.name)}</span>
      <div className="hidden min-w-0 sm:block">
        <p className="truncate text-sm font-semibold text-foreground">{badge.name}</p>
        {badge.email && !compact ? <p className="truncate text-xs text-muted-foreground">{badge.email}</p> : null}
      </div>
      <Badge className={badge.roleLabel === "Admin" ? "border-primary bg-primary text-primary-foreground" : undefined} variant={badge.roleLabel === "Admin" ? "outline" : "secondary"}>{badge.roleLabel}</Badge>
      {badge.action === "sign-out" ? (
        <form method="post" action={badge.actionHref}>
          <Button type="submit" variant="outline" size="sm">{badge.actionLabel}</Button>
        </form>
      ) : null}
      {badge.action === "sign-in" ? (
        <Button asChild variant="outline" size="sm"><a href={badge.actionHref}>{badge.actionLabel}</a></Button>
      ) : null}
    </div>
  );
}
