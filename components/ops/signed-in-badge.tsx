import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import type { SignedInBadge as BadgeModel } from "../../src/viewer-badge";

export function SignedInBadge({ badge, compact = false }: { badge: BadgeModel; compact?: boolean }) {
  return (
    <div className={compact ? "flex min-w-0 items-center gap-2" : "stack gap-2"} data-testid="signed-in-badge">
      <div className="min-w-0">
        <p className="truncate text-sm font-semibold text-foreground">{badge.name}</p>
        {badge.email ? <p className="truncate text-xs text-muted-foreground">{badge.email}</p> : null}
      </div>
      <div className="flex flex-wrap items-center gap-1">
        <Badge variant="secondary">{badge.roleLabel}</Badge>
        <Badge variant="outline">{badge.sourceLabel}</Badge>
      </div>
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
