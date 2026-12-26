import Link from "next/link";
import { Badge } from "../ui/badge";
import { MicrosoftIcon, PlugIcon } from "./connector-icons";

export function ConnectorStatusPill({ label, badge, href = "/connectors" }: { label: string; badge: string; href?: string }) {
  const tone = badge === "Connected" ? "default" : badge === "Ready" || badge === "Needs sync" || badge === "No labels synced" ? "warning" : "secondary";
  return (
    <Link href={href} className="inline-flex max-w-full items-center gap-2 rounded-full border border-border bg-card px-3 py-1.5 text-sm text-foreground no-underline hover:bg-accent">
      <MicrosoftIcon className="h-4 w-4 shrink-0" />
      <span className="truncate">{label}</span>
      <Badge variant={tone}>{badge}</Badge>
      <span className="text-muted-foreground">Manage in Connectors →</span>
    </Link>
  );
}

export function ConnectorsHomePill() {
  return (
    <Link href="/connectors" className="inline-flex items-center gap-2 rounded-full border border-border bg-card px-3 py-1.5 text-sm text-foreground no-underline hover:bg-accent">
      <PlugIcon className="h-4 w-4" />
      <span>Open Connectors</span>
    </Link>
  );
}
