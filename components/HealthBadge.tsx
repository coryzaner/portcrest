"use client";

import { useEffect, useState } from "react";
import { Tooltip, TooltipContent, TooltipTrigger } from "./ui/tooltip";

export function HealthBadge() {
  const [ok, setOk] = useState<boolean | null>(null);
  useEffect(() => {
    let live = true;
    fetch("/api/health").then((response) => response.json()).then((body: { ok?: boolean }) => {
      if (live) setOk(Boolean(body.ok));
    }).catch(() => { if (live) setOk(false); });
    return () => { live = false; };
  }, []);
  const label = ok === null ? "Checking gateway" : ok ? "Gateway responding" : "Gateway unavailable";
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <p tabIndex={0} aria-live="polite" className={ok === false ? "inline-flex items-center gap-2 rounded-full border border-destructive bg-[#4a241f] px-2.5 py-1 text-xs text-[#ffd5ce]" : "inline-flex items-center gap-2 rounded-full border border-border px-2.5 py-1 text-xs text-foreground"}>
          <span aria-hidden="true" className={ok === null ? "h-1.5 w-1.5 rounded-full bg-[#ffe7b8]" : ok ? "h-1.5 w-1.5 rounded-full bg-[#1f7f70]" : "h-1.5 w-1.5 rounded-full bg-[#ffd5ce]"} />
          {label}
        </p>
      </TooltipTrigger>
      <TooltipContent>Live status from the console health check.</TooltipContent>
    </Tooltip>
  );
}
