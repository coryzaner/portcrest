import * as React from "react";
import { cn } from "../../lib/utils";

export function Separator({ className, orientation = "horizontal", ...props }: React.HTMLAttributes<HTMLDivElement> & { orientation?: "horizontal" | "vertical" }) {
  return <div role="separator" aria-orientation={orientation} className={cn(orientation === "vertical" ? "mx-2 h-full w-px bg-border" : "my-2 h-px w-full bg-border", className)} {...props} />;
}
