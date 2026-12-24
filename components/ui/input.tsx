import * as React from "react";
import { cn } from "../../lib/utils";

export const Input = React.forwardRef<HTMLInputElement, React.ComponentProps<"input">>(({ className, type, ...props }, ref) => (
  <input type={type} ref={ref} className={cn("flex h-9 w-full rounded-md border border-input bg-[#0e151d] px-3 text-sm text-foreground placeholder:text-muted-foreground", className)} {...props} />
));
Input.displayName = "Input";
