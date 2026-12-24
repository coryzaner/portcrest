import { cva, type VariantProps } from "class-variance-authority";
import * as React from "react";
import { cn } from "../../lib/utils";

const badgeVariants = cva("inline-flex items-center rounded-full border px-2 py-0.5 text-xs font-medium", {
  variants: {
    variant: {
      default: "border-[#298677] bg-[#0f3d36] text-[#d8fff6]",
      secondary: "border-border bg-[#243140] text-[#d5deea]",
      warning: "border-[#8a6a2a] bg-[#3a2e12] text-[#ffe7b8]",
      destructive: "border-destructive bg-[#4a241f] text-[#ffd5ce]",
      outline: "border-border text-foreground",
    },
  },
  defaultVariants: { variant: "default" },
});

export function Badge({ className, variant, ...props }: React.HTMLAttributes<HTMLSpanElement> & VariantProps<typeof badgeVariants>) {
  return <span className={cn(badgeVariants({ variant }), className)} {...props} />;
}
