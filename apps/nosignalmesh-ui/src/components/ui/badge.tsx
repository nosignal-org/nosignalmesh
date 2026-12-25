import type * as React from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "@/lib/utils";

const badgeVariants = cva(
  [
    "inline-flex shrink-0 items-center justify-center w-fit border font-medium whitespace-nowrap",
    "transition-colors [&_svg]:pointer-events-none [&_svg]:shrink-0 [&_svg]:size-3",
  ],
  {
    variants: {
      variant: {
        default: "bg-primary border-transparent text-primary-foreground",
        secondary: "bg-elevated border-border text-prose",
        outline: "bg-transparent border-border text-muted-foreground",
        "success-light": "border-success/35 bg-success/12 text-success",
        "warning-light": "border-warning/35 bg-warning/12 text-warning",
        "destructive-light": "border-destructive/35 bg-destructive/12 text-destructive",
        "info-light": "border-info/35 bg-info/12 text-info",
        "primary-light": "border-primary/35 bg-primary/12 text-primary",
      },
      size: {
        xs: "px-1.5 h-[18px] text-[10.5px] gap-1",
        sm: "px-1.5 h-5 text-[11px] gap-1",
        default: "px-2 h-[22px] text-[11.5px] gap-1.5",
        lg: "px-2.5 h-7 text-[12px] gap-1.5",
      },
      radius: {
        default: "rounded-[5px]",
        full: "rounded-full",
      },
    },
    defaultVariants: {
      variant: "secondary",
      size: "default",
      radius: "default",
    },
  }
);

export interface BadgeProps
  extends React.ComponentProps<"span">,
    VariantProps<typeof badgeVariants> {}

export function Badge({ className, variant, size, radius, ...props }: BadgeProps) {
  return (
    <span
      data-slot="badge"
      className={cn(badgeVariants({ variant, size, radius }), className)}
      {...props}
    />
  );
}
