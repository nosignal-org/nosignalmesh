import type * as React from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "@/lib/utils";

const buttonVariants = cva(
  [
    "inline-flex items-center justify-center gap-1.5 whitespace-nowrap rounded-[6px] border",
    "font-medium cursor-pointer transition-colors select-none",
    "disabled:opacity-45 disabled:cursor-not-allowed",
    "[&_svg]:pointer-events-none [&_svg]:shrink-0 [&_svg]:size-3.5",
  ],
  {
    variants: {
      variant: {
        default:
          "bg-primary border-primary text-primary-foreground font-semibold hover:bg-primary-hover hover:border-primary-hover",
        secondary:
          "bg-elevated border-border-strong text-foreground hover:bg-plate",
        outline:
          "bg-transparent border-border-strong text-prose hover:bg-elevated hover:text-foreground",
        ghost:
          "bg-transparent border-transparent text-muted-foreground hover:bg-elevated hover:text-foreground",
        destructive:
          "bg-destructive/15 border-destructive/40 text-destructive hover:bg-destructive/25",
      },
      size: {
        xs: "h-6 px-2 text-[11.5px]",
        sm: "h-7 px-2.5 text-[12px]",
        default: "h-[34px] px-3 text-[13px]",
        lg: "h-10 px-4.5 text-[13.5px]",
      },
    },
    defaultVariants: {
      variant: "secondary",
      size: "default",
    },
  }
);

export interface ButtonProps
  extends React.ComponentProps<"button">,
    VariantProps<typeof buttonVariants> {}

export function Button({ className, variant, size, type = "button", ...props }: ButtonProps) {
  return (
    <button
      type={type}
      data-slot="button"
      className={cn(buttonVariants({ variant, size }), className)}
      {...props}
    />
  );
}
