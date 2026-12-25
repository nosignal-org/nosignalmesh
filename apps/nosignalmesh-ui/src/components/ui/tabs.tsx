import type * as React from "react";
import { cn } from "@/lib/utils";

export function TabsList({ className, ...props }: React.ComponentProps<"div">) {
  return (
    <div
      data-slot="tabs-list"
      role="tablist"
      className={cn(
        "inline-flex flex-wrap items-center gap-1 rounded-[8px] border border-border bg-input p-1",
        className
      )}
      {...props}
    />
  );
}

export interface TabsTriggerProps extends React.ComponentProps<"button"> {
  active: boolean;
}

export function TabsTrigger({ active, className, type = "button", ...props }: TabsTriggerProps) {
  return (
    <button
      type={type}
      role="tab"
      aria-selected={active}
      data-slot="tabs-trigger"
      data-state={active ? "active" : "inactive"}
      className={cn(
        "inline-flex items-center gap-1.5 rounded-[6px] px-3 h-8 text-[12.5px] font-medium transition-colors cursor-pointer whitespace-nowrap",
        "[&_svg]:size-3.5 [&_svg]:shrink-0",
        active
          ? "bg-plate text-foreground border border-border-strong"
          : "bg-transparent text-muted-foreground border border-transparent hover:text-foreground hover:bg-elevated/60",
        className
      )}
      {...props}
    />
  );
}
