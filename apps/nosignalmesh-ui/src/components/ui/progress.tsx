import { cn } from "@/lib/utils";

export interface ProgressProps {
  value: number;
  tone?: "primary" | "success" | "warning" | "destructive" | "info";
  className?: string;
  label?: string;
}

export function Progress({ value, tone = "primary", className, label }: ProgressProps) {
  const pct = Math.max(0, Math.min(100, Number.isFinite(value) ? value : 0));
  const fill =
    tone === "success"
      ? "bg-success"
      : tone === "warning"
        ? "bg-warning"
        : tone === "destructive"
          ? "bg-destructive"
          : tone === "info"
            ? "bg-info"
            : "bg-primary";
  return (
    <div
      data-slot="progress"
      role="progressbar"
      aria-valuenow={Math.round(pct)}
      aria-valuemin={0}
      aria-valuemax={100}
      aria-label={label}
      className={cn(
        "w-full h-1.5 rounded-full bg-input border border-border overflow-hidden",
        className
      )}
    >
      <div
        className={cn("h-full rounded-full transition-[width] duration-200", fill)}
        style={{ width: `${pct.toFixed(1)}%` }}
      />
    </div>
  );
}
