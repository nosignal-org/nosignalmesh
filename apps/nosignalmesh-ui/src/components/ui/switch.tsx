import { cn } from "@/lib/utils";

export interface SwitchProps {
  checked: boolean;
  onCheckedChange: (checked: boolean) => void;
  id?: string;
  label?: string;
  disabled?: boolean;
  className?: string;
}

export function Switch({
  checked,
  onCheckedChange,
  id,
  label,
  disabled,
  className,
}: SwitchProps) {
  return (
    <label
      htmlFor={id}
      className={cn(
        "inline-flex items-center gap-2 text-[12.5px] font-medium text-prose select-none",
        disabled ? "opacity-50 cursor-not-allowed" : "cursor-pointer",
        className
      )}
    >
      <button
        id={id}
        type="button"
        role="switch"
        aria-checked={checked}
        disabled={disabled}
        data-slot="switch"
        data-state={checked ? "checked" : "unchecked"}
        onClick={() => !disabled && onCheckedChange(!checked)}
        className={cn(
          "relative inline-flex h-5 w-9 shrink-0 items-center rounded-full border transition-colors",
          checked
            ? "bg-primary border-primary"
            : "bg-input border-border-strong"
        )}
      >
        <span
          className={cn(
            "block h-3.5 w-3.5 rounded-full bg-foreground shadow transition-transform duration-150",
            checked ? "translate-x-[18px] bg-primary-foreground" : "translate-x-[2px]"
          )}
        />
      </button>
      {label ? <span>{label}</span> : null}
    </label>
  );
}
