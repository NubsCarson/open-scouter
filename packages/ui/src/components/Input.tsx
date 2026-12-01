import type { ComponentProps } from "react";
import { cn, focusRing } from "../lib/cn.ts";

export type InputProps = Omit<ComponentProps<"input">, "children">;

/** A single-line text or numeric input control. */
export function Input({ className, type = "text", ...props }: InputProps) {
  return (
    <input
      type={type}
      className={cn(
        focusRing,
        "flex h-9 w-full rounded-md border border-input bg-background px-3 py-1 text-sm text-foreground placeholder:text-muted-foreground disabled:cursor-not-allowed disabled:opacity-50",
        className,
      )}
      {...props}
    />
  );
}
