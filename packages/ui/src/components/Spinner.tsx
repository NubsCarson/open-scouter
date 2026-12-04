import type { ComponentProps } from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "../lib/cn.ts";

const spinnerVariants = cva("animate-spin motion-reduce:animate-none rounded-full border-2 border-current border-t-transparent", {
  variants: {
    size: {
      sm: "size-3.5",
      md: "size-5",
      lg: "size-7",
    },
  },
  defaultVariants: { size: "md" },
});

export type SpinnerProps = ComponentProps<"span"> & VariantProps<typeof spinnerVariants>;

/** A loading indicator for asynchronous operations. */
export function Spinner({ size, className, "aria-label": ariaLabel, "aria-hidden": ariaHidden, ...props }: SpinnerProps) {
  return (
    <span
      role={ariaHidden ? undefined : "status"}
      aria-hidden={ariaHidden}
      aria-label={ariaHidden ? undefined : (ariaLabel ?? "Loading")}
      className={cn("inline-block", spinnerVariants({ size }), className)}
      {...props}
    />
  );
}
