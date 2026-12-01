import type { ComponentProps } from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "../lib/cn.ts";

const spinnerVariants = cva("animate-spin rounded-full border-2 border-current border-t-transparent", {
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
export function Spinner({ size, className, ...props }: SpinnerProps) {
  return <span role="status" className={cn("inline-block", spinnerVariants({ size }), className)} {...props} />;
}
