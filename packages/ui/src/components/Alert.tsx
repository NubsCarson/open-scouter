import type { ComponentProps } from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "../lib/cn.ts";

const alertVariants = cva("rounded-lg border p-4 text-sm", {
  variants: {
    variant: {
      default: "border-border bg-card text-card-foreground",
      ok: "border-ok/40 bg-ok/10 text-foreground",
      warn: "border-warn/40 bg-warn/10 text-foreground",
      info: "border-info/40 bg-info/10 text-foreground",
      destructive: "border-destructive/40 bg-destructive/10 text-foreground",
    },
  },
  defaultVariants: { variant: "default" },
});

export type AlertProps = ComponentProps<"div"> & VariantProps<typeof alertVariants>;
export type AlertTitleProps = ComponentProps<"h3">;
export type AlertDescriptionProps = ComponentProps<"p">;

/** An inline callout for status, policy decisions, or errors. */
export function Alert({ variant, className, ...props }: AlertProps) {
  return <div role="alert" className={cn(alertVariants({ variant }), className)} {...props} />;
}

/** Short heading inside an Alert. */
export function AlertTitle({ className, ...props }: AlertTitleProps) {
  return <h3 className={cn("mb-1 font-semibold leading-none", className)} {...props} />;
}

/** Body text inside an Alert. */
export function AlertDescription({ className, ...props }: AlertDescriptionProps) {
  return <p className={cn("text-sm text-muted-foreground", className)} {...props} />;
}
