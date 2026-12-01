import type { ComponentProps } from "react";
import { cn } from "../lib/cn.ts";

export type CardProps = ComponentProps<"section">;
export type CardHeaderProps = ComponentProps<"header">;
export type CardTitleProps = ComponentProps<"h2">;
export type CardDescriptionProps = ComponentProps<"p">;
export type CardContentProps = ComponentProps<"div">;
export type CardFooterProps = ComponentProps<"footer">;

/** A raised surface grouping related workspace content. */
export function Card({ className, ...props }: CardProps) {
  return <section className={cn("rounded-lg border border-border bg-card text-card-foreground shadow-sm", className)} {...props} />;
}

/** Header band inside a Card. */
export function CardHeader({ className, ...props }: CardHeaderProps) {
  return <header className={cn("flex flex-col gap-1.5 p-5", className)} {...props} />;
}

/** Primary title inside a CardHeader. */
export function CardTitle({ className, ...props }: CardTitleProps) {
  return <h2 className={cn("text-base font-semibold tracking-tight", className)} {...props} />;
}

/** Secondary summary line inside a CardHeader. */
export function CardDescription({ className, ...props }: CardDescriptionProps) {
  return <p className={cn("text-sm text-muted-foreground", className)} {...props} />;
}

/** Main body region of a Card. */
export function CardContent({ className, ...props }: CardContentProps) {
  return <div className={cn("px-5 pb-5", className)} {...props} />;
}

/** Action footer of a Card. */
export function CardFooter({ className, ...props }: CardFooterProps) {
  return <footer className={cn("flex items-center gap-2 border-t border-border px-5 py-3", className)} {...props} />;
}
