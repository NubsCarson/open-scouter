import type { ComponentProps } from "react";
import { cn } from "../lib/cn.ts";

export type TableProps = ComponentProps<"table">;
export type TableHeaderProps = ComponentProps<"thead">;
export type TableBodyProps = ComponentProps<"tbody">;
export type TableRowProps = ComponentProps<"tr">;
export type TableHeadProps = ComponentProps<"th">;
export type TableCellProps = ComponentProps<"td">;

/** A structured data table for receipts, policies, and audit entries. */
export function Table({ className, ...props }: TableProps) {
  return (
    <div className="w-full overflow-x-auto">
      <table className={cn("w-full caption-bottom text-sm", className)} {...props} />
    </div>
  );
}

/** Table header section. */
export function TableHeader({ className, ...props }: TableHeaderProps) {
  return <thead className={cn("border-b border-border", className)} {...props} />;
}

/** Table body section. */
export function TableBody({ className, ...props }: TableBodyProps) {
  return <tbody className={cn("divide-y divide-border", className)} {...props} />;
}

/** Table row element. */
export function TableRow({ className, ...props }: TableRowProps) {
  return <tr className={cn("transition-colors hover:bg-muted/50", className)} {...props} />;
}

/** Column header cell. */
export function TableHead({ className, ...props }: TableHeadProps) {
  return <th className={cn("h-9 px-3 text-left align-middle text-xs font-semibold text-muted-foreground", className)} {...props} />;
}

/** Data cell inside a TableRow. */
export function TableCell({ className, ...props }: TableCellProps) {
  return <td className={cn("p-3 align-middle text-sm text-foreground", className)} {...props} />;
}
