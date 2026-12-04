import type { ComponentProps } from "react";
import * as SwitchPrimitive from "@radix-ui/react-switch";
import { cn, focusRing } from "../lib/cn.ts";

export type SwitchProps = ComponentProps<typeof SwitchPrimitive.Root>;

/** A binary toggle switch for policy guards and settings. */
export function Switch({ className, ...props }: SwitchProps) {
  return (
    <SwitchPrimitive.Root
      className={cn(
        focusRing,
        "peer relative inline-flex h-5 w-9 shrink-0 cursor-pointer items-center rounded-full border border-transparent bg-input transition-colors motion-reduce:transition-none before:absolute before:-inset-3 before:content-[''] data-[state=checked]:bg-primary disabled:cursor-not-allowed disabled:opacity-50",
        className,
      )}
      {...props}
    >
      <SwitchPrimitive.Thumb className="pointer-events-none block size-4 translate-x-0.5 rounded-full bg-background shadow-sm transition-transform motion-reduce:transition-none data-[state=checked]:translate-x-4" />
    </SwitchPrimitive.Root>
  );
}
