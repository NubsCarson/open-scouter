import { expect, fn, userEvent, within } from "storybook/test";
import type { ComponentMeta } from "vibestack/stories";
import type { ButtonProps } from "./Button.tsx";

const link = () => {
  const onClick = fn();
  return { asChild: true, onClick, children: <a href="#swaps" onClick={onClick}>Swaps</a> };
};

export const meta: ComponentMeta<ButtonProps> = {
  examples: {
    AsChild: link(),
    Empty: { size: "icon", "aria-label": "Action", children: undefined },
  },
  play: {
    AsChild: async ({ args, canvasElement }: { args: ButtonProps; canvasElement: HTMLElement }) => {
      await userEvent.click(within(canvasElement).getByRole("link"));
      await expect(args.onClick).toHaveBeenCalled();
    },
    Loading: ({ canvasElement }: { canvasElement: HTMLElement }) =>
      expect(within(canvasElement).getByRole("button").getAttribute("aria-busy")).toBe("true"),
  },
};
