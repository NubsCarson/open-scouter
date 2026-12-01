import js from "@eslint/js";
import react from "@eslint-react/eslint-plugin";
import tailwind from "eslint-plugin-better-tailwindcss";
import boundaries from "eslint-plugin-boundaries";
import reactHooks from "eslint-plugin-react-hooks";
import tseslint from "typescript-eslint";
import vibelang from "vibelang/eslint";
import { vibestackConfig } from "vibestack/eslint";

export default [
  {
    ignores: [
      ".local-deps/**",
      ".local-data/**",
      ".wrangler/**",
      "fixtures/**",
      "__pycache__/**",
    ],
  },
  ...vibestackConfig({
    root: import.meta.dirname,
    design: "packages/design-system",
    plugins: { js, tseslint, vibelang, react, reactHooks, boundaries, tailwind },
    commented: {},
    scheduled: {},
  }),
];
