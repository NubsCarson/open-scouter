import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { project } from "vibestack/testing/vitest";

export default project({ root: import.meta.dirname, plugins: [react(), tailwindcss()] });
