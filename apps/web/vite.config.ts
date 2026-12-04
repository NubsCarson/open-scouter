import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import vibelang from "vibelang-vite";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [vibelang(), react(), tailwindcss()],
  build: {
    rolldownOptions: {
      output: {
        codeSplitting: {
          groups: [
            { name: "react-vendor", test: /node_modules\/(react|react-dom|scheduler)\// },
            { name: "effect-vendor", test: /node_modules\/(effect|vibelang-runtime)\// },
            { name: "agent-deeplinks", test: /node_modules\/agent-deeplinks\// },
          ],
        },
      },
    },
  },
});
