import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The build output is embedded into the edged binary via go:embed, so it must
// be self-contained and use relative asset paths. During development, /api is
// proxied to a locally running edged.
export default defineConfig({
  plugins: [react()],
  base: "./",
  build: {
    outDir: "dist",
    emptyOutDir: true,
    // One vendor chunk keeps the request count low on a control panel that is
    // opened rarely and does not benefit from aggressive code splitting.
    chunkSizeWarningLimit: 900,
  },
  server: {
    proxy: {
      "/api": "http://127.0.0.1:8080",
    },
  },
});
