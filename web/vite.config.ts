import { defineConfig } from "vite";
import vue from "@vitejs/plugin-vue";

export default defineConfig({
  base: "./",
  plugins: [vue()],
  server: {
    port: 15173,
    strictPort: true,
    proxy: {
      "^/(?:[A-Za-z0-9]{8,10}/|[a-f0-9]{32,64}/)?api(?:/|$)": {
        target: process.env.PANEL_DEV_API_TARGET || "http://127.0.0.1:19100",
        changeOrigin: true,
        configure(proxy) {
          proxy.on("proxyReq", (req) => {
            req.setHeader("origin", "http://127.0.0.1:19100");
          });
        },
      },
    },
  },
  build: {
    chunkSizeWarningLimit: 1200,
    rollupOptions: { output: { chunkFileNames: chunk => `assets/${chunk.name.replace(/[^A-Za-z0-9_-]/g, "-")}-[hash].js` } },
    // The panel serves fonts from the same origin under its content policy.
    assetsInlineLimit: filePath => filePath.endsWith(".woff2") ? false : undefined,
  },
});
