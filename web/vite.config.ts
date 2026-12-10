import { defineConfig } from "vite";
import { svelte } from "@sveltejs/vite-plugin-svelte";

export default defineConfig({
  base: "./",
  plugins: [svelte()],
  server: {
    fs: {
      allow: [".."],
    },
  },
  build: {
    outDir: "dist",
    assetsInlineLimit: 8192,
    sourcemap: false,
  },
});
