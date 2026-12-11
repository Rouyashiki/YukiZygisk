import vue from "@vitejs/plugin-vue";
import { defineConfig } from "vitest/config";

export default defineConfig({
  base: "./",
  plugins: [
    vue({
      template: { compilerOptions: { isCustomElement: (tag) => tag.startsWith("md-") } },
    }),
  ],
  build: { target: "es2020", outDir: "dist" },
  test: { include: ["src/**/*.test.ts"] },
});
