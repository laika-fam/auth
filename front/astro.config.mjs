// @ts-check

import solidJs from "@astrojs/solid-js";
import { defineConfig } from "astro/config";

// https://astro.build/config
export default defineConfig({
  site: process.env.DEV === "1" ? "http://localhost:1990" : "https://auth.laggy.computer",
  output: "static",
  integrations: [solidJs()],
  outDir: "../front-build",
  build: { format: "directory" },
  server: { port: 1990 },
  vite: {
    // prerender chunks live in ../front-build, where node_modules can't be resolved
    resolve: { noExternal: ["solid-js", /^@solidjs\//, /^@astrojs\/solid-js/] },
    server: {
      proxy: {
        "/.well-known/openid-configuration": {
          target: "http://localhost:1989",
          changeOrigin: true,
        },
        "^/oidc|oauth|logout": {
          target: "http://localhost:1989",
          changeOrigin: true,
        },
        "/login/choice": {
          target: "http://localhost:1989",
          changeOrigin: true,
        },
        "/account/api": {
          target: "http://localhost:1989",
          changeOrigin: true,
        },
      },
    },
  },
});
