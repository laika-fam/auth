// @ts-check

import { defineConfig } from "astro/config";

// https://astro.build/config
export default defineConfig({
  site: process.env.DEV === "1" ? "http://localhost:1990" : "https://auth.laggy.computer",
  output: "static",
  outDir: "../front-build",
  build: { format: "directory" },
  server: { port: 1990 },
  vite: {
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
