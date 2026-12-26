// @ts-check

import {defineConfig} from "astro/config";

// https://astro.build/config
export default defineConfig({
    site: process.env.DEV === "1" ? "http://localhost:4321" : "https://auth.laggy.computer",
    output: "static",
    outDir: "../front-build"
});
