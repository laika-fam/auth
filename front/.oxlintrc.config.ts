import solid from "eslint-plugin-solid/configs/v2";
import { defineConfig } from "oxlint";

export default defineConfig({
  plugins: ["react", "unicorn", "typescript", "oxc", "import", "jsdoc", "jsx-a11y"],
  settings: solid.settings,
  jsPlugins: ["eslint-plugin-solid"],
  categories: {
    correctness: "error",
    suspicious: "warn",
    pedantic: "warn",
    style: "warn",
    restriction: "warn",
  },
  rules: {
    ...solid.rules,
    curly: ["error", "all"],
  },
});
