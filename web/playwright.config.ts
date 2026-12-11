import { defineConfig } from "@playwright/test";
const port = 15392;
const url = `http://127.0.0.1:${port}`;

export default defineConfig({
  testDir: "./tests",
  timeout: 90000,
  expect: { timeout: 20000 },
  workers: 1,
  use: {
    baseURL: url,
    browserName: "chromium",
    serviceWorkers: "block",
    headless: true,
    viewport: { width: 1440, height: 1080 },
    screenshot: "only-on-failure",
  },
  webServer: {
    command: `vite preview --config tests/vite.config.ts --host 127.0.0.1 --port ${port} --strictPort`,
    url,
    reuseExistingServer: false,
  },
  outputDir: "../.local/playwright",
  reporter: [
    ["line"],
    ["json", { outputFile: "../.local/playwright-results.json" }],
  ],
});
