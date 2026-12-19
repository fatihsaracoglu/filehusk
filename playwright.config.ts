import { defineConfig, devices } from '@playwright/test';

/**
 * End-to-end tests against the production build (`vite build && vite preview`),
 * served with the same security headers as a real deployment.
 *
 *  - chromium:          the File System Access tier. Native pickers can't be
 *                       driven by automation, so the tests stand them in with
 *                       the origin-private file system (e2e/fixtures.ts).
 *  - chromium-download: Chromium with those APIs removed, to cover the
 *                       service-worker streamed-download tier in Chromium too.
 *  - firefox, webkit:   whatever tier the engine really has.
 */
const PORT = 4173;

export default defineConfig({
  testDir: 'e2e',
  outputDir: 'test-results/e2e',
  timeout: 120_000,
  expect: { timeout: 30_000 },
  fullyParallel: false,
  workers: 2,
  reporter: [['list']],
  use: {
    baseURL: `http://localhost:${PORT}/`,
    acceptDownloads: true,
    serviceWorkers: 'allow',
    trace: 'retain-on-failure',
  },
  webServer: {
    command: `npx vite build --logLevel warn && npx vite preview --port ${PORT} --strictPort`,
    url: `http://localhost:${PORT}/`,
    reuseExistingServer: false,
    timeout: 180_000,
  },
  projects: [
    { name: 'chromium', use: { ...devices['Desktop Chrome'] }, metadata: { tier: 'filesystem' } },
    { name: 'chromium-download', use: { ...devices['Desktop Chrome'] }, metadata: { tier: 'download' } },
    { name: 'firefox', use: { ...devices['Desktop Firefox'] }, metadata: { tier: 'download' } },
    { name: 'webkit', use: { ...devices['Desktop Safari'] }, metadata: { tier: 'download' } },
  ],
});
