import { defineConfig, devices } from "@playwright/test";

// The e2e suite. Every test runs against the one environment e2e/infra/prepare.sh built
// (lib/environment.ts reads it), so the URLs come from there rather than from a baseURL here, with
// the auth server's rate limiter off: the limits it counts by an address are the rate-limits suite's
// (rate-limits.config.ts).
//
// The environment is shared and long-lived: a test creates what it needs under a unique name and
// removes it afterwards, changes nothing global, and never depends on what another test left, so
// the suite runs again and again without e2e/reset.sh.

// On a lane (e2e/lane.sh, which sets E2E_LANE), the certificate comes from an authority made on this
// computer. Chromium and WebKit trust it through the computer's stores; Playwright's Firefox keeps a
// store of its own that takes no added authority, so it alone skips the certificate check there. Its
// specs are about the engine (focus, scrolling, early submits), and the connection is HTTPS all the same.
const onLane = Boolean(process.env.E2E_LANE);

// The specs the Firefox and WebKit projects run.
const inEveryEngine = [
  /accessibility\/focus-not-obscured\.spec\.ts$/,
  /accessibility\/right-to-left-components\.spec\.ts$/,
  /admin-console\/branding\/preview\.spec\.ts$/,
  /admin-console\/branding\/font-and-logo\.spec\.ts$/,
  /admin-console\/branding\/footer-languages\.spec\.ts$/,
  /admin-console\/early-submit\.spec\.ts$/,
];

export default defineConfig({
  testDir: "./tests",
  timeout: 60_000,
  expect: { timeout: 10_000 },
  fullyParallel: true,
  workers: 8,
  retries: 0,
  reporter: [["list"], ["html", { open: "never" }]],
  use: {
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
    video: "retain-on-failure",
    locale: "en-US",
  },
  projects: [
    // Sweeps what earlier runs left, before any test starts.
    { name: "setup", testMatch: /.*\.setup\.ts/, teardown: "system" },
    // Each worker signs the administrator in for itself (lib/fixtures.ts).
    { name: "chromium", use: { ...devices["Desktop Chrome"] }, dependencies: ["setup"] },
    // How a browser scrolls a focused field into view, where focus lands after showing or hiding a
    // control, how it restores a form after Back, how it parses scripts and fires submit events
    // before deferred scripts run, how it reads a font and picks a picture's source, and how it
    // lays a page out right to left, is its engine's own code, so the spec that keeps the focus
    // clear of the console's header (#722 decision 12), the brand editor's preview (#811 decision
    // 5), the brand's uploaded font and logos (#813), the footer links' on-demand language labels
    // (#956), the console's components drawn right to left (#936 decision 10), and the early form
    // submission guard (#995) run in Firefox and WebKit too. Every other spec runs in Chromium
    // alone. The Firefox and the WebKit project each run on one worker, since every worker signs
    // the administrator in, under the seeded cap of sessions per user (e2e/README.md).
    { name: "firefox", testMatch: inEveryEngine, use: { ...devices["Desktop Firefox"], ignoreHTTPSErrors: onLane }, workers: 1, dependencies: ["setup"] },
    { name: "webkit", testMatch: inEveryEngine, use: { ...devices["Desktop Safari"] }, workers: 1, dependencies: ["setup"] },
    // Changes to what the whole instance shares: the settings, the signing keys, and the guards around
    // the system resource. Every other test would run against such a change, so these run once all of
    // them have finished, pass or fail (as setup's teardown, which runs after every project depending
    // on setup), one at a time, each putting back what it changed.
    { name: "system", testMatch: /.*\.system\.ts/, use: { ...devices["Desktop Chrome"] }, workers: 1, fullyParallel: false },
  ],
});
