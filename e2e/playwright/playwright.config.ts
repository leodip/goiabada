import { defineConfig, devices } from "@playwright/test";

// The e2e suite. Every test runs against the one environment e2e/infra/prepare.sh built
// (lib/environment.ts reads it), so the URLs come from there rather than from a baseURL here, with
// the auth server's rate limiter off: the limits it counts by an address are the rate-limits suite's
// (rate-limits.config.ts).
//
// The environment is shared and long-lived: a test creates what it needs under a unique name and
// removes it afterwards, changes nothing global, and never depends on what another test left, so
// the suite runs again and again without e2e/reset.sh.

// The specs the Firefox and WebKit projects run (excluding tests tagged @chromium-only): the eight
// engine-sensitive files, the persistent script-off remembered-browser journeys in
// auth-pages/remember-browser.spec.ts, and the password sign-in journey in testapp/web-sign-in.spec.ts.
const inEveryEngine = [
  /accessibility\/focus-not-obscured\.spec\.ts$/,
  /accessibility\/right-to-left-components\.spec\.ts$/,
  /admin-console\/branding\/preview\.spec\.ts$/,
  /admin-console\/branding\/font-and-logo\.spec\.ts$/,
  /admin-console\/branding\/footer-languages\.spec\.ts$/,
  /admin-console\/clients\/secret-copy\.spec\.ts$/,
  /admin-console\/early-submit\.spec\.ts$/,
  /admin-console\/settings\/duration-keyboard\.spec\.ts$/,
  /auth-pages\/remember-browser\.spec\.ts$/,
  /testapp\/web-sign-in\.spec\.ts$/,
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
    // Listed before chromium on purpose (#1057 decision 1): Playwright gives a free worker the
    // first queued test whose project is under its worker limit, in the order projects appear here.
    // Putting firefox and webkit first starts each on one worker at once while chromium takes the
    // other six slots (and all eight once they finish), instead of queuing them after chromium with
    // six workers idle.
    //
    // How a browser scrolls a focused field into view, where focus lands after showing or hiding a
    // control, how it restores a form after Back, how it parses scripts and fires submit events
    // before deferred scripts run, how it reads a font and picks a picture's source, and how it
    // lays a page out right to left, is its engine's own code, so the spec that keeps the focus
    // clear of the console's header (#722 decision 12), the brand editor's preview (#811 decision
    // 5; its 56 per-language Custom and full-footer fits carry @chromium-only while the four
    // all-language fits stay in every engine), the brand's uploaded font and logos (#813), the
    // footer links' on-demand language labels (#956), the console's components drawn right to left
    // (#936 decision 10), the early form submission guard (#995), copying a secret fetched on demand (#1229),
    // the exact duration keyboard and
    // script-off controls (#1204), the persistent script-off
    // remembered-browser journeys (auth-pages/remember-browser.spec.ts), and one user password
    // sign-in to the test app's web app (testapp/web-sign-in.spec.ts, its other tests tagged
    // @chromium-only) run in Firefox and WebKit too (inEveryEngine above). Every other spec runs in
    // Chromium alone. Both projects stay on
    // one worker each: every worker signs the administrator in, and a worker slot Firefox or WebKit
    // frees goes to Chromium, which would have used it anyway, so the count does not grow under the
    // seeded cap of 20 sessions per user (e2e/README.md).
    {
      name: "firefox",
      testMatch: inEveryEngine,
      grepInvert: /@chromium-only/,
      use: { ...devices["Desktop Firefox"] },
      workers: 1,
      dependencies: ["setup"],
    },
    {
      name: "webkit",
      testMatch: inEveryEngine,
      grepInvert: /@chromium-only/,
      use: { ...devices["Desktop Safari"] },
      workers: 1,
      dependencies: ["setup"],
    },
    // Each worker signs the administrator in for itself (lib/fixtures.ts).
    { name: "chromium", use: { ...devices["Desktop Chrome"] }, dependencies: ["setup"] },
    // Changes to what the whole instance shares: the settings, the signing keys, and the guards around
    // the system resource. Every other test would run against such a change, so these run once all of
    // them have finished, pass or fail (as setup's teardown, which runs after every project depending
    // on setup), one at a time, each putting back what it changed.
    { name: "system", testMatch: /.*\.system\.ts/, use: { ...devices["Desktop Chrome"] }, workers: 1, fullyParallel: false },
  ],
});
