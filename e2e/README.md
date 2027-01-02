# End-to-end environment

A real Goiabada deployment — in a local Docker [lane](#lanes), where `scripts/e2e.sh` builds from
the checkout and runs the browser suite before a release, or on the maintainer's VPS, built from a
release tag or `--source` — for browser tests.
It builds the environment, deploys the test app beside it, checks that both are reachable, and runs
two Playwright suites against them:

- **e2e** (`playwright/tests/`, `e2e/test.sh`): the product works in a browser and behind nginx —
  the admin console, the test app, accessibility, Turnstile, and the deployment's TLS and proxy
  behavior — eight tests at a time, with the auth server's rate limiter off.
- **rate-limits** (`playwright/rate-limits/`, `e2e/test-rate-limits.sh`): the rate limiter works. The
  limits the auth server counts by a client's address, one test at a time, with the limiter on.

| Host | What |
|---|---|
| `e2e-auth.goiabada.dev` | Auth server |
| `e2e-admin.goiabada.dev` | Admin console |
| `e2e-webtest1.goiabada.dev` | The test app (`testapp/`): the web app, the SPAs, the service and the API |
| `e2e-webtest2.goiabada.dev` | The test app again, for its second web app: single sign-on across two sites |

The deployment is the docs' [Reverse proxy](https://goiabada.dev/deploy/reverse-proxy/) method, as a
user would follow it: the release's own setup wizard writes the Compose files (production, PostgreSQL),
nginx on the VPS terminates TLS with a Let's Encrypt certificate, and the DNS records are DNS only. For the wizard's HTTPS backends the setup script issues a fresh pair of internal certificates valid for 30 days per reset. Both nginx and the console verify their upstreams.

The suite and its scripts follow the code on `main`, not the releases before it, so they need a
release after v1.7.0: they no longer work around how v1.7.0 signed people in from one address (#564)
or started its first PostgreSQL (#551). Against v1.7.0 the suite fails, and the environment may fail
to start. Before a release, build the environment from the checkout instead (`--source`), which is
what that release will ship.

One script here needs none of it: `e2e/screenshots.sh` retakes the screenshots of the docs home page
and the README on your own machine, with Docker alone (see [Screenshots](#screenshots)).

## Contribute tests

You can run the Playwright browser suites on a local Docker [lane](#lanes) of your own before
opening a pull request. A lane builds the auth server, admin console, setup wizard and test app
from your checkout inside a container on your machine and needs no VPS, secret or maintainer
account.

**Platforms:**

- **Debian or Ubuntu under WSL 2:** supported and tried (Docker Desktop's WSL integration, default
  NAT networking).
- **Native Debian or Ubuntu:** expected to work with the same steps, but untried on a native Linux
  kernel.
- **macOS:** not supported yet.

### Prerequisites

- **Machine:** an `x86_64` or `arm64` host running a Debian or Ubuntu release that Playwright
  supports.
- **Docker:** runnable by your user without `sudo` (Docker Desktop with WSL integration under WSL 2,
  or Docker Engine with your user in the `docker` group).
- **Node.js and `npm`:** at the version pinned in `src/authserver/versions.yaml` (`tools.node`,
  which CI's e2e type check uses). The suite needs at least Node.js 22.12; Ubuntu 24.04's `nodejs`
  package (18) is too old, so install Node.js from the [official binaries](https://nodejs.org/) or a
  version manager such as nvm or fnm (on minimal Debian or Ubuntu installs, the official binaries
  also need `libatomic1`).
- **CLI tools:** `git`, `openssh-client` (`ssh`, `scp`, `ssh-keygen`), `curl`, `openssl`, `python3`,
  `tar` and `ca-certificates` (`update-ca-certificates`), plus `getent` (`libc-bin`) and `flock`
  (`util-linux`), which Debian and Ubuntu ship by default.
- **SSH key:** a public key matching `~/.ssh/id_*.pub` whose private key works without a passphrase
  prompt (unencrypted or loaded in `ssh-agent`). `e2e/lane.sh` authorizes `~/.ssh/id_*.pub` on the
  lane, and the scripts connect in batch mode.
- **Playwright's system libraries** for Chromium, Firefox and WebKit, installed once from
  `e2e/playwright/`:

  ```bash
  (cd e2e/playwright && npm ci && npx playwright install-deps chromium firefox webkit)
  ```

  `install-deps` asks for `sudo` itself; do not put `sudo` in front, or it may not find an `npx`
  installed by nvm or fnm.
- **Free ports:** ports 80, 443 and 2222 must be free on `127.0.2.1` (nothing bound to those ports
  on all addresses or on `127.0.2.1`). A lane publishes its SSH on port 2222 so a host SSH server
  on port 22 can keep running.

### One-time trust setup

From the repository root, print the one-time setup commands for lane 1 and run them yourself (they
need `sudo`, so if you use an AI coding agent, run this step yourself rather than letting the agent
run `sudo`):

```bash
e2e/lane.sh trust 1
```

Those commands make two changes on your machine:

1. **Lane hostnames:** appends `127.0.2.1 auth.lane1.goiabada.test admin.lane1.goiabada.test
   webtest1.lane1.goiabada.test webtest2.lane1.goiabada.test` to `/etc/hosts` (and under WSL, adds
   `[network]` / `generateHosts = false` to `/etc/wsl.conf` so WSL stops overwriting `/etc/hosts` on
   restart).
2. **Local certificate authority:** `e2e/lane.sh trust 1` creates a certificate authority on your
   computer in `~/.local/share/goiabada-e2e-lanes/ca` (or `$XDG_DATA_HOME/goiabada-e2e-lanes/ca`),
   whose private key never leaves your computer. The printed commands install its certificate into
   the system trust store (`/usr/local/share/ca-certificates/goiabada-e2e-lanes.crt`, via
   `update-ca-certificates`, used by `curl` and WebKit) and Chromium's NSS store (`~/.pki/nssdb` if
   it already exists, otherwise `${XDG_DATA_HOME:-$HOME/.local/share}/pki/nssdb`, via `certutil`
   from `libnss3-tools`). Playwright's Firefox trusts it through a policy file named
   by `PLAYWRIGHT_FIREFOX_POLICIES_JSON` in `e2e/.lane`, and Node.js requests through
   `NODE_EXTRA_CA_CERTS` in `e2e/.lane`.

The authority's certificate carries critical X.509 name constraints permitting DNS names under
`goiabada.test` only and excluding all IPv4 and IPv6 addresses, which clients that enforce a trust
anchor's name constraints hold it to.

To undo the one-time trust setup later:

```bash
# 1. Remove the 127.0.2.1 lane1.goiabada.test line from /etc/hosts
#    (and under WSL, remove generateHosts = false from /etc/wsl.conf if you want WSL to manage it again).
# 2. Remove the CA from the system store, Chromium's NSS store, and your local lane data:
sudo rm -f /usr/local/share/ca-certificates/goiabada-e2e-lanes.crt && sudo update-ca-certificates --fresh
for nssdb in "$HOME/.pki/nssdb" "${XDG_DATA_HOME:-$HOME/.local/share}/pki/nssdb"; do
  if [ -f "$nssdb/cert9.db" ] && certutil -d "sql:$nssdb" -L -n 'Goiabada e2e lanes' >/dev/null 2>&1; then
    certutil -d "sql:$nssdb" -D -n 'Goiabada e2e lanes'
  fi
done
rm -rf "${XDG_DATA_HOME:-$HOME/.local/share}/goiabada-e2e-lanes"
```

### Run your specs on lane 1

From the repository root (spec paths are relative to `e2e/playwright/`, for example
`tests/testapp/web-sign-in.spec.ts`):

```bash
e2e/lane.sh up 1                      # start lane 1 and point this checkout at it (e2e/.lane)
e2e/reset.sh --source                 # build the auth server, admin console, setup wizard and test app from src/
e2e/test.sh --project=setup --no-deps # sweep leftover test data and configure Mailpit
e2e/test.sh --no-deps <spec>...       # run only the spec files you added or changed (e.g. tests/testapp/web-sign-in.spec.ts)
```

The first `e2e/reset.sh --source` with an empty Docker cache builds everything from scratch and
downloads Playwright's browsers, taking about three to five minutes (measured at about three
minutes on a fast connection); later warm rebuilds take about a minute. Re-run `e2e/reset.sh
--source` after changing `src/` or `e2e/testapp/`; for spec-only edits, skip `e2e/reset.sh
--source` and re-run `e2e/test.sh --project=setup --no-deps` followed by the targeted
`e2e/test.sh --no-deps <spec>...` command (running bare `e2e/test.sh` runs the whole suite).

Always run `e2e/test.sh --project=setup --no-deps` before a targeted run on a fresh or reused lane:
besides sweeping leftover test objects, it configures the auth server's email settings for Mailpit,
which a fresh environment lacks and mail-reading specs rely on. Passing `--no-deps` on the second
command runs only the specs you name instead of also running the serial `system` project
(`*.system.ts`) as `setup`'s teardown.

For system specs (`*.system.ts`, which modify global settings and run serially), run them under the
`system` project after `e2e/test.sh --project=setup --no-deps`:

```bash
e2e/test.sh --project=system --no-deps <system-spec>...
```

If you changed both ordinary specs (`*.spec.ts`) and system specs (`*.system.ts`), run the ordinary
specs first and the system specs second so global-settings tests never overlap ordinary browser
tests:

```bash
e2e/test.sh --project=setup --no-deps
e2e/test.sh --no-deps <ordinary-spec>...
e2e/test.sh --project=system --no-deps <system-spec>...
```

If you changed specs under `e2e/playwright/rate-limits/` or the rate limiter's behavior, run the
rate-limits suite against the same prepared lane:

```bash
e2e/test-rate-limits.sh
```

### Before opening a pull request

New and improved e2e tests are welcome. Follow the [browser test conventions](#browser-tests) below:

- **If you can run a lane:** run the spec files you added or changed on lane 1 (and
  `e2e/test-rate-limits.sh` if your change touches rate-limit specs or the rate limiter), and state
  in your pull request which spec files you ran. Running the whole suite (`e2e/test.sh`) is welcome
  but not asked; a maintainer runs the whole suite before merging.
- **If you cannot run a lane** (for example on macOS, or without Docker): check the TypeScript
  locally from `e2e/playwright/`:

  ```sh
  npm ci
  npm run typecheck
  ```

  and say in your pull request that the specs were type-checked only and need a maintainer to run
  them.

CI checks the suites' types on pull requests targeting `main`, pushes to `main` and release checks.
The Go unit, data and integration tiers described in the
[contributing guide](../site/src/content/docs/about/contributing.mdx#run-the-tests) run in the
dev container and need no lane or VPS.

### Stop the lane and free disk

```bash
e2e/lane.sh down 1          # stop and remove lane 1's container, keeping its Docker build cache
e2e/lane.sh down 1 --purge  # also remove lane 1's Docker data volume (goiabada-lane-1-docker)
```

`--purge` frees the lane's Docker data volume, its build cache included, when that removal succeeds.
It leaves the shared lane images (`goiabada-e2e-lane:*`), the lanes' certificate authority,
certificates and SSH host keys, and the checkout's own e2e state (`e2e/.state`); see
[Lanes](#lanes) for how to remove those.

## Run it

From the repository root, on a machine with an SSH key the VPS accepts:

```bash
cp e2e/.env.example e2e/.env    # once: set E2E_VPS_HOST

e2e/run.sh [tag | --source]     # reset, then the e2e suite
e2e/reset.sh [tag | --source]   # wipe the environment and build it again from a release, or this checkout
e2e/deploy.sh [tag | --source]  # the same, to try it by hand: ends with the addresses and the admin's password
e2e/deploy.sh --show            # those addresses and the password again, for the environment as it is
e2e/test.sh [playwright args]   # run the e2e suite against the current environment
e2e/test-rate-limits.sh [args]  # run the rate-limits suite against the current environment
e2e/wipe.sh [--all] [-y]        # remove the environment (asks first)
```

With no tag, `run.sh` and `reset.sh` take the latest GitHub release. With `--source` they build what
a release would ship from this checkout's `src/` instead, on the VPS: both servers' images from their
Dockerfiles and the setup wizard, under the version `e2e-<commit>`, with `-dirty` when `src/` has
uncommitted changes. `test.sh` and `test-rate-limits.sh` install the suites' packages the first time,
and Chromium, Firefox and WebKit when missing, check their types (`npm run typecheck`), and pass their
arguments to Playwright: `--headed`, `--ui`, or a folder such as `tests/admin-console`. The two never
run at once: each holds `e2e/.state/suite.lock` for its run. Each script answers `--help`.

Chromium, Firefox and WebKit need system libraries that a fresh Debian or Ubuntu install often
lacks. Install them once, before the first run, from `e2e/playwright/` (after `npm ci`):
`npx playwright install-deps chromium firefox webkit`, which asks for `sudo` itself; a `sudo` in
front would not find an `npx` installed by nvm. Without them the browsers fail to launch.

They wrap the scripts in `infra/`, which can also be run on their own: `prepare.sh <tag | --source>`,
`verify.sh [tag]` (check the environment again at any time), `rate-limiter.sh on | off | reset`,
`safe-mode.sh on | off`, `register-admin-console-uris.sh`, `rotate-admin-console-secret.sh` and `teardown.sh [--all]`.

`prepare.sh`:

1. Checks the release exists (or archives `src/`, for `--source`), the VPS answers over SSH, and
   each host's DNS reaches the VPS.
2. Generates the admin password into `e2e/.state/admin-password`.
3. On the VPS (`remote-prepare.sh`): removes the previous environment and its volumes, downloads
   the release's `goiabada-setup` and checks it against the release's `checksums.txt` (or, for
   `--source`, builds it and both images, labelled `goiabada-e2e=server`), runs it, starts
   the stack, waits for both servers, and writes `/etc/nginx/conf.d/goiabada-e2e.conf` from
   `nginx.conf.template`. The certificate is requested only when it is missing or does not cover the
   four hosts.
4. Writes `e2e/.state/environment.env` (URLs, tag, admin email), and switches the rate limiter off
   (`rate-limiter.sh off`).
5. Sets up the test app with `testapp.sh` (see [Test app](#test-app)).
6. Runs `verify.sh`.

`verify.sh` checks DNS, HTTPS and its certificate's expiry, the HTTP-to-HTTPS redirect, that the VPS
runs the tag's images, the auth server's health, discovery and JWKS, the admin console's page, that its
sign-in lands on the auth server's password page, that the test app runs configured on both hosts,
and that its API refuses a request with no token.

### The rate limiter

The setup wizard turns the auth server's rate limiter on, as it does for production. The environment
rests with it off: `infra/rate-limiter.sh` sets `GOIABADA_AUTHSERVER_RATELIMITER_ENABLED` in
`ratelimiter.yml` beside the wizard's Compose files, over the wizard's value, and fails unless the
running auth server has the value it asked for.

Off, nothing counts this machine's address, so the e2e suite signs everyone in from it as fast as it
likes. The limits counted by an account or a user apply either way, since no proxy can count them. The
e2e suite does not spend them, because a successful sign-in spends nothing and the tests that fail a
password or a code do it on throwaway accounts of their own. `test.sh` switches the limiter off before
it runs, in case a run of the rate-limits suite was killed before switching it back.

The rate-limits suite tests what the limiter counts by an address: 120 requests a minute to the
authorization endpoint, 120 `POST /auth/logout` requests a minute at the logout endpoint, 30 wrong
passwords a minute at the sign-in form and the password grant, and 120 password grants a minute at
the password grant. `test-rate-limits.sh` switches the limiter on for the run, and off again when the
run ends, pass or fail. Before each test, `lib/rate-limits.ts` restarts the auth server
(`rate-limiter.sh reset`). The limiter keeps its IP-only budgets in memory, so every test starts
with whole IP budgets: what another test or an earlier run spent weighs on none of them,
and no test waits for an earlier test's window to pass (the authorization and logout tests still
wait for their own 60-second window to slide open after refusal). On a lane, run it against a
prepared lane with `e2e/test-rate-limits.sh`, or in one step from a worktree with
`scripts/e2e.sh --rate-limits`, which builds the environment on a free lane, runs the suite
(about 2.7 minutes), and confirms `rate-limiter.sh off` afterward. Run it before a release, beside
the e2e suite.

### Safe mode

The auth server's brand safe mode switch, `GOIABADA_AUTHSERVER_BRAND_SAFE_MODE`, is off in the
environment. `infra/safe-mode.sh` sets it in `safemode.yml` beside the wizard's Compose files and
recreates the auth server, as `rate-limiter.sh` does for its switch. The one test that turns it on,
`tests/admin-console/branding/safe-mode-switch.system.ts`, runs alone with the system tests and turns
it off again, pass or fail; `test.sh` switches it off before each run too, in case a run was killed
while it was on.

## Browser tests

`playwright/` holds both suites, which share `lib/`. They read the URLs and the admin password
`prepare.sh` left in `e2e/.state/`, so they run against the environment this machine last prepared.
After a failure, `(cd e2e/playwright && npx playwright show-report)` opens the e2e suite's report with
traces, and `npx playwright show-report playwright-report-rate-limits` the rate-limits suite's.

The rate-limits suite is `playwright/rate-limits/`, run by `rate-limits.config.ts`; its tests import
`test` from `lib/rate-limits.ts`, whose restart before each test is what they rely on. Everything
below is about the e2e suite.

**What belongs in it.** A spec checks what only a browser or the real deployment shows: a page's
scripts, focus and layout, the admin console as a person uses it, the test app signing in as a real
client, and nginx, TLS and the proxy. A rule the server enforces over HTTP, such as a protocol
refusal or a form's validation, belongs in the Go integration tier; a spec walks the journey once,
not each rule ([Choosing a tier](../docs/development/testing.md#choosing-a-tier)). Each test costs
about three seconds of worker time in a suite that takes about eight minutes (about ten minutes with
the environment build), so a new spec earns its place.

Tests sit under `playwright/tests/`, one folder per area: the admin console (`admin-console/sign-in`,
`admin-console/shell`, `admin-console/clients/`, `resources/`, `groups/`, `roles/`, `users/`, `legal-documents/`,
`settings/` and `branding/`), the test app (`testapp/`: a user signing in to its web apps, its SPA and its API, single
sign-on across its two sites, signing out, being told when a session ends, the authorization parameters, and the auth server's own
pages), the real deployment behind nginx and TLS (`deployment/`: HTTP-to-HTTPS redirects, TLS 1.2/1.3
vs 1.0/1.1, HSTS on HTTPS CORS preflights, forwarded-address headers, Basic authentication and
`no-store` headers crossing nginx, and DPoP proofs naming the public URL rather than an internal
address, with proofs signed by `lib/dpop.ts` using Node's built-in crypto), the auth server's pages
in a browser (`auth-pages/`: the account hub and its cards (`auth-pages/account/`), framing and subresource checks across sign-in and error pages, the
`form_post` page without JavaScript, the post-sign-in `Stay signed in on this browser?` question,
its single-submission guard and the `__Host-` sign-in cookie in the browser's jar, the persistent
script-off remembered-browser sign-in and browser-restart journeys with `__Host-authserver_remembered`,
and the admin console returning a user only to its own pages after sign-in), the Turnstile challenge
on the auth server's forms with
Cloudflare's test keys (`turnstile/`), and accessibility (`accessibility/`: axe over every page and
state of both applications in the light and the dark scheme, the layout at phone and tablet widths,
every page in every translation, Arabic's [right to left](#right-to-left), the main journeys by keyboard,
and the focused field kept clear of the console's header). Every spec runs in Chromium;
`tests/accessibility/focus-not-obscured.spec.ts`, `tests/accessibility/right-to-left-components.spec.ts`,
`tests/admin-console/branding/preview.spec.ts` (except its 60 per-language Custom and full-footer fits,
tagged `@chromium-only`, while every engine still checks all 15 languages in the four all-language fits),
`tests/admin-console/branding/font-and-logo.spec.ts`, `tests/admin-console/branding/footer-languages.spec.ts`,
`tests/admin-console/clients/secret-copy.spec.ts`, `tests/admin-console/early-submit.spec.ts`, `tests/admin-console/settings/duration-keyboard.spec.ts`,
the persistent script-off remembered-browser restart journeys
in `tests/auth-pages/remember-browser.spec.ts` (its unchecked/setup/recovery matrix tagged `@chromium-only`),
and the password sign-in journey in
`tests/testapp/web-sign-in.spec.ts` (its other two tests tagged `@chromium-only`) run in Firefox and
WebKit too, as the `firefox` and `webkit` projects. How a browser scrolls a focused
field into view, where focus lands after showing or hiding a control, how it restores a form after
Back, how it handles clipboard writes during a network request, how it parses scripts and fires submit events before deferred scripts run, how its native
`<select>` handles keyboard navigation and how the hidden input submits the fixed duration unit when
scripts are off, how it reads a font and picks a picture's source, how it lays a page out right to
left, how it persists a `__Host-` cookie across a real profile restart without JavaScript, and how a
user signs in to a client app with a password, is its engine's own code. `playwright.config.ts` lists `firefox` and
`webkit` before `chromium`, on one worker each, so both start at once beside six Chromium workers
(and Chromium takes all eight slots once they finish) rather than waiting behind Chromium. They run
eight at a time against an environment that stays up between runs, so every test keeps to these
rules, which is what lets the suite run again and again without a reset:

- **It creates what it needs under a unique name** (`e2e-<kind>-<random>`, `lib/unique.ts`) through a
  fixture that removes it afterwards, pass or fail (`clients`, `resources`, `groups`, `roles`, `legalDocuments`
  and `users` in `lib/fixtures.ts`). The fixtures' removals share a time limit of their own, so they
  also run after a test that timed out, where a `finally` in the test is cut off and hides what
  stalled. When that limit runs out too, something can be left behind: the setup step
  (`tests/admin.setup.ts`) sweeps leftovers with that prefix before the next run. A legal document
  that was published can't be deleted, so the fixture retires it, and the sweep leaves retired
  documents alone. The console hides retired documents by default. Choose **Show retired documents**
  under **Legal documents** to see them.
- **It changes nothing global**: no settings, and the system client and the system resource
  (`authserver`) are only read; a test reaching their save answers Cancel to the confirmation. A
  legal document it publishes applies to selected apps, clients of its own, set before it is
  published (the fixture's `apps`): one for all apps shows in every other test's sign-in. The
  exceptions are the tests whose subject is global, the settings pages, the signing keys, the
  guards around the system resource and documents for all apps. They are named `*.system.ts` and
  run in the `system` project, which `playwright.config.ts` runs after every other test, on one
  worker. Each puts back what it changes (`lib/settings.ts`), and retires what it published; the
  setup step restores the seeded settings before a run if one failed to. It cannot do so for the
  Turnstile challenge, which would refuse its sign-in, or for a removed admin console callback
  address, so `test.sh` and `test-rate-limits.sh` run the auth server's `recover --disable-turnstile`
  and `recover --register-admin-console-uris` (`infra/register-admin-console-uris.sh`) on the target
  host first.
- **It never depends on what another test did**, or on counts or order.
- **It waits for a page's autofocus before typing in several of its fields**, with `waitForAutofocus`
  (`lib/focus.ts`), which the helpers that submit a form call themselves; a new brand's page opens with
  `openNewBrandPage` (`lib/brands.ts`), which does too. WebKit can move the focus back to the autofocus
  field after the test has gone on to the next one, whose text then lands in the wrong field.
- **Users other than the administrator sign in through the browser** where the subject needs it
  (`lib/console-user.ts`, `lib/browser-sign-in.ts`), always from an empty browser state: inside a test,
  `browser.newContext()` starts from the test's options, which carry the administrator's session.
- **Each worker signs the administrator in for itself**, in a browser of its own (`lib/fixtures.ts`).
  Every browser context is a device of its own through its own cookies, so no sign-in ends another
  worker's session. A run signs the administrator in about sixteen times, and the rate-limits suite
  once, under the seeded cap of 20 sessions per user, and the sessions the cap ends are the least
  recently used, those earlier runs left. The Firefox and WebKit projects stay on one worker each
  (`playwright.config.ts`), starting beside six Chromium workers: a worker slot Firefox or WebKit
  frees goes to Chromium, which would have used all eight slots anyway, so starting them first does
  not grow the administrator sign-in count and the seeded cap of 20 sessions stays as it is. A test
  that signs the administrator in again for a browser of its own, as the safe mode tests do
  (`signInAsAdminInSafeMode`), signs out before it ends (`signOutOfConsole`), so it adds no session
  to that count.
- **It imports `test` from `lib/fixtures.ts`**, whose watcher fails a test in which a page of the auth
  server or the admin console reported a Content-Security-Policy violation, such as an inline script
  or an `eval` the servers' `script-src 'self'` refused, or an inline style or another site's image
  their `style-src` or `img-src` refused, in any browser context the test or a helper
  opens with `browser.newContext()`. The failure names the page, the directive and what was blocked.
  Pages of the test app and Mailpit are not watched. `tests/csp-violations.spec.ts` checks the watcher
  against pages of its own and needs no environment:
  `npx playwright test tests/csp-violations.spec.ts --project chromium --no-deps`.
- **It waits for the page after a link or a form before using a control its scripts drive.** Both
  servers load their page scripts with `defer`, so the browser runs them only once the whole HTML
  page has arrived; only the console's `form-guard.js` loads first without `defer`, holding every
  form whose submission a script takes over (browser-posted asking forms and `data-script-submit`
  forms) until the script taking it over wires it. A button, menu or link can be drawn
  before the page's last bytes arrive; acting on a script-driven control (a confirmation dialog, a
  row action, a save that asks first, a menu button, a suggested short name, or a
  `data-history-back` link) before those deferred scripts run therefore does nothing (a guarded
  form's early press is dropped rather than sent unasked) or follows a fallback `href`. After
  following a link or submitting a form, wait until the browser is on the new page (its URL, or a
  message or heading only the new response shows when a form reloads the same URL) and then call
  `page.waitForLoadState()`; calling it before the navigation starts can return at once for the page
  being left. A page opened by its address (`page.goto`) or reloaded (`page.reload`) already waits
  for `load` by default, so what follows one needs nothing. To test an early press itself over
  HTTPS without a proxy or a Content-Security-Policy violation, `lib/hold.ts` holds a page's end
  back inside the browser (`holdPageEnd`, inserting a held parser-blocking script of the console's
  own origin straight before `</body>` so `document.readyState` stays `loading`) or holds one of the
  console's static scripts at the network (`holdScript`, leaving `document.readyState` at
  `interactive` until released).

### Right to left

Arabic is read right to left (#667), so its pages and emails are marked `dir="rtl"`, and the suite
reads them as an Arabic reader's browser draws them. What the servers write, the direction and the
isolated values, is the Go tests'.

- The Arabic row of the translations table (`lib/translations.ts`) gives its direction, `rtl`, and
  the walk (`lib/translations-walk.ts`, run by `tests/accessibility/translations.spec.ts` and
  `translations.system.ts`) holds every page it visits, at 320 pixels in the light scheme,
  to that direction and to its fit check, `fitsIn`, which skips what lies wholly beyond the
  edge a line starts from, where the console's closed drawer waits, on either side. An email's
  opening tag carries the row's `lang` and `dir`. A sentence holding a value the page isolates, as
  the verification wait holds its duration, is written in the row with the isolate characters where
  they stand, since the walk compares it exactly.
- `tests/accessibility/right-to-left-components.spec.ts` checks the components in every engine, in a
  browser asking for Arabic: the sidebar and its drawer at the right, the user menu inside the
  window, the current page's marker, the pager's and a back link's arrows, a searchable
  select, a wrapped tab bar, a stacked table, a left-to-right value in a cell and in a field, and the
  crop dialog, whose picture keeps its own left and right.
- A check made for every language that names a side follows the page's direction: one box standing
  after another along a line is to its right in a page read left to right and to its left in one
  read right to left (`expectAfter`, `lib/reading-direction.ts`), as the brand editor's preview
  stands beside its form. `tests/accessibility/direction-checks.spec.ts` checks `fitsIn` for the
  Arabic row and `expectAfter` against pages of its own and needs no environment:
  `npx playwright test tests/accessibility/direction-checks.spec.ts --project chromium --no-deps`.

## Screenshots

The docs home page and the README show four screenshots, in `site/src/assets`: the sign-in page,
that page cropped to its card, the auth server's account Phone card and the admin console's users
list. A change to one of those pages, or to the console's menus, which the users list shows,
retakes them in the same change. From the repository root, on a machine with Docker:

```bash
e2e/screenshots.sh
```

It needs no VPS, no SSH key, no dev container and no Node.js, publishes no port, and leaves
`e2e/.state` alone. In a Compose project of its own (`screenshots.yml`), named for the checkout so
two checkouts can run it at once, it builds both servers from the release Dockerfiles from this
checkout's `src/`, under the version `development`, and starts them on a new SQLite database beside
Mailpit at the pin in `src/authserver/versions.yaml`. The browser is Playwright's own image, the
Ubuntu Noble variant at the version `playwright/package.json` pins. It shares the auth server's
network namespace, so it reaches both servers on `localhost`. The capture, which `screenshots.config.ts`
runs from `playwright/screenshots/`, uses the suite's helpers: a set-up session turns on email
sending and self-registration in the console, gives the administrator a name, a username and a phone
number on the auth server's account pages, and creates the sample users (`sample.ts`); a new browser
context then captures the password page, signs in, and captures the users list (1440 pixels wide)
and the account Phone card (960 pixels wide). The users list's Subject cells
show fixed stand-ins in place of the subjects drawn at random. The images are in the dark scheme, in
English, at 1x, 960 or 1440 pixels wide, each at a height measured from its page.

It writes the images that `playwright/screenshots/images.json` lists over the committed ones, only
once each is a regular file that decodes whole as a PNG, checked in the Go image the auth server's
release build runs in, and the capture and the removal of its containers, network and volumes have
both succeeded. A run
that fails says which step failed, with the servers' last log lines when they were running, and
leaves the committed images as they were. Run twice on the same tree on one machine, it writes the same bytes.
`e2e/screenshots.sh --help` says the same in short.

It leaves the three images it builds in Docker, named for the checkout:
`goiabada-screenshots-<number>-authserver`, `-adminconsole`, and `-check`, the one the images are
checked in. To remove this checkout's, from the repository root:

```bash
docker image ls --format '{{.Repository}}:{{.Tag}}' "goiabada-screenshots-$(printf '%s' "$PWD" | cksum | cut -d ' ' -f 1)-*:latest" | xargs -r docker image rm
```

To remove every checkout's, a deleted worktree's included:

```bash
docker image ls --format '{{.Repository}}:{{.Tag}}' 'goiabada-screenshots-*:latest' | xargs -r docker image rm
```

The Playwright and Mailpit images it pulls are ordinary pulls, which `docker image rm` removes like
any other.

To add an image, add its file name, starting with `screenshot`, to `images.json`, capture it in
`capture.screenshots.ts` under that name, and show it on the home page or in the README. The core
unit tier fails when a `screenshot*` file among the site's assets is not one the list names, when
one the list names is shown by neither page, and when either page shows one that does not exist.

## The VPS

It is shared with other services, so the scripts touch only what is theirs: the Compose project in
`/root/goiabada-e2e`, the test app's image (`goiabada-e2e-testapp:local`, labelled
`goiabada-e2e=testapp`), the servers' images a `--source` build makes (labelled `goiabada-e2e=server`),
`/etc/nginx/conf.d/goiabada-e2e.conf`, and the certificate `e2e.goiabada.dev`. It needs Docker with the Compose plugin, nginx with certbot's
`options-ssl-nginx.conf`, and certbot with a registered account, and ports 9090 to 9093, 9443, 9444 and 18025 free on
127.0.0.1.

## Lanes

A lane is the same environment on your own computer: a container that stands in for the VPS
(`lane/Dockerfile`), with a Docker engine, nginx and an SSH server of its own, which the scripts above
reach over SSH as they reach the VPS. `e2e/lane.sh` accepts lanes 1 to 9 on any supported machine
(contributors typically use lane 1; see [Contribute tests](#contribute-tests)). On the maintainer's
machine, `scripts/e2e.sh` takes a free lane among lanes 2 to 4 (holding a lock until it ends),
builds from the worktree's `src/`, and runs the browser suite there in about ten minutes, before a
release; lane 1 is reserved for interactive QA, and the VPS is the maintainer's own
environment. A lane's names end in `.goiabada.test`, which no public DNS holds, and its certificate
comes from a certificate authority made on your computer whose certificate carries name constraints
permitting names under `goiabada.test` only and no IP address (for clients that enforce a trust
anchor's name constraints). Every container the lane runs, and every port they publish, stays
inside it, so lanes never meet each other, the VPS, or a worktree's stack.

```bash
e2e/lane.sh trust 1 2 3 4       # once: prints the commands, run with sudo, for the names and the authority
e2e/lane.sh up 1                # start lane 1, and point this checkout's scripts at it (e2e/.lane)
e2e/reset.sh --source           # then as above: build this checkout's src/ on the lane, run the suite, ...
e2e/test.sh
e2e/lane.sh status              # the lanes, and which one this checkout uses
e2e/lane.sh off                 # point this checkout back at the VPS (e2e/.env)
e2e/lane.sh down 1 [--purge]    # stop lane 1; --purge also removes its Docker data volume
```

Lane `n` answers on `127.0.2.n` as `auth`, `admin`, `webtest1` and `webtest2` under
`lane<n>.goiabada.test`, through `/etc/hosts`. It publishes HTTP on port 80, HTTPS on port 443 and
SSH on port 2222 on `127.0.2.n` (so a host SSH server on port 22 can keep running); ports 80, 443
and 2222 must be free on `127.0.2.n`. `e2e/lane.sh trust` prints the lines for `/etc/hosts` and, under
WSL, tells WSL to keep the file as it is, since WSL otherwise writes it anew each time it starts. It also trusts
the authority on the computer and in Chromium's store, so curl, Chromium and WebKit see a valid
certificate. Two settings `e2e/.lane` holds do the same for the rest: `NODE_EXTRA_CA_CERTS` for the
suite's own requests, and `PLAYWRIGHT_FIREFOX_POLICIES_JSON` for Playwright's Firefox, which keeps a
store of its own and reads that policy file as it starts.
What the lanes keep lives in `~/.local/share/goiabada-e2e-lanes` (or
`$XDG_DATA_HOME/goiabada-e2e-lanes` when `XDG_DATA_HOME` is set): the authority, and each lane's
certificate and SSH host key. Each lane keeps its Docker data in its own volume
(`goiabada-lane-<n>-docker`), so building it again is quick. Its Docker engine (`lane/daemon.json`)
collects the build cache periodically down to a 10 GiB target, least recently used first, in place
of Docker's default policy; a build may exceed the target while it runs, so it bounds the cache over
time while keeping warm builds warm.

`e2e/lane.sh down <n> --purge` stops and removes lane `n`'s container, removes `e2e/.lane` when this
checkout uses lane `n`, and removes its Docker data volume (`goiabada-lane-<n>-docker`, build cache
included) when that removal succeeds. It leaves:

- the shared lane images (`goiabada-e2e-lane:<hash>`, one per version of `e2e/lane/`), removed once
  no lane container uses them with
  `docker image ls --format '{{.Repository}}:{{.Tag}}' 'goiabada-e2e-lane:*' | xargs -r docker image rm`;
- the lanes' certificate authority, certificates and SSH host keys on the computer, removed with
  `rm -rf "${XDG_DATA_HOME:-$HOME/.local/share}/goiabada-e2e-lanes"`;
- the checkout's own e2e state (`e2e/.state`, and `e2e/.lane` if pointing to another lane), removed
  with `rm -rf e2e/.state` and `e2e/lane.sh off`.

On the lane, `remote-prepare.sh` and `remote-testapp.sh` add the lane's `servers.yml` and
`testapp.yml` to the Compose project: they have the servers and the test app trust the authority. The
VPS has no such files, so nothing changes there.

## Mail

The Compose project runs Mailpit beside the two servers (`mailpit.yml`, which the project's `.env`
adds to the wizard's files through `COMPOSE_FILE`, so the wizard's own files stay as it wrote them).
The auth server sends to it as `mailpit:1025`, which the setup step configures under Settings - Email
as part of the baseline every run starts from. Its web UI and API listen on the VPS's loopback, port
18025, and nowhere else: `e2e/test.sh` opens an SSH tunnel to it for the run, opens it again on the
same port if it drops, and passes its address to the tests in `E2E_MAILPIT_URL` (`lib/mailpit.ts`).
Wait for mail with `waitForMail` or `waitForSubject` there rather than polling `mailTo` in a test: they
read again when Mailpit does not answer, and say so when the wait ends on such a read.
`tests/mailpit.spec.ts` checks them against a Mailpit of its own and needs no environment:
`npx playwright test tests/mailpit.spec.ts --project chromium --no-deps`. To look at the mail
yourself: `ssh -o ServerAliveInterval=15 -L 8025:127.0.0.1:18025 root@<vps>` on the VPS, or run
`e2e/deploy.sh --show` for the command with a lane's port (`-p 2222`) and `known_hosts` file, then
open http://localhost:8025. The keepalive stops a network that drops idle connections from cutting
the tunnel off while you read.

## Test app

`testapp/` is the Next.js app that follows the guides (see [testapp/README.md](testapp/README.md)).
`infra/testapp.sh`, which `prepare.sh` runs, puts it in the environment:

1. It sets up the app's clients and API through the admin console, as the guides tell a person to:
   `playwright/provision/testapp.provision.ts`, run with its own config (`provision.config.ts`), so the
   suite never runs it. It removes the `testapp-*` clients and the `product-api` resource first, so
   they always end up the same, and writes the secrets to `e2e/.state/testapp.env`.
2. It builds the app's image on the VPS from the source in `testapp/`, and runs it in the Compose
   project twice (`testapp.yml`, added to `COMPOSE_FILE` like `mailpit.yml`): `testapp1` for
   `e2e-webtest1` on 127.0.0.1:9092 and `testapp2` for `e2e-webtest2` on 9093, behind nginx. The
   secrets reach the containers through `testapp.env` beside the Compose files, and go nowhere else.

After changing the app, `e2e/infra/testapp.sh --deploy-only` builds and deploys it again with the
same clients; with no option it sets the clients up again too.

The tests in `playwright/tests/testapp/` drive the app's pages as its user would (`lib/testapp.ts`), with
users of their own from the `users` fixture, granted `product-api:read` where a test needs the API.
They never change the `testapp-*` clients or `product-api`: every test signs in through them at once,
and the setup step doesn't sweep them, since they aren't named with the test prefix. A test that needs
a client set up differently creates its own.
