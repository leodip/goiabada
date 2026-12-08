# Reviewing Goiabada

- **What this is:** Goiabada is its owner's open-source OAuth 2.0 and OpenID
  Connect authorization server, and you review a change to it at the owner's
  request, before they merge it. It is defensive work: its issues name the
  weaknesses being closed (privilege escalation, token misuse, and so on) so they
  can be fixed and tested, and the stack you run against is this issue's own,
  isolated, with throwaway data.
- **Goiabada is a security product:** a flaw here becomes a flaw in every
  application that relies on it. Treat security findings with the highest care, and
  show each with a test through the commands in your prompt: a request the server
  must refuse, a check a path skips.
- **Standards:** on the Spec axis, also check the change against the published
  standards it touches (see "Standards" in AGENTS.md), reading the sections rather
  than recalling them. Breaking a MUST is a blocking finding; ignoring a SHOULD
  without a recorded reason is a significant one. Quote the section in the finding.
- **Data changes must hold on all four engines.** Look for SQL that differs between
  engines without a case for each, and run the changed data tier on at least one
  real engine besides SQLite (`data postgres`, for example). On MySQL, check that a
  sweep, a revocation or a deletion does not read the rows it must catch with an
  ordinary read once an earlier ordinary read has fixed the snapshot; a locking read
  sees them ("MySQL snapshots" in `docs/development/data.md`).
- **Guards that read code or a workflow** follow "Guards that read code or
  configuration" in `docs/development/guards.md`. A finding shown only in a fixture of a
  form the tree does not write, or about a build environment or fixture input the
  repository does not use, such as a `//line` directive, `GOPACKAGESDRIVER`, a Windows
  test host, or a `go.mod` shape no fixture writes, is minor, unless the change breaks
  what a fixture in the tree already holds, such as the physical position a guard reads
  past a `//line` directive, or `core/pkgload` setting `GOPACKAGESDRIVER=off`. Say in a
  minor one whether the guard reads the real tree any differently.
- **Generated files must be current:** the schema goldens, the core ownership table,
  the mocks, and the CSS. A stale one is a blocking finding, since it turns CI red.
- **Documentation:** check that reader-facing changes have matching updates under
  `site/src/content/docs/`, and that Admin or Account API operation facts agree
  with `src/authserver/web/openapi.yaml`. Review changed docs against
  `site/STYLE.md` and its linked glossary. The docs describe the latest version;
  breaking changes and migration steps belong in release notes. For docs or
  OpenAPI changes, build the site on the host as `site/README.md` describes.
  Read each changed docs and OpenAPI sentence for how far it reaches: test every
  universal word (*every*, *never*, *nothing*, *only*) and every list of cases
  against the code, including the settings that switch the behavior and the scopes
  that gate it. An overreach is a finding. The review bot found three in #908 and
  three in #943 after the review had passed both.
  Ask for the fix that narrows the word or cuts the sentence. When only an edge case
  breaks it (a retired or replayed token, one refusal winning over another, a rare
  fault), do not ask for that case to be written into the page: `site/STYLE.md`
  **What belongs** leaves the order of checks and such cases to code comments and
  `docs/development/`. Such a finding is minor, and the narrower wording meets it.
  In #903 a finding asked the token reference to tell a retired token from a live
  one, the fix's new sentences overreached in turn, and round 2 reopened it.
- **Comments:** a stale or misplaced comment in a function or test the change edits
  is in scope. Raise it as a minor finding, not as a follow-up.
- **Look at the pages the change touches.** Reading the CSS does not show how a page
  looks. When the change alters a page of the auth server or the admin console, run
  `.placido/stack.sh serve`, which starts both from this worktree and prints their
  addresses and the admin's sign-in, and open the pages with the Playwright MCP
  tools: the ones the agreement names first, in light and dark
  (`browser_emulate_media`), at a phone width (`browser_resize` to 375 pixels wide),
  and in each theme or state the change adds. Text hard to read, overlaps, overflow
  or a control out of place is a finding like any other; say which page, scheme and
  width show it. After switching the color scheme or the theme, wait a second before
  the screenshot: a screenshot taken mid-fade shows faded text that is not there.
  Measure contrast from the computed colors (`browser_evaluate`), not from the
  picture. Run `serve` again after each fix round, since it runs the code it started
  with.
- **Browser tests:** the Playwright suites under `e2e/` run against a whole
  deployment on a lane of this computer. Placido runs the whole browser suite once
  as the last gate, after the review (no agent ever runs it), and the rate-limits
  suite stays out of every run's gate and runs before a release. Do not run
  `.placido/e2e.sh` or the scripts under `e2e/` yourself — the reviewer runs no
  browser or rate-limits specs — except `e2e/screenshots.sh`, which reaches no VPS
  and no shared environment: when the change touches what a screenshot shows (the
  sign-in page, the account Phone page, the users list, the console's menus), run
  it on the host from the worktree's root and check that it leaves the committed
  images unchanged. Check that any slice or fix that adds or changes a spec under
  `e2e/playwright/tests/` says in its result which spec files it ran with
  `.placido/e2e.sh --only <spec>...` (or narrowed `e2e/test.sh` against the
  existing lane for a spec-only fix of a failed e2e gate), and that any slice or
  fix that changes a spec under `e2e/playwright/rate-limits/` or the rate limiter's
  behavior says it ran `.placido/e2e.sh --rate-limits` (do not expect the whole
  browser suite to have run yet, since placido runs it as the last gate after the
  review). Check that the change updates the specs under `e2e/playwright/tests/`
  it breaks and adds the ones the agreement names, that a new spec checks only what
  a browser or the deployment alone shows (a protocol rule or a form's validation
  it repeats from the integration tier is a finding, naming the integration test),
  that they follow `e2e/README.md`, and that their types check on the host
  (`cd e2e/playwright && npm ci && npm run typecheck`).
