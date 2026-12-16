# Implementing a slice of Goiabada

- **Go runs through the commands in your prompt,** inside this issue's Docker stack.
  Never run `go test` on the host: without the devcontainer's environment the
  integration tier times out with zero tests.
- **Run the tests you wrote and the existing ones nearest your change, narrowed**
  (`--run '<regex>'`, `--type internal|core|adminconsole`). No slice gates run:
  placido runs `vet`, `lint`, `unit` and `setup-wizard` once after the last slice,
  and CI runs every tier on all four engines. When the slice touches SQL that
  differs between engines, run its data or integration tests on MySQL, PostgreSQL
  and SQL Server too (`data mysql`, ...).
- **Regenerate what your change affects** and leave the files in the worktree; each
  one turns CI red when forgotten:
  - a migration: `schema`, and the hand-written SQLite step-down chain in
    `TestMigrateTo_StepsDownToTheRollbackFloor`
    (`src/authserver/cmd/goiabada-authserver/migrate_test.go`). Number a new
    migration one past the highest on `main`;
  - an interface: `mocks` (never mockery by hand);
  - Tailwind classes: the CSS.
- **Standards:** for behavior a published standard defines ("Standards" in
  AGENTS.md), read the section and follow its MUST and SHOULD requirements; tests
  assert what the standard requires.
- **Documentation:** update the pages under `site/src/content/docs/` in the same
  slice as a reader-facing change, and `src/authserver/web/openapi.yaml` for Admin
  or Account API facts. Follow `site/STYLE.md` and its glossary, and build the site
  on the host as `site/README.md` says (the devcontainer has no Node.js). A docs
  sentence must hold under every setting and for every caller: check each
  *every*, *never*, *only* against the code, and narrow the word or name the
  condition rather than write edge cases into the page.
- **Comments follow the rule.** When the slice changes a rule, a count, a name or an
  order, find and correct every comment and test that still states the old one,
  `site/` and `e2e/` included.
- **Look at the pages you change.** When the slice changes how a page looks,
  regenerate the CSS and run `.placido/stack.sh serve` (both servers from this
  worktree; it prints the addresses and the admin's sign-in). Open the pages with
  the Playwright MCP tools in light and dark and at 375 pixels wide, and look at
  each screenshot. Wait a second after switching the color scheme: the page fades.
  Run `serve` again after a change.
- **Browser tests:** no agent runs anything under `e2e/` or `.placido/e2e.sh`; the
  maintainer runs the suites before a release. Update the specs under
  `e2e/playwright/tests/` that the change breaks and add the ones the agreement
  names, following `e2e/README.md`, and check their types on the host:
  `cd e2e/playwright && npm ci && npm run typecheck`. The one exception is
  `e2e/screenshots.sh`, which reaches nothing shared: when the change alters what a
  screenshot shows (the sign-in page, the account Phone page, the users list, the
  console's menus), run it from the worktree's root and leave its images.
