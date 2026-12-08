# Implementing a slice of Goiabada

- **Run Go checks through the commands in your prompt.** They run inside this
  issue's own Docker stack, in the devcontainer, with the environment it needs.
  Never run `go test` on the host: without that environment the integration tier
  times out with zero tests.
- **Your slice's gates are the build and the lint: `vet` and `lint`.** Placido commits
  your slice on those two. Do not run a whole test tier (`unit`, `data-sqlite`,
  `integration-sqlite`): they run once for all slices, after the last one, and a
  failure there goes to a fixer. Tests first still holds: see each new test fail,
  then pass.
- **Run the tests you wrote, and the existing ones nearest your change, narrowed.**
  Narrow any tier with `--run '<regex>'`, and the unit tiers by module with
  `--type internal|core|adminconsole`; a pattern that matches no test fails the run.
  Use SQLite for the data and integration tiers (`data-sqlite`,
  `integration-sqlite`). When the slice touches SQL that differs between engines, run
  the tests of the changed tier on MySQL, PostgreSQL, and SQL Server too
  (`data mysql`, and so on) before you write your result: CI runs all four.
- **Before you write your result, regenerate what your change affects,** and leave
  the regenerated files in the worktree. Each one turns CI red when forgotten:
  - a migration added or changed: `schema` (the four `schema.golden` files), and the
    step-down chain in `TestMigrateTo_StepsDownUnderALoweredFloor`
    (`src/authserver/cmd/goiabada-authserver/migrate_test.go`), which lists every
    SQLite version by hand; check it with
    `.placido/stack.sh run --type internal --no-build --run 'TestMigrate'`.
    Number a new migration one past the highest on `main`. Another run may take the
    same number at the same time: that is found when the pull request takes `main`
    in before its merge, and the one that merges second takes the next number then;
  - a core symbol added or moved: `ownership`;
  - an interface changed: `mocks` (never mockery by hand);
  - Tailwind classes added: the CSS, which `lint` checks.
- **Mutations:** give `placido mutate` the narrowest test command that covers the
  code, such as `.placido/stack.sh run --type internal --no-build --run 'TestName'`
  or `.placido/stack.sh run --type integration --db sqlite --run 'TestName'`, never
  the whole suite.
- **Standards:** before building behavior that a published standard defines (see
  "Standards" in AGENTS.md), read the section the agreement cites, or find it, and
  follow its MUST and SHOULD requirements. Tests assert what the standard requires,
  not only what the code happens to do.
- **Documentation:** update affected pages under `site/src/content/docs/` in the
  same slice as reader-facing changes. For Admin or Account API operation facts,
  edit `src/authserver/web/openapi.yaml`, which generates their reference pages.
  Read `site/STYLE.md` and its linked glossary before writing. The docs describe
  the latest version in the present tense; put breaking changes and migration
  steps in release notes. For docs or OpenAPI changes, build the site from `site/`
  on the host as `site/README.md` describes; the devcontainer has no Node.js.
  Before you leave a docs, OpenAPI or guide sentence, check how far it reaches. A
  word such as *every*, *never*, *nothing*, *always*, *only* or *before any other
  check* must hold under every setting and for every caller: check it against the
  code and against the tables on the same page (the environment variables reference
  marks which limits need `GOIABADA_AUTHSERVER_RATELIMITER_ENABLED`, for one). Then
  name the condition ("while the rate limiter switch is on", "for a token with
  `authserver:manage-account`") or narrow the noun ("spends no failure budget", not
  "spends nothing"). A sentence that lists cases lists every case the code has.
  When only an edge case breaks the sentence (a retired or replayed token, one
  refusal winning over another, a rare fault), do not add that case to the page:
  narrow the word or cut the sentence. `site/STYLE.md` **What belongs** leaves the
  order of checks and such cases to code comments and `docs/development/`.
- **Comments follow the rule.** When the slice changes a rule, a count, a name or an
  order, search the whole repository, tests, `site/` and `e2e/` included, for the
  words that described the old one: the removed type's name, the old condition, the
  old count. Correct every comment and test comment that still says it. A comment
  that is wrong or misplaced in a function the slice edits is fixed in the slice,
  even when it was wrong before; do not list it as a follow-up.
- **Look at the pages you change.** When the slice changes how a page of the auth
  server or the admin console looks, regenerate the CSS, then run
  `.placido/stack.sh serve`: it starts both from this worktree, with an empty
  database, and prints their addresses and the admin's sign-in. Open the pages with
  the Playwright MCP tools, starting with the ones the agreement names, in light and
  dark (`browser_emulate_media`) and at a phone width (`browser_resize` to 375
  pixels wide), and look at each screenshot: text hard to read, overlaps, overflow, a
  control out of place. After switching the color scheme or the theme, wait a second
  before the screenshot: the page fades between colors, and a screenshot taken
  mid-fade shows faded text that is not there. Measure a doubtful contrast from the
  computed colors (`browser_evaluate`), not from the picture. `serve` runs what the
  worktree held when it started, so run it again after a change; `serve stop` ends it.
- **Each test at its tier:** the one the agreement names, by "Choosing a tier" in
  `docs/development/testing.md`. Extend the test that already covers the area before
  adding one, and give a new test no sleep and no wait on the real clock.
- **Browser tests:** the Playwright suites under `e2e/` run against a whole
  deployment on a lane of this computer. Placido runs the whole browser suite once
  as the last gate, after the review, and no agent ever runs the whole browser
  suite; the rate-limits suite stays out of every run's gate and runs before a
  release.
  - When your slice adds or changes a spec under `e2e/playwright/tests/`, run those
    spec files, and nothing wider, with `.placido/e2e.sh --only <spec>...` (a free
    lane, the environment built from this worktree, the setup sweep, then only the
    named specs: one to three minutes), and name the specs you ran in your result.
  - When your slice changes a spec under `e2e/playwright/rate-limits/` or the rate
    limiter's behavior, run `.placido/e2e.sh --rate-limits` (about four minutes,
    confirming the rate limiter is off afterward), and report the run in your
    result.
  - Otherwise do not run `.placido/e2e.sh` or the scripts under `e2e/`, with one
    exception: `e2e/screenshots.sh` reaches no VPS and no shared environment, and
    when your change touches what a screenshot shows (the sign-in page, the account
    Phone page, the users list, the console's menus), run it on the host, from the
    worktree's root, and leave the images it writes in the worktree.
  Look at `e2e/playwright/tests/`, update the specs the change breaks, and add the
  ones the agreement names. Add no other spec for what a cheaper tier can guard:
  the e2e README's "What belongs in it". Follow `e2e/README.md`, and check the
  types on the host with `cd e2e/playwright && npm ci && npm run typecheck`.
