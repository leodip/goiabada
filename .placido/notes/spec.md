# Specifying a Goiabada issue

- **Settle early what costs most when found late:** which database engines the change
  affects, and whether it needs a migration; whether it changes an API route, a
  response, or the admin console; and its security effects (who can do what, and what
  goes into tokens).
- **Standards:** for each decision that touches behavior a published standard defines
  (see "Standards" in AGENTS.md), read the section and cite it in the agreement, such
  as "RFC 6749 §4.1.2.1". A decision that departs from a MUST is a question for the
  user, never an assumption.
- **Seams that fit this codebase:** HTTP handler tests for endpoints, the data tier
  for storage, the integration tier for whole OAuth2 and OpenID Connect flows.
- **Each behavior's tier, in the agreement:** the Testing section names, for each
  behavior, the one tier that guards it and why, by "Choosing a tier" in
  `docs/development/testing.md`: the cheapest tier that can see it break, a higher one
  only for what the lower one doubles away. Not every behavior needs a test: the ones an
  honest mistake could break, and every refusal of input from outside.
- **Gates:** leave every slice's `gates` empty. Placido commits a slice on the build
  and the lint, and runs `unit`, `data-sqlite` and `integration-sqlite` once for all
  slices, after the last one. A tier named on a slice runs whole in that slice: in
  #903 `integration-sqlite` on each of four slices cost five minutes a slice.
- **Regeneration, per slice:** name in each slice's deliverables the committed files
  it regenerates before its gates. The lint gate runs in every slice and the unit gate
  once after the last one, and between them they check the ownership table, the mocks
  and the CSS, so a slice regenerates what it changes and never leaves it to a later
  one. `ownership`: when the slice adds, moves or removes a
  core exported symbol, and also when it only adds or removes a reference to one, a
  test's included. A row holds the strongest justification its references give, with
  no declaration changed: a first production reference from another core package
  makes it `kernel`, and losing references can move it to a weaker one. A function or
  type that only tests name has no computed justification, so `ownershipdump` refuses
  to write until the slice gives it a `test-support` row with a note by hand. A
  `test-support` row fails the unit gate once no test and no code of its own package
  names the symbol, and regenerating keeps it while the tree gives no computed
  justification (`src/core/OWNERSHIP.md`, "The justifications").
  `mocks`: when the slice changes a mocked interface or a module's `.mockery.yaml`; a
  mocked interface's rename also changes the key that names it there, in the same
  slice. `schema`: in the slice that adds or changes a migration. The CSS: in the
  slice that adds or removes a template's Tailwind class or edits the UI CSS; a change
  to `web/tailwindcss/ui.css` goes into both servers' copies and regenerates both
  outputs.
- **Documentation:** decide whether a change to reader-facing behavior, configuration,
  an API, deployment, or the admin console needs an update under
  `site/src/content/docs/`. Before you name the pages, search
  `site/src/content/docs/`, `docs/development/` and the tests for the behavior being
  changed: the setting, switch, endpoint or error the issue names, and the words that
  state the old rule. Every page that states the old rule, and every test whose
  fixture relies on it, goes into a slice. Name the affected pages in the agreement
  and include the updates in a slice. API operation descriptions live in
  `src/authserver/web/openapi.yaml`. Use `site/STYLE.md` and its linked glossary
  for wording; breaking changes and migration steps belong in release notes.
  When the agreement words a docs sentence, word it as narrowly as the code: name
  the budget, the switch or the scope it holds under.
- **Pages to look at:** when the change alters how a page of the auth server or the
  admin console looks, name in the agreement the pages and states to look at, such as
  the brand editor in light and dark and at a phone width. The implementer and the
  reviewer open them in a browser, through `.placido/stack.sh serve`.
- **Browser tests:** `e2e/` holds the Playwright suites that run against a real
  deployment on a lane of this computer (`e2e/lane.sh`; see `e2e/README.md`).
  Placido runs the whole browser suite once as the last gate, after the review, and
  no agent ever runs the whole suite; the rate-limits suite
  (`e2e/playwright/rate-limits/`) stays out of every run's gate and runs before a
  release. That holds for the interview too, and for a copy of the suite run
  against the local stack: a whole pass takes about ten minutes (it took 25 to 35
  minutes when #995's interview ran five). To see how a change meets the existing
  tests during the interview, read the specs, and run in a probe at most the one or
  two spec files that settle a question; the last gate finds what is left and the
  run fixes it. In every interview, look at `e2e/playwright/tests/` for the specs
  this change breaks, and name in the agreement the slices that add or change specs
  (with the spec files they change), or that change `e2e/playwright/rate-limits/`
  or the rate limiter's behavior: a slice that adds or changes specs under
  `e2e/playwright/tests/` runs those spec files, and nothing wider, with
  `.placido/e2e.sh --only <spec>...` (one to three minutes), and one that changes
  `e2e/playwright/rate-limits/` or the rate limiter's behavior runs
  `.placido/e2e.sh --rate-limits` (about four minutes). Add a spec only for what a
  browser or the deployment alone shows (the e2e README's "What belongs in it"): a
  protocol rule or a form's validation is the integration tier's, and one spec walks
  a new journey once, not each of its rules.
