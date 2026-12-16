# Specifying a Goiabada issue

- **Settle early what costs most when found late:** which database engines the change
  affects and whether it needs a migration; whether it changes an API route, a
  response or the admin console; and its security effects (who can do what, and what
  goes into tokens).
- **Standards:** for each decision on behavior a published standard defines
  ("Standards" in AGENTS.md), read the section and cite it, such as
  "RFC 6749 §4.1.2.1". Departing from a MUST is a question for the user, never an
  assumption.
- **Seams that fit this codebase:** HTTP handler tests for endpoints, the data tier
  for storage, the integration tier for whole OAuth2 and OpenID Connect flows. The
  Testing section names each behavior's tier by "Choosing a tier" in
  `docs/development/testing.md`.
- **Gates:** leave every slice's `gates` empty. Placido runs `vet`, `lint`, `unit`
  and `setup-wizard` once after the last slice, and CI runs every tier.
- **Regeneration:** name in each slice the committed files it regenerates, so none is
  left to a later slice: `mocks` when it changes a mocked interface or a module's
  `.mockery.yaml` (a rename changes the key there too), `schema` when it adds or
  changes a migration, the CSS when it adds or removes a Tailwind class or edits the
  UI CSS (a change to `web/tailwindcss/ui.css` goes into both servers' copies).
- **Documentation:** search `site/src/content/docs/`, `docs/development/` and the
  tests for the setting, endpoint or error the issue changes, and the words that state
  the old rule; every page and test fixture that states it goes into a slice. API
  operation descriptions live in `src/authserver/web/openapi.yaml`; wording follows
  `site/STYLE.md`; breaking changes and migration steps go in release notes. Word a
  docs sentence as narrowly as the code: name the switch or scope it holds under.
- **Pages to look at:** when the change alters how a page looks, name the pages and
  states to look at (light and dark, a phone width); the implementer and the reviewer
  open them through `.placido/stack.sh serve`.
- **Browser tests:** the Playwright suites under `e2e/` run only before a release, by
  the maintainer, and no agent runs them, in the interview either: read the specs.
  Name the slices that must add or change specs under `e2e/playwright/tests/`, with
  the files. Add a spec only for what a browser or the deployment alone shows (the
  e2e README's "What belongs in it"): a protocol rule or a form's validation belongs
  to the integration tier.
