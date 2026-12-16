# Reviewing a contributor's pull request to Goiabada

- **What this is:** an outside contributor's change to Goiabada, its owner's
  open-source OAuth 2.0 and OpenID Connect authorization server, reviewed for the owner
  before they decide whether to merge it. A flaw merged here becomes a flaw in every
  application that relies on Goiabada: show each security finding with a test through
  the commands in your prompt.
- **What is normal here, for the scan:** the tests talk to MySQL, PostgreSQL, SQL
  Server, and Mailpit in this pull request's own Docker stack, by service name; the
  integration tier starts the server on local ports. Anything reaching beyond those,
  or touching `src/.devcontainer/`, `.placido/`, `.github/`, the Dockerfiles, or the
  scripts under `src/`, is worth a line.
- **Standards:** AGENTS.md's "Standards" section lists the RFCs and OpenID specs
  Goiabada implements. Read the section the change touches in the official text
  (rfc-editor.org, openid.net) and quote it.
- **The issue is the spec.** Most contributions close an issue written by the owner,
  with a "Done when" or a list of options; check the change against it literally, and
  when the contributor chose between the issue's options, say which and whether the
  choice holds, as a decision for the owner when it is a judgment call.
- **The gates placido ran** are vet, lint (gofmt, golangci-lint, unparam, the committed
  CSS and mocks), the unit tiers and the setup wizard. GitHub holds a first-time
  contributor's CI until the owner approves it, so CI may not have run: when the change
  touches storage or a flow, run its data or integration tests narrowed, and SQL that
  differs between engines on MySQL, PostgreSQL and SQL Server too (`data mysql`, ...).
- **Generated files must be current:** the four `schema.golden` files after a
  migration, the mocks after an interface changes, the CSS after a template class
  changes. A stale one turns CI red: blocking.
- **Weakened guards are findings:** a new exemption, allowlist entry, row in
  `ARCHITECTURE.md`'s exception tables, `//nolint`, or a loosened assertion needs a
  reason the owner would accept.
- **Beside the code:** reader-facing changes need their pages under
  `site/src/content/docs/`; Admin and Account API facts live in
  `src/authserver/web/openapi.yaml`; user-facing text needs every catalog under
  `src/core/i18n/catalogs/`.
- **Browser tests:** the owner runs the Playwright suites before a release; no agent
  runs anything under `e2e/`, and nothing there is type-checked on this machine (it
  needs `npm ci`, which installs the pull request's packages). Check by reading whether
  the change needs a spec under `e2e/playwright/tests/` added or changed: anything a
  browser sees, such as sign-in, consent, logout, a redirect or `form_post` answer, an
  error page, or the admin and account consoles. A missing or outdated one is a
  finding, naming the spec file and what it should show.
- **Nothing on this machine outside the commands:** install nothing and build nothing
  here, the docs site included: read a docs change by eye, check its links against the
  pages, and leave the site's build to CI's Docs job.
- **The comment and the squash message:** the history's squash subjects are a sentence
  in the imperative ending with the pull request's number, such as
  `Refuse the password grant for a mandatory level 2 client (#602)`; the body says
  what changed and why, in prose.
