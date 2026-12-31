# Goiabada development instructions

Goiabada is an OAuth2/OIDC authentication server in Go, with an admin console and setup wizard.
Paths below are relative to the repository root. `AGENTS.md` is the canonical instruction file;
`CLAUDE.md` is its checked copy. Read the references for the task you are doing.

## Build and verify

Use the dev container in `src/.devcontainer` for Go, tests and generators. Never run Go tests on
the host. For interactive setup and test options see the [contributing guide](site/src/content/docs/about/contributing.mdx).

In each worktree run `scripts/stack.sh up` from its root. It generates the ignored
`src/.devcontainer/.env` if missing and starts isolated databases. Never copy credentials between
worktrees. The default stack name uses the lowercased directory name with punctuation normalized.
If names collide, export a distinct `GOIABADA_NAME` per worktree before `up` and keep it through `down`.
For an existing stack, use its original Compose project name. The script checks ownership against
the worktree path and reports other project names it finds there if you omit the override.
Use [test tiers](scripts/tiers.toml) with `export GOIABADA_REPO="$PWD"`. Start with affected tests
(`scripts/stack.sh run --type core --no-build --run 'Pattern'`). Before a PR and after fixes run
`scripts/stack.sh vet`, then `scripts/stack.sh run` with each of `--type lint --no-build`,
`--type modules --no-build` and `--type setup`. Leave remaining full suites to CI. Use
`scripts/stack.sh down` before removing the worktree.

Guard each behavior once at the [cheapest tier](docs/development/testing.md#choosing-a-tier)
that sees it break. Before adding or accepting a test, identify the failure existing tests miss.
Prefer extending a case. Check the CI cost of new fixtures, waits and repeated journeys.
Core runs shared guards for imports, agent instructions and auth states.
For engine-specific SQL, check affected cases on all four engines. Run affected integration tests
for protocol/API behavior and race tests for concurrency. Data and integration reset databases
and stop servers on ports 19090, 19091 and 19190. Run one at a time per stack. Integration builds
its server. Pin tools in `src/authserver/versions.yaml`. Node must be on PATH for static guards.

## Issue work

Follow [the issue workflow](docs/development/issue-work.md) for planning, building, review and
replies. Check the issue against the tree, cite standards and plan tests, regeneration and docs.
The maintainer runs browser suites before release. Update specs and type-check them, and run
`e2e/screenshots.sh` for changed screenshots. Answer every review comment on the current PR.
Fix small adjacent omissions on the branch. File the rest as a
[follow-up](docs/development/issue-work.md#file-a-follow-up), with its layout, labels and last lines.

## Read for the change

Read the relevant sections before changing the behavior they describe. Use package entries as
needed to locate an owner; a full repository briefing is unnecessary for a small edit.

| When changing | Reference |
|---|---|
| Module boundaries, package placement, shared contracts | [Architecture](ARCHITECTURE.md) |
| Authorization, tokens, sessions, OTP, consent or rate limiting | [Authentication](docs/development/authentication.md) |
| SQL, transactions, locking, list saves or migrations | [Data](docs/development/data.md) |
| Handlers, credentials, errors, logging or metrics | [Application conventions](docs/development/conventions.md) |
| Templates, scripts, themes, accessibility or UI wording | [UI development](docs/development/ui.md) |
| Catalog or built-in email text in any language | [Translation guide](docs/development/i18n.md) |
| A new test's tier, fixtures, transaction mocks or integration isolation | [Test development](docs/development/testing.md) |
| A repository guard or lint assertion | [Guard development](docs/development/guards.md) |
| Playwright browser or rate-limit tests | [E2e contribution and running instructions](e2e/README.md) |
| Package responsibilities or configuration ownership | [Package responsibilities](docs/development/packages.md) |
| Documentation site pages | [Docs style](site/STYLE.md) and the [glossary](site/src/content/docs/concepts/glossary.mdx) |

When changing standards-defined behavior, read the relevant official section at `rfc-editor.org`
or `openid.net` and follow its MUST and SHOULD requirements. The authentication guide lists the
implemented standards. Verify descriptions against the code and update the relevant guide when
the behavior changes.

## Boundaries and conventions

- Four Go modules live under `src/`: `core`, `authserver`, `adminconsole` and
  `cmd/goiabada-setup`. The three applications may import core; core imports none of them,
  and the applications do not import each other. The console talks to the auth server over HTTP.
- Core holds shared contracts and reference vocabularies. Persistence records belong to
  `authserver/internal/record`; admin API DTOs belong to `core/api`, mapping to the auth server's
  `internal/apimapping`. Check `ARCHITECTURE.md` before introducing a shared abstraction.
- A caller declares its narrow dependency port beside the function using it. Keep the complete
  `data.Database` interface at composition boundaries. Console handler fakes implement their
  port directly; embedding an interface would hide a missing method until runtime.
- Ceremony handlers read requests and write responses. Their operations in `internal/authflow`
  take plain values and browser-session ports, and cannot import HTTP or request-context packages.
- Construct errors with `core/errs`. Package-level sentinels use standard-library `errors.New`.
  Match errors with `errors.Is`/`errors.As`; preserve causes when returning failures.
- Read submitted credentials and ceremony/continuation form markers with `r.PostFormValue`.
  `r.FormValue` accepts query-string fallbacks, which can leak credentials into request targets.
- Open transactions through `RunInTransaction`. Its body can run again after a deadlock: keep
  responses and external effects out of it, and emit audit events after commit. Preserve the
  existing security row locks; read the data guide before changing lock or retry behavior.
- Request context values go through each application's typed `internal/reqctx` accessors.
  Pass context and settings explicitly to services. Keep stored session-key spellings stable.
- Log with lowercase literal messages and snake_case attributes; use context-aware calls on
  request paths. `core/logging` supplies `request_id`. Use `error` for error attributes and
  `logtest.CaptureSlog` in tests. Record security events through the audit logger.
- Metric labels have declared closed value sets. Map request/database values into those sets;
  user IDs, emails, client identifiers and other unbounded values are not label values.
- Use the existing page or JSON response helpers consistently. Console API failures go through
  the `HandleAPIError*` classifier appropriate to the response format.
- Tests use independent expected results and preserve transaction identity. Use
  `datamocks.ExpectRunInTransaction`, `internal/fake` and `internal/otp/otptest` where applicable;
  restore the shared settings row in integration tests. The test guide names the helpers.
- Docs pages hold only what an operator, app developer or administrator needs to act. Before
  writing one, apply `site/STYLE.md`'s **What belongs**: leave out what Goiabada's own messages
  say, code internals, history, rare-fault edge cases and upgrade-only facts (release notes). Keep
  each rule on one page, and check every claim against the code.
- Before writing a repository guard, look for a `golangci-lint` check that holds the rule; a new
  guard over 250 lines of its own code says why in its pull request, as the guards guide's
  Guard shape section asks.
- Do not write counts of callers, sites or entries in code comments or developer guides.

## Regenerate committed files

Run the relevant command inside the dev container, except `e2e/screenshots.sh`, which runs on your own
machine with Docker and reaches no VPS, and include its output in the change.

| When you change | Command | Working directory |
|---|---|---|
| A database migration | `go run ./cmd/schemadump` (all four goldens) | `src/authserver` |
| A mocked interface or its generator config | `./generate-mocks.sh` | `src/authserver` |
| Template CSS classes or UI CSS | `./build.sh` | The affected server module |
| A version pin | `./version-manager.sh update` | `src/authserver` |
| The sign-in page, account Phone page, users list or console menus | `e2e/screenshots.sh` | Repository root, on the host |

The two servers' `web/tailwindcss/ui.css` files must match; a shared CSS change updates both and
regenerates both outputs. Built-in translations change together.

## Maintain these instructions

Keep root guidance under 10 KiB and 200 lines. Edit `AGENTS.md`, then run
`cp AGENTS.md CLAUDE.md` from the repository root to update the checked copy. Add concise instructions for important constraints
or recurring project-specific mistakes; put detailed rationale and issue references in the relevant
development guide. Update existing guidance instead of appending another version of the rule.
`AssertAgentDocs` enforces the root budget, identical Claude copy, reference files and authentication-state
roster. Run the core tier when changing the instruction layout or state table.

The checked copy loads from module directories without an external-import approval and works on
Windows without symlink setup. Keep the detailed guides as ordinary links so they load by task.
