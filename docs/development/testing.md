# Test development

Aim for confidence per second. Guard each behavior a caller relies on once, at the
cheapest tier that can catch a plausible mistake. Use the [contributing guide](../../site/src/content/docs/about/contributing.mdx)
for setup and commands and [AGENTS.md](../../AGENTS.md) for worktree checks.

## Choosing a tier

Start by naming the mistake the test should catch. A refactor might invert a condition,
drop a check, change a default or handle only three of four database engines. Always test
the refusal path for input from outside, including requests, tokens, form fields and
redirect URIs. Skip unreachable branches, generated code and the wording of log messages.

Ask what a failure would tell you. Give priority to authentication and authorization,
stored data and migrations, untrusted input, formats other systems consume and
concurrency. Keep the only test that catches a meaningful failure. Skip checks that
exercise only a framework or library. Replace broad snapshots with focused assertions
on the behavior that matters.

Look for existing tests at **every tier** before writing one. If a test already catches
the mistake, leave it alone. If it almost does, add a table row or assertion. Move to a
slower tier only when a faster one cannot expose the failure.

| Tier | Purpose | Example |
|---|---|---|
| Unit | Exercise decisions, branches, parsing, validation and refusals in isolation. | A validator rejects a malformed redirect URI. |
| Database (data) | Check what SQL and the engine decide, including migrations, constraints, locks and transactions. | A unique key prevents a second row with the same identity. |
| Integration | Check a running server over HTTP, including routes, middleware order, status codes, headers and flows across requests. | A protected route refuses an unauthenticated request before its handler runs. |
| Browser (end to end) | Exercise scripts, focus, layout, accessibility and the real deployment, including the proxy and TLS. | After a form is refused, focus moves to the field the user needs to correct. |

For example, cover a form's validation cases in a unit test. Use an integration test
to check that the route returns the right status and error code. One browser journey
can show how a user corrects the error and saves the form. Running the validation
matrix again in the browser adds cost without testing another behavior.

## Writing a test

- **Name the behavior.** Exercise a public interface and assert what the caller sees,
  such as the value returned, the row stored, the status, the error code or the page.
  A refactor that preserves behavior should leave the test green. Avoid private methods,
  internal call counts and ordering, and styling details. Inspect stored state directly
  when that state is the contract, as in a migration test.
  Match exact text only when the text is the contract.
- **Choose independent expectations.** Use the specification, a worked example or a
  literal. Calling the production calculation to compute the expected value, or comparing
  a constant to itself, lets the same bug appear on both sides.
- **Use real collaborators.** Reserve doubles for boundaries outside the unit's control,
  such as an external service, the clock, randomness or the filesystem. Avoid mocks that
  recite the implementation. Use a real database when its behavior is the point.
- **Prove the test can fail.** Run a regression test before applying the fix. For a
  new behavior, break it deliberately once. Check that the test fails for the expected
  reason, restore the correct behavior and run it again.

### Keep tests fast and precise

Control the time or deadline the code reads. Trigger state changes directly. Avoid
sleeps and waits for the wall clock. Use cheap fixtures, share expensive immutable
setup and run independent cases in parallel. Explain in a comment why any test taking
a second or more needs that time.

Keep tolerances specific to the comparison. When a stored time can only be checked
against a real wall clock, bracket the operation with clock readings and allow up to
a minute on either side for clock adjustments. When comparing two stored times, use
the precision of the stored values. A minute of leeway there could let an update
pass even if it never changed the timestamp.

### Check refusals and missing effects

Before asserting that no entry exists, check that recording was enabled and the read
succeeded. For audit logs use `requireDatabaseAuditLogs` and `requireAuditLogs`. To
prove a refusal leaves a record untouched, seed a distinguishable value such as an
earlier `GrantedAt` and compare it before and after the request. For compatibility
cases, seed the older data before exercising the current server.

## Improving a suite

1. **Set a measurable goal.** Choose the job or suite that determines when work finishes.
   For example, set an integration time budget of 120 seconds on a specified engine.
   Record the baseline time, coverage and mutation results under reproducible conditions.
2. **Start with time.** Measure the jobs that finish last. Share setup, use cheaper
   fixtures, control clocks and run independent tests and suites side by side. Preserve
   the checks. Shortening a slow test can save more time than removing many fast ones.
3. **Address flakes.** Fix unreliable tests that protect useful behavior. Remove those
   that add no protection. Then look for obvious duplication, including individual table
   rows that exercise the same path. Preserve distinct paths and meaningful boundary
   values. Skim the rest.
4. **Prove each removal.** Read the issue and history of a regression test. Recreate
   the original mistake on the path that exposed it and run the surviving test without
   the candidate. Confirm that it fails for that mistake. Disabling a whole feature can
   make a broad test fail while leaving the narrow regression undetected. If the proof
   fails, keep the test or replace its protection before removing it. After a rewrite,
   test the surviving interface before retiring checks tied to old internals. If the
   original failure is unreachable, verify why. If it remains possible but no tier can
   reproduce it, flag the gap and the design constraint.
5. **Measure again at the end.** Compare time against the target and compare coverage
   and mutation outcomes on equivalent runs with the same targets. Identify any
   deliberate faults that stopped being caught and investigate lost protection.
   Between measurements, the focused failure check is enough for each removal.

Use CI failures and retries to choose candidates. A failure that led to a product fix
is evidence for keeping a test. Frequent edits after harmless refactors suggest a
brittle check. Weigh unique protection against runtime and unexplained failures.
Tests that fail together or cover the same lines and branches merit a closer look.
Check their assertions and introduce a targeted fault before calling them duplicates.

Keep temporary working notes outside the repository. Record only tests removed, merged,
replaced or made cheaper, why each changed, what still catches the failure or what gap
remains, and the time before and after. Skip unchanged tests. Discard the notes when
the work is done.

## Test locations

| Subject | Location |
|---|---|
| Auth server handlers | `src/authserver/internal/handlers/` and child packages |
| Ceremony, issuance and signing keys | `src/authserver/internal/{ceremony,issuance,signingkeys}/` |
| Ceremony step decisions | `src/authserver/internal/authflow/` |
| Shared account operations & freshness predicate | `src/authserver/internal/{accountops,authproof}/` |
| Shared logic | Beside the source in `src/core/` |
| Protocol and account validation | `src/authserver/internal/{protocol,account}validation/` |
| Database operations and migrations | `src/authserver/tests/data/` |
| HTTP and multi-request flows | `src/authserver/tests/integration/` |
| Browser and rate limits | `e2e/playwright/tests/` and `e2e/playwright/rate-limits/` |

## Fixtures and helpers

Paths in this section start at `src/authserver/` unless indicated otherwise.

- **Handlers.** Build a ceremony operation with the handler's builder in
  `ceremony_handler_builders_test.go`. Use the ports in `handlers/doubled_services.go`.
- **Transactions.** Use `datamocks.ExpectRunInTransaction` with a distinct non-nil
  transaction. A nil stub would hide a write moved outside the transaction. Use
  `ExpectRunInTransactionThenFail` for a refused commit and `ExpectRunInTransactionRefused`
  for a transaction that never opens.
- **Random data and one-time codes.** Use `internal/fake` for random values.
  `internal/otp/otptest.Code` computes the expected code independently of the verifier.
  Use `NewSecret` for a random secret. Use `otp.KeyGenerator.GenerateKeyURL` and
  `otp.SecretFromKeyURL` for the server's key format. `PreviousStepCode` leaves the
  current code available for another sign-in. `NextStepCode` supplies a refused code.
- **DPoP.** Use `internal/dpop/dpoptest`. Its independent signing code and literal
  thumbprints let tests check `cnf.jkt` without repeating the server calculation.
- **Right-to-left text.** Request Arabic via `ui_locales`, `Accept-Language` or the saved
  language. Write out the expected Arabic text independently of the catalog. Exercise
  emails through `RenderEmail` with `ar` or `ar-EG`. See the [browser guidance](../../e2e/README.md#right-to-left).
- **Documentation.** Use `src/core/docsreader` to read sections and tables. Extend it
  with a rule test when a new reading is needed. Check code-owned reference names and
  values in both directions, including their use in examples on the same page. Leave
  narrative wording, troubleshooting and quoted logs to review.

## Database tests

Use `sqlitedbtest.NewMigrated` for a private copy of a migrated SQLite database or
`WriteMigrated` for a specific path. Build from empty when testing migration or startup
that performs migration. For engine-specific behavior cover SQLite, MySQL, PostgreSQL
and SQL Server.

For migrations, seed older schemas with `seedUser`, `seedClient` and the other SQL
helpers in `migration_seed_sql_test.go`. Current record writers may require columns
that do not yet exist. Check the resulting rows, the shape at the migration's version,
any refused operations and relevant reads and writes at head. For rollback, check row
changes or refusals before walking forward to head. Leave catalog round trips above
the rollback floor to `TestMigrationChain_EveryDownRestoresTheCatalog` and final schema
shape to the four `schema.golden` files. Skip down tests at or below the floor.

Use `t.Parallel()` when every database belongs to the test through `newIsolatedDB`.
Stay serial if any subtest touches a shared database, logger, lock or package fixture,
or measures elapsed time.

## Integration tests

Each CI shard runs its own server and database. Reproduce one with `--shard 1/2` or
`--shard 2/2`. Create every record the test needs. Data and integration runs start with
fresh databases. Use the dev container so `run-tests.sh` gets the generated credentials
from `src/.devcontainer/.env`.

- Register `restoreSettings(t)` or use `changeSettings(t, edit)` before changing the
  shared settings row, even via the admin API. Cleanup restores the row except for
  `last_cleanup_at`, owned by the background worker. `TestMain` checks for leaked changes.
- Hash fixture passwords with `hashTestPassword(t, password)` at `bcrypt.MinCost`.
  Exercise the server's real hash function when hashing itself is under test.
- The harness runs ordinary integration tests serially. When testing a real server
  timer or a required quiet period, document the duration and use `waitInParallel(t)`
  so the harness coordinates SQLite writes. Own the user, client, session and receiving
  app. Scope reads to your request or user. Use `requireDatabaseAuditLogsEnabled(t)`
  to check the seeded setting. Avoid writes to shared settings and assertions on global
  counters. Group waits that need a different setting under one serial parent using
  `changeSettings`. Explain why a case must stay serial if it cannot join that group.

## Race detector

Use `./run-tests.sh --type modules --race` from `src/authserver/` in the dev container
for concurrent behavior. Setup also accepts `--race`. Data and integration run separately.
The runner enables cgo for race builds. Race unit tests use minimum-cost password hashes.
Source guards in `*_lint_test.go` start with `//go:build !race`. Keep helpers shared with
runtime tests in files available to both builds.

## Statement coverage

From `src/authserver/` in the dev container, add `--cover` to a unit, data or integration
run. `--type modules` includes internal, core and admin console. Use `--type setup` for
the wizard or `--type all` for all four unit tiers plus data and integration. Filters
`--run` and `--db` still apply. Shared setup can execute statements even in a narrow run.

Read `$LOG_DIR/coverage/table.txt` for package totals. Generated mocks and test support
are listed separately. Untested executable packages count at zero. Merge the binary
coverage directories with `go tool covdata merge` to count each statement once across
runs. Use a fresh output directory each time. Coverage requires its own integration
server build and a clean shutdown to flush counters. It cannot combine with race,
sharding, lint or `--no-build` for a run that starts that server.

## Browser e2e tests

Write one spec per user journey. Keep HTTP rules in the integration suite. Use a
browser for behavior such as focus after navigation, right-to-left layout, keyboard
accessibility, cross-site sign-in or a script handling a form submission. Use the real
deployment for TLS, proxy headers and differences between internal and public URLs.
Run additional browser engines only for behavior the engine decides. Avoid repeating
the same layout check for every combination of language, engine and color scheme.

See [Browser tests](../../e2e/README.md#browser-tests) for scope and
[Contribute tests](../../e2e/README.md#contribute-tests) for local lane setup.
