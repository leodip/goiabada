# Test development

Write tests that exercise the behavior and preserve isolation between cases.

Paths in backticks are relative to the repository root unless a module directory is named. Read the
sections relevant to the change; [AGENTS.md](../../AGENTS.md) lists the common commands.

For setup, test tiers and committed generators, use the [contributing
guide](../../site/src/content/docs/about/contributing.mdx).

## Choosing a tier

Guard each behavior a caller relies on once, at the cheapest tier that can see it break. Coverage is
not the goal: a test that restates the code, repeats another tier's check or waits on the clock
makes the suite slower and harder to change, and protects nothing more. The
[test audit (#1051)](https://github.com/leodip/goiabada/issues/1051#issuecomment-7500799624)
reviewed the test suites against these rules (leaving repository guards to #1049) and showed that
most of the time saved came from making slow tests cheaper rather than removing them: combined
statement coverage held (zero product statements lost across all tiers), all 15 hand-written
mutations kept their catching tiers, and zero caught-to-surviving transitions were observed across
the 14 checksum-matched `go-mutesting` targets (the 4 changed-source targets have aggregate counts
only; see **What the audit found** below).

| Tier | What it sees | What it costs |
|---|---|---|
| Unit | A decision, a branch, a refusal and its message, a validator, a configuration parse, a handler's status and answer with its services doubled | Milliseconds a test (about 1 to 4 minutes a job on `main` in CI); every pull request, and again under the race detector |
| Data | What the SQL decides: a `Database` method, a migration, a query that differs between engines, a lock, a transaction, a unique key | About 0.02 seconds a test on SQLite and 0.15 seconds on SQL Server locally (2 to 5 minutes a job across the four engines CI runs) |
| Integration | What only the wired server shows: the routes and the order of their middleware, the status, error code and headers on the wire, a whole OAuth 2.0 or OpenID Connect flow across requests, the admin and account APIs, a setting's effect, concurrency across requests | About 0.04 seconds a test on SQLite and 0.15 seconds on SQL Server locally (2.4 to 4.0 minutes a half across the four engines CI runs) |
| E2e | What only a browser or the real deployment shows (below) | About 3 seconds of worker time a test, and about 8 minutes for the suite (about 10 minutes with the environment build), in placido's last gate and before a release |

**What the audit found.** Across all suites, declared and listed tests dropped from 12,786 to
11,885: the four Go unit tiers went from 8,340 to 8,218 tests (auth server start-up race run
151.9 s to 59.1 s; the 14 packages made cheaper under `-race` 236.1 s to 132.3 s; docs site unit
75 to 74, test app unit 25 to 27), data from 975 to 954 (4-CPU SQL Server run 234.3 s to 159.2 s),
integration from 1,985 to 1,818 (SQLite 265 s to 77.2 s in #1056, before #1057 moved 22 protocol
tests in), and browser e2e from 1,369 to 777 (placido's gate 28.6 min to 9.7 min lane to lane,
suite 27.1 min to 8.3 min against the 6-run lane median; the VPS baseline was 31.5 min; 5
rate-limits tests unchanged). In CI (`check.yml` on `main`), the whole run and the last of the 21
test-suite jobs both dropped from a 7.8 min median across 15 baseline `push` runs to 6.5 min in the
1 post-audit `push` run (5.5 min on #1072's ready pull request), while summed time across all 26
jobs dropped from 97.8 min to 73.0 min — led by the eight integration jobs combined (42.0 min to
23.6 min), `Unit / race (internal)` (6.5 min to 4.0 min), `Unit / authserver` (5.5 min to 4.1 min),
and `Data / mssql` (6.2 min to 5.2 min). Combined statement coverage across the 145 product
packages rose from 90.2% to 90.4% with zero product statements lost from all tiers (unit 85.7% to
86.1%, data 18.5% to 18.5%, integration 46.3% to 46.0%, with the 134 statements no longer run by
integration and 1 no longer run by data all still covered by unit or data after #1058 restored
three negative-ID handler checks at the unit tier), all 15 of 15 cross-tier hand-written mutations
kept their exact catching tiers, and across the 18 `go-mutesting` unit targets retained from #1053
zero caught-to-surviving transitions were observed in the 14 checksum-matched targets (3,437
mutants; 723 to 676 surviving, with five infinite-loop mutants OOM-killed rather than surviving)
while the 4 counts-only targets whose sources changed for clock injection fell in aggregate from
197 to 180 surviving (753 to 774 caught across 1,087 to 1,091 mutants; 18-target total 920 to 856
surviving, 76.4% to 77.9% caught of buildable).

**When a behavior needs a test.** Agree which public interfaces and behaviors new tests cover
before writing them, and add tests one behavior at a time (#1051). A behavior needs a test when an
honest mistake could plausibly break it: a condition inverted in a refactor, a check dropped when
its code moved, a default changed, a migration written for three engines of four. Input from
outside (requests, tokens, forms, redirect URIs) always needs one on its refusal path, since
hostile input is the normal case for an auth server. Leave out what a test already guards —
including unit tests or table rows that walk the same path as another (#1053) and rows for inputs
the server now refuses before they arrive, such as start-up-rejected base URLs (#1054) — as well as
the wording of a log line, generated code and branches no input reaches. Before writing a test,
look for the one that already covers the area, at every tier: one more table row or assertion
there beats a new test.

**A higher tier only for what the lower one cannot see:** an integration test for what a unit test
doubles away (the wiring, the middleware), a data test for what the SQL decides, an e2e test for
the browser and the deployment. Do not repeat syntax, flag, display or validation-matrix cases in
the integration tier once a named unit test fails on them, and hash integration fixture users with
`hashTestPassword` below rather than at full bcrypt cost (#1056). A protocol rule checked over
HTTP belongs in the integration tier, not in a Playwright spec that opens a browser only to create
a client and sign in: #1057 moved the protocol rules into the Go integration and unit tiers and
kept only deployment (`tests/deployment/`) and browser-page (`tests/auth-pages/`) checks in
Playwright.

**What only e2e can show:**

- A page in a browser: its scripts, focus, its layout at a phone width and right to left,
  accessibility.
- The admin console as a person uses it: a page saves, shows a refusal, and moves on. The form's
  rules belong in the integration tier's admin API tests, so a spec checks the page once, not each
  rule.
- The test app signing in as a real client: single sign-on across two sites, the SPA with DPoP,
  back-channel logout reaching an app.
- The deployment: nginx, TLS, proxy headers, and the public base URL where it differs from the
  internal one, since CI runs the integration tier with the two equal.

Write one spec per journey, never one per branch. A spec runs in Firefox and WebKit too only for
behavior their engines decide, as the [e2e README](../../e2e/README.md#browser-tests) lists; do
not multiply the same layout fit across every language times every engine, and do not add a second
pass (such as dark mode on layout-only checks) when the second pass differs only in colors (#1057).

**What a test asserts.** The outcome a caller sees: the status, the error code, the row, the claim,
the page. Exact text only where the text is the contract, such as an OAuth error code or a message
an operator acts on, and never styling. Expected values come from the specification, a worked
example or a literal, never from the code under test (#1053), and never by copying a constant from
the code to compare it against itself (#1054). Doubles stand in for boundaries Goiabada does not
own, or for services a unit test leaves out on purpose, never to mirror the code under test.

**Migration tests.** A migration's own test in `src/authserver/tests/data/` holds what only it can
see: the way up (rows seeded before the migration and what becomes of them, the shape it adds at its
own version, and writes and reads through the data layer at head), any check of rows across a down
(kept, dropped, or restored), and any refusal by an up or a down. Leave catalog-only roll-back and
re-apply checks to `TestMigrationChain_EveryDownRestoresTheCatalog`, which compares the catalog
across every down and re-apply from the rollback floor (version 104) to head on all four engines
(skipping with the floor named while the floor is the head),
write no down-migration tests at or below that floor (no `.down.sql` files are kept there, and
`migrate to` refuses targets below it), and leave the final
schema shape to the four `schema.golden` files. When a migration's own test still rolls back for a
row check or refusal, seed below head with SQL (`migration_seed_sql_test.go`) and roll back before
walking to head, so the test does not step down through every later migration (#1055).

**Fast by design.** Most of the time the audit saved came from making tests cheaper (pre-migrated
snapshots, `hashTestPassword`, parallelism, scheduling slow projects first, replacing clock waits),
not from deleting them, so when a suite is slow look at what spends time first. Avoid gratuitous
sleeps and real-clock waits (#1057): a test sets the time the code reads, triggers the state
directly, or controls the deadline it tests, so it neither waits nor fails when the wall clock
steps (#1053, #872); when an integration test must pause on the real clock to observe a real
timer, a quiet period, or an event boundary (such as crossing a whole Unix second for `auth_time`),
justify the pause in a comment and follow **Integration tests that wait** below for the parallel
(`waitInParallel(t)`) and serial cases. When checking approximate wall-clock freshness without an
injectable clock, compare against `before` and `after` readings with a minute's tolerance
(`[before - 1m, after + 1m]`, #872); keep tight bounds for assertions derived from stored
timestamps or distinguishing two named events (such as password acceptance versus ceremony
completion). A test whose cases share nothing calls `t.Parallel()`. A test that takes a second or
more says why in a comment.

**Proving a test guards.** See it fail: before the fix, for a regression test, or with the behavior
broken once on purpose, for a new one (`placido mutate` in a run). A test that stays green against
broken code guards nothing. Before removing a test because another covers it, read the test's
issue and history first, then break the behavior once and see the surviving test fail.

## Test locations

| Test subject | Location |
|---|---|
| Auth server handlers | `src/authserver/internal/handlers/*_test.go` and child packages |
| Ceremony, issuance and signing keys | `src/authserver/internal/{ceremony,issuance,signingkeys}/*_test.go` |
| Ceremony step decisions | `src/authserver/internal/authflow/*_test.go` |
| Shared logic | Tests beside the source in `src/core/` |
| Protocol and account validation | `src/authserver/internal/{protocol,account}validation/*_test.go` |
| Database operations and migrations | `src/authserver/tests/data/` |
| API integration | `src/authserver/tests/integration/` |
| Browser and rate-limit e2e | `e2e/playwright/tests/` and `e2e/playwright/rate-limits/` |

The handler tests build each ceremony operation through one builder per handler in
`ceremony_handler_builders_test.go`, using the doubles declared in `handlers/doubled_services.go`.
The operation package also checks its decision tables, completion-plan constructors and imports.
The integration tier covers OAuth2 flows, DCR, the admin API and user management; `run-tests.sh`
builds, starts and stops its server per database.

**Test fixtures**: tests draw random values from `authserver/internal/fake`, a test-only package
over `crypto/rand` that replaced a third-party faker in #272 and left `internal/testutil` in #442.
Reach for it rather than adding a dependency the next time a test needs a random string. Beside it,
a test that sends a one-time code gets it from `authserver/internal/otp/otptest`, test support like
`fake`, whose `Code` computes what an authenticator shows for a base32 secret at an instant with an
RFC 6238 implementation of its own, importing nothing from `otp`, so the verifier is checked against
an answer it did not compute. A secret or key URL in the server's own shape comes from the
production generator, `otp.KeyGenerator.GenerateKeyURL` and then `otp.SecretFromKeyURL`; `otptest`'s
`NewSecret` is for a test that only needs a random one (#646). The server accepts the previous and
the current step's code and refuses the next step's — as a wrong code against a stored
authenticator (#950) and with the clock message during setup (#142): `NextStepCode`
is that refused code, and `PreviousStepCode` the oldest accepted one, which a test spends to leave
the current step's code unspent for a second sign-in. Both wait out the last two seconds of a step,
so the step cannot turn before the server checks the code.

A unit test that needs a real SQLite database at the head of the migration set takes one from
`authserver/internal/data/sqlitedb/sqlitedbtest`, test support like `otptest`: `NewMigrated` opens a
copy of its own in the test's temporary directory, and `WriteMigrated` writes one at a path the test
hands to the code it runs. Each test binary migrates one database the first time a test asks and
copies its bytes for every test after it, because migrating every test's database from empty cost
seconds per test under the race detector. A test whose subject is a migration, or a start that
migrates, still builds its database from empty.

A page or an email drawn right to left in a test is drawn in Arabic, asked for as a reader asks for
it: `ui_locales` (`i18n.WithLocale(ctx, true, "ar")`), the browser's `Accept-Language` or a
stored page language of `ar`. The test writes out the Arabic sentences it expects rather than
reading them from the catalog. An email test sends an Arabic email through the exported renderers,
`RenderEmail` to a recipient reading `ar` or `ar-EG`, with the built-in Arabic text; the renderers
replace a language no email is written in, such as `he`, with English, and `RenderEmailSample`
refuses one. In a browser, the e2e suite reads the Arabic pages as a browser asking for Arabic draws
them (the [e2e README](../../e2e/README.md#right-to-left)).

A migration test seeds rows below head with the helpers in
`authserver/tests/data/migration_seed_sql_test.go` (`seedUser`, `seedClient` and the rest), which
name only the columns every version they are used at carries. The repository's `Create*` methods
write every column of the current record, so the next migration that adds a column breaks a test
that seeds through them (#499, #510). A write that is what its test tests keeps the ORM, with a
comment saying so.

A test that sends a DPoP proof builds it with `authserver/internal/dpop/dpoptest`, test support like
`otptest`: ES256 over RFC 7517's and RFC 7515's published P-256 keys, signed with the standard
library and importing nothing from `dpop`, each key's `Thumbprint` a literal worked out apart from
Go, so an assertion on `cnf.jkt` does not recompute what the server computes (#42).

A test or guard that holds a docs page or a development guide to the code reads its sections and
tables through `core/docsreader`, a leaf the setup wizard's tests reach too. `Section` reads the
section a heading opens from a file and `SectionText` from a page already read; a heading inside a
code fence opens and ends nothing. `Tables` reads each table's header, its data rows with every cell
trimmed and an escaped pipe kept in its cell, and the line each data row is on. A fenced line is
never a row, and the header is the row the first delimiter row follows, so a table with no delimiter
row has no header. `Columns` reads named columns from one table, `Rows` the data rows of every
table, and `BlankColumn` empties one column's data cells, for a check that reads a section's names
without that column. The check keeps its expectations, reporting and failure messages in its own
package. A reading the reader lacks is added to the reader with a rule test beside its others, not
written beside the check: each hand-rolled section finder or row splitter decided for itself what a
row, a header or a cell was, and disagreed with the reader (#536).

Keep new docs tests to names and values the code owns: a reference table a reader relies on to be
complete (such as environment variables, flags, metrics, audit events, error codes or styling
hooks), held in both directions, and the uses of that table's names in the same page's examples
(such as a metric query's labels and values, an error example's code and catalog description, or the
events an alert section names). Leave a page's narrative — its guides and steps, quoted log lines,
troubleshooting text, and examples of anything else — to review rather than a test (#1091); the
retained setup wizard check (`src/cmd/goiabada-setup/docs_test.go`) still asserts URL and email
wording in the wizard's reference tables as an exception.

**Settings row in the integration tier**: every integration test runs against one server and one
settings row, which the server reads on every request, so a value a test leaves there is what every
later test runs against. A test that changes the row, through the admin API or directly, calls
`restoreSettings(t)` or `changeSettings(t, edit)` from `tests/integration/settings_helpers_test.go`
before its first change; each registers a `t.Cleanup` that writes the whole row back except
`last_cleanup_at`, which the background worker owns. `TestMain` compares the row at the end of the
run with the row at its start and fails the tier naming each changed field, so a test that forgets
fails the run instead of the tests after it (#433).

**Test users' password hashes in the integration tier**: an integration test that writes a fixture
user directly into the database hashes their password through `hashTestPassword(t, password)` in
`tests/integration/fixture_helpers_test.go` (bcrypt at `bcrypt.MinCost`, cost 4), rather than
calling the server's `passwordhash.Hash`. The auth server reads the cost from the stored hash and
verifies a cost-4 hash with the same code as a production hash, while bcrypt at cost 10 took about
two thirds of a typical integration test's time (hashing the fixture and comparing it on sign-in).
No server code changes: every hash the server itself writes (registration, password reset, password
change, an administrator setting a password) and its dummy-hash comparison stay at full cost (10).
A `forbidigo` rule in `.golangci.yml` forbids `passwordhash.Hash` inside
`src/authserver/tests/integration/` (leave a `//nolint:forbidigo` comment saying why only when the
server's own hash function is the subject of the test) (#1056).

**Integration tests that wait**: while **Fast by design** above holds as the general rule, an
integration test that asserts nothing arrived (such as the two-second back-channel logout quiet
period), waits out a real server timer (the ~15-second back-channel retry or 10-second listener
header timeout), or pauses to cross a whole Unix second for `auth_time` keeps its full wait and
runs beside the other waiting tests through `waitInParallel(t)` in
`tests/integration/parallel_db_gate_test.go` (which calls `t.Parallel()` and tracks active
parallel waiting tests alongside the harness's SQLite two-process WAL gate). Non-waiting
integration tests stay serial. A parallel waiting test must own its own user, client, session, and
receiving app; make no write to the shared settings row (including through a helper — rely on the
seeded `AuditLogsInDatabaseEnabled: true` via read-only `requireDatabaseAuditLogsEnabled(t)` after
`waitInParallel(t)`, and use per-client flow overrides rather than toggling global settings); count
no list other tests add to (scoping audit queries to its own `requestID` or `userID`); and add
nothing to a server-wide counter that another parallel test reads (metrics tests asserting counter
growth run serially). When several waiting tests need the same non-seeded setting, group them as
`waitInParallel(t)` subtests of one serial parent that sets the field once through `changeSettings`
and restores it in the parent's cleanup after its subtests finish (as
`TestBackchannelLogout_ASignInOverTheCap` does); Go finishes each serial parent before running the
next test, so it never overlaps the top-level parallel group. A lone waiting test needing a
non-seeded setting stays serial with a comment saying why it waits and why it cannot join the
group (#1056).

**Tests that something did not happen or stayed as it was**: an assertion of absence (no audit
entry, no consent, no successor token) first requires that the read succeeded, through a helper that
fails the test otherwise (`requireAuditLogs` for the audit log list), and that what records the
thing is on (`requireDatabaseAuditLogs`, or read-only `requireDatabaseAuditLogsEnabled` in a
parallel test). A test that a refusal leaves a record untouched seeds a
record the request would not write (another scope, an earlier `GrantedAt`) and compares it before
and after. A test of data an older release left, such as a code, token or consent the current code
no longer writes, builds that data before the request under test, and does not rewrite rows after a
normal request has passed.

**Integration halves**: CI runs the integration tier in two halves, each against a server and
database of its own. `run-tests.sh --shard 1/2` runs every other top-level test in name order and
`--shard 2/2` the rest, which also takes in any test the dealing missed. So an integration test sets
up every record it relies on rather than finding one an earlier test left, which may have run in the
other half. Either flag reproduces its half locally.

**Fresh test databases**: every data and integration run starts from an empty database, as CI's
fresh service containers always did. In the dev container, `run-tests.sh` puts SQLite's test
databases in the in-memory `/sqlite-tmp` mount — both each tier's shared database and, for the
SQLite data tier's test binary, the `/sqlite-tmp/tests` parent directory where per-test temporary
directories sit (leaving Go's build on disk) — and falls back to `/tmp` and Go's inherited
temporary directory where `/sqlite-tmp` is absent (CI or a container not rebuilt since #672).
`run-tests.sh` removes the shared SQLite files with their WAL/SHM/journal sidecars (and, when in
memory, the per-test files and directories inside `/sqlite-tmp/tests` while retaining
`/sqlite-tmp/tests` and its ownership marker) before a run and on exit, and on mysql, postgres and
mssql it drops
`goiabada_data` or `goiabada_integration` through `cmd/droptestdb`, which refuses every other name,
so the server or the data tier recreates and migrates it and the integration server seeds it. The
drop itself is each engine package's `DropDatabase`, the one spelling `schemadump` and the data
tier's fixtures use too (#433).

**Parallel data tests**: a data test whose every database is its own, from `newIsolatedDB` or a
helper over it, calls `t.Parallel()`: the tests' databases are independent on every engine (MySQL,
PostgreSQL and SQL Server each name their migration lock after the database; SQLite has no
database-named lock and runs migrations in one process one after another through a process-wide
mutex). A data test that also reaches the shared database, captures the global logger, holds a lock
or package fixture another test takes, or asserts how long something took stays serial, whether it
does so in its own body or in a subtest. Go runs every serial top-level test before the parallel
ones resume, so the two never overlap, but a parallel test's subtests run beside the other parallel
tests. For PostgreSQL and SQL Server, `run-tests.sh` passes `-parallel` to the data tier's `go test`
with Go's `runtime.GOMAXPROCS(0)` raised to at least 8 (keeping higher values unchanged), because
those tests spend most of their parallel time waiting for the database server rather than using the
test runner's processor. SQLite (in-process behind the migration mutex) and MySQL (saturated at four
concurrent tests on a four-core server) did not get faster at eight and keep `go test`'s default
command unchanged (#1055).

**Dev stack secrets**: the dev stack's data key and its MySQL, PostgreSQL and SQL Server passwords
come from `src/.devcontainer/.env`, which `src/.devcontainer/generate-env.sh` writes with fresh
values (and fills in when one is missing) and `.gitignore` keeps out of git; Compose hands them to
the databases and the devcontainer. `run-tests.sh` and `schemadump` read them from the environment
and refuse with one line naming a missing one, so outside the devcontainer, or in a container
created before #627, run the script and recreate the stack with its volumes (#501).

**Transaction stub**: a unit test that needs the mock database to answer `RunInTransaction` uses
`datamocks.ExpectRunInTransaction`, hand-written beside the generated mock in
`authserver/internal/data/mocks` and reachable from every caller without a new import, with
`ExpectRunInTransactionThenFail` for a commit the engine refuses and `ExpectRunInTransactionRefused`
for a transaction that never opens. It hands the body the transaction the caller names and refuses a
nil one: every `Database` method takes the transaction it runs under and a call made outside any
transaction passes nil, so a stub handing over nil makes a write inside the transaction
indistinguishable from one moved back outside it, and the test passes either way. That was seven
divergent copies of the same 58 lines, two of them handing over nil, until they were merged into one
here, folded into #387 (PR #422).

## Race detector

`./run-tests.sh --type modules --race` runs the three module tiers under `go test -race`, and CI's
three `Unit / race` jobs do the same beside the plain unit jobs, one job per tier so the quick ones
stop queueing behind the auth server leg (#691). A race build running under `go test` also hashes
passwords, and compares refusals against its dummy hash, at bcrypt's minimum cost, so bcrypt does not
dominate the tier. Production builds, every other tier and a race binary run outside `go test` keep
the default cost in `passwordhash` for both (integration test fixtures hash their own users
separately through `hashTestPassword`); `passwordhash`'s `TestCostOutsideGoTest` runs a probe binary outside the
test harness, in the test's own build, to hold that. The detector needs cgo, so the dev
container ships gcc and pins `CGO_ENABLED=0` for everything except the race runs, each of which sets
it to 1 for itself. Code whose correctness is a locking argument (`authserver/internal/ratelimit`,
whose failures-only limiter holds the in-flight count since #439, the concurrent transactions
of #301) is covered there and nowhere else; the setup tier also accepts `--race`; the data and
integration tiers do not run under it.

A `*_lint_test.go` file checks source text: it parses files and runs none of the code it reads, so a
race the detector could find there would be in the guard or its harness, never in the code under
check. Every one starts with `//go:build !race` and runs once, in the plain tier.
What another test file uses, a finder its rule tests drive over fixtures or a reader of the served
scripts, lives in a file of its own beside it, which both builds read.

## Statement coverage

From `src/authserver` inside the dev container, `./run-tests.sh --cover` measures statement coverage
per Go package across the four unit tiers (`internal`, `core`, `adminconsole`, `setup`), the data
tier and the integration tier — alone, through `--type modules` (`internal`, `core` and
`adminconsole`; `--type setup` measures the setup wizard separately), or through `--type all` (all
four unit tiers, data and integration). It counts a statement as covered by a tier when any test of
that tier
ran it — including statements in another package and programs a test builds and starts where Go's
`GOFLAGS` and `GOCOVERDIR` settings carry — and combines with `--run` and `--db`. Each unit tier
also inventories executable packages with no test files via Go (`$LOG_DIR/coverage/untested-<tier>.coverprofile`)
and merges them at `0.0%` by statement block so a package's denominator does not vanish if its last
test is removed. A run narrowed with `--run` also counts whatever the tier's shared setup (such as
`TestMain` or the started integration server's boot and health check) ran before any test was
selected. Under `--cover`, the integration tier builds its own coverage server at
`./tmp/goiabada-authserver-cover` (leaving any ordinary `./tmp/goiabada-authserver` untouched) and
stops it with `SIGTERM` (including in exit cleanup after a failed test leg) so it writes its
record; an incomplete shutdown or missing server counter record fails the run. Each tier and engine
writes a Go binary coverage directory under `$LOG_DIR/coverage/` (mergeable across runs with
`go tool covdata merge`, counting each statement once), and a per-package table is written to
`$LOG_DIR/coverage/table.txt` and printed at the end, with generated mocks and test-support
packages listed apart and left out of the totals. `--cover` is refused with `--race`, `--shard`,
`--type lint`, with `--no-build` when the run starts the integration server (`integration` or
`all`), and when `$LOG_DIR/coverage` is already claimed or not empty (each `--cover` run claims it
atomically so overlapping or repeated runs never mix records).

## Browser e2e tests

Contributors can run the Playwright suites in `e2e/` on a local Docker lane of their own (supported
and tried on Debian or Ubuntu under WSL 2, untried on native Linux, macOS not yet supported); see
[Contribute tests](../../e2e/README.md#contribute-tests) for the one-time setup, commands and what
to run before a pull request. These suites are separate from the Go integration tier, which runs in
the dev container.
