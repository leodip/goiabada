# Working on an issue

## Plan and check the plan

Read the issue and its acceptance criteria against current code. Verify each named setting,
feature, page and spec exists. Settle the affected engines, migrations, API routes, console
behavior, permissions and token contents early. Cite the relevant RFC or OpenID section for
each standards decision. Ask the maintainer about any proposed departure from a MUST.
Check error codes, keys and fields against the API errors page, `src/core/i18n/error_codes.go`
and `src/authserver/web/openapi.yaml`.

Name tests, generated files and documentation alongside each change. Check existing coverage
across tiers before proposing another test. Use handler tests for
endpoints, data tests for storage, integration for whole flows, and browser specs only for
what a browser or deployment alone reveals. Identify the pages and states to inspect.

## Build and verify

Use the worktree stack and pre-PR checks in [AGENTS.md](../../AGENTS.md). Narrow tests during
development. For a CI failure, reproduce and verify the fix on the failing engine. Cover SQLite,
MySQL, PostgreSQL and SQL Server when SQL differs. Check locking reads against
[MySQL snapshots](data.md) when an earlier read can fix the snapshot.

Number a migration one past the highest on main. Update the SQLite rollback chain in
`TestMigrateTo_StepsDownToTheRollbackFloor`. Regenerate schema goldens, mocks (including
configuration changes) and CSS with the repository scripts. Stale generated output blocks a PR.

Find the old rule in tests, fixtures, comments, browser specs, development guides and site
pages. Update them with the change, including API descriptions in OpenAPI and user text in
every catalog. Build changed site docs on the host per `site/README.md`. Check universal words
and lists against all callers, scopes and settings. Narrow overbroad claims. Put breaking
changes and migration steps in release notes.

When building and reviewing UI, run `scripts/stack.sh serve` again after each change. Stop the
preview with `scripts/stack.sh serve stop` before switching revisions. Inspect affected states
in light and dark, including at 375 px wide. Wait a second for the fade, check screenshots
and measure computed contrast. Update affected browser specs and type-check with
`cd e2e/playwright && npm ci && npm run typecheck`. Leave the suites to the maintainer.

## Review and open the pull request

Check acceptance criteria literally. Call out choices left to the owner. Verify standards
citations in the official texts. A MUST violation blocks, and ignoring a SHOULD without a
recorded reason is significant. For each added case, ask what mistake it catches that the suite would miss. Check whether a
smaller fixture, a table row or a faster tier would catch it. Preserve distinct boundary cases.
Check tests can fail, generated output is current and every
weakened assertion, guard exemption or lint suppression has a reason. Correct stale comments in
touched code now. Use an imperative PR title, explain what changed and why, list verification
and include `Closes #N`. Check CI on each new head.

## Answer reviews

Treat a review or line comment from leodip as a maintainer decision. Fix it or ask if it
requires a larger choice. Distinguish your own previous replies on the same account.
CodeRabbit reviews each push. Check inline threads and the review body's outside-diff and
nitpick sections. Count duplicates once. Ignore walkthroughs, checkboxes and agent prompts.
Never mention the bot with an @. Check each claim against the actual inputs, existing guards,
decisions and engine behavior. Rate it independently, fix the cause and explain each reply.
Resolve answered threads and recheck after pushing.

Follow [the guard rules](guards.md) for hypothetical syntax, environments or fixtures. Skip
extensions for forms the tree never uses, including as follow-ups. Name the unsupported form
and cite the guide in the reply. Misreading real code or breaking an existing fixture is
significant. Where a few lines suffice to report an unreadable form, do that. Apply the
follow-up rule in AGENTS.md to remaining work.
