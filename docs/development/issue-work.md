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
significant. Where a few lines suffice to report an unreadable form, do that. File remaining
work as a [follow-up](#file-a-follow-up).

## Review a contributor's pull request

The maintainer's machine runs `scripts/` and `src/.devcontainer/` itself: the stack script, the
Compose files, the image's Dockerfile and the script that writes `.env`. Compare both with main
before starting a stack for someone else's branch, and read any difference first.

Test an export of the commit, a plain folder with no `.git`, so a test can't change what is
reviewed and pushed. Keep the setup the host reads in a second folder, which holds the same
commit's `scripts/` and `src/.devcontainer/` and which no container mounts:

```sh
export GOIABADA_WORKTREE=<export> GOIABADA_STACK_SETUP=<setup> GOIABADA_NAME=goiabada-pr-<n>
env -u GH_TOKEN <setup>/scripts/stack.sh up
```

Run the checks [AGENTS.md](../../AGENTS.md) asks for before a PR, and the affected tests, through
that same script with those variables set. Then run its `down` and delete both folders. Tests use
only the stack's own databases and mail server, and download Go modules. The docs site, the
browser specs' type-check and their suites install packages on the host, so leave them to CI and
the maintainer.

GitHub holds the workflow runs of a contributor's branch until the maintainer approves them, after
the maintainer's own pushes too. Before merging, `Check` must have run on the head commit with its
Lint, Unit, Data and Integration jobs passed. Build validation is skipped on pull requests.

## File a follow-up

Fix small adjacent omissions on the branch. For the rest, search the open issues first. When one
covers the work, comment there with the pull request's link and what the run found. Otherwise
file one issue per piece of work. Write it for a stranger: it is public, and whoever takes it up
starts from its text and the tree alone. Name files and lines, not "the handler above".

```
<What is wrong or missing, and whom it affects, in two to four sentences.>

**Found:** <date>, on `<commit on main>`
**Kind:** <bug, enhancement or documentation> · **Priority:** <low, medium, high or critical>, because <one clause>
**Area:** <route, page or command> (`<file>`, `<file>`)
**Steps:**
1. <steps a stranger can follow on a fresh stack, or the command to run>
**Expected:** <what should happen, and the RFC section, docs page or issue that says so>
**Actual:** <what happens today>
**Code:** `<file>:<line>` <what it does there>
**Evidence:** <a test that fails today, a command and its output, or the review comment's link>
**To decide:** <a choice left to the maintainer, with its options>

**What counts as done:**
- <each outcome a reviewer can check>

**Tests:** <the tier and the cases that prove it>
**Not part of it:** <nearby work it leaves alone, and why>

Follow-up of #<issue>, from pull request #<pr>.
Left out because: <why it did not belong in that change>
```

Steps, Expected and Actual are for a bug. For other work, write **Now:** in their place: what
the code or docs do today. Drop a line that does not apply rather than filling it with "none".
Keep the last two lines in this form: they trace the issue back to its run. Name a commit on
main, since the branch's commits go away with the squash merge.

Title it with what goes wrong or what to change, in plain words, without the issue it came from.
Label it `follow-up`, its kind and its priority as `gh label list` describes them, and `security`
when it is one. Write the body to a file and read it as that stranger would, then file it with
`gh issue create --title … --label … --body-file <file>`. Give its link in the pull request and
the run's report.
