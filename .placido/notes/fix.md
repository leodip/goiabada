# Fixing Goiabada

Follow `.placido/notes/implement.md`: the same commands, the same regeneration
checklist, and the same rule on standards.

- **Browser and rate-limits tests (every fix):** follow
  `.placido/notes/implement.md`'s browser-test rule across every fix (review
  finding, review comment, follow-up, red CI, or failing e2e gate):
  - When your fix adds or changes a spec under `e2e/playwright/tests/`, run those
    spec files, and nothing wider, with `.placido/e2e.sh --only <spec>...` (one to
    three minutes, rebuilding on a free lane), and name them in your result — with
    one exception: for a failing e2e gate repaired with spec changes alone, run
    `e2e/test.sh` narrowed against the environment the gate left on its lane
    instead (below), without `--only`. If a failing e2e gate fix edits both `src/`
    and a spec under `e2e/playwright/tests/`, the environment needs rebuilding, so
    run the changed spec files with `.placido/e2e.sh --only <spec>...` and name
    them in your result.
  - When your fix changes a spec under `e2e/playwright/rate-limits/` or the rate
    limiter's behavior, run `.placido/e2e.sh --rate-limits` (about four minutes,
    confirming the rate limiter is off afterward), and report the run in your
    result.
  - Never run the whole browser suite (`e2e`): it stays placido's last gate, and
    the rate-limits suite stays out of every run's gate and runs before a release.
- **A red CI run:** CI runs the data and integration tiers on all four engines, plus
  the lint tier. Reproduce on the engine that failed (`data mssql`,
  `integration postgres`, ...), not only on SQLite, and run it again after the fix.
  Apply the browser and rate-limits rule above if the fix changes specs or rate
  limiting.
- **A failing e2e gate:** the gate's log has the Playwright output, and
  `e2e/playwright/test-results/` the traces and screenshots of the last Playwright
  run's failures. When the gate went on to a rerun, that run is the sweep's or the
  rerun's; the log shows which, any step that failed before Playwright started, and
  the folders it kept the first run's results in (`test-results-first-run/`,
  `playwright-report-first-run/`). Never run the whole browser suite (`e2e`)
  yourself: placido runs it on your result, and each run rebuilds the environment
  on a local Docker lane and runs the suite, about ten minutes. The gate left that
  lane's environment running this branch, so when your fix changes specs under
  `e2e/playwright/tests/` alone, run `e2e/test.sh` against it, narrowed to the
  failing area (`tests/auth-pages`, a file, or `--grep`), and name what you ran in
  your result; that is your one narrow run (do not run `.placido/e2e.sh --only`,
  which would take a lane and rebuild). When your fix edits `src/`, the environment
  needs rebuilding: if it also adds or changes specs under `e2e/playwright/tests/`,
  run those changed spec files with `.placido/e2e.sh --only <spec>...`; if it
  changes `e2e/playwright/rate-limits/` or the rate limiter's behavior, run
  `.placido/e2e.sh --rate-limits`; otherwise (a non-rate-limiting `src/`-only fix)
  rely on placido's e2e run on your result to rebuild and run the suite.
