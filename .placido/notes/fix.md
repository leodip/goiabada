# Fixing Goiabada

Follow `.placido/notes/implement.md`: the same commands, the same regeneration
checklist, and the same rule on standards.

- **A red CI run:** CI runs the data and integration tiers on all four engines, plus
  the lint tier. Reproduce on the engine that failed (`data mssql`,
  `integration postgres`, ...), not only on SQLite, and run it again after the fix.
- **A fix for a review finding, a review comment, or a follow-up:** follow
  `.placido/notes/implement.md`'s browser-test rule. When the fix adds or changes a
  spec under `e2e/playwright/tests/`, run those spec files, and nothing wider, with
  `.placido/e2e.sh --only <spec>...` (one to three minutes), and name them in your
  result; when it changes a spec under `e2e/playwright/rate-limits/` or the rate
  limiter's behavior, run `.placido/e2e.sh --rate-limits` (about four minutes).
  Never run the whole browser suite: it stays placido's last gate, and the
  rate-limits suite stays out of every run's gate and runs before a release.
- **A failing e2e gate:** the gate's log has the Playwright output, and
  `e2e/playwright/test-results/` the traces and screenshots of the last Playwright
  run's failures. When the gate went on to a rerun, that run is the sweep's or the
  rerun's; the log shows which, any step that failed before Playwright started, and
  the folders it kept the first run's results in (`test-results-first-run/`,
  `playwright-report-first-run/`). Never run the whole browser suite (`e2e`)
  yourself: placido runs it on your result, and each run rebuilds the environment
  on a local Docker lane and runs the suite, about ten minutes. The gate left that
  lane's environment running this branch, so when your fix changes specs alone, run
  `e2e/test.sh` against it, narrowed to the failing area (`tests/auth-pages`, a
  file, or `--grep`); that is your one narrow run (do not run
  `.placido/e2e.sh --only`, which would take a lane and rebuild). A change under
  `src/` needs the rebuild, which placido's run on your result does.
