#!/usr/bin/env bash
# placido's last gate for Goiabada: take a lane of its own on this computer (e2e/lane.sh, a
# whole deployment in Docker), build the e2e environment on it from this worktree's src/,
# then run the e2e suite against it (e2e/run.sh --source). The rate-limits suite is not
# part of it: it runs by hand, before a release.
#
#   .placido/e2e.sh                  # the whole e2e suite
#   .placido/e2e.sh tests/oauth      # one area; any Playwright argument passes through
#
# When at most 20 tests fail in a run given no Playwright option, they run once more against
# the same environment, alone and one at a time, after the setup project's sweep. If they
# pass, the gate prints FLAKY with their names and passes.
#
# Runs take lanes 2 to 4 (PLACIDO_E2E_LANES), one each, held by a lock for the whole gate:
# with all of them taken, a run waits for one. Lane 1 is QA's. The VPS is not used: since
# 2026-12-05 its environment is Leonardo's own, to explore, and only `pl vps` touches it.
set -uo pipefail

case "${1:-}" in
  -h | --help) sed -n '2,16s/^# \{0,1\}//p' "$0"; exit 0 ;;
esac

# The most failed tests the gate reruns. More than that is not the environment dropping a
# request here and there.
max_rerun=20

worktree="$(git rev-parse --show-toplevel)" || exit 1
main="$(dirname "$(git rev-parse --path-format=absolute --git-common-dir)")" || exit 1
suite="$worktree/e2e/playwright"

# The machine's other settings, if any: e2e/.lane, which lane.sh writes below, wins over them.
if [[ "$main" != "$worktree" && -f "$main/e2e/.env" ]]; then
  cp "$main/e2e/.env" "$worktree/e2e/.env"
fi

# A lane of this run's own: the first free one, held until the gate ends (the lock goes with
# the process). With every lane taken, wait for one.
lanes="${PLACIDO_E2E_LANES:-2 3 4}"
locks="${XDG_DATA_HOME:-$HOME/.local/share}/goiabada-e2e-lanes"
mkdir -p "$locks"
lane=""
waiting=0
while [[ -z "$lane" ]]; do
  for n in $lanes; do
    exec 9>"$locks/lane-$n.lock"
    if flock -n 9; then
      lane="$n"
      break
    fi
    exec 9>&-
  done
  if [[ -z "$lane" ]]; then
    ((waiting)) || echo "Every e2e lane ($lanes) is taken by another run; waiting for one."
    waiting=1
    sleep 20
  fi
done
echo "This run's e2e lane: $lane, on this computer."
"$worktree/e2e/lane.sh" up "$lane" || { echo "lane $lane did not come up" >&2; exit 1; }

# Playwright writes the IDs of the tests that failed or did not run to this file at the end
# of a suite, and the rerun reads them from it. It starts empty, so a run that stops before
# the suite ends, a failed build among them, leaves nothing to rerun.
last_run="$(mktemp)" || exit 1
trap 'rm -f "$last_run"' EXIT

# How many tests the file lists, or 0 unless the suite ran to its end with failed tests.
failed_count() {
  python3 -c 'import json, sys
run = json.load(open(sys.argv[1]))
print(len(run["failedTests"]) if run.get("status") == "failed" else 0)' "$last_run" 2>/dev/null || echo 0
}

# Renames a folder to a name nothing holds, so that it never lands inside another folder; fails,
# and moves nothing, when the name is taken or the folder is not there.
move_aside() { # from to
  [[ -d "$1" && ! -e "$2" ]] && mv "$1" "$2"
}

# The suite's failures have often come from the environment, not from the tests: a request
# left unanswered fails a test, a different one on each run. So the tests
# that did not pass run once more, and only they: --no-deps leaves out the setup project and
# the system tests Playwright would otherwise run in full beside them, and one worker keeps
# a system test's change to the whole instance from meeting any other test. The setup
# project's sweep runs first, on its own, and puts back what a failed test left. Prints
# FLAKY when the rerun passes; returns the gate's status.
rerun_failed_tests() { # first_status
  local count names
  count="$(failed_count)"
  if ((count == 0)); then
    echo "No rerun: the suite did not run to its end with failed tests."
    return "$1"
  fi
  if ((count > max_rerun)); then
    echo "No rerun: $count tests failed or did not run, more than the $max_rerun the gate reruns."
    return "$1"
  fi
  # --reporter=list: the configured HTML reporter would run for a listing too, and rewrite
  # playwright-report/, the first run's report the gate keeps below.
  if ! names="$(cd "$suite" &&
    npx playwright test --list --reporter=list --last-failed --last-failed-file "$last_run" --no-deps |
    grep '^  \[')"; then
    echo "No rerun: Playwright could not list the tests that did not pass."
    return "$1"
  fi

  # Each Playwright test run clears test-results/ when it starts and rewrites
  # playwright-report/ when it ends, so the first run's traces, screenshots and report move
  # aside before the sweep's, and each is announced only once it has moved.
  echo
  if move_aside "$suite/test-results" "$suite/test-results-first-run"; then
    echo "The first run's traces and screenshots are in e2e/playwright/test-results-first-run/."
  fi
  if move_aside "$suite/playwright-report" "$suite/playwright-report-first-run"; then
    echo "The first run's report: (cd e2e/playwright && npx playwright show-report playwright-report-first-run)"
  fi
  echo "Rerunning these tests once, after the setup project's sweep:"
  printf '%s\n' "$names"
  if ! "$worktree/e2e/test.sh" --project=setup --no-deps; then
    echo "No rerun: the setup project's sweep failed."
    return "$1"
  fi
  "$worktree/e2e/test.sh" --last-failed --last-failed-file "$last_run" --no-deps --workers=1 || return

  echo
  echo "FLAKY: these tests did not pass on the first run and passed on the rerun:"
  printf '%s\n' "$names"
}

# The rerun picks its tests by their IDs and runs them with options of its own, so it follows
# only a run given test locations alone, or nothing, as placido gives it. A Playwright option,
# such as --last-failed or --repeat-each, changes which tests run in a way the rerun would not
# repeat, and such a run goes as given, reading and writing Playwright's own last-run file.
rerunnable=1
for arg in "$@"; do
  [[ "$arg" == -* ]] && rerunnable=0
done

# What an earlier run's rerun kept of its first run, so that what this run leaves is its own.
rm -rf "$suite/test-results-first-run" "$suite/playwright-report-first-run"

if ((rerunnable)); then
  PLAYWRIGHT_LAST_RUN_OUTPUT_FILE="$last_run" "$worktree/e2e/run.sh" --source "$@"
else
  "$worktree/e2e/run.sh" --source "$@"
fi
status=$?
if ((status != 0 && rerunnable)); then
  rerun_failed_tests "$status"
  status=$?
elif ((status != 0)); then
  echo "No rerun: the gate reruns only a run given test locations alone, and this one was given a Playwright option."
fi

if ((status == 0)); then
  echo "The environment stays up on lane $lane until the next run takes the lane:"
  echo "  (cd $worktree && e2e/deploy.sh --show)   its addresses and the admin's password"
fi
exit "$status"
