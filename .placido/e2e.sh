#!/usr/bin/env bash
# placido's last gate for Goiabada: take a lane of its own on this computer (e2e/lane.sh, a
# whole deployment in Docker), build the e2e environment on it from this worktree's src/,
# then run the e2e suite against it (e2e/run.sh --source). The rate-limits suite is not
# part of the default gate: pass --rate-limits to run it on a lane.
#
#   .placido/e2e.sh                       # the whole e2e suite
#   .placido/e2e.sh tests/auth-pages      # passes through to Playwright: runs tests/auth-pages plus setup and the whole system project (setup's teardown)
#   .placido/e2e.sh --only <spec>... [options]  # setup's sweep alone, then only the named specs (spec path or folder first; ordinary tests finish before selected system tests), no rerun
#   .placido/e2e.sh --rate-limits [args]  # build on a lane, run e2e/test-rate-limits.sh (no rerun), and confirm the rate limiter is off after
#
# When at most 20 tests fail in a default run given no Playwright option, they run once more
# against the same environment, alone and one at a time, after the setup project's sweep. If
# they pass, the gate prints FLAKY with their names and passes.
#
# Runs take lanes 2 to 4 (PLACIDO_E2E_LANES), one each, held by a lock for the whole gate:
# with all of them taken, a run waits for one. Lane 1 is QA's. The VPS is not used: since
# 2026-12-05 its environment is Leonardo's own, to explore, and only `pl vps` touches it.
set -uo pipefail

mode="default"
while (($# > 0)); do
  case "$1" in
    -h | --help)
      if [[ "$mode" == default ]]; then
        sed -n '2,${/^#/!q; s/^# \{0,1\}//p}' "$0"
        exit 0
      fi
      break
      ;;
    --only)
      if [[ "$mode" != default ]]; then
        echo "Choose at most one of --only and --rate-limits (see .placido/e2e.sh --help)." >&2
        exit 2
      fi
      mode="only"
      shift
      ;;
    --rate-limits)
      if [[ "$mode" != default ]]; then
        echo "Choose at most one of --only and --rate-limits (see .placido/e2e.sh --help)." >&2
        exit 2
      fi
      mode="rate-limits"
      shift
      ;;
    *)
      break
      ;;
  esac
done

if [[ "$mode" == only ]]; then
  if (($# == 0)) || [[ -z "$1" || "$1" == -* ]]; then
    echo "--only requires a spec path or folder as its first argument (see .placido/e2e.sh --help)." >&2
    exit 2
  fi
fi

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

# Lists the Playwright projects matched by a --only selection in config order, one per line.
# Writes the JSON report to a private file so any caller PLAYWRIGHT_JSON_OUTPUT_* setting
# cannot redirect discovery away from the parser, and fails if Playwright or the parser fails.
selected_projects() {
  local -a list_args=()
  local skip_next=0 keep_next=0 after_dd=0 arg list_json list_err rc=0
  for arg in "$@"; do
    if ((after_dd)); then
      list_args+=("$arg")
      continue
    fi
    if ((skip_next)); then
      skip_next=0
      continue
    fi
    if ((keep_next)); then
      keep_next=0
      list_args+=("$arg")
      continue
    fi
    case "$arg" in
      --) after_dd=1; list_args+=("$arg") ;;
      --reporter | --add-reporter) skip_next=1 ;;
      --reporter=* | --add-reporter=*) ;;
      -c | --config | -g | --grep | -G | --grep-invert | -j | --workers | --browser | --global-timeout | --last-failed-file | --max-failures | --output | --repeat-each | --retries | --run-agents | --shard | --test-list | --test-list-invert | --timeout | --trace | --tsconfig | --ui-host | --ui-port | --update-source-method)
        keep_next=1
        list_args+=("$arg")
        ;;
      *) list_args+=("$arg") ;;
    esac
  done
  list_json="$(mktemp)" || return 1
  list_err="$(mktemp)" || { rm -f "$list_json"; return 1; }
  (
    cd "$suite" &&
      PLAYWRIGHT_JSON_OUTPUT_FILE="$list_json" \
      PLAYWRIGHT_JSON_OUTPUT_DIR="" \
      PLAYWRIGHT_JSON_OUTPUT_NAME="" \
      E2E_ENVIRONMENT=process \
      E2E_TAG=list \
      E2E_AUTH_URL=https://auth.example \
      E2E_ADMIN_URL=https://admin.example \
      E2E_WEBTEST1_URL=https://web1.example \
      E2E_WEBTEST2_URL=https://web2.example \
      E2E_ADMIN_EMAIL=admin@example.com \
      E2E_ADMIN_PASSWORD=unused \
      npx playwright test --list --reporter=json --no-deps "${list_args[@]}" >/dev/null 2>"$list_err"
  )
  rc=$?
  if ((rc != 0)); then
    cat "$list_err" >&2
    rm -f "$list_json" "$list_err"
    return "$rc"
  fi
  python3 -c '
import json, sys
with open(sys.argv[1], encoding="utf-8") as fh:
    data = json.load(fh)
order = [p["name"] for p in data.get("config", {}).get("projects", [])]
matched = set()
def walk(suite):
    for spec in suite.get("specs", []):
        for test in spec.get("tests", []):
            name = test.get("projectName")
            if name:
                matched.add(name)
    for child in suite.get("suites", []):
        walk(child)
for s in data.get("suites", []):
    walk(s)
for name in order:
    if name in matched:
        print(name)
' "$list_json"
  rc=$?
  if ((rc != 0)) && [[ -s "$list_err" ]]; then
    cat "$list_err" >&2
  fi
  rm -f "$list_json" "$list_err"
  return "$rc"
}

# Runs a --only selection after the setup sweep. Passing --no-deps to a mixed selection clears
# setup's teardown ordering, which would let the serial system project overlap ordinary browser
# tests, so mixed selections finish their ordinary projects before starting system tests.
run_only_selection() {
  local -a ordinary_flags=() args_no_project=()
  local has_system=0 project projects_out rc
  projects_out="$(selected_projects "$@")" || {
    rc=$?
    echo "Could not list the selected tests; none ran." >&2
    return "$rc"
  }
  while IFS= read -r project; do
    [[ -z "$project" ]] && continue
    if [[ "$project" == system ]]; then
      has_system=1
    elif [[ "$project" != setup ]]; then
      ordinary_flags+=(--project="$project")
    fi
  done <<< "$projects_out"

  if ((${#ordinary_flags[@]} > 0 && has_system)); then
    # Playwright's --project <project-name...> option is variadic: it consumes every subsequent
    # non-option argument until the next option or --. Strip every value belonging to --project
    # while preserving all other options and positional file filters.
    local skip_project_values=0 keep_next=0 after_dd=0 arg
    for arg in "$@"; do
      if ((after_dd)); then
        args_no_project+=("$arg")
        continue
      fi
      if ((keep_next)); then
        keep_next=0
        args_no_project+=("$arg")
        continue
      fi
      if ((skip_project_values)); then
        if [[ "$arg" != -* ]]; then
          continue
        fi
        skip_project_values=0
      fi
      case "$arg" in
        --) after_dd=1; args_no_project+=("$arg") ;;
        --project) skip_project_values=1 ;;
        --project=*) ;;
        -c | --config | -g | --grep | -G | --grep-invert | -j | --workers | --add-reporter | --browser | --global-timeout | --last-failed-file | --max-failures | --output | --repeat-each | --reporter | --retries | --run-agents | --shard | --test-list | --test-list-invert | --timeout | --trace | --tsconfig | --ui-host | --ui-port | --update-source-method)
          keep_next=1
          args_no_project+=("$arg")
          ;;
        *) args_no_project+=("$arg") ;;
      esac
    done
    "$worktree/e2e/test.sh" --no-deps "${ordinary_flags[@]}" "${args_no_project[@]}" || {
      rc=$?
      echo "Selected ordinary tests failed; the selected system tests did not run." >&2
      return "$rc"
    }
    "$worktree/e2e/test.sh" --no-deps --project=system "${args_no_project[@]}"
    return $?
  fi

  "$worktree/e2e/test.sh" --no-deps "$@"
}

# What an earlier run's rerun kept of its first run, so that what this run leaves is its own.
rm -rf "$suite/test-results-first-run" "$suite/playwright-report-first-run"

case "$mode" in
  only)
    if "$worktree/e2e/reset.sh" --source; then
      if "$worktree/e2e/test.sh" --project=setup --no-deps; then
        run_only_selection "$@"
        status=$?
      else
        status=$?
        echo "The setup project's sweep failed; the named specs did not run." >&2
      fi
    else
      status=$?
    fi
    ;;
  rate-limits)
    if "$worktree/e2e/reset.sh" --source; then
      "$worktree/e2e/test-rate-limits.sh" "$@"
      status=$?
      # test-rate-limits.sh switches the limiter off in an EXIT trap that only warns on failure,
      # so confirm the running auth server has it off before this script can succeed.
      if ! "$worktree/e2e/infra/rate-limiter.sh" off; then
        echo "The rate limiter was not confirmed off after the rate-limits suite." >&2
        ((status == 0)) && status=1
      fi
    else
      status=$?
    fi
    ;;
  default)
    # The rerun picks its tests by their IDs and runs them with options of its own, so it follows
    # only a run given test locations alone, or nothing, as placido gives it. A Playwright option,
    # such as --last-failed or --repeat-each, changes which tests run in a way the rerun would not
    # repeat, and such a run goes as given, reading and writing Playwright's own last-run file.
    rerunnable=1
    for arg in "$@"; do
      [[ "$arg" == -* ]] && rerunnable=0
    done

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
    ;;
esac

if ((status == 0)); then
  echo "The environment stays up on lane $lane until the next run takes the lane:"
  echo "  (cd $worktree && e2e/deploy.sh --show)   its addresses and the admin's password"
fi
exit "$status"
