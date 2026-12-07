#!/bin/bash
#
# run-tests.sh - Run Goiabada test suites with optional filtering.
#
# Usage:
#   ./run-tests.sh [options]
#
# Options:
#   -t, --type   <type>     Test category to run. One of:
#                             internal      - authserver internal/* and web unit tests
#                             core          - core module tests
#                             adminconsole  - adminconsole module tests
#                             data          - data-layer tests (per DB)
#                             integration   - end-to-end integration tests (per DB)
#                             lint          - golangci-lint and unparam over the four
#                                             modules, the commands CI's Lint job runs
#                                             per module, plus
#                                             checks that the generated Tailwind CSS, the
#                                             mocks and the core symbol ownership table
#                                             are committed, and that a Go client
#                                             generated from web/openapi.yaml compiles
#                             setup         - the setup wizard module, src/cmd/goiabada-setup;
#                                             never builds; in all, not in modules
#                             modules       - shorthand for internal+core+adminconsole
#                             all           - everything (default), lint and setup included
#   -d, --db     <db>       Database to use for `data` and `integration` tests.
#                           One of: mysql | postgres | mssql | sqlite | all (default: all)
#   -r, --run    <pattern>  go test -run regex for every tier that runs go test: the
#                           module tiers, setup, data and integration
#                           (e.g. TestTemp_AccessTokenHasSidClaim or 'TestToken_.*Reuse')
#   -n, --no-build          Skip the build step at the top of the run. Useful in
#                           CI, where one job invokes this script several times
#                           and only the first needs to build. Integration tests
#                           require a prior build, and this refuses to run them
#                           without one.
#   -R, --race              Run the module tiers (internal, core, adminconsole)
#                           and the setup tier under Go's race detector. Needs
#                           a C toolchain, since `go test -race` requires cgo:
#                           the dev container ships
#                           gcc for this, and CI's runner has it. Refused
#                           together with --type data or --type integration, which
#                           the flag does not cover (see Notes).
#   -s, --shard  <i>/<n>    Run part i of n of the data or integration tier, so n
#                           jobs can share one tier: CI runs the integration tier
#                           as --shard 1/2 and --shard 2/2. The tier's top-level
#                           tests, read from its source in name order, are dealt
#                           out in turn, and part n runs every test the other parts
#                           were not dealt, so a test the reading misses still runs.
#                           1/1, the default, is the whole tier. Refused with --run
#                           and with any other --type.
#       --cover             Measure statement coverage per package for the Go test
#                           tiers (internal, core, adminconsole, setup, data and
#                           integration, alone or through modules and all). Counts
#                           a statement as covered by a tier when any test of that
#                           tier ran it, including programs tests build and start
#                           where Go's coverage settings carry, and includes
#                           executable packages with no test files at 0.0% so the
#                           denominator does not drop when a package loses its
#                           last test. Under --cover, the integration server is
#                           built to a separate file
#                           (./tmp/goiabada-authserver-cover) and stopped with
#                           SIGTERM (including on failed exits) so it writes its
#                           record; an incomplete shutdown or missing server
#                           record fails the run. Writes one Go covdata record
#                           directory per tier and engine under
#                           $LOG_DIR/coverage/ (mergeable with `go tool covdata
#                           merge`), per-unit-tier zero-hit inventories in
#                           $LOG_DIR/coverage/untested-<tier>.coverprofile, and a
#                           per-package table in $LOG_DIR/coverage/table.txt, also
#                           printed at the end (generated mocks and test-support
#                           packages listed apart and left out of totals). A run
#                           narrowed with --run also counts what the tier's shared
#                           setup ran before any test was selected. Refused with
#                           --race, --shard, --type lint, with --no-build when the
#                           run starts the server (integration or all), and when
#                           $LOG_DIR/coverage is already claimed or not empty
#                           (each --cover run claims it atomically so overlapping
#                           or repeated runs never mix records).
#   -h, --help              Show this help and exit.
#
# Examples:
#   # Full suite, all DBs (the original behavior)
#   ./run-tests.sh
#
#   # Only integration tests, only sqlite
#   ./run-tests.sh --type integration --db sqlite
#
#   # Focus on a single integration test, sqlite only (fastest feedback loop)
#   ./run-tests.sh --type integration --db sqlite \
#                  --run TestTemp_AccessTokenHasSidClaim
#
#   # Run a name pattern across every DB
#   ./run-tests.sh --type integration --run 'TestToken_AuthCode_CodeReuse_'
#
#   # The first of the two integration halves CI runs, on sqlite
#   ./run-tests.sh --type integration --db sqlite --shard 1/2
#
#   # Just the internal authserver unit tests
#   ./run-tests.sh --type internal
#
#   # One core test (the fast loop for a unit test)
#   ./run-tests.sh --type core --no-build --run TestReleaseBuilds
#
#   # The three module tiers under the race detector, as CI's Unit / race jobs run them
#   ./run-tests.sh --type modules --race
#
#   # golangci-lint and unparam alone, where sloglint holds the logging convention (#320)
#   ./run-tests.sh --type lint
#
#   # Statement coverage for one integration test on sqlite
#   ./run-tests.sh --type integration --db sqlite --cover \
#                  --run TestDiscovery_TheRFC8414AddressIsReadableCrossOrigin
#
# Notes:
#   * --run narrows every go test this script runs. A pattern that matches no test
#     anywhere in the run fails it, rather than passing a tier that ran nothing.
#   * `integration` requires a running authserver; this script starts/stops it
#     automatically per DB.
#   * --race covers the module tiers only. The integration tier exercises the
#     binary build.sh produced, which the detector cannot be attached to from
#     here, and the data tier would need it per database; neither is wired up.
#     Under --race each module leg runs with CGO_ENABLED=1 for itself, so the
#     dev container's pinned CGO_ENABLED=0 stays in force for everything else.
#   * `lint` needs golangci-lint and tailwindcss on PATH at the versions
#     src/authserver/versions.yaml
#     pins, which the dev container installs. Without them the tier fails rather
#     than skipping: a tier that reports green having run nothing is the failure
#     this script's comments keep returning to. Refused with --race, which it
#     does not cover. Its OpenAPI client check fetches oapi-codegen through the
#     Go module proxy, so it needs the network.
#   * Rate limiter is disabled via GOIABADA_AUTHSERVER_RATELIMITER_ENABLED=false.
#   * The integration server runs with its metrics listener on, on port 19190,
#     which the integration tier scrapes (#400). CI runs this script, so it does too.
#   * Every data and integration run starts from an empty database: the SQLite
#     files are removed, and goiabada_data / goiabada_integration are dropped on
#     mysql, postgres and mssql by cmd/droptestdb, so the server or the data tier
#     recreates and migrates them, and the integration server seeds its own. In the
#     dev container, SQLite's shared databases and the data tier's per-test
#     temporary directories live in memory under /sqlite-tmp (the per-test ones
#     under /sqlite-tmp/tests, leaving Go's build on disk); where /sqlite-tmp is
#     absent (CI, or a dev container not rebuilt since this change), the shared
#     databases stay under /tmp and tests use Go's inherited temporary directory.
#   * One data or integration run per container at a time. Those tiers kill whatever
#     listens on 19090, 19091 and 19190 and remove the SQLite test files
#     (goiabada_data.db, goiabada_integration.db, and their SQLite sidecars under
#     /sqlite-tmp, plus the contents of /sqlite-tmp/tests, when /sqlite-tmp exists;
#     or the same shared files under /tmp otherwise), before they start and again
#     when the run exits, so a second run started beside one is refused, naming it.
#     The lint, module and setup tiers do neither and can run beside one with
#     --no-build: a build replaces the binary the integration tier starts its server
#     from.
#   * Per-phase output is also written to $LOG_DIR (printed at startup). On
#     failure the log path plus a FAIL/panic summary is printed at the bottom
#     so you don't have to scroll up through thousands of PASS lines.
#   * Under GitHub Actions (detected via $GITHUB_ACTIONS) each phase is wrapped
#     in a collapsible ::group::, failed tests are emitted as ::error::
#     annotations so they appear at the top of the job page without opening a
#     log, and a per-phase result table is appended to the job summary. All of
#     that is inert outside CI: local output is unchanged.

set -uo pipefail

# ---- argument parsing -------------------------------------------------------
TYPE="all"
DB="all"
RUN_PATTERN=""
BUILD=true
RACE=false
COVER=false
SHARD="1/1"
SHARD_SET=false

# Print the header comment block by deriving its extent, rather than with a
# hardcoded line range. The previous '2,46p' had already gone stale: adding
# anything to the header shifts the boundary, and the help output was silently
# truncating the Notes section mid-sentence. This stops at the first line that
# is not a comment, so the header can grow freely.
print_help() {
    awk 'NR == 1 { next } /^#/ { print; next } { exit }' "$0"
}

# need_value refuses a flag given as the last argument. Without it, shift 2 failed there, left
# the flag in place, and the loop below read it again forever.
need_value() {
    if [ "$#" -lt 2 ]; then
        echo "$1 needs a value. Run './run-tests.sh --help' for usage."
        exit 2
    fi
}

while [ $# -gt 0 ]; do
    case "$1" in
        -t|--type)
            need_value "$@"; TYPE="$2"; shift 2 ;;
        -d|--db)
            need_value "$@"; DB="$2"; shift 2 ;;
        -r|--run)
            need_value "$@"; RUN_PATTERN="$2"; shift 2 ;;
        -n|--no-build)
            BUILD=false; shift ;;
        -R|--race)
            RACE=true; shift ;;
        --cover)
            COVER=true; shift ;;
        -s|--shard)
            need_value "$@"; SHARD="$2"; SHARD_SET=true; shift 2 ;;
        -h|--help)
            print_help; exit 0 ;;
        *)
            echo "Unknown argument: $1"
            echo "Run './run-tests.sh --help' for usage."
            exit 2 ;;
    esac
done

# Validate --type
case "$TYPE" in
    internal|core|adminconsole|setup|data|integration|lint|modules|all) ;;
    *)
        echo "Invalid --type '$TYPE'. Run './run-tests.sh --help'."
        exit 2 ;;
esac

# Validate --db and expand 'all'
case "$DB" in
    mysql|postgres|mssql|sqlite) databases=("$DB") ;;
    all) databases=("mysql" "postgres" "mssql" "sqlite") ;;
    *)
        echo "Invalid --db '$DB'. Run './run-tests.sh --help'."
        exit 2 ;;
esac

# dir_is_nonempty succeeds when directory $1 contains at least one entry (including dotfiles).
dir_is_nonempty() {
    local d="$1" e
    for e in "$d"/* "$d"/.[!.]* "$d"/..?*; do
        if [ -e "$e" ] || [ -L "$e" ]; then
            return 0
        fi
    done
    return 1
}

# --cover refusals: checked up front, before any lock, build or tier runs.
if [ "$COVER" = true ]; then
    if [ "$RACE" = true ]; then
        echo "--cover is refused with --race."
        exit 2
    fi
    if [ "$SHARD_SET" = true ]; then
        echo "--cover is refused with --shard."
        exit 2
    fi
    if [ "$TYPE" = "lint" ]; then
        echo "--cover applies to Go test tiers only; it does nothing for --type 'lint'."
        exit 2
    fi
    if [ "$BUILD" = false ] && { [ "$TYPE" = "integration" ] || [ "$TYPE" = "all" ]; }; then
        echo "--cover is refused with --no-build for --type '$TYPE', which must build its own coverage server."
        exit 2
    fi
    if [ -n "${TEST_LOG_DIR:-}" ]; then
        case "$TEST_LOG_DIR" in
            /*) cover_check_dir="$TEST_LOG_DIR/coverage" ;;
            *)  cover_check_dir="$PWD/$TEST_LOG_DIR/coverage" ;;
        esac
        if [ -e "$cover_check_dir" ] || [ -L "$cover_check_dir" ]; then
            if [ ! -d "$cover_check_dir" ]; then
                echo "run-tests.sh: coverage destination $cover_check_dir exists and is not a directory; use a fresh TEST_LOG_DIR or remove it." >&2
                exit 2
            fi
            if dir_is_nonempty "$cover_check_dir"; then
                echo "run-tests.sh: coverage directory $cover_check_dir is not empty; use a fresh TEST_LOG_DIR or remove it before running with --cover." >&2
                exit 2
            fi
        fi
    fi
fi

# --race applies to the module legs, so a run with none of them is a mistake
# rather than a no-op to let through silently.
if [ "$RACE" = true ]; then
    case "$TYPE" in
        data|integration|lint)
            echo "--race covers the module tiers only; it does nothing for --type '$TYPE'."
            exit 2 ;;
    esac
fi

# --shard i/n: part i of n of the data or integration tier.
if [[ ! "$SHARD" =~ ^([1-9][0-9]*)/([1-9][0-9]*)$ ]]; then
    echo "Invalid --shard '$SHARD': give part/parts, such as 1/2. Run './run-tests.sh --help'."
    exit 2
fi
SHARD_PART=${BASH_REMATCH[1]}
SHARD_PARTS=${BASH_REMATCH[2]}
if [ "$SHARD_PART" -gt "$SHARD_PARTS" ]; then
    echo "Invalid --shard '$SHARD': there is no part $SHARD_PART of $SHARD_PARTS."
    exit 2
fi
if [ "$SHARD" != "1/1" ]; then
    case "$TYPE" in
        data|integration) ;;
        *)
            echo "--shard splits the data or the integration tier; it does nothing for --type '$TYPE'."
            exit 2 ;;
    esac
    # A part is a list of names, and --run would cut across it: a part could run nothing at all.
    if [ -n "$RUN_PATTERN" ]; then
        echo "--shard splits the whole tier, so it is refused with --run."
        exit 2
    fi
fi

# The go test invocation the three module legs and the setup leg share. Under
# --race the detector is added and CGO_ENABLED is set for that command alone, because
# -race needs cgo and the dev container pins CGO_ENABLED=0 for everything else.
if [ "$RACE" = true ]; then
    module_go_test=(env CGO_ENABLED=1 go test -race -v -count=1)
    race_label=" (race)"
else
    module_go_test=(go test -v -count=1)
    race_label=""
fi
# --run narrows the module legs as it does data and integration. It once applied to
# those two alone, while the banner below showed it for every run (#463).
if [ -n "$RUN_PATTERN" ]; then
    module_go_test+=(-run "$RUN_PATTERN")
fi

# Tests started under --run, across every leg: a pattern that matches nothing makes
# go test pass with "no tests to run", so the end of the run checks this instead.
TESTS_RUN=0
TEST_LEGS=0
count_tests() {
    TEST_LEGS=$((TEST_LEGS + 1))
    TESTS_RUN=$((TESTS_RUN + $(grep -c '^=== RUN' "$1" || true)))
}

# Helpers to decide whether a section should run for the chosen --type.
should_run_internal()     { [ "$TYPE" = "all" ] || [ "$TYPE" = "modules" ] || [ "$TYPE" = "internal" ]; }
should_run_core()         { [ "$TYPE" = "all" ] || [ "$TYPE" = "modules" ] || [ "$TYPE" = "core" ]; }
should_run_adminconsole() { [ "$TYPE" = "all" ] || [ "$TYPE" = "modules" ] || [ "$TYPE" = "adminconsole" ]; }
should_run_data()         { [ "$TYPE" = "all" ] || [ "$TYPE" = "data" ]; }
should_run_integration()  { [ "$TYPE" = "all" ] || [ "$TYPE" = "integration" ]; }
should_run_lint()         { [ "$TYPE" = "all" ] || [ "$TYPE" = "lint" ]; }
# Not in modules: "the three module tiers" and CI's race legs mean internal, core and
# adminconsole, and the setup wizard is a module of its own beside them (#430).
should_run_setup()        { [ "$TYPE" = "all" ] || [ "$TYPE" = "setup" ]; }

# ---- GitHub Actions output helpers ------------------------------------------
# Everything CI-specific goes through these. $GITHUB_ACTIONS is set only by the
# Actions runner, so on a workstation every one of them is a no-op and the
# script's output is byte-for-byte what it was before.
if [ -n "${GITHUB_ACTIONS:-}" ]; then
    gha_group()    { echo "::group::$1"; }
    gha_endgroup() { echo "::endgroup::"; }
    gha_error()    { echo "::error title=$1::$2"; }
    # GITHUB_STEP_SUMMARY is always set by the runner, but default it anyway so
    # that `set -u` cannot turn a missing variable into a failed test run.
    gha_summary()  { echo "$1" >> "${GITHUB_STEP_SUMMARY:-/dev/null}"; }
else
    gha_group()    { :; }
    gha_endgroup() { :; }
    gha_error()    { :; }
    gha_summary()  { :; }
fi

# Render seconds as 48s / 1m52s, matching how the Actions UI shows step times.
fmt_duration() {
    local s=$1
    if [ "$s" -ge 60 ]; then
        printf '%dm%02ds' $((s / 60)) $((s % 60))
    else
        printf '%ds' "$s"
    fi
}

# One row per phase in the job summary: tier, database, result, duration.
# GitHub scopes step summaries per job, not per run, so this produces a table
# for whichever phases this particular invocation ran.
summary_header_written=false
gha_summary_row() {
    if [ "$summary_header_written" = false ]; then
        gha_summary "| Tier | DB | Result | Duration |"
        gha_summary "|-------------|----------|--------|----------|"
        summary_header_written=true
    fi
    gha_summary "| $1 | $2 | $3 | $4 |"
}

# ---- one data or integration run per container --------------------------------
# The data and integration tiers own this container's test server ports and SQLite test files:
# each run kills whatever listens on 19090, 19091 and 19190 and removes the SQLite test files
# (goiabada_data.db, goiabada_integration.db, and their SQLite sidecars under /sqlite-tmp, plus
# the contents of /sqlite-tmp/tests, when /sqlite-tmp exists; or the same shared files under /tmp
# otherwise) before it starts and again on exit, so a second run beside the first would take down
# the first one's server and files. The second is refused instead, naming the first, before it
# builds over the binary the first is serving or frees anything. The lint, module and setup tiers
# touch none of that and take no lock.
#
# flock(1) is util-linux's, which the dev container and CI's golang image both ship. The kernel
# drops the lock when the last descriptor on it closes. The commands the run starts inherit its
# descriptor, so the lock lasts while the run or any of them does: a run that ends leaves none
# behind, and a run killed on its own leaves it with the commands it was running, such as a go test,
# until they end too, which keeps a second run off the test databases while they last. The server is
# started with the descriptor closed, so a server that outlives its run does not hold it. The lock
# sits in a directory of its own, 0777 and not sticky, because runs here go in as root and as vscode
# alike, and in sticky /tmp the kernel's protected_regular refuses one user's open of a file another
# user created. TEST_STACK_LOCK_DIR moves it, which the script's own tests do so that they never
# meet a real run.
#
# The holder's record is the lock file's content, and the holder writes it just after taking the
# lock, so a run turned away in between finds it empty or still holding the previous holder's
# record. take_stack_lock therefore tries the lock again and reads the record again, for up to a
# second, until the lock is free or the record names a live run, and tries the lock once more after
# its last read. The holder may finish meanwhile, and the lock is then this run's. A record that
# still names no live run when the second is up, with the lock still held, is a run killed while
# commands it started, which share its descriptor, still hold the lock. The refusal never waits on
# a live run.
#
# stack_lock_pid is the pid a record names, or nothing for an empty or unreadable record.
stack_lock_pid() {
    local pid=${1#pid }
    pid=${pid%% *}
    case "$pid" in
        ''|*[!0-9]*) ;;
        *) echo "$pid" ;;
    esac
}

# stack_lock_names_live_run reports whether a record names a live run of this script: a pid whose
# command line names run-tests.sh. A pid that is merely in /proc is not enough, since a zombie's
# command line is empty and a pid the kernel has given to another program names that program.
stack_lock_names_live_run() {
    local pid
    pid=$(stack_lock_pid "$1")
    [ -n "$pid" ] || return 1
    tr '\0' ' ' 2>/dev/null < "/proc/$pid/cmdline" | grep -q 'run-tests\.sh'
}

# take_stack_lock takes the lock on descriptor 9, or fails with what the refusal names its holder
# by in stack_lock_holder, decided once from the record read last.
take_stack_lock() {
    local record tries=0
    while :; do
        flock -n 9 && return 0
        record=$(cat "$stack_lock" 2>/dev/null)
        [ "$tries" -ge 10 ] && break
        if stack_lock_names_live_run "$record"; then
            stack_lock_holder=$record
            return 1
        fi
        tries=$((tries + 1))
        [ "$tries" -lt 10 ] && sleep 0.1
    done
    if stack_lock_names_live_run "$record"; then
        stack_lock_holder=$record
    elif [ -n "$(stack_lock_pid "$record")" ]; then
        stack_lock_holder="$record, which has exited while commands it started still hold the lock"
    else
        stack_lock_holder="its pid is not recorded"
    fi
    return 1
}

if should_run_data || should_run_integration; then
    if ! command -v flock >/dev/null 2>&1; then
        echo "run-tests.sh: flock is not on PATH; run this inside the dev container, which ships it" >&2
        exit 2
    fi
    stack_lock_dir="${TEST_STACK_LOCK_DIR:-/tmp/goiabada-test-stack}"
    mkdir -p -m 0777 "$stack_lock_dir"
    stack_lock="$stack_lock_dir/lock"
    if ! { (umask 0 && : >> "$stack_lock") && exec 9<>"$stack_lock"; }; then
        echo "run-tests.sh: unable to open the lock $stack_lock" >&2
        exit 2
    fi
    # Built before the lock is taken, so that the write after it is all a refused run can miss.
    stack_lock_record="pid $$ (--type $TYPE --db $DB), started $(date '+%Y-%m-%d %H:%M:%S')"
    if ! take_stack_lock; then
        echo "run-tests.sh: another data or integration run is using this container's test server and databases: $stack_lock_holder. Start this run after it finishes; the lint, module and setup tiers can run beside it with --no-build." >&2
        exit 2
    fi
    echo "$stack_lock_record" > "$stack_lock"
fi

# ---- output capture ---------------------------------------------------------
# Every phase writes its full output here so failures are inspectable without
# scrolling up through tens of thousands of PASS lines. TEST_LOG_DIR overrides
# the path for run-tests.sh's own tests so they stay inside t.TempDir().
# cover_has_other_entries succeeds when directory $1 contains any entry other
# than the runner's atomic .claim marker.
cover_has_other_entries() {
    local d="$1" e
    for e in "$d"/* "$d"/.[!.]* "$d"/..?*; do
        if [ -e "$e" ] || [ -L "$e" ]; then
            [ "$e" = "$d/.claim" ] && continue
            return 0
        fi
    done
    return 1
}

LOG_DIR="${TEST_LOG_DIR:-/tmp/goiabada-tests-$(date +%Y%m%d-%H%M%S)-$$}"
log_dir_was_relative=false
case "$LOG_DIR" in
    /*) ;;
    *)
        LOG_DIR="$PWD/$LOG_DIR"
        log_dir_was_relative=true
        ;;
esac
mkdir -p "$LOG_DIR"
if [ "$log_dir_was_relative" = true ] && [ -d "$LOG_DIR" ]; then
    LOG_DIR="$(cd "$LOG_DIR" && pwd)"
fi
COVER_ROOT="$LOG_DIR/coverage"
if [ "$COVER" = true ]; then
    if [ -e "$COVER_ROOT" ] || [ -L "$COVER_ROOT" ]; then
        if [ ! -d "$COVER_ROOT" ]; then
            echo "run-tests.sh: coverage destination $COVER_ROOT exists and is not a directory; use a fresh TEST_LOG_DIR or remove it." >&2
            exit 2
        fi
    fi
    if ! mkdir -p "$COVER_ROOT"; then
        echo "run-tests.sh: unable to create coverage directory $COVER_ROOT." >&2
        exit 2
    fi
    # Claim $COVER_ROOT atomically via O_CREAT|O_EXCL (bash noclobber) before
    # writing any logs, counters or shared output, so concurrent or repeated
    # --cover runs targeting the same TEST_LOG_DIR cannot both occupy it and
    # mix records. Plain `mkdir "$COVER_ROOT"` is not atomic with uutils mkdir.
    cover_claim="$COVER_ROOT/.claim"
    if ! (set -C; printf 'pid %s (--type %s --db %s)\n' "$$" "$TYPE" "$DB" > "$cover_claim") 2>/dev/null; then
        if cover_has_other_entries "$COVER_ROOT"; then
            echo "run-tests.sh: coverage directory $COVER_ROOT is not empty; use a fresh TEST_LOG_DIR or remove it before running with --cover." >&2
        elif [ -e "$cover_claim" ] || [ -L "$cover_claim" ]; then
            echo "run-tests.sh: coverage directory $COVER_ROOT is already claimed by another run; use a fresh TEST_LOG_DIR or remove it before running with --cover." >&2
        else
            echo "run-tests.sh: unable to claim coverage directory $COVER_ROOT." >&2
        fi
        exit 2
    fi
    if cover_has_other_entries "$COVER_ROOT"; then
        rm -f "$cover_claim"
        echo "run-tests.sh: coverage directory $COVER_ROOT is not empty; use a fresh TEST_LOG_DIR or remove it before running with --cover." >&2
        exit 2
    fi
fi

if [ "$COVER" = true ]; then
    echo "==> type=$TYPE db=$DB run='${RUN_PATTERN:-<all>}' race=$RACE cover=true"
else
    echo "==> type=$TYPE db=$DB run='${RUN_PATTERN:-<all>}' race=$RACE"
fi
echo "==> log dir: $LOG_DIR"

# ---- coverage settings ------------------------------------------------------
# Under --cover, each tier and engine writes its binary covdata record into its
# own directory under $COVER_ROOT, in the format Go's `go tool covdata` reads
# and merges. GOFLAGS carries -cover and -coverpkg so programs tests build and
# start record too; -exec forwards GOCOVERDIR into the test binary (overriding
# go test's ephemeral per-package gocoverdir) so started programs write into the
# same directory, while -args -test.gocoverdir writes the test binary's own
# record there.
COVERPKG_AUTHSERVER="github.com/leodip/goiabada/authserver/...,github.com/leodip/goiabada/core/..."
COVERPKG_CORE="github.com/leodip/goiabada/core/..."
COVERPKG_ADMINCONSOLE="github.com/leodip/goiabada/adminconsole/...,github.com/leodip/goiabada/core/..."
COVERPKG_SETUP="github.com/leodip/goiabada/goiabada-setup/...,github.com/leodip/goiabada/core/..."
cover_unit_dirs=()
cover_unit_inventories=()
cover_data_dirs=()
cover_integration_dirs=()
server_pid=""
server_cov_dir_active=""

# join_by joins its remaining arguments with the first argument.
join_by() {
    local sep=$1
    shift
    local IFS="$sep"
    echo "$*"
}

# record_untested_inventory collects a Go-produced zero-hit statement profile
# for packages under <pkg_patterns...> in <module_dir> that have executable Go
# source files and no *_test.go files for this platform. Go's `go test -cover
# -args -test.gocoverdir=...` builds no test binary for such packages and
# omits them from covdata, so without this inventory their statements would
# disappear from the denominator when a package has no tests.
record_untested_inventory() {
    local module_dir="$1"
    local out_file="$2"
    shift 2
    local abs_out
    case "$out_file" in
        /*) abs_out="$out_file" ;;
        *)  abs_out="$PWD/$out_file" ;;
    esac
    local list_out
    if ! list_out=$(cd "$module_dir" && go list -f '{{if and (eq (len .TestGoFiles) 0) (eq (len .XTestGoFiles) 0) (gt (len .GoFiles) 0)}}{{.ImportPath}}{{end}}' "$@"); then
        return 1
    fi
    local untested=()
    local pkg
    while IFS= read -r pkg; do
        [ -n "$pkg" ] && untested+=("$pkg")
    done <<< "$list_out"
    if [ "${#untested[@]}" -eq 0 ]; then
        printf 'mode: set\n' > "$abs_out"
        return 0
    fi
    (cd "$module_dir" && go test -cover -coverprofile="$abs_out" "${untested[@]}" >/dev/null) || return 1
}

# covdata_textfmt_or_empty writes `go tool covdata textfmt` output for the
# directories in "$@" that hold coverage data, or `mode: set` when none do.
covdata_textfmt_or_empty() {
    local out_file="$1"
    shift
    local non_empty=()
    local d
    for d in "$@"; do
        if dir_is_nonempty "$d"; then
            non_empty+=("$d")
        fi
    done
    if [ "${#non_empty[@]}" -eq 0 ]; then
        printf 'mode: set\n' > "$out_file"
        return 0
    fi
    go tool covdata textfmt -i="$(join_by , "${non_empty[@]}")" -o="$out_file"
}

# emit_coverage_report merges each tier's covdata records (and any zero-hit
# untested-package inventories) by statement block, writes the per-package
# table to $COVER_ROOT/table.txt, and prints it. Generated mocks and
# test-support packages are listed apart and left out of the totals.
emit_coverage_report() {
    local all_dirs=("${cover_unit_dirs[@]}" "${cover_data_dirs[@]}" "${cover_integration_dirs[@]}")
    if [ "${#all_dirs[@]}" -eq 0 ]; then
        return 0
    fi

    local tier_names=()
    local tier_files=()
    local tmp_files=()

    if [ "${#cover_unit_dirs[@]}" -gt 0 ]; then
        local f="$COVER_ROOT/.tier-unit.txt"
        covdata_textfmt_or_empty "$f" "${cover_unit_dirs[@]}" || return 1
        tier_names+=("Unit")
        tier_files+=("$f")
        tmp_files+=("$f")
    fi
    if [ "${#cover_data_dirs[@]}" -gt 0 ]; then
        local f="$COVER_ROOT/.tier-data.txt"
        covdata_textfmt_or_empty "$f" "${cover_data_dirs[@]}" || return 1
        tier_names+=("Data")
        tier_files+=("$f")
        tmp_files+=("$f")
    fi
    if [ "${#cover_integration_dirs[@]}" -gt 0 ]; then
        local f="$COVER_ROOT/.tier-integration.txt"
        covdata_textfmt_or_empty "$f" "${cover_integration_dirs[@]}" || return 1
        tier_names+=("Integration")
        tier_files+=("$f")
        tmp_files+=("$f")
    fi

    local table_file="$COVER_ROOT/table.txt"
    local cols_csv
    cols_csv=$(join_by , "${tier_names[@]}")
    local awk_inputs=()
    local i
    for i in "${!tier_names[@]}"; do
        awk_inputs+=("${tier_names[$i]}=${tier_files[$i]}")
    done
    for i in "${!cover_unit_inventories[@]}"; do
        awk_inputs+=("Unit=${cover_unit_inventories[$i]}")
    done

    awk -v cols_csv="$cols_csv" '
        function is_support(pkg) {
            if (pkg ~ /\/mocks$/) return 1
            if (pkg ~ /test$/) return 1
            if (pkg ~ /\/testdata\//) return 1
            if (pkg ~ /\/testutil(\/|$)/) return 1
            if (pkg == "github.com/leodip/goiabada/core/guard") return 1
            if (pkg == "github.com/leodip/goiabada/core/docsreader") return 1
            if (pkg == "github.com/leodip/goiabada/authserver/internal/fake") return 1
            return 0
        }
        function fmt_pct(cov, tot) {
            if (tot <= 0) return "0.0%"
            return sprintf("%.1f%%", (cov * 100.0) / tot)
        }
        function sort_keys(arr, n,    i, j, tmp) {
            for (i = 2; i <= n; i++) {
                tmp = arr[i]
                j = i - 1
                while (j >= 1 && arr[j] > tmp) {
                    arr[j + 1] = arr[j]
                    j--
                }
                arr[j + 1] = tmp
            }
        }
        function print_header(    c, sep) {
            printf "%-*s  %10s", pkg_w, "Package", "Statements"
            for (c = 1; c <= n_cols; c++) {
                printf "  %11s", col_names[c]
            }
            printf "  %8s\n", "All"
            sep = sprintf("%*s", pkg_w, "")
            gsub(/ /, "-", sep)
            printf "%s  ----------", sep
            for (c = 1; c <= n_cols; c++) {
                printf "  -----------"
            }
            printf "  --------\n"
        }
        function print_row(label, stmts, key_is_total,    c, cell) {
            printf "%-*s  %10d", pkg_w, label, stmts
            for (c = 1; c <= n_cols; c++) {
                if (key_is_total) {
                    cell = fmt_pct(tot_cov[col_names[c]], stmts)
                } else if (seen_in[col_names[c], label]) {
                    cell = fmt_pct(pkg_cov[col_names[c], label], stmts)
                } else {
                    cell = "-"
                }
                printf "  %11s", cell
            }
            if (key_is_total) {
                cell = fmt_pct(tot_cov["all"], stmts)
            } else {
                cell = fmt_pct(pkg_cov["all", label], stmts)
            }
            printf "  %8s\n", cell
        }
        BEGIN {
            n_cols = split(cols_csv, col_names, ",")
            for (i = 1; i < ARGC; i++) {
                arg = ARGV[i]
                eq = index(arg, "=")
                label = substr(arg, 1, eq - 1)
                fpath = substr(arg, eq + 1)
                saw_mode = 0
                while ((rc = (getline line < fpath)) > 0) {
                    if (line ~ /^mode:/) { saw_mode = 1; continue }
                    if (line == "") continue
                    split(line, parts, /[ \t]+/)
                    block = parts[1]
                    path = block
                    sub(/:.*/, "", path)
                    sub(/\/[^\/]+$/, "", path)
                    stmts = parts[2] + 0
                    cnt = parts[3] + 0
                    if (!(block in block_stmts)) {
                        block_stmts[block] = stmts
                        block_pkg[block] = path
                    }
                    pkgs[path] = 1
                    seen_in[label, path] = 1
                    if (cnt > 0) {
                        block_hit[label, block] = 1
                        block_hit["all", block] = 1
                    }
                }
                if (rc < 0) {
                    printf "run-tests.sh: cannot read coverage profile: %s\n", fpath > "/dev/stderr"
                    exit 1
                }
                close(fpath)
                if (!saw_mode) {
                    printf "run-tests.sh: invalid coverage profile (missing mode header): %s\n", fpath > "/dev/stderr"
                    exit 1
                }
            }
            ARGC = 1

            for (b in block_stmts) {
                p = block_pkg[b]
                s = block_stmts[b]
                pkg_stmts[p] += s
                if (block_hit["all", b]) pkg_cov["all", p] += s
                for (c = 1; c <= n_cols; c++) {
                    if (block_hit[col_names[c], b]) pkg_cov[col_names[c], p] += s
                }
            }

            n_prod = 0
            n_supp = 0
            pkg_w = length("Total (excluding mocks and test-support)")
            for (p in pkgs) {
                if (length(p) > pkg_w) pkg_w = length(p)
                if (is_support(p)) {
                    supp[++n_supp] = p
                } else {
                    prod[++n_prod] = p
                    tot_stmts += pkg_stmts[p]
                    tot_cov["all"] += pkg_cov["all", p]
                    for (c = 1; c <= n_cols; c++) {
                        tot_cov[col_names[c]] += pkg_cov[col_names[c], p]
                    }
                }
            }
            sort_keys(prod, n_prod)
            sort_keys(supp, n_supp)

            print_header()
            for (i = 1; i <= n_prod; i++) {
                print_row(prod[i], pkg_stmts[prod[i]], 0)
            }
            sep = sprintf("%*s", pkg_w, "")
            gsub(/ /, "-", sep)
            printf "%s  ----------", sep
            for (c = 1; c <= n_cols; c++) {
                printf "  -----------"
            }
            printf "  --------\n"
            print_row("Total (excluding mocks and test-support)", tot_stmts, 1)

            if (n_supp > 0) {
                printf "\nGenerated mocks and test-support packages (excluded from totals):\n"
                print_header()
                for (i = 1; i <= n_supp; i++) {
                    print_row(supp[i], pkg_stmts[supp[i]], 0)
                }
            }
        }
    ' "${awk_inputs[@]}" > "$table_file" || return 1

    rm -f -- "${tmp_files[@]}"

    echo
    echo "=== Coverage summary ==="
    cat "$table_file"
    echo
    echo "Coverage records: $COVER_ROOT"
    echo "Coverage table:   $table_file"
}

# fail_with prints the phase that failed, the log path, every failure
# block (the lines around each `--- FAIL` and `panic:`), and a list of
# all failed test names — then exits 1. Output goes straight to the
# terminal so it can be selected and copied; no `less` paging.
# Args: <phase label> <log file>
fail_with() {
    local label="$1"
    local log="$2"

    # Close whatever phase group is open so the failure report below renders
    # outside the collapsed section rather than hidden inside it.
    gha_endgroup

    # One annotation per failed test. These surface in the annotation list at
    # the top of the job page, which is the difference between "a job went red"
    # and "these four tests failed" without opening a log at all. Inert locally.
    while IFS= read -r t; do
        [ -n "$t" ] && gha_error "$t" "$label — see $log"
    done < <(grep -oE '^(    )*--- FAIL: [^ ]+' "$log" 2>/dev/null | sed 's/.*--- FAIL: //')

    echo
    echo "=========================================================="
    echo "FAILED: $label"
    echo "Log file: $log"
    echo "=========================================================="
    echo
    echo "---- Failed tests --------------------------------------"
    # The single-line list of every failed test name.
    grep -E '^(    )*--- FAIL:' "$log" | sed 's/^/  /' || true
    echo
    echo "---- Failure context (40 lines before each --- FAIL) ---"
    # Each Go test's assertion / mock-mismatch diagnostic prints BEFORE
    # the `--- FAIL` summary line. Capture that window so the actual
    # error text is visible inline.
    grep -B40 -A2 -E '^(    )*--- FAIL:' "$log" || true
    echo
    echo "---- Panics --------------------------------------------"
    grep -B5 -A30 'panic:' "$log" || true
    echo
    echo "---- Final package status ------------------------------"
    grep -E '^(FAIL|ok)\b' "$log" | tail -20 || true
    echo
    echo "=========================================================="
    echo "Full log: $log"
    echo "(open with: cat $log    or    code $log)"
    echo "=========================================================="
    exit 1
}

# ---- build ------------------------------------------------------------------
# Under --cover, integration shares build.sh's Tailwind CSS generation step and
# builds its own coverage server into ./tmp/goiabada-authserver-cover, so any
# ordinary ./tmp/goiabada-authserver an earlier build left stays untouched.
if [ "$COVER" = true ]; then
    if should_run_integration; then
        build_log="$LOG_DIR/00-build-cover.log"
        echo "Building coverage auth server... (log: $build_log)"
        build_start=$SECONDS
        mkdir -p ./tmp
        rm -f ./tmp/goiabada-authserver-cover
        if ! (
            bash "$(dirname "$0")/build-css.sh" &&
            go build -buildvcs=false -cover -coverpkg="$COVERPKG_AUTHSERVER" \
                -o ./tmp/goiabada-authserver-cover ./cmd/goiabada-authserver
        ) 2>&1 | tee "$build_log"; then
            gha_summary_row "Build (cover)" "-" "FAIL" "$(fmt_duration $((SECONDS - build_start)))"
            fail_with "Build (cover)" "$build_log"
        fi
        gha_summary_row "Build (cover)" "-" "pass" "$(fmt_duration $((SECONDS - build_start)))"
    fi
else
    # start_server_and_wait execs ./tmp/goiabada-authserver, so --no-build combined
    # with integration tests fails obscurely (and late) unless there is already a
    # binary on disk. Refuse up front instead.
    if [ "$BUILD" = false ] && should_run_integration && [ ! -x ./tmp/goiabada-authserver ]; then
        echo "--no-build requires a prior build: ./tmp/goiabada-authserver not found"
        exit 2
    fi

    # The setup wizard module builds nothing this script's build produces, so --type setup
    # never builds, with or without --no-build.
    if [ "$BUILD" = true ] && [ "$TYPE" != "setup" ]; then
        build_log="$LOG_DIR/00-build.log"
        echo "Building the project before running tests... (log: $build_log)"
        build_start=$SECONDS
        if ! ./build.sh 2>&1 | tee "$build_log"; then
            gha_summary_row "Build" "-" "FAIL" "$(fmt_duration $((SECONDS - build_start)))"
            fail_with "Build" "$build_log"
        fi
        gha_summary_row "Build" "-" "pass" "$(fmt_duration $((SECONDS - build_start)))"
    fi
fi

# Where SQLite test databases live (#672). The dev container mounts an in-memory
# tmpfs at /sqlite-tmp so WAL writes do not wait on disk. Both the tiers' shared
# databases and the parent directory handed to the SQLite data tier's test binary
# live there. Where the directory is absent (CI job containers, a dev container
# not rebuilt since this change), the shared databases stay under /tmp and the
# data tier's test binary keeps Go's inherited temporary directory.
# TEST_SQLITE_TMPFS_DIR and TEST_SQLITE_FALLBACK_DIR override the two paths for
# run-tests.sh's own tests so they never touch /sqlite-tmp or /tmp.
sqlite_tmpfs_dir="${TEST_SQLITE_TMPFS_DIR:-/sqlite-tmp}"
sqlite_test_tmp_marker=".goiabada-sqlite-test-tmp"
if [ -d "$sqlite_tmpfs_dir" ]; then
    sqlite_db_dir="$sqlite_tmpfs_dir"
    sqlite_test_tmp_dir="$sqlite_tmpfs_dir/tests"
else
    sqlite_db_dir="${TEST_SQLITE_FALLBACK_DIR:-/tmp}"
    sqlite_test_tmp_dir=""
fi

# is_runner_owned_sqlite_test_tmp_dir succeeds only when $sqlite_test_tmp_dir is
# a real directory (not a symlink) carrying the regular-file ownership marker
# this script writes when creating it.
is_runner_owned_sqlite_test_tmp_dir() {
    [ -n "$sqlite_test_tmp_dir" ] &&
        [ ! -L "$sqlite_test_tmp_dir" ] &&
        [ -d "$sqlite_test_tmp_dir" ] &&
        [ -f "$sqlite_test_tmp_dir/$sqlite_test_tmp_marker" ] &&
        [ ! -L "$sqlite_test_tmp_dir/$sqlite_test_tmp_marker" ]
}

# prepare_sqlite_test_tmp_dir creates the per-test temporary parent directory
# atomically with its ownership marker, refusing any pre-existing path that is
# not already runner-owned. Staging uses an exclusively allocated mktemp -d
# directory so a collision or allocation failure never removes a pre-existing
# path.
prepare_sqlite_test_tmp_dir() {
    [ -n "$sqlite_test_tmp_dir" ] || return 0
    if [ -e "$sqlite_test_tmp_dir" ] || [ -L "$sqlite_test_tmp_dir" ]; then
        if ! is_runner_owned_sqlite_test_tmp_dir; then
            echo "run-tests.sh: refusing to use $sqlite_test_tmp_dir: it exists without the runner ownership marker ($sqlite_test_tmp_marker)" >&2
            return 1
        fi
        return 0
    fi
    local staging
    if ! staging=$(mktemp -d "${sqlite_test_tmp_dir}.init.XXXXXX") || [ -z "$staging" ]; then
        echo "run-tests.sh: unable to prepare $sqlite_test_tmp_dir" >&2
        return 1
    fi
    if ! (umask 0 && chmod 0777 "$staging" && : > "$staging/$sqlite_test_tmp_marker" && mv -T "$staging" "$sqlite_test_tmp_dir"); then
        rm -rf -- "$staging" 2>/dev/null || true
        echo "run-tests.sh: unable to prepare $sqlite_test_tmp_dir" >&2
        return 1
    fi
}

# remove_sqlite_shared_files removes only the two shared SQLite databases
# (goiabada_data.db, goiabada_integration.db) and their recognized SQLite
# sidecar files (-wal, -shm, -journal), non-recursively. WAL mode leaves
# `<db>-wal` and `<db>-shm` next to the database; left behind with no database
# beside them, a stale WAL makes the next run fail ("attempt to write a readonly
# database"). Naming the exact files instead of globbing ensures neither plain
# rm nor the privileged retry ever touches unrelated files or directories in
# /tmp.
remove_sqlite_shared_files() {
    local files=(
        "$sqlite_db_dir/goiabada_data.db"
        "$sqlite_db_dir/goiabada_data.db-wal"
        "$sqlite_db_dir/goiabada_data.db-shm"
        "$sqlite_db_dir/goiabada_data.db-journal"
        "$sqlite_db_dir/goiabada_integration.db"
        "$sqlite_db_dir/goiabada_integration.db-wal"
        "$sqlite_db_dir/goiabada_integration.db-shm"
        "$sqlite_db_dir/goiabada_integration.db-journal"
    )
    if rm -f -- "${files[@]}"; then
        return 0
    fi
    if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1; then
        sudo -n rm -f -- "${files[@]}" && return 0
    fi
    return 1
}

# remove_sqlite_test_tmp_dir empties the runner-owned per-test temporary parent
# directory when it exists, refusing any pre-existing directory or symlink that
# lacks the runner ownership marker. The marked parent directory and its marker
# are retained while only its child entries are removed, so an interrupted or
# partial cleanup (plain or privileged) never loses the proof of ownership and a
# subsequent retry can still reclaim remaining databases. Go creates t.TempDir
# parents with mode 0700 owned by the run's user, so a killed root run leaves
# nonempty directories that a subsequent vscode run cannot empty directly; when
# non-root and another user owns entries inside (or plain rm fails), fall back
# to passwordless sudo.
remove_sqlite_test_tmp_dir() {
    [ -n "$sqlite_test_tmp_dir" ] || return 0
    if [ ! -e "$sqlite_test_tmp_dir" ] && [ ! -L "$sqlite_test_tmp_dir" ]; then
        return 0
    fi
    if ! is_runner_owned_sqlite_test_tmp_dir; then
        echo "run-tests.sh: refusing to clean $sqlite_test_tmp_dir: it is not a runner-owned SQLite test directory (missing $sqlite_test_tmp_marker)" >&2
        return 1
    fi
    local entries=()
    local entry
    for entry in "$sqlite_test_tmp_dir"/* "$sqlite_test_tmp_dir"/.[!.]* "$sqlite_test_tmp_dir"/..?*; do
        if [ ! -e "$entry" ] && [ ! -L "$entry" ]; then
            continue
        fi
        if [ "${entry##*/}" = "$sqlite_test_tmp_marker" ]; then
            continue
        fi
        entries+=("$entry")
    done
    if [ "${#entries[@]}" -eq 0 ]; then
        return 0
    fi
    if [ "$(id -u)" -ne 0 ] && [ -n "$(find "${entries[@]}" ! -user "$(id -u)" -print -quit 2>/dev/null)" ]; then
        if command -v sudo >/dev/null 2>&1 && sudo -n rm -rf -- "${entries[@]}"; then
            return 0
        fi
        echo "run-tests.sh: unable to remove foreign-owned files inside $sqlite_test_tmp_dir" >&2
        return 1
    fi
    if rm -rf -- "${entries[@]}"; then
        return 0
    fi
    if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1; then
        sudo -n rm -rf -- "${entries[@]}" && return 0
    fi
    return 1
}

# Remove the shared SQLite databases along with their sidecar files, and empty
# the runner-owned per-test temporary parent directory when running in memory so
# a killed run leaves nothing behind there.
remove_sqlite_files() {
    local rc=0
    remove_sqlite_shared_files || rc=1
    remove_sqlite_test_tmp_dir || rc=1
    return "$rc"
}

# Cleanup function to stop any owned coverage server cleanly, kill processes on
# exit, and propagate SQLite or coverage cleanup errors while preserving a
# non-zero test exit status.
cleanup() {
    local status=$?
    if [ "$COVER" = true ] && [ -n "${server_pid:-}" ]; then
        if ! stop_coverage_server; then
            if [ "$status" -eq 0 ]; then
                status=1
            fi
        fi
    fi
    echo "Cleaning up processes..."
    kill_processes_on_ports
    echo "Cleaning up temporary SQLite databases..."
    if ! remove_sqlite_files; then
        echo "run-tests.sh: failed to clean up temporary SQLite databases" >&2
        if [ "$status" -eq 0 ]; then
            status=1
        fi
    fi
    exit "$status"
}

# A data or integration run cleans up when it exits, normal or error. The other tiers use neither
# the shared test server, its three ports nor the SQLite test files under /sqlite-tmp or /tmp:
# the servers and SQLite files their tests make have ports and temporary directories of their own.
# Cleaning up after them took down the server and the files of a data or integration run beside
# them in the same container.
if should_run_data || should_run_integration; then
    trap cleanup EXIT
fi

# shard_tests prints, joined by |, the tier's top-level tests that --shard's part decides on: for
# a part before the last its own tests, and for the last part those dealt to every other part,
# which it skips. The tests are every func TestXxx(t *testing.T) in the tier's _test.go files,
# which gofmt keeps on one line, sorted bytewise and dealt to the parts in turn. Reading them
# from the source rather than with go test -list keeps TestMain from running: -list starts the
# test binary, and the integration TestMain writes the settings row before it lists anything.
shard_tests() {
    local test_type=$1
    grep -hoE '^func Test[A-Z0-9_][A-Za-z0-9_]*\(\w+ \*testing\.T\) \{' "./tests/$test_type/"*_test.go |
        sed -E 's/^func (\w+)\(.*/\1/' | LC_ALL=C sort |
        awk -v part="$SHARD_PART" -v parts="$SHARD_PARTS" '
            { dealt = (NR - 1) % parts + 1 }
            (part < parts && dealt == part) || (part == parts && dealt != parts)' |
        paste -sd'|'
}

# go_max_procs prints Go's runtime.GOMAXPROCS(0) for this process — honoring an
# explicit GOMAXPROCS, CPU affinity, and any container CPU quota — by asking the
# pinned Go toolchain directly.
go_max_procs() {
    [ -d "$LOG_DIR" ] || return 1
    local probe="$LOG_DIR/gomaxprocs.go"
    printf '%s\n' \
        'package main' \
        '' \
        'import (' \
        '	"fmt"' \
        '	"runtime"' \
        ')' \
        '' \
        'func main() {' \
        '	fmt.Println(runtime.GOMAXPROCS(0))' \
        '}' > "$probe"
    local n
    n=$(GOFLAGS="" go run "$probe" 2>/dev/null) || return 1
    case "$n" in
        ''|*[!0-9]*) return 1 ;;
    esac
    [ "$n" -gt 0 ] || return 1
    echo "$n"
}

# data_tier_parallel prints the -parallel value for a data-tier engine that
# benefits from running at least eight tests at once (postgres and mssql): Go's
# runtime.GOMAXPROCS(0), raised to 8 when lower. SQLite (in-process behind a
# migration mutex) and MySQL (saturated at four on a four-core server) do not
# speed up and keep go test's default command unchanged (#1055).
data_tier_parallel() {
    local db=$1
    case "$db" in
        postgres|mssql) ;;
        *) return 1 ;;
    esac
    local procs
    procs=$(go_max_procs) || return 1
    if [ "$procs" -lt 8 ]; then
        echo 8
    else
        echo "$procs"
    fi
}

# Run go test for the given test sub-directory (data|integration).
# Honors $RUN_PATTERN when set so you can target a single test by name, and --shard's part.
#
# -timeout is 30m rather than go test's default 10m, on the tier's go test
# package alone: it ends a hung data or integration test package (with a panic
# naming the test), and leaves the SQL Server tiers time to finish on a slow
# machine (#644).
run_tests() {
    local test_type=$1
    local args=(-v -count=1 -p 1 -timeout 30m)
    local part=""
    if [ -n "$RUN_PATTERN" ]; then
        args+=(-run "$RUN_PATTERN")
        echo "Running $test_type tests (filter: -run '$RUN_PATTERN')..."
    elif [ "$SHARD_PARTS" -gt 1 ]; then
        part=" $SHARD"
        local dealt
        dealt=$(shard_tests "$test_type")
        # Every part before the last runs the tests it was dealt, so an empty deal would pass
        # having run nothing while the last part ran them all.
        if [ -z "$dealt" ]; then
            echo "run-tests.sh: found no tests in ./tests/$test_type to deal into $SHARD_PARTS parts." >&2
            exit 1
        fi
        if [ "$SHARD_PART" -lt "$SHARD_PARTS" ]; then
            args+=(-run "^($dealt)\$")
        else
            args+=(-skip "^($dealt)\$")
        fi
        echo "Running $test_type tests, part $SHARD..."
    else
        echo "Running $test_type tests..."
    fi
    local log="$LOG_DIR/${test_type}-${GOIABADA_DB_TYPE:-unknown}.log"
    echo "Log: $log"
    local db="${GOIABADA_DB_TYPE:-unknown}"
    if [ "$test_type" = "data" ]; then
        local data_parallel
        if data_parallel=$(data_tier_parallel "$db"); then
            args+=(-parallel "$data_parallel")
        fi
    fi
    # Spelled out rather than using ${test_type^}, which needs bash 4+; nothing
    # else in this script does.
    local tier
    case "$test_type" in
        data)        tier="Data" ;;
        integration) tier="Integration" ;;
        *)           tier="$test_type" ;;
    esac
    local start=$SECONDS
    # Put the SQLite data tier's per-test temporary directories (t.TempDir / os.TempDir)
    # in the in-memory directory through go test -exec, rather than setting GOTMPDIR or
    # TMPDIR on go test itself: go test builds the test binary in that same temp root,
    # and Docker mounts tmpfs noexec (and Go toolchain temporaries belong on disk).
    # Setting both GOTMPDIR (which Go's t.TempDir checks first) and TMPDIR covers every
    # test temporary directory inside the test binary. Non-SQLite engines stay on disk
    # because postgres/mssql migration-lock tests execute a built binary in t.TempDir().
    local exec_env=()
    if [ "$test_type" = "data" ] && [ "$db" = "sqlite" ] && [ -n "$sqlite_test_tmp_dir" ]; then
        prepare_sqlite_test_tmp_dir || exit 1
        exec_env+=("'TMPDIR=$sqlite_test_tmp_dir'" "'GOTMPDIR=$sqlite_test_tmp_dir'")
    fi
    local cov_dir=""
    if [ "$COVER" = true ]; then
        cov_dir="$COVER_ROOT/${test_type}-${db}"
        mkdir -p "$cov_dir"
        if [ "$test_type" = "data" ]; then
            cover_data_dirs+=("$cov_dir")
        else
            cover_integration_dirs+=("$cov_dir")
        fi
        exec_env+=("'GOCOVERDIR=$cov_dir'")
    fi
    if [ "${#exec_env[@]}" -gt 0 ]; then
        args+=(-exec "env ${exec_env[*]}")
    fi
    gha_group "$tier$part tests ($db)"
    if [ "$COVER" = true ]; then
        if ! GOFLAGS="-cover -coverpkg=$COVERPKG_AUTHSERVER" go test "${args[@]}" "./tests/$test_type/..." -args "-test.gocoverdir=$cov_dir" 2>&1 | tee "$log"; then
            gha_summary_row "$tier$part" "$db" "FAIL" "$(fmt_duration $((SECONDS - start)))"
            fail_with "$test_type$part tests ($db)" "$log"
        fi
    else
        if ! go test "${args[@]}" "./tests/$test_type/..." 2>&1 | tee "$log"; then
            gha_summary_row "$tier$part" "$db" "FAIL" "$(fmt_duration $((SECONDS - start)))"
            fail_with "$test_type$part tests ($db)" "$log"
        fi
    fi
    count_tests "$log"
    gha_endgroup
    gha_summary_row "$tier$part" "$db" "pass" "$(fmt_duration $((SECONDS - start)))"
}

# Function to start server and wait for it to be ready
start_server_and_wait() {
    local server_bin="./tmp/goiabada-authserver"
    local server_cov_dir=""
    if [ "$COVER" = true ]; then
        server_bin="./tmp/goiabada-authserver-cover"
        server_cov_dir="$COVER_ROOT/integration-${GOIABADA_DB_TYPE:-unknown}"
        mkdir -p "$server_cov_dir"
        server_cov_dir_active="$server_cov_dir"
    fi
    # Start server and capture PID. 9>&- leaves the run's lock with the run (see above).
    if [ "$COVER" = true ]; then
        GOCOVERDIR="$server_cov_dir" "$server_bin" 9>&- &
    else
        "$server_bin" 9>&- &
    fi
    server_pid=$!
    echo "Started server with PID: $server_pid"

    echo "Waiting for the server to start..."
    counter=0
    while true; do
        # Check if the server process is still running
        if ! kill -0 $server_pid 2>/dev/null; then
            echo "Server process died unexpectedly. Checking for port binding issues..."
            # Kill any processes that might be holding the ports
            kill_processes_on_ports
            echo "Retrying server start..."
            if [ "$COVER" = true ]; then
                GOCOVERDIR="$server_cov_dir" "$server_bin" 9>&- &
            else
                "$server_bin" 9>&- &
            fi
            server_pid=$!
            echo "Restarted server with PID: $server_pid"
        fi

        response=$(curl --write-out '%{http_code}' --silent --output /dev/null "${GOIABADA_AUTHSERVER_BASEURL}/health")
        if [ "$response" -eq 200 ]; then
            echo "Server is up and running"
            break
        else
            echo "Server is not ready yet. Retrying..."
            sleep 1
            counter=$((counter+1))
            if [ $counter -ge 40 ]; then
                echo "Server did not start within 40 seconds. Exiting..."
                exit 1
            fi
        fi
    done
}

# has_server_covcounters reports whether Go wrote a covcounters file for PID $2
# inside coverage directory $1.
has_server_covcounters() {
    local dir="$1" pid="$2" f
    for f in "$dir"/covcounters.*."$pid".*; do
        if [ -f "$f" ]; then
            return 0
        fi
    done
    return 1
}

# stop_coverage_server sends SIGTERM to the owned coverage server PID, waits
# for it to exit and reaps it, and verifies that it wrote a covcounters record.
# Returns non-zero with a diagnostic on stderr when graceful shutdown times out
# or the server record is missing.
stop_coverage_server() {
    local pid="${server_pid:-}"
    local cov_dir="${server_cov_dir_active:-}"
    server_pid=""
    server_cov_dir_active=""
    if [ -z "$pid" ]; then
        return 0
    fi
    # Default covers the auth server's full shutdown budget (50s: listener drain,
    # handed-off jobs, worker stop) plus 10s headroom for counter flush and exit
    # (held against the server constants in internal/server/shutdown_budget_test.go).
    local stop_timeout="${TEST_COVER_STOP_TIMEOUT:-60}"
    if kill -0 "$pid" 2>/dev/null; then
        echo "Stopping coverage server (SIGTERM, PID $pid)..."
        kill -TERM "$pid" 2>/dev/null || true
        local stop_start=$SECONDS
        local timed_out=false
        while kill -0 "$pid" 2>/dev/null; do
            if [ $((SECONDS - stop_start)) -ge "$stop_timeout" ]; then
                timed_out=true
                break
            fi
            sleep 0.1
        done
        if [ "$timed_out" = true ]; then
            echo "run-tests.sh: coverage measurement incomplete: coverage server PID $pid did not stop within ${stop_timeout}s after SIGTERM; forcing cleanup" >&2
            kill -9 "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
            kill_processes_on_ports
            return 1
        fi
    fi
    local wait_rc=0
    wait "$pid" 2>/dev/null || wait_rc=$?
    if [ "$wait_rc" -ne 0 ]; then
        echo "run-tests.sh: coverage measurement incomplete: coverage server PID $pid exited with status $wait_rc" >&2
        return 1
    fi
    if [ -n "$cov_dir" ] && ! has_server_covcounters "$cov_dir" "$pid"; then
        echo "run-tests.sh: coverage measurement incomplete: coverage server PID $pid exited without writing a covcounters record in $cov_dir" >&2
        return 1
    fi
    return 0
}

# Function to stop the server
stop_server() {
    if [ "$COVER" = true ]; then
        echo "Tests finished. Stopping coverage server..."
        stop_coverage_server || exit 1
        return 0
    fi
    echo "Tests finished. Killing the server..."
    # Kill processes will be handled by the EXIT trap, but we can call it here for immediate cleanup
    kill_processes_on_ports
}

# Function to kill processes on specified ports
kill_processes_on_ports() {
    local ports=("19090" "19091" "19190")

    for port in "${ports[@]}"; do
        echo "Checking for processes on port $port..."
        pids=$(netstat -tulnp 2>/dev/null | grep ":$port " | awk '{print $7}' | cut -d'/' -f1 | grep -v '^-$' | sort -u)

        if [ -n "$pids" ]; then
            echo "Found processes listening on port $port: $pids"
            for pid in $pids; do
                if [ "$pid" != "-" ] && [ -n "$pid" ]; then
                    echo "Killing process $pid on port $port"
                    kill -9 "$pid" 2>/dev/null || true
                fi
            done
        else
            echo "No processes found on port $port"
        fi
    done

    # Wait a moment for processes to be killed
    sleep 2

    # Verify ports are free
    for port in "${ports[@]}"; do
        if netstat -tulnp 2>/dev/null | grep -q ":$port "; then
            echo "Warning: Port $port is still in use after cleanup attempt"
        else
            echo "Port $port is now free"
        fi
    done
}

# The data key and the three database passwords come from the environment, never from this
# script (#501): in the devcontainer from src/.devcontainer/.env, which
# src/.devcontainer/generate-env.sh writes once with fresh values and Compose hands the
# devcontainer and the databases alike, and in CI from values each run draws. Nothing here
# substitutes a value for an absent one. A container created before #627 carries the sample data
# key the auth server refuses and none of the generated passwords: it needs a rebuild, its database
# volumes dropped, since PostgreSQL and SQL Server each keep the password their volume was
# initialised with, and its dev database re-seeded. src/.devcontainer/README.md has the steps.
require_stack_variable() {
    local name=$1
    if [ -z "${!name:-}" ]; then
        echo "run-tests.sh: $name is not set; it comes from the stack's generated src/.devcontainer/.env, so rebuild the devcontainer (src/.devcontainer/README.md, \"Secrets\")." >&2
        exit 1
    fi
}

# Function to configure database environment
configure_database() {
    local db_type=$1
    local is_data_test=$2
    echo "Configuring for database: $db_type"

    # Set the database name suffix based on test type
    local db_name_suffix="integration"
    if [ "$is_data_test" = true ]; then
        db_name_suffix="data"
    fi

    case $db_type in
        "mysql")
            export GOIABADA_DB_TYPE=mysql
            export GOIABADA_DB_USERNAME=root
            require_stack_variable MYSQL_ROOT_PASSWORD
            export GOIABADA_DB_PASSWORD="$MYSQL_ROOT_PASSWORD"
            export GOIABADA_DB_HOST=mysql-server
            export GOIABADA_DB_PORT=13306
            export GOIABADA_DB_NAME="goiabada_${db_name_suffix}"
            export GOIABADA_DB_DSN=""
            ;;
        "postgres")
            export GOIABADA_DB_TYPE=postgres
            export GOIABADA_DB_USERNAME=postgres
            require_stack_variable POSTGRES_PASSWORD
            export GOIABADA_DB_PASSWORD="$POSTGRES_PASSWORD"
            export GOIABADA_DB_HOST=postgres-server
            export GOIABADA_DB_PORT=15432
            export GOIABADA_DB_NAME="goiabada_${db_name_suffix}"
            export GOIABADA_DB_DSN=""
            ;;
        "mssql")
            export GOIABADA_DB_TYPE=mssql
            export GOIABADA_DB_USERNAME=sa
            require_stack_variable MSSQL_SA_PASSWORD
            export GOIABADA_DB_PASSWORD="$MSSQL_SA_PASSWORD"
            export GOIABADA_DB_HOST=mssql-server
            export GOIABADA_DB_PORT=11433
            export GOIABADA_DB_NAME="goiabada_${db_name_suffix}"
            export GOIABADA_DB_DSN=""
            ;;
        "sqlite")
            export GOIABADA_DB_TYPE=sqlite
            export GOIABADA_DB_USERNAME=""
            export GOIABADA_DB_PASSWORD=""
            export GOIABADA_DB_HOST=""
            export GOIABADA_DB_PORT=""
            export GOIABADA_DB_NAME=""
            export GOIABADA_DB_DSN="${sqlite_db_dir}/goiabada_${db_name_suffix}.db"
            ;;
        *)
            echo "Unsupported database type: $db_type"
            exit 1
            ;;
    esac

    # Disable rate limiter for tests
    export GOIABADA_AUTHSERVER_RATELIMITER_ENABLED=false

    # The metrics listener, which the integration tier scrapes; beside the test ports, not on the
    # default 9190 (#400).
    export GOIABADA_AUTHSERVER_METRICS_ENABLED=true
    export GOIABADA_AUTHSERVER_LISTEN_HOST_METRICS=0.0.0.0
    export GOIABADA_AUTHSERVER_LISTEN_PORT_METRICS=19190

    # Data-at-rest encryption key (issue #83). Required by the auth server and the
    # data/integration test harnesses, and taken from the environment like the
    # database passwords above.
    require_stack_variable GOIABADA_AES_ENCRYPTION_KEY
    export GOIABADA_AES_ENCRYPTION_KEY
}

# Drop the database configure_database just named, on the three engines with a server, so the
# tier about to run recreates it and starts from nothing, as CI does on fresh service containers
# and as SQLite does once remove_sqlite_files has run. Before this the two names were created once
# and reused by every local run, and whatever a run left behind was the next run's starting state.
# cmd/droptestdb drops goiabada_data and goiabada_integration and refuses every other name (#433).
drop_test_database() {
    case "$GOIABADA_DB_TYPE" in
        mysql|postgres|mssql)
            if ! go run ./cmd/droptestdb; then
                echo "Unable to drop $GOIABADA_DB_NAME on $GOIABADA_DB_TYPE, so the run would not start from an empty database" >&2
                exit 1
            fi
            ;;
    esac
}

# ---- module test runs (no DB matrix) ----------------------------------------
# -count=1 defeats Go's test result cache, matching what run_tests already does
# for the data and integration tiers. It is not optional here: emaildelivery's
# TestSendEmail talks to a real SMTP server at mailpit:1025, and Go's cache
# keys on source and flags but has no notion of whether a network service is
# reachable. Without this, an earlier successful run makes `go test -v ./...`
# report `ok ... (cached)` and exit 0 even when mailpit is gone -- so the tier
# reports green having executed nothing. Verified: the same invocation exits 0
# with 29 cached packages when isolated, and 1 once caching is defeated.

# ---- lint -------------------------------------------------------------------
# The exact command CI's Lint job runs per module, so local and CI cannot
# disagree on what lint-clean means. It exists here because sloglint, enabled
# in .golangci.yml, is now where most of the logging convention is held (#320
# decision 12, amended): before this tier that convention was a Go test every
# module leg ran, and moving it into golangci-lint would otherwise have made it
# CI-only, unlike every other guard in the tree. First among the tiers because
# it is the cheapest and the one a sweep breaks.
#
# unparam runs here for the same reason, and it was added because the claim in
# the paragraph above was not true of it: CI's Lint job runs `unparam -exported`
# beside golangci-lint and this tier ran only golangci-lint, so an exported
# function whose result no caller in its own module uses was invisible to every
# check on this machine. #385 stage 7 moved ThreeStateSettingFromString from
# core into authserver, where both call sites discard the parsed value, and the
# finding appeared only once CI ran -- on a commit already reviewed and pushed.
# gofmt and `go vet`, the other two legs of that job, are held already: gofmt by
# TestGoSourcesAreGofmted in every module tier, vet by `where.sh build`.
if should_run_lint; then
    log="$LOG_DIR/00-lint.log"
    echo "Running golangci-lint and unparam over the four modules... (log: $log)"
    start=$SECONDS
    gha_group "Lint"
    for tool in golangci-lint unparam; do
        if ! command -v "$tool" >/dev/null 2>&1; then
            echo "$tool is not on PATH; run this inside the dev container, which installs the version versions.yaml pins" | tee "$log"
            gha_summary_row "Lint" "-" "FAIL" "$(fmt_duration $((SECONDS - start)))"
            fail_with "Lint" "$log"
        fi
    done
    if ! (
        for m in core authserver adminconsole cmd/goiabada-setup; do
            echo "== $m"
            (cd "../$m" && unparam -exported ./...) || exit 1
            (cd "../$m" && golangci-lint run --max-same-issues=0 --max-issues-per-linter=0 ./...) || exit 1
        done
    ) 2>&1 | tee "$log"; then
        gha_summary_row "Lint" "-" "FAIL" "$(fmt_duration $((SECONDS - start)))"
        fail_with "Lint" "$log"
    fi
    gha_endgroup
    gha_summary_row "Lint" "-" "pass" "$(fmt_duration $((SECONDS - start)))"

    # web/static/main.css is generated by Tailwind from the templates' class names
    # and committed, so a template that uses a class no template used before leaves
    # the committed file missing that rule: the page ships with the class inert.
    # The same regeneration and diff as CI's "Generated CSS is committed" step, on
    # the tailwindcss the dev container installs at the version versions.yaml pins,
    # which is the one CI downloads. It is here because that step was CI-only and
    # nothing local could catch it: #328 stage 4 added `w-5/12` to the audit log
    # viewer, passed every tier that runs on this machine, and went red on Lint.
    # CI diffs the regenerated file against the checkout with git; this generates
    # to a temporary file and compares instead, because git cannot run here: a
    # worktree's .git names the main checkout by host path, which does not exist
    # inside the dev container. Comparing what Tailwind produces against the file
    # on disk is the same property and leaves the tree untouched.
    log="$LOG_DIR/00-lint-css.log"
    echo "Checking the generated Tailwind CSS is committed... (log: $log)"
    start=$SECONDS
    gha_group "Generated CSS"
    if ! command -v tailwindcss >/dev/null 2>&1; then
        echo "tailwindcss is not on PATH; run this inside the dev container, which installs the version versions.yaml pins" | tee "$log"
        gha_summary_row "Generated CSS" "-" "FAIL" "$(fmt_duration $((SECONDS - start)))"
        fail_with "Generated CSS" "$log"
    fi
    # Same working directory as build.sh, since the @source paths in input.css
    # resolve against the stylesheet and the CLI is invoked from the module root.
    if ! (
        stale=0
        for m in authserver adminconsole; do
            generated="$LOG_DIR/$m-main.css"
            (cd "../$m" && tailwindcss -i ./web/tailwindcss/input.css -o "$generated") || exit 1
            if ! diff -u "../$m/web/static/main.css" "$generated"; then
                echo "src/$m/web/static/main.css is stale -- run ./build.sh in src/$m and commit the regenerated file"
                stale=1
            fi
        done
        exit "$stale"
    ) 2>&1 | tee "$log"; then
        gha_summary_row "Generated CSS" "-" "FAIL" "$(fmt_duration $((SECONDS - start)))"
        fail_with "Generated CSS" "$log"
    fi
    gha_endgroup
    gha_summary_row "Generated CSS" "-" "pass" "$(fmt_duration $((SECONDS - start)))"

    # The committed mocks are what the pinned mockery produces, checked by running it.
    # The same property as CI's "Generated mocks are committed" step, and here for the
    # reason the CSS check above is: that step is CI-only, and #338 is what being unable
    # to see it locally costs. Sixteen committed mocks predated the versions.yaml pin, so
    # generate-mocks.sh was not idempotent against its own tree and a change that
    # regenerated for its own reasons collected sixteen files belonging to nobody.
    #
    # Every module's unit tier already holds each mock's header to the pin, through
    # guard.AssertGeneratedMocksArePinned, which needs no generator. This is the other
    # half: an interface added to a .mockery.yaml that nobody generated, or a mock edited
    # in its body, both of which leave the header right and the file wrong.
    #
    # Digests before and after rather than git: git cannot run in here, since a worktree's
    # .git names the main checkout by host path. Comparing digests also means no snapshot
    # and no restoring trap -- a data or integration run's cleanup is the EXIT trap, and a
    # second would replace it. A passing run writes nothing, because the generator produced
    # the bytes that were already there; a failing one leaves the regenerated files in the
    # tree on purpose, since reviewing and committing them is the whole of the fix.
    log="$LOG_DIR/00-lint-mocks.log"
    echo "Checking the generated mocks are committed... (log: $log)"
    start=$SECONDS
    gha_group "Generated mocks"
    mocks_digest() { ( cd .. && find . -name '*_mock.go' -type f | sort | xargs sha256sum ); }
    if ! (
        mocks_digest > "$LOG_DIR/mocks-before.sha256"
        ./generate-mocks.sh > "$LOG_DIR/mocks-generate.log" 2>&1 || {
            echo "generate-mocks.sh failed; see $LOG_DIR/mocks-generate.log"
            tail -20 "$LOG_DIR/mocks-generate.log"
            exit 1
        }
        mocks_digest > "$LOG_DIR/mocks-after.sha256"
        # The digests carry the path, so this names files added and removed as well as
        # files rewritten, which is what an interface appearing in a config looks like.
        if ! diff -u "$LOG_DIR/mocks-before.sha256" "$LOG_DIR/mocks-after.sha256"; then
            echo "the committed mocks are not what the pinned mockery produces; the files above"
            echo "have just been regenerated in your tree -- review with git diff and commit them"
            exit 1
        fi
    ) 2>&1 | tee "$log"; then
        gha_summary_row "Generated mocks" "-" "FAIL" "$(fmt_duration $((SECONDS - start)))"
        fail_with "Generated mocks" "$log"
    fi
    gha_endgroup
    gha_summary_row "Generated mocks" "-" "pass" "$(fmt_duration $((SECONDS - start)))"

    # src/core/OWNERSHIP.md carries one row per exported symbol every core package declares,
    # and ownershipdump writes the four computed justifications from the reference graph. Every
    # module's unit tier already holds the committed table to the tree through
    # guard.AssertSymbolOwnership, which is the semantic half. This is the other half: the
    # formatting, the ordering and the note the tool would write, none of which the guard reads,
    # so a hand-edited row that happens to say the right word still leaves the file different
    # from what the tool produces. Same arrangement as the two checks above, and here for the
    # same reason -- both of those were CI-only and nothing local could see them (#328, #338).
    #
    # Digests rather than git, because git cannot run in here: a worktree's .git names the main
    # checkout by host path. A passing run writes the bytes that were already there; a failing
    # one leaves the regenerated file in the tree on purpose, since committing it is the fix.
    log="$LOG_DIR/00-lint-ownership.log"
    echo "Checking the core symbol ownership table is committed... (log: $log)"
    start=$SECONDS
    gha_group "Core symbol ownership"
    if ! (
        sha256sum ../core/OWNERSHIP.md > "$LOG_DIR/ownership-before.sha256"
        (cd ../core && go run ./cmd/ownershipdump) || exit 1
        sha256sum ../core/OWNERSHIP.md > "$LOG_DIR/ownership-after.sha256"
        if ! diff -u "$LOG_DIR/ownership-before.sha256" "$LOG_DIR/ownership-after.sha256"; then
            echo "src/core/OWNERSHIP.md is not what ownershipdump produces; it has just been"
            echo "regenerated in your tree -- review with git diff and commit it"
            exit 1
        fi
    ) 2>&1 | tee "$log"; then
        gha_summary_row "Core symbol ownership" "-" "FAIL" "$(fmt_duration $((SECONDS - start)))"
        fail_with "Core symbol ownership" "$log"
    fi
    gha_endgroup
    gha_summary_row "Core symbol ownership" "-" "pass" "$(fmt_duration $((SECONDS - start)))"

    # web/openapi.yaml is the contract the auth server serves, and the docs tell app developers
    # to generate a client from it, but every other check on it compares it with this
    # repository's Go source. This one runs a generator: oapi-codegen at its pin, whose Go client
    # must build and vet (#261). The script is the one CI's Lint job runs, so the two cannot
    # disagree; it writes nothing into the tree.
    log="$LOG_DIR/00-lint-openapi-client.log"
    echo "Checking a Go client generated from the OpenAPI document compiles... (log: $log)"
    start=$SECONDS
    gha_group "OpenAPI client"
    if ! ./check-openapi-client.sh 2>&1 | tee "$log"; then
        gha_summary_row "OpenAPI client" "-" "FAIL" "$(fmt_duration $((SECONDS - start)))"
        fail_with "OpenAPI client" "$log"
    fi
    gha_endgroup
    gha_summary_row "OpenAPI client" "-" "pass" "$(fmt_duration $((SECONDS - start)))"
fi

if should_run_internal; then
    log="$LOG_DIR/01-internal.log"
    echo "Running internal tests... (log: $log)"
    start=$SECONDS
    gha_group "Internal tests"
    # ./web and ./cmd/... as well as ./internal/..., because they are the other authserver
    # packages with unit tests that need nothing running. ./web's four -- the OpenAPI spec pair
    # and the two template lints -- executed nowhere at all until #155: this tier ran
    # ./internal/... only, and the CI job runs this tier. ./cmd was left out for the same reason
    # and stayed out until #268 put the `migrate` subcommand's tests there; a mutation proved
    # they were passing without being run. The adminconsole never had either gap because its leg
    # runs ./... . Only ./tests/data and ./tests/integration stay out on purpose: they have their
    # own tiers and need a database.
    #
    # ./cmd/... goes first because go test starts the packages in the order it is given them,
    # and cmd/goiabada-authserver's tests, which start the server, take the longest of any. Last,
    # they ran alone after every other package had finished.
    if [ "$COVER" = true ]; then
        cov_dir="$COVER_ROOT/internal"
        inv_file="$COVER_ROOT/untested-internal.coverprofile"
        mkdir -p "$cov_dir"
        cover_unit_dirs+=("$cov_dir")
        if ! GOFLAGS="-cover -coverpkg=$COVERPKG_AUTHSERVER" "${module_go_test[@]}" \
            -exec "env 'GOCOVERDIR=$cov_dir'" \
            "./cmd/..." "./internal/..." "./web" \
            -args "-test.gocoverdir=$cov_dir" 2>&1 | tee "$log"; then
            gha_summary_row "Internal$race_label" "-" "FAIL" "$(fmt_duration $((SECONDS - start)))"
            fail_with "Authserver internal tests" "$log"
        fi
        if ! record_untested_inventory "." "$inv_file" "./cmd/..." "./internal/..." "./web"; then
            echo "run-tests.sh: failed to inventory zero-hit packages for internal" >&2
            exit 1
        fi
        cover_unit_inventories+=("$inv_file")
    else
        if ! "${module_go_test[@]}" "./cmd/..." "./internal/..." "./web" 2>&1 | tee "$log"; then
            gha_summary_row "Internal$race_label" "-" "FAIL" "$(fmt_duration $((SECONDS - start)))"
            fail_with "Authserver internal tests" "$log"
        fi
    fi
    count_tests "$log"
    gha_endgroup
    gha_summary_row "Internal$race_label" "-" "pass" "$(fmt_duration $((SECONDS - start)))"
fi

if should_run_core; then
    log="$LOG_DIR/02-core.log"
    echo "Running tests for core module... (log: $log)"
    start=$SECONDS
    gha_group "Core module tests"
    if [ "$COVER" = true ]; then
        cov_dir="$COVER_ROOT/core"
        inv_file="$COVER_ROOT/untested-core.coverprofile"
        mkdir -p "$cov_dir"
        cover_unit_dirs+=("$cov_dir")
        if ! (cd ../core && GOFLAGS="-cover -coverpkg=$COVERPKG_CORE" "${module_go_test[@]}" \
            -exec "env 'GOCOVERDIR=$cov_dir'" \
            ./... \
            -args "-test.gocoverdir=$cov_dir") 2>&1 | tee "$log"; then
            gha_summary_row "Core$race_label" "-" "FAIL" "$(fmt_duration $((SECONDS - start)))"
            fail_with "Core module tests" "$log"
        fi
        if ! record_untested_inventory "../core" "$inv_file" "./..."; then
            echo "run-tests.sh: failed to inventory zero-hit packages for core" >&2
            exit 1
        fi
        cover_unit_inventories+=("$inv_file")
    else
        if ! (cd ../core && "${module_go_test[@]}" ./...) 2>&1 | tee "$log"; then
            gha_summary_row "Core$race_label" "-" "FAIL" "$(fmt_duration $((SECONDS - start)))"
            fail_with "Core module tests" "$log"
        fi
    fi
    count_tests "$log"
    gha_endgroup
    gha_summary_row "Core$race_label" "-" "pass" "$(fmt_duration $((SECONDS - start)))"
fi

if should_run_adminconsole; then
    log="$LOG_DIR/03-adminconsole.log"
    echo "Running tests for admin console module... (log: $log)"
    start=$SECONDS
    gha_group "Admin console module tests"
    if [ "$COVER" = true ]; then
        cov_dir="$COVER_ROOT/adminconsole"
        inv_file="$COVER_ROOT/untested-adminconsole.coverprofile"
        mkdir -p "$cov_dir"
        cover_unit_dirs+=("$cov_dir")
        if ! (cd ../adminconsole && GOFLAGS="-cover -coverpkg=$COVERPKG_ADMINCONSOLE" "${module_go_test[@]}" \
            -exec "env 'GOCOVERDIR=$cov_dir'" \
            ./... \
            -args "-test.gocoverdir=$cov_dir") 2>&1 | tee "$log"; then
            gha_summary_row "Adminconsole$race_label" "-" "FAIL" "$(fmt_duration $((SECONDS - start)))"
            fail_with "Admin console module tests" "$log"
        fi
        if ! record_untested_inventory "../adminconsole" "$inv_file" "./..."; then
            echo "run-tests.sh: failed to inventory zero-hit packages for adminconsole" >&2
            exit 1
        fi
        cover_unit_inventories+=("$inv_file")
    else
        if ! (cd ../adminconsole && "${module_go_test[@]}" ./...) 2>&1 | tee "$log"; then
            gha_summary_row "Adminconsole$race_label" "-" "FAIL" "$(fmt_duration $((SECONDS - start)))"
            fail_with "Admin console module tests" "$log"
        fi
    fi
    count_tests "$log"
    gha_endgroup
    gha_summary_row "Adminconsole$race_label" "-" "pass" "$(fmt_duration $((SECONDS - start)))"
fi

if should_run_setup; then
    log="$LOG_DIR/04-setup.log"
    echo "Running tests for setup wizard module... (log: $log)"
    start=$SECONDS
    gha_group "Setup wizard module tests"
    if [ "$COVER" = true ]; then
        cov_dir="$COVER_ROOT/setup"
        inv_file="$COVER_ROOT/untested-setup.coverprofile"
        mkdir -p "$cov_dir"
        cover_unit_dirs+=("$cov_dir")
        if ! (cd ../cmd/goiabada-setup && GOFLAGS="-cover -coverpkg=$COVERPKG_SETUP" "${module_go_test[@]}" \
            -exec "env 'GOCOVERDIR=$cov_dir'" \
            ./... \
            -args "-test.gocoverdir=$cov_dir") 2>&1 | tee "$log"; then
            gha_summary_row "Setup$race_label" "-" "FAIL" "$(fmt_duration $((SECONDS - start)))"
            fail_with "Setup wizard module tests" "$log"
        fi
        if ! record_untested_inventory "../cmd/goiabada-setup" "$inv_file" "./..."; then
            echo "run-tests.sh: failed to inventory zero-hit packages for setup" >&2
            exit 1
        fi
        cover_unit_inventories+=("$inv_file")
    else
        if ! (cd ../cmd/goiabada-setup && "${module_go_test[@]}" ./...) 2>&1 | tee "$log"; then
            gha_summary_row "Setup$race_label" "-" "FAIL" "$(fmt_duration $((SECONDS - start)))"
            fail_with "Setup wizard module tests" "$log"
        fi
    fi
    count_tests "$log"
    gha_endgroup
    gha_summary_row "Setup$race_label" "-" "pass" "$(fmt_duration $((SECONDS - start)))"
fi

# ---- DB-matrix runs (data + integration) ------------------------------------

if should_run_data || should_run_integration; then
    # Kill any processes on ports 19090, 19091 and 19190 before starting tests
    kill_processes_on_ports

    # Start from a clean slate. The EXIT trap also does this, but a run that was
    # killed (or that died before the trap fired) leaves SQLite files behind, and
    # a stale database or WAL would otherwise be inherited by this run.
    echo "Removing leftover temporary SQLite databases..."
    if ! remove_sqlite_files; then
        echo "run-tests.sh: unable to remove leftover temporary SQLite databases" >&2
        exit 1
    fi
fi

if should_run_data; then
    # The test authority every test database server serves its certificate from, which the data
    # tier checks each server against. src/.devcontainer/generate-db-tls.sh writes it into the
    # db-tls volume, which the devcontainer and CI's database jobs both mount at /db-tls; a run
    # without it fails TestDatabaseServer_ServesTheTestAuthority rather than skipping it (#502).
    export TEST_DB_TLS_CA_FILE="${TEST_DB_TLS_CA_FILE:-/db-tls/ca.crt}"
    for db in "${databases[@]}"; do
        echo "=== Running data tests with $db ==="
        configure_database "$db" true
        drop_test_database
        run_tests "data"
        echo "=== Completed data tests with $db ==="
        echo
    done
fi

if should_run_integration; then
    for db in "${databases[@]}"; do
        echo "=== Running integration tests with $db ==="
        configure_database "$db" false
        drop_test_database
        start_server_and_wait
        run_tests "integration"
        stop_server
        echo "=== Completed integration tests with $db ==="
        echo
    done
fi

if [ -n "$RUN_PATTERN" ] && [ "$TEST_LEGS" -gt 0 ] && [ "$TESTS_RUN" -eq 0 ]; then
    echo
    echo "No test matched --run '$RUN_PATTERN' in this run (type=$TYPE), so nothing was tested."
    echo "Logs in: $LOG_DIR"
    exit 1
fi

if [ "$COVER" = true ]; then
    if ! emit_coverage_report; then
        echo "run-tests.sh: failed to build coverage report in $COVER_ROOT" >&2
        exit 1
    fi
fi

echo
echo "All tests completed successfully."
echo "Logs in: $LOG_DIR"
