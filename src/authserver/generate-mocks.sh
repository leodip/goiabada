#!/bin/bash

set -e

echo "========================================"
echo "Generating mocks with mockery v3"
echo "========================================"

# The "//go:build !production" constraint on each mock comes from
# template-data.mock-build-tags in the .mockery.yaml files, not from this script.
#
# Three modules have a config and each writes only inside itself. That was not true
# until #385: authserver/.mockery.yaml wrote the HttpHelper mock into
# ../core/handlerhelpers/mocks and both applications imported it from there, which the
# renderer split ended -- each module now declares its own ports and generates
# their mocks beside them. Never add a config that writes a file
# another one writes; whichever module runs last silently wins, with nothing saying so.
# adminconsole gained its config in #385, when the JWT session middleware and its two
# mocked ports moved there out of core/middleware.

# Get the directory where this script is located
SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
SRC_DIR="$( cd "$SCRIPT_DIR/.." && pwd )"

# Refuse any mockery but the pinned one.
#
# Every generated mock carries the generator's version in its header, inlined from
# src/mockery-header.txt, which ./version-manager.sh update writes from
# versions.yaml. That line is only worth reading if the generator that ran is the
# one it names, so a mismatch stops here rather than stamping a version that did
# not write the file.
#
# #338 is what this is for. Sixteen committed mocks predated the mockery
# versions.yaml pins, so this script was not idempotent against its own tree: any
# change that regenerated mocks for its own reasons collected sixteen files of
# unrelated churn, and the drift was discovered by whoever happened to regenerate
# rather than by anything that checks. This script holds both the installed
# generator and src/mockery-header.txt to the versions.yaml pin, and after
# generating verifies every mockery-generated file under src/ begins with
# src/mockery-header.txt (catching an out-of-date mock omitted from
# .mockery.yaml). The lint tier and CI's Lint job run this script and fail when
# it fails or when the committed mocks differ.
echo ""
echo "Checking the generator is the pinned version..."
echo "------------------------------------"
if ! command -v mockery > /dev/null 2>&1; then
    echo "  ✗ Error: mockery is not on PATH; run this inside the dev container, which installs the version versions.yaml pins" >&2
    exit 1
fi
if ! command -v yq > /dev/null 2>&1; then
    echo "  ✗ Error: yq is required to read tools.mockery from versions.yaml" >&2
    exit 1
fi
PINNED_MOCKERY="$( yq -r '.tools.mockery' "$SCRIPT_DIR/versions.yaml" )"
if [ -z "$PINNED_MOCKERY" ] || [ "$PINNED_MOCKERY" = "null" ]; then
    echo "  ✗ Error: tools.mockery is missing from $SCRIPT_DIR/versions.yaml" >&2
    exit 1
fi
# `mockery version` prints a leading v, versions.yaml does not.
INSTALLED_MOCKERY="$( mockery version | head -1 )"
INSTALLED_MOCKERY="${INSTALLED_MOCKERY#v}"
if [ "$INSTALLED_MOCKERY" != "$PINNED_MOCKERY" ]; then
    echo "  ✗ Error: mockery on PATH is $INSTALLED_MOCKERY, but versions.yaml pins $PINNED_MOCKERY." >&2
    echo "    Generating now would write mocks whose header names a version that did not produce them." >&2
    echo "    Run ./version-manager.sh update and rebuild the dev container, so the installed" >&2
    echo "    generator and the pin agree, then run this again." >&2
    exit 1
fi
echo "  ✓ mockery $INSTALLED_MOCKERY matches the versions.yaml pin"
HEADER_FILE="$SRC_DIR/mockery-header.txt"
if [ ! -f "$HEADER_FILE" ]; then
    echo "  ✗ Error: src/mockery-header.txt is missing." >&2
    echo "    Restore src/mockery-header.txt with a 'mockery v${PINNED_MOCKERY}' declaration," >&2
    echo "    run ./version-manager.sh update in src/authserver, then run this again." >&2
    exit 1
fi
if ! grep -Eq "mockery v${PINNED_MOCKERY//./\\.}([^0-9.]|$)" "$HEADER_FILE"; then
    echo "  ✗ Error: src/mockery-header.txt does not contain 'mockery v${PINNED_MOCKERY}'." >&2
    if grep -Eq 'mockery v[0-9]+(\.[0-9]+)*' "$HEADER_FILE"; then
        echo "    Run ./version-manager.sh update in src/authserver so the header matches" >&2
        echo "    versions.yaml, then run this again." >&2
    else
        echo "    Restore the 'mockery v${PINNED_MOCKERY}' declaration in src/mockery-header.txt" >&2
        echo "    first (version-manager.sh only rewrites an existing 'mockery v<version>' phrase)," >&2
        echo "    run ./version-manager.sh update in src/authserver, then run this again." >&2
    fi
    exit 1
fi
echo "  ✓ src/mockery-header.txt names mockery v${PINNED_MOCKERY}"

# Generate mocks for authserver
echo ""
echo "1. Generating authserver mocks..."
echo "------------------------------------"
cd "$SRC_DIR/authserver"
if [ -f .mockery.yaml ]; then
    mockery
    echo "  ✓ Authserver mocks generated"
else
    echo "  ✗ Error: .mockery.yaml not found in authserver/" >&2
    exit 1
fi

# Generate mocks for core
echo ""
echo "2. Generating core mocks..."
echo "------------------------------------"
cd "$SRC_DIR/core"
if [ -f .mockery.yaml ]; then
    mockery
    echo "  ✓ Core mocks generated"
else
    echo "  ✗ Error: .mockery.yaml not found in core/" >&2
    exit 1
fi

# Generate mocks for adminconsole
echo ""
echo "3. Generating adminconsole mocks..."
echo "------------------------------------"
cd "$SRC_DIR/adminconsole"
if [ -f .mockery.yaml ]; then
    mockery
    echo "  ✓ Adminconsole mocks generated"
else
    echo "  ✗ Error: .mockery.yaml not found in adminconsole/" >&2
    exit 1
fi

# Verify every mockery-generated Go file under src/ begins with src/mockery-header.txt.
#
# Regeneration only rewrites interfaces currently listed in a .mockery.yaml, so an
# out-of-date mock whose config entry was dropped would survive a before/after diff
# untouched. Walking every Go file under src/ and keying on mockery's own marker above
# the package clause catches any stale or unconfigured mockery output while leaving
# hand-written *_mock.go files and other generators (countries, timezones) alone.
echo ""
echo "4. Verifying every mockery-generated file carries src/mockery-header.txt..."
echo "------------------------------------"
cd "$SRC_DIR"
if ! GO_FILES_LIST="$(mktemp "${TMPDIR:-/tmp}/generate-mocks.XXXXXX")"; then
    echo "  ✗ Error: failed to create temporary file for scanning Go files under src/" >&2
    exit 1
fi
trap 'rm -f "$GO_FILES_LIST"' EXIT
if ! find . -name '*.go' -type f > "$GO_FILES_LIST"; then
    echo "  ✗ Error: failed to scan Go files under src/" >&2
    exit 1
fi
if ! LC_ALL=C sort -o "$GO_FILES_LIST" "$GO_FILES_LIST"; then
    echo "  ✗ Error: failed to sort Go files under src/" >&2
    exit 1
fi
HEADER_FILE="$HEADER_FILE" awk '
BEGIN {
    header_file = ENVIRON["HEADER_FILE"]
    n_hdr = 0
    while ((rc = (getline line < header_file)) > 0) {
        sub(/\r$/, "", line)
        hdr[++n_hdr] = line
    }
    close(header_file)
    if (rc < 0) {
        print "  ✗ Error: failed to read " header_file > "/dev/stderr"
        fatal = 1
        exit 1
    }
    while (n_hdr > 0) {
        sub(/[ \t]+$/, "", hdr[n_hdr])
        if (hdr[n_hdr] == "") {
            n_hdr--
        } else {
            break
        }
    }
    if (n_hdr == 0) {
        print "  ✗ Error: src/mockery-header.txt is empty" > "/dev/stderr"
        fatal = 1
        exit 1
    }
    generated = 0
    stale_count = 0
}
{
    path = $0
    sub(/^\.\//, "", path)
    is_mockery = 0
    match_hdr = 1
    lineno = 0
    while ((rc = (getline line < path)) > 0) {
        lineno++
        sub(/\r$/, "", line)
        if (lineno <= n_hdr && line != hdr[lineno]) {
            match_hdr = 0
        }
        if (line ~ /^package /) {
            break
        }
        if (line ~ /^\/\/ Code generated by .*mockery.* DO NOT EDIT\.?[ \t]*$/) {
            is_mockery = 1
        }
    }
    close(path)
    if (rc < 0) {
        print "  ✗ Error: failed to read src/" path > "/dev/stderr"
        fatal = 1
        exit 1
    }
    if (is_mockery) {
        generated++
        if (lineno < n_hdr || !match_hdr) {
            stale[++stale_count] = "src/" path
        }
    }
}
END {
    if (fatal) {
        exit 1
    }
    if (generated == 0) {
        print "  ✗ Error: found no mockery-generated files under src/" > "/dev/stderr"
        exit 1
    }
    if (stale_count > 0) {
        printf "  ✗ Error: %d of %d mockery-generated file(s) do not begin with src/mockery-header.txt:\n", stale_count, generated > "/dev/stderr"
        for (i = 1; i <= stale_count; i++) {
            print "    " stale[i] > "/dev/stderr"
        }
        print "    Remove any obsolete mock omitted from .mockery.yaml, or restore its .mockery.yaml" > "/dev/stderr"
        print "    entry and run ./generate-mocks.sh again." > "/dev/stderr"
        exit 1
    }
    printf "  ✓ All %d mockery-generated files begin with src/mockery-header.txt\n", generated
}
' < "$GO_FILES_LIST"

echo ""
echo "========================================"
echo "✓ Mock generation completed successfully!"
echo "========================================"
