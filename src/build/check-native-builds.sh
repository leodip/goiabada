#!/bin/bash
# Checks the native server archives and setup wizard binaries built by Build validation:
#
#   - Every native binary across all five release platforms (both servers in each zip archive and
#     each setup wizard binary) carries CGO_ENABLED=0 and production among its -tags build setting.
#   - Each server from the linux/amd64 archive, started with an empty environment (PATH and HOME
#     only), logs a "build information" record with the expected version and a build_date and
#     git_commit other than development.
#   - The linux/amd64 setup wizard's --version reports the expected version, and a deployment it
#     writes from flags alone names both images at that tag pinned to the given digests.
#
# Usage: ./check-native-builds.sh --version <version> --authserver-digest <sha256:...> --adminconsole-digest <sha256:...>
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VERSION=""
AUTHSERVER_DIGEST=""
ADMINCONSOLE_DIGEST=""
ARCHIVES_DIR="$SCRIPT_DIR"
WIZARD_DIR="$SCRIPT_DIR/../cmd/goiabada-setup/build"

usage() {
    [ $# -eq 0 ] || echo "$1" >&2
    echo "usage: check-native-builds.sh --version <version> --authserver-digest <sha256:...> --adminconsole-digest <sha256:...> [--archives-dir <dir>] [--wizard-dir <dir>]" >&2
    exit 2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --version) VERSION="${2:?--version needs a value}"; shift 2 ;;
        --authserver-digest) AUTHSERVER_DIGEST="${2:?--authserver-digest needs a value}"; shift 2 ;;
        --adminconsole-digest) ADMINCONSOLE_DIGEST="${2:?--adminconsole-digest needs a value}"; shift 2 ;;
        --archives-dir) ARCHIVES_DIR="${2:?--archives-dir needs a value}"; shift 2 ;;
        --wizard-dir) WIZARD_DIR="${2:?--wizard-dir needs a value}"; shift 2 ;;
        *) usage "unknown argument: $1" ;;
    esac
done
[ -n "$VERSION" ] || usage "--version is required"
for digest in "$AUTHSERVER_DIGEST" "$ADMINCONSOLE_DIGEST"; do
    [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] ||
        usage "--authserver-digest and --adminconsole-digest require sha256:<64 hex digits>"
done

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
failed=0

fail() {
    echo "::error::$1"
    failed=1
}

check_build_settings() {
    local label="$1" file="$2" settings cgo tags
    if ! settings=$(go version -m "$file" 2>&1); then
        fail "$label: unable to read build settings: $settings"
        return
    fi
    cgo=$(awk -F '\t' '$2 == "build" && $3 ~ /^CGO_ENABLED=/ { print substr($3, 13) }' <<<"$settings")
    tags=$(awk -F '\t' '$2 == "build" && $3 ~ /^-tags=/ { print substr($3, 7) }' <<<"$settings")
    echo "$label: CGO_ENABLED=$cgo -tags=$tags"
    [ "$cgo" = 0 ] || fail "$label was built with CGO_ENABLED=$cgo, where it must be 0"
    [[ ",$tags," == *,production,* ]] || fail "$label was built without the production tag (-tags=$tags)"
}

check_server_runtime() {
    local name="$1" bin="$2" status out build_info build_date git_commit
    status=0
    out=$(cd "$WORK" && timeout 60 env -i PATH="$PATH" HOME="$HOME" "$bin" 2>&1) || status=$?
    if [ "$status" -eq 124 ]; then
        fail "$name did not stop within 60s with no configuration"
        return
    fi
    build_info=$(grep -F -m 1 'msg="build information" ' <<<"$out" || true)
    if [ -z "$build_info" ]; then
        fail "$name: no build information record found"
        return
    fi
    grep -q -F -e "msg=\"build information\" version=$VERSION " <<<"$build_info" ||
        fail "$name: no build information record carries version $VERSION (got: $build_info)"
    build_date=$(awk '{ for (i = 1; i <= NF; i++) if ($i ~ /^build_date=/) { print substr($i, 12); exit } }' <<<"$build_info")
    git_commit=$(awk '{ for (i = 1; i <= NF; i++) if ($i ~ /^git_commit=/) { print substr($i, 12); exit } }' <<<"$build_info")
    build_date="${build_date#\"}"; build_date="${build_date%\"}"
    git_commit="${git_commit#\"}"; git_commit="${git_commit%\"}"
    echo "$name: $build_info"
    [ -n "$build_date" ] && [ "$build_date" != development ] ||
        fail "$name: build information record has build_date=${build_date:-empty}, where it must not be development"
    [ -n "$git_commit" ] && [ "$git_commit" != development ] ||
        fail "$name: build information record has git_commit=${git_commit:-empty}, where it must not be development"
}

PLATFORMS=(linux-amd64 linux-arm64 darwin-amd64 darwin-arm64 windows-amd64)
for platform in "${PLATFORMS[@]}"; do
    ext=""
    [ "$platform" = windows-amd64 ] && ext=".exe"

    archive="$ARCHIVES_DIR/goiabada-${VERSION}-${platform}.zip"
    if [ ! -f "$archive" ]; then
        fail "missing archive: $archive"
    else
        dir="$WORK/archives/$platform"
        mkdir -p "$dir"
        if ! unzip -q -o "$archive" -d "$dir"; then
            fail "unable to unpack $archive"
        else
            for server in goiabada-authserver goiabada-adminconsole; do
                bin="$dir/${server}${ext}"
                if [ ! -f "$bin" ]; then
                    fail "$archive: missing ${server}${ext}"
                    continue
                fi
                check_build_settings "goiabada-${VERSION}-${platform}.zip:${server}${ext}" "$bin"
                [ "$platform" = linux-amd64 ] && check_server_runtime "$server" "$bin"
            done
        fi
    fi

    wizard="$WIZARD_DIR/goiabada-setup-${platform}${ext}"
    if [ ! -f "$wizard" ]; then
        fail "missing wizard binary: $wizard"
    else
        check_build_settings "goiabada-setup-${platform}${ext}" "$wizard"
    fi
done

wizard="$WIZARD_DIR/goiabada-setup-linux-amd64"
if [ -f "$wizard" ]; then
    got_version=$("$wizard" --version 2>&1) || { fail "goiabada-setup --version failed: $got_version"; got_version=""; }
    echo "goiabada-setup --version: $got_version"
    [ "$got_version" = "goiabada-setup version $VERSION" ] ||
        fail "goiabada-setup --version reported \"$got_version\", where it must be \"goiabada-setup version $VERSION\""

    mkdir -p "$WORK/wizard"
    compose="$WORK/wizard/docker-compose.yml"
    if ! wizard_out=$("$wizard" --no-color --type local --db sqlite --admin-email admin@example.com --output "$compose" 2>&1); then
        fail "goiabada-setup failed to write a local sqlite deployment: $wizard_out"
    else
        want_auth="    image: \"docker.io/leodip/goiabada:authserver-${VERSION}@${AUTHSERVER_DIGEST}\""
        want_admin="    image: \"docker.io/leodip/goiabada:adminconsole-${VERSION}@${ADMINCONSOLE_DIGEST}\""
        grep -q -F -x "$want_auth" "$compose" ||
            fail "goiabada-setup deployment lacks expected authserver image line: $want_auth"
        grep -q -F -x "$want_admin" "$compose" ||
            fail "goiabada-setup deployment lacks expected adminconsole image line: $want_admin"
    fi
fi

exit "$failed"
