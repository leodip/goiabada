#!/bin/bash
# Builds and pushes the documentation Docker image under leodip/goiabada (#914, #1059).
#
#   docs.sh versioned  Builds leodip/goiabada:docs-<version> from the checked-out
#                      tag after validating TAG_NAME against the Release
#                      workflow's pattern (v<major>.<minor>.<patch>[-prerelease]),
#                      passes docsVersion=<version> and docsLaterChanges=false,
#                      labels it with org.opencontainers.image.revision, and
#                      pushes only after a successful build.
#   docs.sh latest     Fetches origin's main head as it stands at this moment,
#                      reads the latest published release's tag_name from GitHub
#                      via gh (using GH_TOKEN), validates it against
#                      v<major>.<minor>.<patch>, fetches that annotated tag from
#                      origin and follows it to its commit, passes
#                      docsVersion=<version> and docsLaterChanges=false when that
#                      commit is main's head or true otherwise, builds
#                      leodip/goiabada:docs-latest from main's head without
#                      reading any release value from the environment, labels it
#                      with main's head, and pushes only after a successful build.
#
# Messages are GitHub error annotations. Exits 0 on success, 1 on failure, and 2
# on a usage error.
set -euo pipefail

readonly IMAGE_REPO="leodip/goiabada"
readonly GITHUB_REPO="leodip/goiabada"
# Matches the Release workflow's tag pattern: v<major>.<minor>.<patch>[-prerelease],
# with no build metadata ('+'), which is invalid in a Docker tag.
readonly TAG_PATTERN='^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'
# Matches a full published release tag returned by GitHub's /releases/latest API:
# v<major>.<minor>.<patch>, refusing prereleases, build metadata, and shell syntax.
readonly RELEASE_TAG_PATTERN='^v[0-9]+\.[0-9]+\.[0-9]+$'

WORK_DIR=""
cleanup() {
    [ -z "$WORK_DIR" ] || rm -rf "$WORK_DIR"
}
trap cleanup EXIT

error() { echo "::error::$*"; }

usage() {
    [ $# -eq 0 ] || echo "$1" >&2
    echo "usage: docs.sh latest|versioned" >&2
    exit 2
}

# build_and_push <context-dir> <image-ref> <commit> <docs-version> <docs-later-changes>
# builds site/Dockerfile from context-dir with the revision label and release version
# build arguments, and pushes image-ref only after the build succeeds. Arguments are
# assembled as a list; no word splitting is performed.
build_and_push() {
    local dir=$1 ref=$2 commit=$3 docs_version=$4 docs_later_changes=$5
    local -a build_args=(
        -t "$ref"
        --label "org.opencontainers.image.revision=$commit"
        --build-arg "docsVersion=$docs_version"
        --build-arg "docsLaterChanges=$docs_later_changes"
    )
    if ! ( cd "$dir" && docker build "${build_args[@]}" -f site/Dockerfile . ); then
        error "failed to build $ref from $commit"
        return 1
    fi
    if ! docker push "$ref"; then
        error "failed to push $ref"
        return 1
    fi
    echo "Published $ref from $commit"
    if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
        printf -- '- `%s` built from `%s`\n' "$ref" "$commit" >> "$GITHUB_STEP_SUMMARY"
    fi
}

publish_versioned() {
    local tag=${TAG_NAME:-} version commit
    if [[ ! "$tag" =~ $TAG_PATTERN ]]; then
        error "tag '$tag' must be v<major>.<minor>.<patch>[-prerelease], with no build metadata"
        return 1
    fi
    version=${tag#v}
    if ! commit=$(git rev-parse --verify HEAD); then
        error "cannot read the checked-out commit"
        return 1
    fi
    build_and_push "." "${IMAGE_REPO}:docs-${version}" "$commit" "$version" "false"
}

publish_latest() {
    local commit release_tag release_commit version later_changes
    if ! git fetch --no-tags --quiet --depth=1 origin refs/heads/main; then
        error "cannot fetch origin's main branch"
        return 1
    fi
    if ! commit=$(git rev-parse --verify FETCH_HEAD); then
        error "cannot read origin's main commit"
        return 1
    fi
    if ! release_tag=$(gh api "repos/${GITHUB_REPO}/releases/latest" --jq '.tag_name // empty'); then
        error "cannot read the latest release from GitHub"
        return 1
    fi
    if [ -z "$release_tag" ]; then
        error "GitHub returned an empty latest release tag_name"
        return 1
    fi
    if [[ ! "$release_tag" =~ $RELEASE_TAG_PATTERN ]]; then
        error "latest release tag '$release_tag' must be v<major>.<minor>.<patch>"
        return 1
    fi
    if ! git fetch --no-tags --quiet --depth=1 origin "refs/tags/$release_tag"; then
        error "cannot fetch release tag '$release_tag' from origin"
        return 1
    fi
    if ! release_commit=$(git rev-parse --verify "FETCH_HEAD^{commit}"); then
        error "cannot resolve release tag '$release_tag' to a commit"
        return 1
    fi
    version=${release_tag#v}
    later_changes="true"
    if [ "$commit" = "$release_commit" ]; then
        later_changes="false"
    fi
    WORK_DIR=$(mktemp -d)
    if ! git archive "$commit" | tar -x -C "$WORK_DIR"; then
        error "cannot extract main commit $commit"
        return 1
    fi
    build_and_push "$WORK_DIR" "${IMAGE_REPO}:docs-latest" "$commit" "$version" "$later_changes"
}

[ $# -eq 1 ] || usage
case $1 in
    latest) publish_latest ;;
    versioned) publish_versioned ;;
    *) usage "unknown command: $1" ;;
esac
