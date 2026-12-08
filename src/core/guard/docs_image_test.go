package guard

// The Docs workflow's image logic lives in .github/docs/docs.sh (#914, #1059):
//
//   docs.sh versioned   Builds leodip/goiabada:docs-<version> from the checked-out tag after
//                       checking TAG_NAME against the Release workflow's pattern
//                       (v<major>.<minor>.<patch>[-prerelease]), passes docsVersion=<version>
//                       and docsLaterChanges=false, labels it with the commit built
//                       (org.opencontainers.image.revision), and pushes it only after the build
//                       succeeds.
//   docs.sh latest      Fetches origin's main head as it stands at that moment, asks GitHub's
//                       API for the latest release via gh (using GH_TOKEN), validates its
//                       tag_name against v<major>.<minor>.<patch>, fetches that tag from origin
//                       and follows it to its commit, passes docsVersion=<version> and
//                       docsLaterChanges=false when that commit is main's head or true otherwise,
//                       builds leodip/goiabada:docs-latest from main's head without reading any
//                       release value from the environment, labels it with main's head, and
//                       pushes it only after the build succeeds.
//
// These tests run the real script against a throwaway git repository with docker and gh replaced
// by stand-ins that record each call, build context files, labels, and build arguments, and copy
// a built image into the stub registry only on docker push.

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// docsScript is the docs image script, relative to the repository root.
const docsScript = ".github/docs/docs.sh"

// stubDocsDocker stands in for docker: build checks site/Dockerfile, parses -t/--tag, --label,
// --build-arg, and -f/--file, and stores the built image's guide content, revision label,
// dockerfile path, and version build arguments under $STUB/local/<ref>; push copies
// $STUB/local/<ref> to $STUB/registry/<ref>. Each call is logged to $STUB/log. $STUB/build-fails
// or $STUB/push-fails forces that subcommand to fail.
const stubDocsDocker = `#!/bin/bash
set -euo pipefail
{ printf 'docker'; printf ' %s' "$@"; echo; } >> "$STUB/log"
sub=${1:-}
shift || true
case "$sub" in
    build)
        if [ -e "$STUB/build-fails" ]; then
            echo "stub docker: build failed" >&2
            exit 1
        fi
        tags=()
        dockerfile=""
        revision=""
        docs_version=""
        docs_later_changes=""
        ctx=""
        while [ $# -gt 0 ]; do
            case "$1" in
                -t|--tag)
                    tags+=("$2")
                    shift 2
                    ;;
                --tag=*)
                    tags+=("${1#--tag=}")
                    shift
                    ;;
                -f|--file)
                    dockerfile="$2"
                    shift 2
                    ;;
                --file=*)
                    dockerfile="${1#--file=}"
                    shift
                    ;;
                --label)
                    kv="$2"
                    if [[ "$kv" == org.opencontainers.image.revision=* ]]; then
                        revision="${kv#org.opencontainers.image.revision=}"
                    fi
                    shift 2
                    ;;
                --label=*)
                    kv="${1#--label=}"
                    if [[ "$kv" == org.opencontainers.image.revision=* ]]; then
                        revision="${kv#org.opencontainers.image.revision=}"
                    fi
                    shift
                    ;;
                --build-arg)
                    kv="$2"
                    case "$kv" in
                        docsVersion=*)
                            docs_version="${kv#docsVersion=}"
                            ;;
                        docsLaterChanges=*)
                            docs_later_changes="${kv#docsLaterChanges=}"
                            ;;
                        *)
                            echo "stub docker build: unexpected build-arg $kv" >&2
                            exit 2
                            ;;
                    esac
                    shift 2
                    ;;
                --build-arg=*)
                    kv="${1#--build-arg=}"
                    case "$kv" in
                        docsVersion=*)
                            docs_version="${kv#docsVersion=}"
                            ;;
                        docsLaterChanges=*)
                            docs_later_changes="${kv#docsLaterChanges=}"
                            ;;
                        *)
                            echo "stub docker build: unexpected build-arg $kv" >&2
                            exit 2
                            ;;
                    esac
                    shift
                    ;;
                -*)
                    echo "stub docker build: unexpected option $1" >&2
                    exit 2
                    ;;
                *)
                    ctx="$1"
                    shift
                    ;;
            esac
        done
        if [ -z "$ctx" ] || [ -z "$dockerfile" ] || [ ${#tags[@]} -eq 0 ]; then
            echo "stub docker build: missing context, dockerfile, or tag" >&2
            exit 2
        fi
        if [ ! -f "$dockerfile" ]; then
            echo "stub docker build: dockerfile not found: $dockerfile (pwd=$PWD)" >&2
            exit 1
        fi
        guide_file="$ctx/site/guide.md"
        if [ ! -f "$guide_file" ]; then
            echo "stub docker build: guide not found: $guide_file (pwd=$PWD)" >&2
            exit 1
        fi
        for ref in "${tags[@]}"; do
            dest="$STUB/local/$ref"
            rm -rf "$dest"
            mkdir -p "$dest"
            cp "$guide_file" "$dest/guide.md"
            printf '%s\n' "$revision" > "$dest/revision"
            printf '%s\n' "$dockerfile" > "$dest/dockerfile"
            printf '%s\n' "$ctx" > "$dest/context"
            printf '%s\n' "$docs_version" > "$dest/docs_version"
            printf '%s\n' "$docs_later_changes" > "$dest/docs_later_changes"
        done
        ;;
    push)
        if [ -e "$STUB/push-fails" ]; then
            echo "stub docker: push failed" >&2
            exit 1
        fi
        ref=${1:-}
        if [ -z "$ref" ] || [ ! -d "$STUB/local/$ref" ]; then
            echo "stub docker push: image not built locally: $ref" >&2
            exit 1
        fi
        dest="$STUB/registry/$ref"
        rm -rf "$dest"
        mkdir -p "$(dirname "$dest")"
        cp -r "$STUB/local/$ref" "$dest"
        ;;
    *)
        echo "stub docker: unexpected subcommand $sub" >&2
        exit 64
        ;;
esac
`

// stubDocsGH stands in for gh: requires GH_TOKEN, accepts `gh api repos/leodip/goiabada/releases/latest`
// with an optional --jq/-q selector, and answers from $STUB/gh-latest-tag (and $STUB/gh-latest-title
// for .name, so asking for the release title instead of tag_name is caught). Each call is logged to
// $STUB/log. $STUB/gh-fails forces gh to fail.
const stubDocsGH = `#!/bin/bash
set -euo pipefail
{ printf 'gh'; printf ' %s' "$@"; echo; } >> "$STUB/log"
if [ -z "${GH_TOKEN:-}" ]; then
    echo "stub gh: GH_TOKEN is not set" >&2
    exit 1
fi
if [ -e "$STUB/gh-fails" ]; then
    echo "stub gh: api call failed" >&2
    exit 1
fi
sub=${1:-}
shift || true
if [ "$sub" != "api" ]; then
    echo "stub gh: unexpected subcommand $sub" >&2
    exit 64
fi
endpoint=""
jq_expr=""
while [ $# -gt 0 ]; do
    case "$1" in
        -q|--jq)
            jq_expr="$2"
            shift 2
            ;;
        --jq=*)
            jq_expr="${1#--jq=}"
            shift
            ;;
        -*)
            echo "stub gh: unexpected option $1" >&2
            exit 2
            ;;
        *)
            if [ -n "$endpoint" ]; then
                echo "stub gh: unexpected extra argument $1" >&2
                exit 2
            fi
            endpoint="$1"
            shift
            ;;
    esac
done
if [ "$endpoint" != "repos/leodip/goiabada/releases/latest" ] && [ "$endpoint" != "/repos/leodip/goiabada/releases/latest" ]; then
    echo "stub gh: unexpected endpoint $endpoint" >&2
    exit 2
fi
if [ ! -e "$STUB/gh-latest-tag" ]; then
    echo "stub gh: no latest release configured" >&2
    exit 1
fi
case "$jq_expr" in
    .tag_name|".tag_name // empty")
        cat "$STUB/gh-latest-tag"
        ;;
    .name|".name // empty")
        cat "$STUB/gh-latest-title"
        ;;
    "")
        tag=$(cat "$STUB/gh-latest-tag")
        title=$(cat "$STUB/gh-latest-title")
        printf '{"tag_name":"%s","name":"%s"}\n' "$tag" "$title"
        ;;
    *)
        echo "stub gh: unsupported jq expression: $jq_expr" >&2
        exit 2
        ;;
esac
`

// docsFixture holds a throwaway git repository (origin bare repo, author clone, and a checkout
// directory the script runs in) paired with the stub docker registry.
type docsFixture struct {
	origin   string
	author   string
	checkout string
	stub     string
}

// docsImage is what the stub registry holds for one image reference after one or more runs.
type docsImage struct {
	present          bool
	guide            string
	revision         string
	dockerfile       string
	docsVersion      string
	docsLaterChanges string
}

// docsRun is one execution of docs.sh: whether it succeeded, its exit code, combined output,
// logged docker and gh calls, and the summary written to GITHUB_STEP_SUMMARY.
type docsRun struct {
	ok       bool
	exitCode int
	out      string
	calls    []string
	summary  string
}

func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "git", args...)
	cmd.Dir = dir
	cmd.Env = append(gitEnvironment(dir),
		"GIT_AUTHOR_NAME=Test Author",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Test Author",
		"GIT_COMMITTER_EMAIL=test@example.com",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_NOSYSTEM=1",
	)
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "git %v in %s failed:\n%s", args, dir, out)
	return strings.TrimSpace(string(out))
}

// newDocsFixture creates a bare origin repository with a main branch, an author working clone for
// creating commits and tags, and a stub docker directory.
func newDocsFixture(t *testing.T) *docsFixture {
	t.Helper()
	root := t.TempDir()
	origin := filepath.Join(root, "origin.git")
	author := filepath.Join(root, "author")
	stub := filepath.Join(root, "stub")

	runGit(t, root, "init", "--bare", "-b", "main", origin)
	runGit(t, root, "clone", origin, author)

	bin := filepath.Join(stub, "bin")
	require.NoError(t, os.MkdirAll(bin, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(bin, "docker"), []byte(stubDocsDocker), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(bin, "gh"), []byte(stubDocsGH), 0o755))

	return &docsFixture{
		origin: origin,
		author: author,
		stub:   stub,
	}
}

// commitMain writes site/Dockerfile and site/guide.md with guideContent on main, commits, pushes
// to origin, and returns the full commit SHA.
func (f *docsFixture) commitMain(t *testing.T, message, guideContent string) string {
	t.Helper()
	siteDir := filepath.Join(f.author, "site")
	require.NoError(t, os.MkdirAll(siteDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(siteDir, "Dockerfile"), []byte("FROM scratch\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(siteDir, "guide.md"), []byte(guideContent), 0o600))
	runGit(t, f.author, "add", "site/Dockerfile", "site/guide.md")
	runGit(t, f.author, "commit", "-m", message)
	sha := runGit(t, f.author, "rev-parse", "HEAD")
	runGit(t, f.author, "push", "origin", "main")
	return sha
}

// tag creates an annotated tag at the given commit and pushes it to origin, returning the tag
// object's SHA (distinct from commit).
func (f *docsFixture) tag(t *testing.T, name, commit string) string {
	t.Helper()
	runGit(t, f.author, "tag", "-a", name, "-m", "Release "+name, commit)
	runGit(t, f.author, "push", "origin", "refs/tags/"+name)
	return runGit(t, f.author, "rev-parse", "refs/tags/"+name)
}

// setLatestRelease configures the stub gh CLI to return tag as the latest release's tag_name
// (and "Release <version>" as its title).
func (f *docsFixture) setLatestRelease(t *testing.T, tag string) {
	t.Helper()
	tagBytes := []byte(tag)
	if tag != "" && !strings.HasSuffix(tag, "\n") {
		tagBytes = append(tagBytes, '\n')
	}
	require.NoError(t, os.WriteFile(filepath.Join(f.stub, "gh-latest-tag"), tagBytes, 0o600))
	title := "Release " + strings.TrimPrefix(tag, "v") + "\n"
	require.NoError(t, os.WriteFile(filepath.Join(f.stub, "gh-latest-title"), []byte(title), 0o600))
}

// rewindMain force-updates origin's main branch to commit.
func (f *docsFixture) rewindMain(t *testing.T, commit string) {
	t.Helper()
	runGit(t, f.author, "push", "--force", "origin", commit+":refs/heads/main")
}

// checkoutRef creates a fresh shallow checkout of ref (branch or tag) from origin using file://
// with --no-tags, mimicking actions/checkout's default depth-1 checkout, and sets f.checkout to it.
func (f *docsFixture) checkoutRef(t *testing.T, ref string) string {
	t.Helper()
	dir := t.TempDir()
	runGit(t, dir, "clone", "--depth=1", "--no-tags", "--branch", ref, "file://"+f.origin, dir)
	f.checkout = dir
	return dir
}

// run executes the real docs.sh script in f.checkout with the given arguments and extra env vars.
func (f *docsFixture) run(t *testing.T, env []string, args ...string) docsRun {
	t.Helper()
	require.NotEmpty(t, f.checkout, "checkoutRef must be called before run")
	logFile := filepath.Join(f.stub, "log")
	require.NoError(t, os.RemoveAll(logFile))

	summaryFile := filepath.Join(t.TempDir(), "summary.md")
	scriptPath := filepath.Join(filepath.Dir(SourceRoot(t)), docsScript)

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, scriptPath, args...)
	cmd.Dir = f.checkout
	cmd.WaitDelay = time.Second
	baseEnv := []string{
		"PATH=" + filepath.Join(f.stub, "bin") + ":" + os.Getenv("PATH"),
		"STUB=" + f.stub,
		"HOME=" + f.stub,
		"TMPDIR=" + t.TempDir(),
		"GITHUB_STEP_SUMMARY=" + summaryFile,
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_NOSYSTEM=1",
	}
	hasGHToken := false
	for _, kv := range env {
		if strings.HasPrefix(kv, "GH_TOKEN=") {
			hasGHToken = true
			break
		}
	}
	if !hasGHToken {
		baseEnv = append(baseEnv, "GH_TOKEN=stub-gh-token")
	}
	baseEnv = append(baseEnv, env...)
	cmd.Env = baseEnv

	out, err := cmd.CombinedOutput()
	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if assert.ErrorAs(t, err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = -1
		}
	}
	res := docsRun{
		ok:       err == nil,
		exitCode: exitCode,
		out:      string(out),
	}
	if logBytes, readErr := os.ReadFile(logFile); readErr == nil {
		trimmed := strings.TrimRight(string(logBytes), "\n")
		if trimmed != "" {
			res.calls = strings.Split(trimmed, "\n")
		}
	}
	if summaryBytes, readErr := os.ReadFile(summaryFile); readErr == nil {
		res.summary = string(summaryBytes)
	}
	return res
}

// registryImage reads the image state published to the stub registry for ref.
func (f *docsFixture) registryImage(t *testing.T, ref string) docsImage {
	t.Helper()
	dir := filepath.Join(f.stub, "registry", filepath.FromSlash(ref))
	if _, err := os.Stat(dir); os.IsNotExist(err) {
		return docsImage{}
	}
	guide, err := os.ReadFile(filepath.Join(dir, "guide.md"))
	require.NoError(t, err)
	rev, err := os.ReadFile(filepath.Join(dir, "revision"))
	require.NoError(t, err)
	df, err := os.ReadFile(filepath.Join(dir, "dockerfile"))
	require.NoError(t, err)
	docsVer, err := os.ReadFile(filepath.Join(dir, "docs_version"))
	require.NoError(t, err)
	docsLater, err := os.ReadFile(filepath.Join(dir, "docs_later_changes"))
	require.NoError(t, err)
	return docsImage{
		present:          true,
		guide:            string(guide),
		revision:         strings.TrimSpace(string(rev)),
		dockerfile:       strings.TrimSpace(string(df)),
		docsVersion:      strings.TrimSpace(string(docsVer)),
		docsLaterChanges: strings.TrimSpace(string(docsLater)),
	}
}

func (f *docsFixture) setFail(t *testing.T, name string, fail bool) {
	t.Helper()
	p := filepath.Join(f.stub, name)
	if fail {
		require.NoError(t, os.WriteFile(p, []byte("1\n"), 0o600))
	} else {
		require.NoError(t, os.RemoveAll(p))
	}
}

func (r docsRun) pushes() []string {
	var out []string
	for _, c := range r.calls {
		if rest, ok := strings.CutPrefix(c, "docker push "); ok {
			out = append(out, rest)
		}
	}
	return out
}

func (r docsRun) builds() []string {
	var out []string
	for _, c := range r.calls {
		if rest, ok := strings.CutPrefix(c, "docker build "); ok {
			out = append(out, rest)
		}
	}
	return out
}

func (r docsRun) dockerCalls() []string {
	var out []string
	for _, c := range r.calls {
		if strings.HasPrefix(c, "docker ") {
			out = append(out, c)
		}
	}
	return out
}

func (r docsRun) ghCalls() []string {
	var out []string
	for _, c := range r.calls {
		if strings.HasPrefix(c, "gh ") {
			out = append(out, c)
		}
	}
	return out
}

// The script must be committed executable so the Docs workflow can run it directly by its path.
func TestDocsScript_IsExecutable(t *testing.T) {
	scriptPath := filepath.Join(filepath.Dir(SourceRoot(t)), docsScript)
	info, err := os.Stat(scriptPath)
	require.NoError(t, err, "%s must exist", docsScript)
	assert.NotZero(t, info.Mode()&0o111, "%s must have the execute bit set", docsScript)
}

// The issue's scenario (#914, #1059): main holds a corrected guide while the release tag sits on
// the older commit. Publishing the release runs both builds, in either order: docs-<version> holds
// the tag's guide with docsVersion=<version> and no later changes, docs-latest holds main's
// corrected guide with docsVersion=<version> and later changes, each label names the commit built,
// and docs-latest never receives the tag's older docs.
func TestDocsScript_IssueScenario_EitherOrder(t *testing.T) {
	for _, tc := range []struct {
		name  string
		order []string
	}{
		{name: "versioned then latest", order: []string{"versioned", "latest"}},
		{name: "latest then versioned", order: []string{"latest", "versioned"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDocsFixture(t)
			tagCommit := f.commitMain(t, "release commit", "old guide text\n")
			f.tag(t, "v1.12.0", tagCommit)
			f.setLatestRelease(t, "v1.12.0")
			mainCommit := f.commitMain(t, "fix guide on main", "corrected guide text\n")

			// A release workflow checks out the release tag (older commit).
			f.checkoutRef(t, "v1.12.0")

			for _, mode := range tc.order {
				var env []string
				if mode == "versioned" {
					env = []string{"TAG_NAME=v1.12.0"}
				}
				res := f.run(t, env, mode)
				require.True(t, res.ok, "%s failed:\n%s", mode, res.out)
				if mode == "versioned" {
					assert.Equal(t, []string{"leodip/goiabada:docs-1.12.0"}, res.pushes(),
						"versioned must push only docs-<version>, never docs-latest")
					assert.Empty(t, res.ghCalls(), "versioned must not call gh")
					assert.Contains(t, res.summary, "leodip/goiabada:docs-1.12.0")
					assert.Contains(t, res.summary, tagCommit)
				} else {
					assert.Equal(t, []string{"leodip/goiabada:docs-latest"}, res.pushes())
					assert.Len(t, res.ghCalls(), 1, "latest must ask GitHub for the latest release once")
					assert.Contains(t, res.summary, "leodip/goiabada:docs-latest")
					assert.Contains(t, res.summary, mainCommit)
				}
			}

			versioned := f.registryImage(t, "leodip/goiabada:docs-1.12.0")
			require.True(t, versioned.present, "docs-1.12.0 was not pushed")
			assert.Equal(t, "old guide text\n", versioned.guide)
			assert.Equal(t, tagCommit, versioned.revision)
			assert.Equal(t, "site/Dockerfile", versioned.dockerfile)
			assert.Equal(t, "1.12.0", versioned.docsVersion)
			assert.Equal(t, "false", versioned.docsLaterChanges)

			latest := f.registryImage(t, "leodip/goiabada:docs-latest")
			require.True(t, latest.present, "docs-latest was not pushed")
			assert.Equal(t, "corrected guide text\n", latest.guide)
			assert.Equal(t, mainCommit, latest.revision)
			assert.Equal(t, "site/Dockerfile", latest.dockerfile)
			assert.Equal(t, "1.12.0", latest.docsVersion)
			assert.Equal(t, "true", latest.docsLaterChanges)
		})
	}
}

// A docs-latest run started from a checkout of an older commit builds main's head as it stands
// when the run starts. When main advances, the next run builds the newer head; when main is
// deliberately rewound, the next run follows the rewind.
func TestDocsScript_LatestReadsMainAtRunsTurn(t *testing.T) {
	f := newDocsFixture(t)
	olderCommit := f.commitMain(t, "older", "guide v1\n")
	f.tag(t, "v1.11.0", olderCommit)
	f.setLatestRelease(t, "v1.11.0")
	secondCommit := f.commitMain(t, "second", "guide v2\n")

	// Start from a checkout pinned at the older tag, as a re-run or manual run on a tag is.
	f.checkoutRef(t, "v1.11.0")

	firstRun := f.run(t, nil, "latest")
	require.True(t, firstRun.ok, "first latest failed:\n%s", firstRun.out)
	img := f.registryImage(t, "leodip/goiabada:docs-latest")
	require.True(t, img.present)
	assert.Equal(t, "guide v2\n", img.guide)
	assert.Equal(t, secondCommit, img.revision)
	assert.Equal(t, "1.11.0", img.docsVersion)
	assert.Equal(t, "true", img.docsLaterChanges)
	assert.Contains(t, firstRun.summary, secondCommit)

	// main moves forward; the next run builds the new head even from the older checkout.
	thirdCommit := f.commitMain(t, "third", "guide v3\n")
	secondRun := f.run(t, nil, "latest")
	require.True(t, secondRun.ok, "second latest failed:\n%s", secondRun.out)
	img = f.registryImage(t, "leodip/goiabada:docs-latest")
	require.True(t, img.present)
	assert.Equal(t, "guide v3\n", img.guide)
	assert.Equal(t, thirdCommit, img.revision)
	assert.Equal(t, "1.11.0", img.docsVersion)
	assert.Equal(t, "true", img.docsLaterChanges)
	assert.Contains(t, secondRun.summary, thirdCommit)

	// A deliberate rewind of main is followed on the next run.
	f.rewindMain(t, secondCommit)
	rewindRun := f.run(t, nil, "latest")
	require.True(t, rewindRun.ok, "rewind latest failed:\n%s", rewindRun.out)
	img = f.registryImage(t, "leodip/goiabada:docs-latest")
	require.True(t, img.present)
	assert.Equal(t, "guide v2\n", img.guide)
	assert.Equal(t, secondCommit, img.revision)
	assert.Equal(t, "1.11.0", img.docsVersion)
	assert.Equal(t, "true", img.docsLaterChanges)
}

// A prerelease gets its versioned image under its own version with no later changes and does not
// write docs-latest or call gh.
func TestDocsScript_PrereleaseGetsVersionedImage(t *testing.T) {
	for _, tag := range []string{"v1.12.0-rc1", "v1.12.0-beta.2"} {
		t.Run(tag, func(t *testing.T) {
			f := newDocsFixture(t)
			rcCommit := f.commitMain(t, "rc commit", "rc guide\n")
			f.tag(t, tag, rcCommit)
			f.checkoutRef(t, tag)

			res := f.run(t, []string{"TAG_NAME=" + tag}, "versioned")
			require.True(t, res.ok, "versioned failed for %s:\n%s", tag, res.out)

			wantVersion := strings.TrimPrefix(tag, "v")
			wantRef := "leodip/goiabada:docs-" + wantVersion
			assert.Equal(t, []string{wantRef}, res.pushes())
			assert.Empty(t, res.ghCalls(), "versioned prerelease must not call gh")

			img := f.registryImage(t, wantRef)
			require.True(t, img.present)
			assert.Equal(t, "rc guide\n", img.guide)
			assert.Equal(t, rcCommit, img.revision)
			assert.Equal(t, wantVersion, img.docsVersion)
			assert.Equal(t, "false", img.docsLaterChanges)
			assert.False(t, f.registryImage(t, "leodip/goiabada:docs-latest").present,
				"versioned prerelease must not touch docs-latest")
		})
	}
}

// docs-latest reads the latest release's tag_name from GitHub, fetches that annotated tag from
// origin (which the shallow checkout does not hold), follows it to its commit, and passes
// docsLaterChanges=false when main's head is that commit and true once main moves on, while keeping
// the built content and revision label at main's head.
func TestDocsScript_LatestMatchesAnnotatedReleaseTagWithoutLocalTags(t *testing.T) {
	f := newDocsFixture(t)
	releaseCommit := f.commitMain(t, "release commit", "release guide\n")
	tagObj := f.tag(t, "v1.13.0", releaseCommit)
	require.NotEqual(t, releaseCommit, tagObj, "release tag must be an annotated tag object")
	f.setLatestRelease(t, "v1.13.0")

	f.checkoutRef(t, "main")
	require.Empty(t, runGit(t, f.checkout, "tag", "-l"), "checkout must hold no local tags")

	// When main's head is the annotated release tag's commit, docsLaterChanges is false.
	atRelease := f.run(t, nil, "latest")
	require.True(t, atRelease.ok, "latest at release commit failed:\n%s", atRelease.out)
	assert.Equal(t, []string{"leodip/goiabada:docs-latest"}, atRelease.pushes())
	assert.Empty(t, runGit(t, f.checkout, "tag", "-l"), "reading the tag must not add local tags")

	img := f.registryImage(t, "leodip/goiabada:docs-latest")
	require.True(t, img.present)
	assert.Equal(t, "release guide\n", img.guide)
	assert.Equal(t, releaseCommit, img.revision)
	assert.Equal(t, "1.13.0", img.docsVersion)
	assert.Equal(t, "false", img.docsLaterChanges)

	// Once main advances past the release, docsLaterChanges becomes true while the image's content
	// and revision label stay at main's new head, not the release tag's commit.
	laterCommit := f.commitMain(t, "post-release docs update", "later guide\n")
	afterRelease := f.run(t, nil, "latest")
	require.True(t, afterRelease.ok, "latest past release commit failed:\n%s", afterRelease.out)
	assert.Equal(t, []string{"leodip/goiabada:docs-latest"}, afterRelease.pushes())

	img = f.registryImage(t, "leodip/goiabada:docs-latest")
	require.True(t, img.present)
	assert.Equal(t, "later guide\n", img.guide)
	assert.Equal(t, laterCommit, img.revision)
	assert.Equal(t, "1.13.0", img.docsVersion)
	assert.Equal(t, "true", img.docsLaterChanges)
}

// When gh fails, returns an empty answer, returns a tag name outside v<major>.<minor>.<patch>
// (a prerelease, a release title, or shell syntax included), or names a tag whose commit cannot be
// read from origin, docs-latest fails with an error annotation before anything is built or pushed,
// executes nothing from the answer, writes no summary, and leaves any published docs-latest intact.
func TestDocsScript_LatestRefusesBadOrMissingRelease(t *testing.T) {
	f := newDocsFixture(t)
	releaseCommit := f.commitMain(t, "release", "good guide\n")
	f.tag(t, "v1.13.0", releaseCommit)
	f.setLatestRelease(t, "v1.13.0")
	f.checkoutRef(t, "main")

	// Create a real prerelease tag on origin so refusal proves RELEASE_TAG_PATTERN rejected it
	// rather than git fetch failing on an absent tag.
	f.tag(t, "v1.14.0-rc1", releaseCommit)

	// Create a tag pointing to a blob (not a commit) on origin so git fetch succeeds but resolving
	// it to a commit fails.
	blobSHA := runGit(t, f.author, "rev-parse", "HEAD:site/guide.md")
	runGit(t, f.author, "tag", "-a", "v1.13.1", "-m", "non-commit tag", blobSHA)
	runGit(t, f.author, "push", "origin", "refs/tags/v1.13.1")

	// Publish a valid docs-latest first so we verify failures leave it untouched.
	initial := f.run(t, nil, "latest")
	require.True(t, initial.ok, "initial latest failed:\n%s", initial.out)

	// Advance main so a mistaken build would change the registry's guide and revision.
	f.commitMain(t, "later", "newer guide\n")

	sentinel := filepath.Join(t.TempDir(), "executed")

	cases := []struct {
		name   string
		ghFail bool
		tag    string
	}{
		{name: "gh fails", ghFail: true, tag: "v1.13.0"},
		{name: "empty answer", tag: ""},
		{name: "prerelease tag", tag: "v1.14.0-rc1"},
		{name: "release title instead of tag", tag: "Release 1.13.0"},
		{name: "missing v prefix", tag: "1.13.0"},
		{name: "missing patch", tag: "v1.13"},
		{name: "build metadata", tag: "v1.13.0+build.1"},
		{name: "shell syntax with IFS", tag: "v1;touch${IFS}" + sentinel},
		{name: "command substitution", tag: "v1.13.0$(touch " + sentinel + ")"},
		{name: "newline with shell payload", tag: "v1.13.0\ntouch " + sentinel},
		{name: "trailing space", tag: "v1.13.0 "},
		{name: "tag missing from origin", tag: "v9.9.9"},
		{name: "tag pointing to non-commit object", tag: "v1.13.1"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f.setFail(t, "gh-fails", tc.ghFail)
			defer f.setFail(t, "gh-fails", false)
			f.setLatestRelease(t, tc.tag)

			res := f.run(t, nil, "latest")
			assert.False(t, res.ok, "bad/missing release %q unexpectedly succeeded:\n%s", tc.tag, res.out)
			assert.Empty(t, res.dockerCalls(), "refused release must neither build nor push")
			assert.Empty(t, res.summary, "refused release must not write a summary")
			assert.Contains(t, res.out, "::error::")
			_, statErr := os.Stat(sentinel)
			assert.True(t, os.IsNotExist(statErr), "part of the gh answer was executed")

			img := f.registryImage(t, "leodip/goiabada:docs-latest")
			require.True(t, img.present, "previously published docs-latest must remain in registry")
			assert.Equal(t, "good guide\n", img.guide)
			assert.Equal(t, releaseCommit, img.revision)
			assert.Equal(t, "1.13.0", img.docsVersion)
			assert.Equal(t, "false", img.docsLaterChanges)
		})
	}
}

// Refused tags: shell syntax, build metadata, and tags outside v<major>.<minor>.<patch>[-prerelease]
// each fail with nothing built, nothing pushed, and no part of the tag executed.
func TestDocsScript_RefusedTagsBuildAndPushNothing(t *testing.T) {
	f := newDocsFixture(t)
	c1 := f.commitMain(t, "initial", "guide\n")
	f.tag(t, "v1.0.0", c1)
	f.checkoutRef(t, "v1.0.0")

	sentinel := filepath.Join(t.TempDir(), "executed")

	cases := []struct {
		name string
		env  []string
	}{
		{name: "shell syntax with IFS", env: []string{"TAG_NAME=v1;cmd${IFS}arg"}},
		{name: "shell command injection", env: []string{"TAG_NAME=v1.0.0;touch${IFS}" + sentinel}},
		{name: "command substitution", env: []string{"TAG_NAME=v1.0.0-$(touch " + sentinel + ")"}},
		{name: "build metadata", env: []string{"TAG_NAME=v1.6.0+build.3"}},
		{name: "missing v prefix", env: []string{"TAG_NAME=1.12.0"}},
		{name: "missing patch", env: []string{"TAG_NAME=v1.12"}},
		{name: "trailing dash", env: []string{"TAG_NAME=v1.12.0-"}},
		{name: "newline with shell payload", env: []string{"TAG_NAME=v1.12.0\ntouch " + sentinel}},
		{name: "trailing newline", env: []string{"TAG_NAME=v1.12.0\n"}},
		{name: "trailing space", env: []string{"TAG_NAME=v1.12.0 "}},
		{name: "leading space", env: []string{"TAG_NAME= v1.12.0"}},
		{name: "colon in tag", env: []string{"TAG_NAME=v1.12.0:latest"}},
		{name: "slash in tag", env: []string{"TAG_NAME=v1.12.0/evil"}},
		{name: "empty TAG_NAME", env: []string{"TAG_NAME="}},
		{name: "unset TAG_NAME", env: nil},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := f.run(t, tc.env, "versioned")
			assert.False(t, res.ok, "bad tag %v unexpectedly succeeded:\n%s", tc.env, res.out)
			assert.Empty(t, res.calls, "refused tag must neither build nor push")
			assert.Empty(t, res.summary, "refused tag must not write a summary")
			assert.Contains(t, res.out, "::error::")
			_, statErr := os.Stat(sentinel)
			assert.True(t, os.IsNotExist(statErr), "part of the tag was executed")
		})
	}
}

// Asked to refresh docs-latest, the script reads no tag name from the environment: even with a
// hostile TAG_NAME in its environment, it reads the latest release from GitHub, builds main, and
// pushes docs-latest, executing nothing from TAG_NAME.
func TestDocsScript_LatestIgnoresBadTagInEnvironment(t *testing.T) {
	f := newDocsFixture(t)
	c1 := f.commitMain(t, "initial", "old\n")
	f.tag(t, "v1.0.0", c1)
	f.setLatestRelease(t, "v1.0.0")
	mainCommit := f.commitMain(t, "update", "fresh main guide\n")
	f.checkoutRef(t, "v1.0.0")

	sentinel := filepath.Join(t.TempDir(), "executed")
	res := f.run(t, []string{"TAG_NAME=v1;touch${IFS}" + sentinel}, "latest")
	require.True(t, res.ok, "latest failed with bad TAG_NAME in env:\n%s", res.out)
	assert.Equal(t, []string{"leodip/goiabada:docs-latest"}, res.pushes())

	img := f.registryImage(t, "leodip/goiabada:docs-latest")
	require.True(t, img.present)
	assert.Equal(t, "fresh main guide\n", img.guide)
	assert.Equal(t, mainCommit, img.revision)
	assert.Equal(t, "1.0.0", img.docsVersion)
	assert.Equal(t, "true", img.docsLaterChanges)

	_, statErr := os.Stat(sentinel)
	assert.True(t, os.IsNotExist(statErr), "TAG_NAME must never be executed")
}

// A failed build pushes no tag and leaves any previously published image untouched.
func TestDocsScript_FailedBuildPushesNothing(t *testing.T) {
	for _, tc := range []struct {
		name string
		mode string
		env  []string
		ref  string
	}{
		{name: "versioned", mode: "versioned", env: []string{"TAG_NAME=v1.12.0"}, ref: "leodip/goiabada:docs-1.12.0"},
		{name: "latest", mode: "latest", env: nil, ref: "leodip/goiabada:docs-latest"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDocsFixture(t)
			c1 := f.commitMain(t, "initial", "guide v1\n")
			f.tag(t, "v1.12.0", c1)
			f.setLatestRelease(t, "v1.12.0")
			f.checkoutRef(t, "v1.12.0")

			// Publish an initial image, then advance main and fail the next build.
			first := f.run(t, tc.env, tc.mode)
			require.True(t, first.ok, "initial %s failed:\n%s", tc.mode, first.out)
			f.commitMain(t, "broken change", "broken guide\n")

			f.setFail(t, "build-fails", true)
			res := f.run(t, tc.env, tc.mode)
			assert.False(t, res.ok, "failed build unexpectedly succeeded:\n%s", res.out)
			assert.Len(t, res.builds(), 1, "expected one docker build attempt")
			assert.Empty(t, res.pushes(), "failed build must push nothing")
			assert.Empty(t, res.summary, "failed build must not write a summary")

			img := f.registryImage(t, tc.ref)
			require.True(t, img.present, "previously published image should remain in registry")
			assert.Equal(t, "guide v1\n", img.guide, "previously published image must remain untouched")
			assert.Equal(t, c1, img.revision)
		})
	}
}

// When origin/main cannot be read, latest fails before any gh or docker call.
func TestDocsScript_UnreadableMainFailsBeforeBuild(t *testing.T) {
	f := newDocsFixture(t)
	c1 := f.commitMain(t, "initial", "guide v1\n")
	f.tag(t, "v1.12.0", c1)
	f.setLatestRelease(t, "v1.12.0")
	f.checkoutRef(t, "v1.12.0")

	// Point origin at a nonexistent path so fetching main fails.
	runGit(t, f.checkout, "remote", "set-url", "origin", filepath.Join(t.TempDir(), "missing.git"))

	res := f.run(t, nil, "latest")
	assert.False(t, res.ok, "unreadable main unexpectedly succeeded:\n%s", res.out)
	assert.Empty(t, res.calls, "unreadable main must fail before any gh or docker call")
	assert.Empty(t, res.summary, "failed refresh must not write a summary")
	assert.Contains(t, res.out, "::error::")
}

// A failed push fails the run and does not report a published summary.
func TestDocsScript_FailedPushFailsRunWithoutSummary(t *testing.T) {
	f := newDocsFixture(t)
	c1 := f.commitMain(t, "initial", "guide v1\n")
	f.tag(t, "v1.12.0", c1)
	f.setLatestRelease(t, "v1.12.0")
	f.checkoutRef(t, "v1.12.0")

	f.setFail(t, "push-fails", true)
	res := f.run(t, nil, "latest")
	assert.False(t, res.ok, "failed push unexpectedly succeeded:\n%s", res.out)
	assert.Len(t, res.builds(), 1)
	assert.Len(t, res.pushes(), 1)
	assert.Empty(t, res.summary, "failed push must not write a published summary")
	assert.False(t, f.registryImage(t, "leodip/goiabada:docs-latest").present)
}

// Fixture git commands ignore the parent environment's global git signing configuration.
func TestDocsScript_FixtureIgnoresParentGitSigningConfig(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "gitconfig")
	require.NoError(t, os.WriteFile(cfg, []byte("[commit]\n\tgpgsign = true\n[tag]\n\tgpgSign = true\n[gpg]\n\tprogram = /nonexistent/gpg\n"), 0o600))
	t.Setenv("GIT_CONFIG_GLOBAL", cfg)

	f := newDocsFixture(t)
	c1 := f.commitMain(t, "initial", "guide v1\n")
	f.tag(t, "v1.0.0", c1)
	f.checkoutRef(t, "v1.0.0")

	res := f.run(t, []string{"TAG_NAME=v1.0.0"}, "versioned")
	require.True(t, res.ok, "versioned failed:\n%s", res.out)
	assert.Equal(t, []string{"leodip/goiabada:docs-1.0.0"}, res.pushes())
}

// Usage errors exit 2 with nothing built or pushed.
func TestDocsScript_UsageErrors(t *testing.T) {
	f := newDocsFixture(t)
	c1 := f.commitMain(t, "initial", "guide\n")
	f.tag(t, "v1.0.0", c1)
	f.checkoutRef(t, "v1.0.0")

	for _, tc := range []struct {
		name string
		args []string
	}{
		{name: "no args", args: nil},
		{name: "unknown mode", args: []string{"bogus"}},
		{name: "too many args", args: []string{"latest", "extra"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := f.run(t, nil, tc.args...)
			assert.False(t, res.ok)
			assert.Equal(t, 2, res.exitCode)
			assert.Empty(t, res.calls)
		})
	}
}
