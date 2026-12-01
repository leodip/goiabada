package guard

// The Docs workflow's image logic lives in .github/docs/docs.sh (#914):
//
//   docs.sh versioned   Builds leodip/goiabada:docs-<version> from the checked-out tag after
//                       checking TAG_NAME against the Release workflow's pattern
//                       (v<major>.<minor>.<patch>[-prerelease]), labels it with the commit built
//                       (org.opencontainers.image.revision), and pushes it only after the build
//                       succeeds.
//   docs.sh latest      Fetches origin's main head as it stands at that moment, builds
//                       leodip/goiabada:docs-latest from that commit without reading any release
//                       value from the environment, labels it with that commit, and pushes it
//                       only after the build succeeds.
//
// These tests run the real script against a throwaway git repository with docker replaced by a
// stand-in that records each build's context files, labels, and flags, and copies a built image
// into its registry only on docker push.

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
// and -f/--file, and stores the built image's guide content, revision label, and dockerfile path
// under $STUB/local/<ref>; push copies $STUB/local/<ref> to $STUB/registry/<ref>. Each call is
// logged to $STUB/log. $STUB/build-fails or $STUB/push-fails forces that subcommand to fail.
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
	present    bool
	guide      string
	revision   string
	dockerfile string
}

// docsRun is one execution of docs.sh: whether it succeeded, its exit code, combined output,
// logged docker calls, and the summary written to GITHUB_STEP_SUMMARY.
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

// tag creates a tag at the given commit and pushes it to origin.
func (f *docsFixture) tag(t *testing.T, name, commit string) {
	t.Helper()
	runGit(t, f.author, "tag", name, commit)
	runGit(t, f.author, "push", "origin", "refs/tags/"+name)
}

// rewindMain force-updates origin's main branch to commit.
func (f *docsFixture) rewindMain(t *testing.T, commit string) {
	t.Helper()
	runGit(t, f.author, "push", "--force", "origin", commit+":refs/heads/main")
}

// checkoutRef creates a fresh shallow checkout of ref (branch or tag) from origin using file://,
// mimicking actions/checkout's default depth-1 checkout, and sets f.checkout to it.
func (f *docsFixture) checkoutRef(t *testing.T, ref string) string {
	t.Helper()
	dir := t.TempDir()
	runGit(t, dir, "clone", "--depth=1", "--branch", ref, "file://"+f.origin, dir)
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
	cmd.Env = append([]string{
		"PATH=" + filepath.Join(f.stub, "bin") + ":" + os.Getenv("PATH"),
		"STUB=" + f.stub,
		"HOME=" + f.stub,
		"TMPDIR=" + t.TempDir(),
		"GITHUB_STEP_SUMMARY=" + summaryFile,
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_NOSYSTEM=1",
	}, env...)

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
	return docsImage{
		present:    true,
		guide:      string(guide),
		revision:   strings.TrimSpace(string(rev)),
		dockerfile: strings.TrimSpace(string(df)),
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

// The script must be committed executable so the Docs workflow can run it directly by its path.
func TestDocsScript_IsExecutable(t *testing.T) {
	scriptPath := filepath.Join(filepath.Dir(SourceRoot(t)), docsScript)
	info, err := os.Stat(scriptPath)
	require.NoError(t, err, "%s must exist", docsScript)
	assert.NotZero(t, info.Mode()&0o111, "%s must have the execute bit set", docsScript)
}

// The issue's scenario (#914): main holds a corrected guide while the release tag sits on the
// older commit. Publishing the release runs both builds, in either order: docs-<version> holds
// the tag's guide, docs-latest holds main's corrected guide, each label names the commit built,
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
					assert.Contains(t, res.summary, "leodip/goiabada:docs-1.12.0")
					assert.Contains(t, res.summary, tagCommit)
				} else {
					assert.Equal(t, []string{"leodip/goiabada:docs-latest"}, res.pushes())
					assert.Contains(t, res.summary, "leodip/goiabada:docs-latest")
					assert.Contains(t, res.summary, mainCommit)
				}
			}

			versioned := f.registryImage(t, "leodip/goiabada:docs-1.12.0")
			require.True(t, versioned.present, "docs-1.12.0 was not pushed")
			assert.Equal(t, "old guide text\n", versioned.guide)
			assert.Equal(t, tagCommit, versioned.revision)
			assert.Equal(t, "site/Dockerfile", versioned.dockerfile)

			latest := f.registryImage(t, "leodip/goiabada:docs-latest")
			require.True(t, latest.present, "docs-latest was not pushed")
			assert.Equal(t, "corrected guide text\n", latest.guide)
			assert.Equal(t, mainCommit, latest.revision)
			assert.Equal(t, "site/Dockerfile", latest.dockerfile)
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
	secondCommit := f.commitMain(t, "second", "guide v2\n")

	// Start from a checkout pinned at the older tag, as a re-run or manual run on a tag is.
	f.checkoutRef(t, "v1.11.0")

	firstRun := f.run(t, nil, "latest")
	require.True(t, firstRun.ok, "first latest failed:\n%s", firstRun.out)
	img := f.registryImage(t, "leodip/goiabada:docs-latest")
	require.True(t, img.present)
	assert.Equal(t, "guide v2\n", img.guide)
	assert.Equal(t, secondCommit, img.revision)
	assert.Contains(t, firstRun.summary, secondCommit)

	// main moves forward; the next run builds the new head even from the older checkout.
	thirdCommit := f.commitMain(t, "third", "guide v3\n")
	secondRun := f.run(t, nil, "latest")
	require.True(t, secondRun.ok, "second latest failed:\n%s", secondRun.out)
	img = f.registryImage(t, "leodip/goiabada:docs-latest")
	require.True(t, img.present)
	assert.Equal(t, "guide v3\n", img.guide)
	assert.Equal(t, thirdCommit, img.revision)
	assert.Contains(t, secondRun.summary, thirdCommit)

	// A deliberate rewind of main is followed on the next run.
	f.rewindMain(t, secondCommit)
	rewindRun := f.run(t, nil, "latest")
	require.True(t, rewindRun.ok, "rewind latest failed:\n%s", rewindRun.out)
	img = f.registryImage(t, "leodip/goiabada:docs-latest")
	require.True(t, img.present)
	assert.Equal(t, "guide v2\n", img.guide)
	assert.Equal(t, secondCommit, img.revision)
}

// A prerelease gets its versioned image under its own version and does not write docs-latest.
func TestDocsScript_PrereleaseGetsVersionedImage(t *testing.T) {
	for _, tag := range []string{"v1.12.0-rc1", "v1.12.0-beta.2"} {
		t.Run(tag, func(t *testing.T) {
			f := newDocsFixture(t)
			rcCommit := f.commitMain(t, "rc commit", "rc guide\n")
			f.tag(t, tag, rcCommit)
			f.checkoutRef(t, tag)

			res := f.run(t, []string{"TAG_NAME=" + tag}, "versioned")
			require.True(t, res.ok, "versioned failed for %s:\n%s", tag, res.out)

			wantRef := "leodip/goiabada:docs-" + strings.TrimPrefix(tag, "v")
			assert.Equal(t, []string{wantRef}, res.pushes())

			img := f.registryImage(t, wantRef)
			require.True(t, img.present)
			assert.Equal(t, "rc guide\n", img.guide)
			assert.Equal(t, rcCommit, img.revision)
			assert.False(t, f.registryImage(t, "leodip/goiabada:docs-latest").present,
				"versioned prerelease must not touch docs-latest")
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

// Asked to refresh docs-latest, the script reads no tag name: even with a hostile TAG_NAME in
// its environment, it builds main and pushes docs-latest, executing nothing from TAG_NAME.
func TestDocsScript_LatestIgnoresBadTagInEnvironment(t *testing.T) {
	f := newDocsFixture(t)
	c1 := f.commitMain(t, "initial", "old\n")
	f.tag(t, "v1.0.0", c1)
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

// When origin/main cannot be read, latest fails before any docker build or push.
func TestDocsScript_UnreadableMainFailsBeforeBuild(t *testing.T) {
	f := newDocsFixture(t)
	c1 := f.commitMain(t, "initial", "guide v1\n")
	f.tag(t, "v1.12.0", c1)
	f.checkoutRef(t, "v1.12.0")

	// Point origin at a nonexistent path so fetching main fails.
	runGit(t, f.checkout, "remote", "set-url", "origin", filepath.Join(t.TempDir(), "missing.git"))

	res := f.run(t, nil, "latest")
	assert.False(t, res.ok, "unreadable main unexpectedly succeeded:\n%s", res.out)
	assert.Empty(t, res.calls, "unreadable main must fail before any docker build or push")
	assert.Empty(t, res.summary, "failed refresh must not write a summary")
	assert.Contains(t, res.out, "::error::")
}

// A failed push fails the run and does not report a published summary.
func TestDocsScript_FailedPushFailsRunWithoutSummary(t *testing.T) {
	f := newDocsFixture(t)
	c1 := f.commitMain(t, "initial", "guide v1\n")
	f.tag(t, "v1.12.0", c1)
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
