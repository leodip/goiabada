package guard

// Every committed file starting with #! must be recorded executable (mode 100755) in git's index,
// preventing #820 (a script committed 100644 failing on a fresh checkout with exit 126). Untracked
// files are outside the scan. Where git cannot answer (a dev container whose worktree's .git
// points outside it), the walk falls back to the disk skipping skippedDirs; on CI
// (GITHUB_ACTIONS=true) a git that cannot answer is fatal.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/leodip/goiabada/core/errs"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func gitModes(ctx context.Context, root string) (map[string]string, error) {
	cmd := exec.CommandContext(ctx, "git", "ls-files", "--stage", "-z")
	cmd.Dir, cmd.Env = root, gitEnvironment(root)
	out, err := cmd.Output()
	if err != nil {
		return nil, errs.Wrapf(err, "git ls-files")
	}
	modes := map[string]string{}
	for entry := range strings.SplitSeq(string(out), "\x00") {
		if info, name, ok := strings.Cut(entry, "\t"); ok && name != "" {
			if mode, _, _ := strings.Cut(info, " "); strings.HasPrefix(mode, "100") {
				modes[name] = mode
			}
		}
	}
	return modes, nil
}

// scriptModeFindings checks every #! script under root: tracked regular files in modes (held to
// 100755) when modes is non-nil, or the disk walk skipping skippedDirs (held to its execute bit)
// when nil. scripts counts every #! file reached so assertScriptMode can fail fatally on zero.
func scriptModeFindings(root string, modes map[string]string) (findings, checked []string, scripts int) {
	check := func(rel, full string, executable bool, msg string) {
		f, err := os.Open(full)
		if errors.Is(err, fs.ErrNotExist) {
			return
		}
		if err != nil {
			findings = append(findings, fmt.Sprintf("script mode: %s: %v", rel, err))
			return
		}
		var head [2]byte
		n, err := io.ReadFull(f, head[:])
		_ = f.Close()
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			findings = append(findings, fmt.Sprintf("script mode: %s: %v", rel, err))
			return
		}
		if n != 2 || head[0] != '#' || head[1] != '!' {
			return
		}
		scripts++
		if executable {
			checked = append(checked, rel)
		} else {
			findings = append(findings, msg)
		}
	}
	if modes != nil {
		for rel, mode := range modes {
			check(rel, filepath.Join(root, filepath.FromSlash(rel)), mode == "100755",
				fmt.Sprintf("script mode: git records %s with mode %s, no execute bit: git update-index --chmod=+x %s", rel, mode, rel))
		}
	} else if err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			if err != nil {
				findings = append(findings, fmt.Sprintf("script mode: walking %s: %v", p, err))
			} else if d.IsDir() && p != root && skippedDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		rel, relErr := filepath.Rel(root, p)
		info, infoErr := d.Info()
		if relErr != nil || infoErr != nil {
			findings = append(findings, fmt.Sprintf("script mode: %s: %v", p, errors.Join(relErr, infoErr)))
			return nil
		}
		rel = filepath.ToSlash(rel)
		check(rel, p, info.Mode().Perm()&0o111 != 0,
			fmt.Sprintf("script mode: %s has mode %04o, no execute bit: git update-index --chmod=+x %s, and chmod +x it", rel, info.Mode().Perm(), rel))
		return nil
	}); err != nil {
		findings = append(findings, fmt.Sprintf("script mode: walking %s: %v", root, err))
	}
	slices.Sort(findings)
	slices.Sort(checked)
	return findings, checked, scripts
}

// assertScriptMode is the reporting half. See Reporter in guard.go for why both halves exist.
func assertScriptMode(r Reporter, ctx context.Context, root string, requireGit bool) []string {
	r.Helper()
	modes, err := gitModes(ctx, root)
	if err != nil && requireGit {
		r.Fatalf("script mode: git cannot list modes under %s: %v", root, err)
	}
	findings, checked, scripts := scriptModeFindings(root, modes)
	if scripts == 0 {
		r.Fatalf("script mode: no file starting with #! found under %s", root)
	}
	if len(findings) > 0 {
		r.Errorf("%s", strings.Join(findings, "\n"))
	}
	return checked
}

func TestScriptMode_TheRealScriptsAreExecutable(t *testing.T) {
	checked := assertScriptMode(t, t.Context(), filepath.Dir(SourceRoot(t)), os.Getenv("GITHUB_ACTIONS") == "true")
	assert.Contains(t, checked, "src/build/scan-image-binaries.sh")
}

func scriptModeGit(t *testing.T, root string, args ...string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	cmd := exec.CommandContext(t.Context(), "git", args...)
	cmd.Dir, cmd.Env = root, gitEnvironment(root)
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "git %s: %s", strings.Join(args, " "), out)
}

func writeFixtureFile(t *testing.T, root, rel, content string, mode os.FileMode) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o755))
	require.NoError(t, os.WriteFile(full, []byte(content), mode))
	require.NoError(t, os.Chmod(full, mode))
}

func TestScriptMode_Findings(t *testing.T) {
	t.Run("git index mode beats disk mode, skips untracked files, and isolates GIT_INDEX_FILE", func(t *testing.T) {
		callers := filepath.Join(t.TempDir(), "index")
		t.Setenv("GIT_INDEX_FILE", callers)
		root := t.TempDir()
		writeFixtureFile(t, root, "src/bad.sh", "#!/bin/sh\n", 0o755)
		writeFixtureFile(t, root, "src/ok.sh", "#!/bin/sh\n", 0o644)
		writeFixtureFile(t, root, "src/lib.sh", "# sourced\n", 0o644)
		writeFixtureFile(t, root, "src/untracked.sh", "#!/bin/sh\n", 0o644)
		scriptModeGit(t, root, "init", "--quiet")
		scriptModeGit(t, root, "add", "src/bad.sh", "src/ok.sh", "src/lib.sh")
		scriptModeGit(t, root, "update-index", "--chmod=-x", "src/bad.sh")
		scriptModeGit(t, root, "update-index", "--chmod=+x", "src/ok.sh")

		modes, err := gitModes(t.Context(), root)
		require.NoError(t, err)
		findings, checked, scripts := scriptModeFindings(root, modes)
		assert.Equal(t, 2, scripts)
		assert.Equal(t, []string{"src/ok.sh"}, checked)
		assertFindings(t, findings, "git records src/bad.sh with mode 100644, no execute bit: git update-index --chmod=+x src/bad.sh")

		scriptModeGit(t, root, "update-index", "--chmod=+x", "src/bad.sh")
		report := Run(func(r Reporter) { checked = assertScriptMode(r, t.Context(), root, true) })
		assert.False(t, report.Failed(), "unexpected failure: %s", report.Text())
		assert.Equal(t, []string{"src/bad.sh", "src/ok.sh"}, checked)
		assert.NoFileExists(t, callers, "the fixture wrote the caller's index")
	})

	t.Run("disk fallback and non-repo git error", func(t *testing.T) {
		root := t.TempDir()
		writeFixtureFile(t, root, "src/ok.sh", "#!/bin/sh\n", 0o755)
		writeFixtureFile(t, root, "src/lib.sh", "# sourced\n", 0o644)
		writeFixtureFile(t, root, "testdata/ignored.sh", "#!/bin/sh\n", 0o644)
		_, err := gitModes(t.Context(), root)
		require.Error(t, err)

		var checked []string
		report := Run(func(r Reporter) { checked = assertScriptMode(r, t.Context(), root, false) })
		assert.False(t, report.Failed(), "unexpected failure: %s", report.Text())
		assert.Equal(t, []string{"src/ok.sh"}, checked)

		report = Run(func(r Reporter) { assertScriptMode(r, t.Context(), root, true) })
		assert.True(t, report.Stopped)
		assert.Contains(t, report.Fatal, "git cannot list modes")

		writeFixtureFile(t, root, "src/bad.sh", "#!/bin/sh\n", 0o644)
		report = Run(func(r Reporter) { assertScriptMode(r, t.Context(), root, false) })
		assert.True(t, report.Failed())
		assert.False(t, report.Stopped)
		assert.Contains(t, report.Text(), "src/bad.sh has mode 0644")
	})

	t.Run("empty scan is fatal", func(t *testing.T) {
		root := t.TempDir()
		writeFixtureFile(t, root, "src/lib.sh", "# no shebang\n", 0o644)
		findings, _, scripts := scriptModeFindings(root, nil)
		assert.Empty(t, findings)
		assert.Equal(t, 0, scripts)
		report := Run(func(r Reporter) { assertScriptMode(r, t.Context(), root, false) })
		assert.True(t, report.Stopped)
		assert.Contains(t, report.Fatal, "no file starting with #!")

		scriptModeGit(t, root, "init", "--quiet")
		scriptModeGit(t, root, "add", ".")
		report = Run(func(r Reporter) { assertScriptMode(r, t.Context(), root, true) })
		assert.True(t, report.Stopped)
		assert.Contains(t, report.Fatal, "no file starting with #!")
	})
}
