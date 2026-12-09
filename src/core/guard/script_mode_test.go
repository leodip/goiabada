package guard

// Every tracked file starting with #! must be recorded executable (100755) in git's index (#820).
// Where git cannot answer (e.g. a devcontainer worktree), the scan falls back to disk modes,
// skipping skippedDirs; on CI (GITHUB_ACTIONS=true) git failure is fatal.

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

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func gitModes(ctx context.Context, root string) (map[string]string, error) {
	cmd := exec.CommandContext(ctx, "git", "ls-files", "--stage", "-z")
	cmd.Dir, cmd.Env = root, gitEnvironment(root)
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	modes := map[string]string{}
	for entry := range strings.SplitSeq(string(out), "\x00") {
		if info, name, ok := strings.Cut(entry, "\t"); ok && strings.HasPrefix(info, "100") {
			modes[name], _, _ = strings.Cut(info, " ")
		}
	}
	return modes, nil
}

func scriptModeFindings(root string, modes map[string]string) (findings, scripts []string) {
	fsys := os.DirFS(root)
	fixCmd := "git update-index --chmod=+x"
	if modes == nil {
		fixCmd = "chmod +x"
		modes = map[string]string{}
		if err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
			if err == nil && d.IsDir() && skippedDirs[d.Name()] {
				return fs.SkipDir
			}
			if err != nil || !d.Type().IsRegular() {
				return err
			}
			info, err := d.Info()
			if err == nil {
				if modes[p] = fmt.Sprintf("%04o", info.Mode().Perm()); info.Mode().Perm()&0o111 != 0 {
					modes[p] = "100755"
				}
			}
			return err
		}); err != nil {
			return []string{fmt.Sprintf("script mode: walk %s: %v", root, err)}, nil
		}
	}
	var head [2]byte
	for rel, mode := range modes {
		f, err := fsys.Open(rel)
		if err == nil {
			_, err = io.ReadFull(f, head[:])
			_ = f.Close()
		}
		if err == nil && head == [2]byte{'#', '!'} {
			scripts = append(scripts, rel)
			if mode != "100755" {
				findings = append(findings, fmt.Sprintf("script mode: %s has mode %s, no execute bit (%s %s)", rel, mode, fixCmd, rel))
			}
		} else if err != nil && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			findings = append(findings, fmt.Sprintf("script mode: %s: %v", rel, err))
		}
	}
	slices.Sort(findings)
	slices.Sort(scripts)
	return findings, scripts
}

func assertScriptMode(r Reporter, ctx context.Context, root string, requireGit bool) []string {
	r.Helper()
	modes, err := gitModes(ctx, root)
	if err != nil && requireGit {
		r.Fatalf("script mode: git cannot list modes under %s: %v", root, err)
	}
	findings, scripts := scriptModeFindings(root, modes)
	if len(findings) > 0 {
		r.Errorf("%s", strings.Join(findings, "\n"))
	}
	if len(scripts) == 0 {
		r.Fatalf("script mode: no file starting with #! found under %s", root)
	}
	return scripts
}

func TestScriptMode_TheRealScriptsAreExecutable(t *testing.T) {
	scripts := assertScriptMode(t, t.Context(), filepath.Dir(SourceRoot(t)), os.Getenv("GITHUB_ACTIONS") == "true")
	assert.Contains(t, scripts, "src/build/scan-image-binaries.sh")
}

func writeFixtureFile(t *testing.T, root, rel, content string, mode os.FileMode) {
	t.Helper()
	writeGoFile(t, root, rel, content)
	require.NoError(t, os.Chmod(filepath.Join(root, filepath.FromSlash(rel)), mode))
}

func TestScriptMode_Findings(t *testing.T) {
	run := func(t *testing.T, root string, requireGit bool) (Report, []string) {
		t.Helper()
		var scripts []string
		rep := Run(func(r Reporter) { scripts = assertScriptMode(r, t.Context(), root, requireGit) })
		return rep, scripts
	}
	assertFatal := func(t *testing.T, root string, requireGit bool, want string) {
		t.Helper()
		rep, _ := run(t, root, requireGit)
		assert.True(t, rep.Stopped)
		assert.Contains(t, rep.Fatal, want)
	}

	t.Run("git index", func(t *testing.T) {
		if _, err := exec.LookPath("git"); err != nil {
			t.Skip("git is not installed")
		}
		callers := filepath.Join(t.TempDir(), "index")
		t.Setenv("GIT_INDEX_FILE", callers)
		root := t.TempDir()
		writeFixtureFile(t, root, "lib.sh", "# sourced\n", 0o644)
		gitRepository(t, root, []string{"init", "-q"}, []string{"add", "lib.sh"})
		assertFatal(t, root, true, "no file starting with #!")

		writeFixtureFile(t, root, "bad.sh", "#!/bin/sh\n", 0o755)
		writeFixtureFile(t, root, "ok.sh", "#!/bin/sh\n", 0o644)
		writeFixtureFile(t, root, "untracked.sh", "#!/bin/sh\n", 0o644)
		gitRepository(t, root, []string{"add", "bad.sh", "ok.sh"},
			[]string{"update-index", "--chmod=-x", "bad.sh"},
			[]string{"update-index", "--chmod=+x", "ok.sh"})
		modes, err := gitModes(t.Context(), root)
		require.NoError(t, err)
		findings, scripts := scriptModeFindings(root, modes)
		assert.Equal(t, []string{"bad.sh", "ok.sh"}, scripts)
		assertFindings(t, findings, "bad.sh has mode 100644, no execute bit (git update-index --chmod=+x bad.sh)")

		gitRepository(t, root, []string{"update-index", "--chmod=+x", "bad.sh"})
		rep, scripts := run(t, root, true)
		assert.False(t, rep.Failed(), "%s", rep.Text())
		assert.Equal(t, []string{"bad.sh", "ok.sh"}, scripts)
		assert.NoFileExists(t, callers)
	})

	t.Run("disk fallback", func(t *testing.T) {
		root := t.TempDir()
		writeFixtureFile(t, root, "lib.sh", "# sourced\n", 0o644)
		_, err := gitModes(t.Context(), root)
		require.Error(t, err)
		assertFatal(t, root, false, "no file starting with #!")
		assertFatal(t, root, true, "git cannot list modes")

		writeFixtureFile(t, root, "ok.sh", "#!/bin/sh\n", 0o755)
		writeFixtureFile(t, root, "testdata/ignored.sh", "#!/bin/sh\n", 0o644)
		rep, scripts := run(t, root, false)
		assert.False(t, rep.Failed(), "%s", rep.Text())
		assert.Equal(t, []string{"ok.sh"}, scripts)

		writeFixtureFile(t, root, "bad.sh", "#!/bin/sh\n", 0o644)
		rep, _ = run(t, root, false)
		assert.False(t, rep.Stopped)
		assertFindings(t, rep.Errors, "bad.sh has mode 0644, no execute bit (chmod +x bad.sh)")
	})
}
