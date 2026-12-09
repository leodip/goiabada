package guard

// Every committed file starting with #! must be recorded executable (mode 100755) in git's index.
// Committed as 100644, a script invoked by path fails on a fresh checkout with "Permission denied"
// and exit 126, as build validation's scan-image-binaries.sh did after reaching main (#820).
// Reading git's index catches a checkout with core.fileMode=false where the disk looks executable
// while git records 100644; untracked files are outside the scan. Where git cannot answer (a dev
// container whose worktree's .git points outside it), the walk falls back to the disk and skips
// skippedDirs; on CI (GITHUB_ACTIONS=true) a git that cannot answer fails instead.

import (
	"bytes"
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

// gitModes maps each file git's index holds under root, relative to it, to the mode git records
// for it (such as 100755 or 100644). git runs with gitEnvironment, so a tree that is no repository
// of its own is an error.
func gitModes(ctx context.Context, root string) (map[string]string, error) {
	cmd := exec.CommandContext(ctx, "git", "ls-files", "--stage", "-z")
	cmd.Dir = root
	cmd.Env = gitEnvironment(root)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, errs.Wrapf(err, "git ls-files: %s", strings.TrimSpace(stderr.String()))
	}
	modes := map[string]string{}
	for entry := range strings.SplitSeq(stdout.String(), "\x00") {
		// <mode> <object> <stage>\t<path>
		info, name, ok := strings.Cut(entry, "\t")
		if mode, _, _ := strings.Cut(info, " "); ok && name != "" {
			modes[name] = mode
		}
	}
	return modes, nil
}

// hasShebang reports whether the file at fullPath starts with "#!".
func hasShebang(fullPath string) (bool, error) {
	f, err := os.Open(fullPath)
	if err != nil {
		return false, err
	}
	defer func() { _ = f.Close() }()
	var head [2]byte
	n, err := io.ReadFull(f, head[:])
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return false, err
	}
	return n == 2 && head[0] == '#' && head[1] == '!', nil
}

// scriptModeFindings checks every file starting with #! under root. When modes is non-nil (from
// gitModes), only tracked regular files in modes are scanned and held to mode 100755. When modes
// is nil, the tree is walked on disk, skipping skippedDirs, and held to its disk execute bit. A
// tree with no #! file is a finding so the check cannot pass having read nothing.
func scriptModeFindings(root string, modes map[string]string) (findings, checked []string) {
	scripts := 0
	if modes != nil {
		for rel, mode := range modes {
			if !strings.HasPrefix(mode, "100") {
				continue
			}
			shebang, err := hasShebang(filepath.Join(root, filepath.FromSlash(rel)))
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				findings = append(findings, fmt.Sprintf("script mode: %s cannot be read: %v", rel, err))
				continue
			}
			if !shebang {
				continue
			}
			scripts++
			if mode != "100755" {
				findings = append(findings, fmt.Sprintf(
					"script mode: git records %s with mode %s, with no execute bit: git update-index --chmod=+x %s",
					rel, mode, rel))
			} else {
				checked = append(checked, rel)
			}
		}
	} else {
		walkErr := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				findings = append(findings, fmt.Sprintf("script mode: walking %s: %v", p, err))
				return nil
			}
			if d.IsDir() {
				if p != root && skippedDirs[d.Name()] {
					return filepath.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() {
				return nil
			}
			rel, relErr := filepath.Rel(root, p)
			if relErr != nil {
				findings = append(findings, fmt.Sprintf("script mode: %s: %v", p, relErr))
				return nil
			}
			rel = filepath.ToSlash(rel)
			shebang, readErr := hasShebang(p)
			if readErr != nil {
				findings = append(findings, fmt.Sprintf("script mode: %s cannot be read: %v", rel, readErr))
				return nil
			}
			if !shebang {
				return nil
			}
			scripts++
			info, infoErr := d.Info()
			if infoErr != nil {
				findings = append(findings, fmt.Sprintf("script mode: %s cannot be stat'd: %v", rel, infoErr))
				return nil
			}
			if info.Mode().Perm()&0o111 == 0 {
				findings = append(findings, fmt.Sprintf(
					"script mode: %s has mode %04o, with no execute bit: git update-index --chmod=+x %s, and chmod +x it",
					rel, info.Mode().Perm(), rel))
			} else {
				checked = append(checked, rel)
			}
			return nil
		})
		if walkErr != nil {
			findings = append(findings, fmt.Sprintf("script mode: walking %s: %v", root, walkErr))
		}
	}
	if scripts == 0 {
		findings = append(findings, "script mode: no file starting with #! was found, so this check read nothing")
	}
	slices.Sort(findings)
	slices.Sort(checked)
	return findings, checked
}

// assertScriptMode is the reporting half. See Reporter in guard.go for why both halves exist.
// requireGit makes a git that cannot list modes fatal rather than falling back to the disk.
func assertScriptMode(r Reporter, ctx context.Context, root string, requireGit bool) []string {
	r.Helper()
	modes, err := gitModes(ctx, root)
	if err != nil && requireGit {
		r.Fatalf("script mode: git cannot list modes under %s: %v", root, err)
	}
	findings, checked := scriptModeFindings(root, modes)
	if len(findings) > 0 {
		r.Errorf("%s", strings.Join(findings, "\n"))
	}
	return checked
}

func TestScriptMode_TheRealScriptsAreExecutable(t *testing.T) {
	repo := filepath.Dir(SourceRoot(t))
	checked := assertScriptMode(t, t.Context(), repo, os.Getenv("GITHUB_ACTIONS") == "true")
	assert.Contains(t, checked, "src/build/scan-image-binaries.sh",
		"the walk reaches build validation's binary scan, which reached main without its execute bit")
}

func scriptModeGit(t *testing.T, root string, args ...string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	cmd := exec.CommandContext(t.Context(), "git", args...)
	cmd.Dir = root
	cmd.Env = gitEnvironment(root)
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
	t.Run("with git, 100644 fails even when executable on disk", func(t *testing.T) {
		root := t.TempDir()
		writeFixtureFile(t, root, "src/scan.sh", "#!/bin/sh\n", 0o755)
		writeFixtureFile(t, root, "src/ok.sh", "#!/bin/sh\n", 0o755)
		writeFixtureFile(t, root, "src/lib.sh", "# sourced, no shebang\n", 0o644)
		scriptModeGit(t, root, "init", "--quiet")
		scriptModeGit(t, root, "add", ".")
		scriptModeGit(t, root, "update-index", "--chmod=-x", "src/scan.sh")

		modes, err := gitModes(t.Context(), root)
		require.NoError(t, err)
		findings, checked := scriptModeFindings(root, modes)
		assertFindings(t, findings, "git records src/scan.sh with mode 100644, with no execute bit: git update-index --chmod=+x src/scan.sh")
		assert.Equal(t, []string{"src/ok.sh"}, checked)
	})

	t.Run("with git, 100755 passes even when 0644 on disk", func(t *testing.T) {
		root := t.TempDir()
		writeFixtureFile(t, root, "src/scan.sh", "#!/bin/sh\n", 0o644)
		scriptModeGit(t, root, "init", "--quiet")
		scriptModeGit(t, root, "add", ".")
		scriptModeGit(t, root, "update-index", "--chmod=+x", "src/scan.sh")

		modes, err := gitModes(t.Context(), root)
		require.NoError(t, err)
		findings, checked := scriptModeFindings(root, modes)
		assert.Empty(t, findings)
		assert.Equal(t, []string{"src/scan.sh"}, checked)
	})

	t.Run("with git, an untracked shebang file at 0644 is outside the scan", func(t *testing.T) {
		root := t.TempDir()
		writeFixtureFile(t, root, "src/ok.sh", "#!/bin/sh\n", 0o755)
		writeFixtureFile(t, root, "src/untracked.sh", "#!/bin/sh\n", 0o644)
		scriptModeGit(t, root, "init", "--quiet")
		scriptModeGit(t, root, "add", "src/ok.sh")

		modes, err := gitModes(t.Context(), root)
		require.NoError(t, err)
		findings, checked := scriptModeFindings(root, modes)
		assert.Empty(t, findings)
		assert.Equal(t, []string{"src/ok.sh"}, checked)
	})

	t.Run("without git, the disk fallback passes on an executable shebang file", func(t *testing.T) {
		root := t.TempDir()
		writeFixtureFile(t, root, "src/ok.sh", "#!/bin/sh\n", 0o755)
		writeFixtureFile(t, root, "src/lib.sh", "# sourced\n", 0o644)
		writeFixtureFile(t, root, "testdata/ignored.sh", "#!/bin/sh\n", 0o644)

		findings, checked := scriptModeFindings(root, nil)
		assert.Empty(t, findings)
		assert.Equal(t, []string{"src/ok.sh"}, checked)
	})

	t.Run("without git, the disk fallback fails on a 0644 shebang file", func(t *testing.T) {
		root := t.TempDir()
		writeFixtureFile(t, root, "src/bad.sh", "#!/bin/sh\n", 0o644)

		findings, checked := scriptModeFindings(root, nil)
		assertFindings(t, findings, "src/bad.sh has mode 0644, with no execute bit")
		assert.Empty(t, checked)

		report := Run(func(r Reporter) { assertScriptMode(r, t.Context(), root, false) })
		assert.True(t, report.Failed())
		assert.False(t, report.Stopped)
		assert.Contains(t, report.Text(), "src/bad.sh has mode 0644")
	})

	t.Run("a tree that is no repository yields an error from gitModes and is fatal only when required", func(t *testing.T) {
		root := t.TempDir()
		writeFixtureFile(t, root, "src/ok.sh", "#!/bin/sh\n", 0o755)

		_, err := gitModes(t.Context(), root)
		require.Error(t, err)

		report := Run(func(r Reporter) { assertScriptMode(r, t.Context(), root, false) })
		assert.False(t, report.Failed(), "disk fallback failed on an executable script: %s", report.Text())

		report = Run(func(r Reporter) { assertScriptMode(r, t.Context(), root, true) })
		assert.True(t, report.Stopped)
		assert.Contains(t, report.Fatal, "git cannot list modes")
	})

	t.Run("the caller's GIT_INDEX_FILE reaches no fixture", func(t *testing.T) {
		callers := filepath.Join(t.TempDir(), "index")
		t.Setenv("GIT_INDEX_FILE", callers)
		root := t.TempDir()
		writeFixtureFile(t, root, "src/ok.sh", "#!/bin/sh\n", 0o755)
		scriptModeGit(t, root, "init", "--quiet")
		scriptModeGit(t, root, "add", ".")

		modes, err := gitModes(t.Context(), root)
		require.NoError(t, err)
		assert.Equal(t, "100755", modes["src/ok.sh"])
		assert.NoFileExists(t, callers, "the fixture wrote the caller's index")
	})

	t.Run("a tree with no shebang file is a finding", func(t *testing.T) {
		root := t.TempDir()
		writeFixtureFile(t, root, "src/lib.sh", "# no shebang\n", 0o644)

		findings, _ := scriptModeFindings(root, nil)
		assertFindings(t, findings, "no file starting with #! was found")

		scriptModeGit(t, root, "init", "--quiet")
		scriptModeGit(t, root, "add", ".")
		modes, err := gitModes(t.Context(), root)
		require.NoError(t, err)
		findings, _ = scriptModeFindings(root, modes)
		assertFindings(t, findings, "no file starting with #! was found")
	})
}
