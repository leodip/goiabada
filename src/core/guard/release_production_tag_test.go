package guard

// Every release build (the two server Dockerfiles, src/build/build-binaries.sh and
// src/cmd/goiabada-setup/build-binaries.sh) must pass the production build tag so test-only files
// tagged //go:build !production stay out of shipped binaries, matching ARCHITECTURE.md rule 7.

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// releaseBuildTagFiles are the four release build files, relative to the source root (src/).
var releaseBuildTagFiles = []string{
	"build/Dockerfile-authserver",
	"build/Dockerfile-adminconsole",
	"build/build-binaries.sh",
	"cmd/goiabada-setup/build-binaries.sh",
}

var releaseBuildCmdSep = regexp.MustCompile(`&&|\|\||[;|]`)

type releaseLogicalLine struct {
	num  int
	text string
}

// stripShellComment drops an unquoted # comment (starting a word) from line.
func stripShellComment(line string) string {
	var quote byte
	for i := 0; i < len(line); i++ {
		c := line[i]
		if quote != 0 {
			if c == '\\' && quote == '"' && i+1 < len(line) {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		if c == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t' || line[i-1] == ';' || line[i-1] == '&' || line[i-1] == '|' || line[i-1] == '(') {
			return line[:i]
		}
	}
	return line
}

// joinBackslashLines reads non-comment lines from content, dropping unquoted inline # comments,
// joining any line ending in a trailing backslash with the lines that continue it and recording
// the starting 1-based line number.
func joinBackslashLines(content string) []releaseLogicalLine {
	var out []releaseLogicalLine
	var buf strings.Builder
	start := 0
	for i, raw := range strings.Split(content, "\n") {
		line := stripShellComment(strings.TrimRight(raw, "\r"))
		trimmed := strings.TrimSpace(line)
		if buf.Len() == 0 {
			if trimmed == "" {
				continue
			}
			start = i + 1
		}
		if strings.HasSuffix(line, `\`) {
			buf.WriteString(strings.TrimSuffix(line, `\`))
			buf.WriteByte(' ')
			continue
		}
		buf.WriteString(line)
		out = append(out, releaseLogicalLine{num: start, text: buf.String()})
		buf.Reset()
	}
	if buf.Len() > 0 {
		out = append(out, releaseLogicalLine{num: start, text: buf.String()})
	}
	return out
}

// goBuildHasProductionTag reports whether args (the tokens following "go build") set the
// production tag via -tags=..., --tags=..., -tags ..., or --tags ..., alone or in a comma list.
func goBuildHasProductionTag(args []string) bool {
	for i := 0; i < len(args); i++ {
		tok := strings.TrimRight(args[i], ")")
		if tok == "--" {
			break
		}
		var raw string
		switch {
		case strings.HasPrefix(tok, "-tags="):
			raw = strings.TrimPrefix(tok, "-tags=")
		case strings.HasPrefix(tok, "--tags="):
			raw = strings.TrimPrefix(tok, "--tags=")
		case tok == "-tags" || tok == "--tags":
			if i+1 >= len(args) {
				continue
			}
			i++
			raw = strings.TrimRight(args[i], ")")
		default:
			continue
		}
		if len(raw) >= 2 && ((raw[0] == '"' && raw[len(raw)-1] == '"') || (raw[0] == '\'' && raw[len(raw)-1] == '\'')) {
			raw = raw[1 : len(raw)-1]
		}
		if slices.Contains(strings.Split(raw, ","), "production") {
			return true
		}
	}
	return false
}

// checkProductionTagContent checks every go build command in content for the production tag,
// reporting a finding when any lacks it or when content holds no go build command at all.
func checkProductionTagContent(file, content string) (findings []string, builds int) {
	for _, line := range joinBackslashLines(content) {
		for _, seg := range releaseBuildCmdSep.Split(line.text, -1) {
			fields := strings.Fields(seg)
			for i := 0; i+1 < len(fields); i++ {
				if strings.TrimLeft(fields[i], "(") == "go" && fields[i+1] == "build" {
					builds++
					if !goBuildHasProductionTag(fields[i+2:]) {
						findings = append(findings, fmt.Sprintf("%s:%d: go build does not set the production tag", file, line.num))
					}
					break
				}
			}
		}
	}
	if builds == 0 {
		findings = append(findings, fmt.Sprintf("%s: holds no go build command", file))
	}
	return findings, builds
}

// releaseProductionTagFindings reads each release build file under srcRoot and reports any file
// that cannot be read, holds no go build command, or has a go build without the production tag.
func releaseProductionTagFindings(srcRoot string, files []string) (findings []string, builds int) {
	for _, rel := range files {
		slashRel := filepath.ToSlash(rel)
		data, err := os.ReadFile(filepath.Join(srcRoot, filepath.FromSlash(slashRel)))
		if err != nil {
			findings = append(findings, fmt.Sprintf("%s: cannot read file: %v", slashRel, err))
			continue
		}
		fileFindings, n := checkProductionTagContent(slashRel, string(data))
		findings = append(findings, fileFindings...)
		builds += n
	}
	return findings, builds
}

// assertReleaseProductionTag is the reporting half. See Reporter in guard.go for why both halves exist.
func assertReleaseProductionTag(r Reporter, srcRoot string, files []string) {
	r.Helper()
	findings, builds := releaseProductionTagFindings(srcRoot, files)
	if builds == 0 {
		if len(findings) > 0 {
			r.Fatalf("release production tag: read no go build command:\n%s", strings.Join(findings, "\n"))
		}
		r.Fatalf("release production tag: read no go build command in %d files", len(files))
	}
	if len(findings) > 0 {
		r.Errorf("release production tag:\n%s", strings.Join(findings, "\n"))
	}
}

func TestReleaseProductionTag_TheRealReleaseBuildsSetProduction(t *testing.T) {
	t.Parallel()
	assertReleaseProductionTag(t, SourceRoot(t), releaseBuildTagFiles)
}

func TestReleaseProductionTag_Findings(t *testing.T) {
	t.Parallel()

	t.Run("passing forms including continued lines, space-separated tags and comma lists", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		writeFixtureFile(t, root, "a.sh", ""+
			"# comment mentioning go build without tags\n"+
			"GOOS=linux go build \\\n"+
			"  -v \\\n"+
			"  -tags=production \\\n"+
			"  ./cmd/app\n"+
			"go build -tags production ./cmd/b\n"+
			"go build -tags=\"netgo,production\" ./cmd/c\n"+
			"go build --tags 'production,osusergo' ./cmd/d # trailing comment\n"+
			"echo ok # go build ./cmd/ignored\n", 0o644)

		findings, builds := releaseProductionTagFindings(root, []string{"a.sh"})
		assert.Empty(t, findings)
		assert.Equal(t, 4, builds)

		report := Run(func(r Reporter) { assertReleaseProductionTag(r, root, []string{"a.sh"}) })
		assert.False(t, report.Failed(), "unexpected failure: %s", report.Text())
	})

	t.Run("failing forms: missing tag, other tag, prefix mismatch, and chained second build", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		writeFixtureFile(t, root, "bad.sh", ""+
			"go build -ldflags=\"-w\" ./cmd/a\n"+
			"go build -tags=other ./cmd/b\n"+
			"go build -tags=production2 ./cmd/c\n"+
			"go build -tags production ./cmd/ok && go build ./cmd/missed\n"+
			"go build ./cmd/e -- -tags=production\n"+
			"go build ./cmd/f # -tags=production\n"+
			"go build ./cmd/g #-tags=production\n"+
			"go build ./cmd/h # comment \\\n"+
			"  -tags=production\n", 0o644)

		findings, builds := releaseProductionTagFindings(root, []string{"bad.sh"})
		assert.Equal(t, 9, builds)
		assertFindings(t, findings,
			"bad.sh:1: go build does not set the production tag",
			"bad.sh:2: go build does not set the production tag",
			"bad.sh:3: go build does not set the production tag",
			"bad.sh:4: go build does not set the production tag",
			"bad.sh:5: go build does not set the production tag",
			"bad.sh:6: go build does not set the production tag",
			"bad.sh:7: go build does not set the production tag",
			"bad.sh:8: go build does not set the production tag",
		)

		report := Run(func(r Reporter) { assertReleaseProductionTag(r, root, []string{"bad.sh"}) })
		assert.True(t, report.Failed())
		assert.False(t, report.Stopped)
		assert.Contains(t, report.Text(), "bad.sh:1: go build does not set the production tag")
	})

	t.Run("reading nothing: file with no go build or missing file fails", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		writeFixtureFile(t, root, "empty.sh", "# only a comment about go build\necho hello\n", 0o644)

		findings, builds := releaseProductionTagFindings(root, []string{"empty.sh"})
		assert.Equal(t, 0, builds)
		assertFindings(t, findings, "empty.sh: holds no go build command")

		report := Run(func(r Reporter) { assertReleaseProductionTag(r, root, []string{"empty.sh"}) })
		assert.True(t, report.Stopped, "reading no go build at all must be fatal")
		assert.Contains(t, report.Fatal, "empty.sh: holds no go build command")

		missing := filepath.Join("does", "not", "exist.sh")
		findings, builds = releaseProductionTagFindings(root, []string{missing})
		assert.Equal(t, 0, builds)
		assertFindings(t, findings, "does/not/exist.sh: cannot read file:")

		report = Run(func(r Reporter) { assertReleaseProductionTag(r, root, []string{missing}) })
		assert.True(t, report.Stopped, "reading only a missing file must be fatal")
		assert.Contains(t, report.Fatal, "does/not/exist.sh: cannot read file:")

		// One valid file alongside a missing file and a file with no go build: still fails with Errorf.
		writeFixtureFile(t, root, "ok.sh", "go build -tags=production ./cmd/ok\n", 0o644)
		report = Run(func(r Reporter) { assertReleaseProductionTag(r, root, []string{"ok.sh", "empty.sh", missing}) })
		assert.True(t, report.Failed())
		assert.False(t, report.Stopped)
		assert.Contains(t, report.Text(), "empty.sh: holds no go build command")
		assert.Contains(t, report.Text(), "does/not/exist.sh: cannot read file:")
	})
}
