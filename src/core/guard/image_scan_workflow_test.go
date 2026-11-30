package guard

// The weekly Image scan workflow (.github/workflows/image-scan.yml) maintains one open tracking
// issue for actionable advisories in the published images. It must select that issue by the
// GitHub Actions bot as author (--app github-actions) and the security label (--label security)
// as well as by its exact title (#953 item 2), so an issue opened by anyone else with the same
// title cannot hijack the tracking issue.
//
// This guard reads the workflow as YAML through readWorkflowJobs (never by matching lines) and
// inspects run: scripts, including $(...) command substitutions, through readShell.

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// imageScanWorkflow is the Image scan workflow file, relative to the repository root.
const imageScanWorkflow = ".github/workflows/image-scan.yml"

// imageScanWorkflowFindings reads the Image scan workflow as YAML and checks every gh issue list
// lookup for the Actions bot author (--app github-actions), the security label (--label security),
// and an exact title match.
func imageScanWorkflowFindings(file, text string) []string {
	jobs, err := readWorkflowJobs(text)
	if err != nil {
		return []string{fmt.Sprintf("image scan workflow: %s cannot be parsed as YAML: %v", file, err)}
	}
	if len(jobs) == 0 {
		return []string{fmt.Sprintf("image scan workflow: %s holds no jobs, so this check read nothing", file)}
	}

	var findings []string
	lookups := 0
	for _, job := range jobs {
		for _, step := range job.steps {
			src, ok := step.run()
			if !ok {
				continue
			}
			hasTitleVar := false
			walkShellCommands(src.text, src.offset, func(line int, c shellCommand) {
				for _, a := range c.assigns {
					if val, ok := strings.CutPrefix(a.value, "title="); ok && strings.TrimSpace(val) != "" {
						hasTitleVar = true
					}
				}
				if isGhIssueList(c) {
					lookups++
					findings = append(findings, checkImageScanIssueLookup(file, job.name, line, c.words[3:], hasTitleVar)...)
				}
			}, func(line int, p shellProblem) {
				findings = append(findings, fmt.Sprintf("image scan workflow: %s:%d (%s) %s, which this reader cannot read as the shell would", file, line, job.name, p.what))
			})
		}
	}

	if lookups == 0 {
		findings = append(findings, fmt.Sprintf("image scan workflow: %s holds no gh issue list lookup, so this check read nothing", file))
	}
	return findings
}

// walkShellCommands runs readShell on text and descends into $(...) command substitutions found
// inside any assignment or word, keeping line numbers relative to lineOffset.
func walkShellCommands(text string, lineOffset int, onCommand func(line int, c shellCommand), onProblem func(line int, p shellProblem)) {
	script := readShell(text)
	for _, p := range script.problems {
		onProblem(lineOffset+p.line, p)
	}
	for _, c := range script.commands {
		onCommand(lineOffset+c.line, c)
		for _, w := range slices.Concat(c.assigns, c.words) {
			walkCommandSubstitutions(w.raw, lineOffset+w.line-1, onCommand, onProblem)
		}
	}
}

// walkCommandSubstitutions scans a raw shell word for $(...) command substitutions (skipping
// single-quoted strings, escapes, and $((...)) arithmetic) and walks each one's commands.
func walkCommandSubstitutions(raw string, baseOffset int, onCommand func(line int, c shellCommand), onProblem func(line int, p shellProblem)) {
	inDouble := false
	for i := 0; i < len(raw); {
		switch {
		case raw[i] == '\\':
			i += 2
		case !inDouble && raw[i] == '\'':
			end, ok := skipConstruct(raw, i)
			if !ok {
				return
			}
			i = end
		case raw[i] == '"':
			inDouble = !inDouble
			i++
		case strings.HasPrefix(raw[i:], "$(("):
			end, ok := skipConstruct(raw, i)
			if !ok {
				return
			}
			i = end
		case strings.HasPrefix(raw[i:], "$("):
			end, ok := skipConstruct(raw, i)
			if !ok {
				onProblem(baseOffset+1+strings.Count(raw[:i], "\n"), shellProblem{what: "opens a $( that never closes"})
				return
			}
			subOffset := baseOffset + strings.Count(raw[:i], "\n")
			walkShellCommands(raw[i+2:end-1], subOffset, onCommand, onProblem)
			i = end
		default:
			i++
		}
	}
}

// isGhIssueList reports whether c invokes `gh issue list` (or its `ls` alias).
func isGhIssueList(c shellCommand) bool {
	return len(c.words) >= 3 &&
		c.words[0].value == "gh" &&
		c.words[1].value == "issue" &&
		(c.words[2].value == "list" || c.words[2].value == "ls")
}

// ghIssueListValueFlags lists gh issue list flags that take a following argument when not given
// with =.
var ghIssueListValueFlags = wordSet(
	"--app", "-A", "--author", "-l", "--label", "-s", "--state", "-S", "--search",
	"--json", "-q", "--jq", "-a", "--assignee", "-L", "--limit", "--mention",
	"-m", "--milestone", "-t", "--template", "--type", "-R", "--repo",
)

// checkImageScanIssueLookup holds a gh issue list invocation to selecting open issues by
// --app github-actions, --label security, and an exact title match against $title in --jq.
func checkImageScanIssueLookup(file, jobName string, line int, args []shellWord, hasTitleVar bool) []string {
	at := fmt.Sprintf("image scan workflow: %s:%d (%s) gh issue list", file, line, jobName)
	for _, w := range args {
		if w.splits {
			return []string{fmt.Sprintf("%s passes an unquoted expansion %s, which this reader cannot read", at, w.raw)}
		}
	}

	var apps, labels, jqExprs, states []shellWord
	hasAuthorFlag := false

	for i := 0; i < len(args); i++ {
		w := args[i]
		name, eqVal, hasEq := strings.Cut(w.value, "=")
		if !ghIssueListValueFlags[name] {
			continue
		}
		var val shellWord
		switch {
		case hasEq:
			val = shellWord{value: eqVal, expands: w.expands, splits: w.splits, raw: w.raw, line: w.line}
		case i+1 < len(args):
			i++
			val = args[i]
		default:
			return []string{fmt.Sprintf("%s passes %s with no value", at, name)}
		}

		switch name {
		case "--app":
			apps = append(apps, val)
		case "-A", "--author":
			hasAuthorFlag = true
		case "-l", "--label":
			labels = append(labels, val)
		case "-q", "--jq":
			jqExprs = append(jqExprs, val)
		case "-s", "--state":
			states = append(states, val)
		}
	}

	var findings []string
	if hasAuthorFlag {
		findings = append(findings, fmt.Sprintf("%s filters with --author/-A instead of --app github-actions; use --app github-actions to select the Actions bot", at))
	}
	switch len(apps) {
	case 0:
		findings = append(findings, fmt.Sprintf("%s does not filter by author; pass --app github-actions so only issues opened by the Actions bot match", at))
	case 1:
		if apps[0].expands || apps[0].value != "github-actions" {
			findings = append(findings, fmt.Sprintf("%s filters by --app %q instead of literal --app github-actions", at, apps[0].value))
		}
	default:
		findings = append(findings, fmt.Sprintf("%s passes --app more than once; pass --app github-actions once", at))
	}

	hasSecurityLabel := false
	for _, l := range labels {
		if !l.expands && l.value == "security" {
			hasSecurityLabel = true
			break
		}
	}
	if !hasSecurityLabel {
		findings = append(findings, fmt.Sprintf("%s does not filter by the security label; pass --label security", at))
	}

	switch len(jqExprs) {
	case 0:
		findings = append(findings, fmt.Sprintf("%s does not filter to an exact title match with --jq", at))
	case 1:
		if !isExactTrackingTitleJQ(jqExprs[0]) || !hasTitleVar {
			findings = append(findings, fmt.Sprintf("%s does not filter to an exact title match with --jq against the tracking title variable ($title)", at))
		}
	default:
		findings = append(findings, fmt.Sprintf("%s passes --jq more than once; pass the exact-title --jq filter once", at))
	}

	for _, st := range states {
		if st.expands || st.value != "open" {
			findings = append(findings, fmt.Sprintf("%s filters by --state %q instead of open", at, st.value))
		}
	}

	return findings
}

// isExactTrackingTitleJQ reports whether expr is the supported double-quoted jq filter comparing
// .title to the expanded $title (or ${title}) tracking-title variable.
func isExactTrackingTitleJQ(expr shellWord) bool {
	if !expr.expands || strings.Contains(expr.raw, `\$`) {
		return false
	}
	return expr.value == `map(select(.title == "$title")) | .[0].number // empty` ||
		expr.value == `map(select(.title == "${title}")) | .[0].number // empty`
}

// assertImageScanWorkflow is the Image scan workflow guard's reporting half: each finding of
// imageScanWorkflowFindings is an error, and a workflow that cannot be read is fatal.
func assertImageScanWorkflow(r Reporter, repoRoot string) {
	r.Helper()
	assertWorkflowFindings(r, "image scan workflow", repoRoot, imageScanWorkflow, imageScanWorkflowFindings)
}

func TestImageScanWorkflow_TrackingIssueLookup(t *testing.T) {
	assertImageScanWorkflow(t, filepath.Dir(SourceRoot(t)))
}

// The reporting half passes the committed Image scan workflow, reports a lookup missing its author
// or label filter as an error (not fatal), and is fatal on a tree without the workflow.
func TestImageScanWorkflow_Reporting(t *testing.T) {
	t.Run("the committed workflow passes", func(t *testing.T) {
		report := Run(func(r Reporter) {
			assertImageScanWorkflow(r, repositoryTree(t, []string{imageScanWorkflow}, nil))
		})
		assert.False(t, report.Failed(), "the committed workflow failed: %s", report.Text())
	})
	t.Run("a workflow without the author filter fails", func(t *testing.T) {
		root := repositoryTree(t, []string{imageScanWorkflow}, map[string][2]string{
			imageScanWorkflow: {"--app github-actions ", ""},
		})
		report := Run(func(r Reporter) { assertImageScanWorkflow(r, root) })
		assert.False(t, report.Stopped, "a finding is an error, not a fatal: %s", report.Text())
		require.NotEmpty(t, report.Errors, "a lookup without --app github-actions passed")
		assert.Contains(t, report.Text(), "does not filter by author")
	})
	t.Run("a workflow without the label filter fails", func(t *testing.T) {
		root := repositoryTree(t, []string{imageScanWorkflow}, map[string][2]string{
			imageScanWorkflow: {"--app github-actions --label security ", "--app github-actions "},
		})
		report := Run(func(r Reporter) { assertImageScanWorkflow(r, root) })
		assert.False(t, report.Stopped, "a finding is an error, not a fatal: %s", report.Text())
		require.NotEmpty(t, report.Errors, "a lookup without --label security passed")
		assert.Contains(t, report.Text(), "does not filter by the security label")
	})
	t.Run("a tree without the workflow is fatal", func(t *testing.T) {
		report := Run(func(r Reporter) { assertImageScanWorkflow(r, t.TempDir()) })
		require.True(t, report.Stopped, "a tree without the workflow passed: %s", report.Text())
		assert.Contains(t, report.Fatal, imageScanWorkflow+" cannot be read, so this check read nothing")
	})
}

func TestImageScanWorkflow_Findings(t *testing.T) {
	const validWorkflow = `name: Image scan
on:
  schedule:
    - cron: "41 5 * * 1"
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - name: Open, update or close the issue
        run: |
          set -euo pipefail
          title="Advisories in the published images"
          number=$(gh issue list --state open --app github-actions --label security --search "in:title \"$title\"" --json number,title \
            --jq "map(select(.title == \"$title\")) | .[0].number // empty")
`
	edit := func(t *testing.T, old, replacement string) string {
		t.Helper()
		require.Equal(t, 1, strings.Count(validWorkflow, old), old)
		return strings.Replace(validWorkflow, old, replacement, 1)
	}

	t.Run("valid lookup passes", func(t *testing.T) {
		assertFindings(t, imageScanWorkflowFindings("image-scan.yml", validWorkflow))
	})
	t.Run("equals-form flags pass", func(t *testing.T) {
		src := edit(t, "--app github-actions --label security", "--app=github-actions -l=security")
		assertFindings(t, imageScanWorkflowFindings("image-scan.yml", src))
	})
	t.Run("braced title variable passes", func(t *testing.T) {
		src := edit(t, `.title == \"$title\"`, `.title == \"${title}\"`)
		assertFindings(t, imageScanWorkflowFindings("image-scan.yml", src))
	})

	cases := []struct {
		name string
		src  string
		want []string
	}{
		{
			"missing author filter",
			edit(t, "--app github-actions ", ""),
			[]string{"does not filter by author; pass --app github-actions"},
		},
		{
			"wrong app author",
			edit(t, "--app github-actions", "--app dependabot"),
			[]string{`filters by --app "dependabot" instead of literal --app github-actions`},
		},
		{
			"author flag instead of app flag",
			edit(t, "--app github-actions", "--author github-actions"),
			[]string{
				"filters with --author/-A instead of --app github-actions",
				"does not filter by author; pass --app github-actions",
			},
		},
		{
			"second app flag overrides the first",
			edit(t, "--app github-actions", "--app github-actions --app other"),
			[]string{"passes --app more than once"},
		},
		{
			"variable expansion in app value",
			edit(t, "--app github-actions", `--app "$APP"`),
			[]string{`filters by --app "$APP" instead of literal --app github-actions`},
		},
		{
			"missing label filter",
			edit(t, "--label security ", ""),
			[]string{"does not filter by the security label; pass --label security"},
		},
		{
			"wrong label filter",
			edit(t, "--label security", "--label bug"),
			[]string{"does not filter by the security label; pass --label security"},
		},
		{
			"variable expansion in label value",
			edit(t, "--label security", `--label "$LABEL"`),
			[]string{"does not filter by the security label; pass --label security"},
		},
		{
			"missing both author and label",
			edit(t, "--app github-actions --label security ", ""),
			[]string{
				"does not filter by author; pass --app github-actions",
				"does not filter by the security label; pass --label security",
			},
		},
		{
			"missing exact title match in jq",
			edit(t, `map(select(.title == \"$title\")) | `, ""),
			[]string{"does not filter to an exact title match with --jq"},
		},
		{
			"literal title instead of $title variable in jq",
			edit(t, `.title == \"$title\"`, `.title == \"title\"`),
			[]string{"does not filter to an exact title match with --jq"},
		},
		{
			"single-quoted jq prevents $title expansion",
			edit(t, `--jq "map(select(.title == \"$title\")) | .[0].number // empty"`, `--jq 'map(select(.title == "$title")) | .[0].number // empty'`),
			[]string{"does not filter to an exact title match with --jq"},
		},
		{
			"escaped dollar sign in jq prevents $title expansion",
			edit(t, `.title == \"$title\"`, `.title == \"\$title\"`),
			[]string{"does not filter to an exact title match with --jq"},
		},
		{
			"second jq flag overrides the first",
			edit(t, `--jq "map(select(.title == \"$title\")) | .[0].number // empty"`, `--jq "map(select(.title == \"$title\")) | .[0].number // empty" --jq ".[0].number"`),
			[]string{"passes --jq more than once"},
		},
		{
			"missing title variable assignment",
			edit(t, "          title=\"Advisories in the published images\"\n", ""),
			[]string{"does not filter to an exact title match with --jq"},
		},
		{
			"non-open state filter",
			edit(t, "--state open", "--state all"),
			[]string{`filters by --state "all" instead of open`},
		},
		{
			"unquoted expansion in gh issue list",
			edit(t, "--app github-actions", "$FLAGS --app github-actions"),
			[]string{"passes an unquoted expansion $FLAGS, which this reader cannot read"},
		},
		{
			"ls alias without author fails",
			edit(t, "gh issue list --state open --app github-actions ", "gh issue ls --state open "),
			[]string{"does not filter by author; pass --app github-actions"},
		},
		{
			"nothing to read: empty file",
			"",
			[]string{"holds no jobs, so this check read nothing"},
		},
		{
			"nothing to read: workflow with no gh issue list lookup",
			"name: Image scan\njobs:\n  scan:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n",
			[]string{"holds no gh issue list lookup, so this check read nothing"},
		},
		{
			"invalid YAML",
			"jobs: [\n",
			[]string{"cannot be parsed as YAML"},
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assertFindings(t, imageScanWorkflowFindings("image-scan.yml", c.src), c.want...)
		})
	}
}
