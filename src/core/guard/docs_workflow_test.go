package guard

// The Docs workflow (.github/workflows/docs.yml) is pure wiring over .github/docs/docs.sh (#914,
// #953 item 1):
//
//   - Triggers: docs pushes to main (site/** and src/authserver/web/openapi.yaml), published
//     releases, and manual workflow_dispatch.
//   - No workflow-level concurrency, and no workflow-level env leaking release values (every job
//     inherits workflow env).
//   - Two independent jobs, both in environment: prod, neither waiting on the other:
//     1. The versioned job runs only on published releases (prereleases included), checks out the
//        triggering release commit with actions/checkout (no ref/repository/path override) before
//        running .github/docs/docs.sh versioned directly by its path, and passes TAG_NAME through
//        env.
//     2. The docs-latest job runs on every trigger with no job-level if:, inside one shared
//        concurrency group with a static name, queue: max, and no cancellation in progress,
//        gives the .github/docs/docs.sh latest step the run's token as GH_TOKEN, receives no value
//        from the release, and runs .github/docs/docs.sh latest directly by its path.
//   - Every run: step in the workflow is one of those two direct script invocations, and no run:
//     script expands a GitHub expression (${{ ... }}).
//
// This guard reads the workflow as YAML through readWorkflow (never by matching lines).

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
)

// docsWorkflow is the Docs workflow file, relative to the repository root.
const docsWorkflow = ".github/workflows/docs.yml"

// docsWorkflowFindings reads the Docs workflow as YAML and returns every violation of its
// triggers, job wiring, checkout ref, concurrency group, GH_TOKEN and TAG_NAME env wiring,
// release-value isolation (including inherited workflow env), direct script invocation, and
// expression-free scripts.
func docsWorkflowFindings(file, text string) []string {
	wf, err := readWorkflow(text)
	if err != nil {
		return []string{fmt.Sprintf("docs workflow: %s cannot be parsed as YAML: %v", file, err)}
	}
	if wf.root == nil || wf.root.Kind != yaml.MappingNode {
		return []string{fmt.Sprintf("docs workflow: %s holds no YAML mapping, so this check read nothing", file)}
	}

	findings := checkDocsTriggers(file, wf)
	if line, _ := wf.field("concurrency"); line != 0 {
		findings = append(findings, fmt.Sprintf("docs workflow: %s:%d sets concurrency at the workflow level, where it belongs on the docs-latest job alone so versioned and docs-latest stay independent", file, line))
	}
	findings = append(findings, checkNoReleaseEnv(file, "workflow env", wf.root, true)...)
	if len(wf.jobs) == 0 {
		return append(findings, fmt.Sprintf("docs workflow: %s holds no jobs, so this check read nothing", file))
	}

	type scriptJob struct {
		job  workflowJob
		step workflowStep
	}
	byMode := map[string][]scriptJob{}
	for _, job := range wf.jobs {
		var modes []string
		var modeSteps []workflowStep
		for _, step := range job.steps {
			src, ok := step.run()
			if !ok {
				continue
			}
			for i, line := range strings.Split(src.text, "\n") {
				if strings.Contains(line, "${{") {
					findings = append(findings, fmt.Sprintf("docs workflow: %s:%d (%s) expands a GitHub expression inside a script; pass values through env instead", file, src.offset+i+1, job.name))
				}
			}
			switch cmd := strings.TrimSpace(src.text); cmd {
			case docsScript + " versioned":
				modes, modeSteps = append(modes, "versioned"), append(modeSteps, step)
			case docsScript + " latest":
				modes, modeSteps = append(modes, "latest"), append(modeSteps, step)
			default:
				findings = append(findings, fmt.Sprintf("docs workflow: %s:%d (%s) runs unsupported script %q; run only %q or %q directly by its path", file, step.line, job.name, cmd, docsScript+" versioned", docsScript+" latest"))
			}
		}
		if len(modes) != 1 {
			if len(modes) == 0 {
				findings = append(findings, fmt.Sprintf("docs workflow: %s:%d (%s) does not run %s directly by its path", file, job.line, job.name, docsScript))
			} else {
				findings = append(findings, fmt.Sprintf("docs workflow: %s:%d (%s) runs %s multiple times (%s); versioned and docs-latest must be separate jobs", file, job.line, job.name, docsScript, strings.Join(modes, ", ")))
			}
			continue
		}
		if _, envNode := job.field("environment"); func() bool { v, ok := yamlScalar(envNode); return !ok || v != "prod" }() {
			findings = append(findings, fmt.Sprintf("docs workflow: %s:%d (%s) must declare environment: prod", file, job.line, job.name))
		}
		if needsLine, _ := job.field("needs"); needsLine != 0 {
			findings = append(findings, fmt.Sprintf("docs workflow: %s:%d (%s) declares needs, where versioned and docs-latest must be independent", file, needsLine, job.name))
		}
		scriptStep := modeSteps[0]
		if ifLine := scriptStep.conditional(); ifLine != 0 {
			findings = append(findings, fmt.Sprintf("docs workflow: %s:%d (%s) puts a conditional if: on the %s step", file, ifLine, job.name, docsScript))
		}
		if ceLine, ceNode := scriptStep.field("continue-on-error"); toleratesFailure(ceLine, ceNode) != 0 {
			findings = append(findings, fmt.Sprintf("docs workflow: %s:%d (%s) sets continue-on-error on the %s step", file, ceLine, job.name, docsScript))
		}
		byMode[modes[0]] = append(byMode[modes[0]], scriptJob{job: job, step: scriptStep})
	}

	for _, mode := range []string{"versioned", "latest"} {
		jobs := byMode[mode]
		switch len(jobs) {
		case 0:
			findings = append(findings, fmt.Sprintf("docs workflow: %s has no job that runs %s %s", file, docsScript, mode))
		case 1:
			if mode == "versioned" {
				findings = append(findings, checkDocsVersionedJob(file, jobs[0].job, jobs[0].step)...)
			} else {
				findings = append(findings, checkDocsLatestJob(file, jobs[0].job, jobs[0].step)...)
			}
		default:
			findings = append(findings, fmt.Sprintf("docs workflow: %s has %d jobs running %s %s, expected 1", file, len(jobs), docsScript, mode))
		}
	}
	return findings
}

func checkDocsTriggers(file string, wf workflowDoc) []string {
	_, onNode := wf.field("on")
	if onNode == nil || onNode.Kind != yaml.MappingNode {
		return []string{fmt.Sprintf("docs workflow: %s holds no on: trigger mapping", file)}
	}
	var findings []string
	for i := 0; i+1 < len(onNode.Content); i += 2 {
		if name := onNode.Content[i].Value; name != "push" && name != "release" && name != "workflow_dispatch" {
			findings = append(findings, fmt.Sprintf("docs workflow: %s:%d has unexpected trigger %q; Docs runs only on push, release and workflow_dispatch", file, onNode.Content[i].Line, name))
		}
	}
	if pushKey, pushNode := yamlField(onNode, "push"); pushKey == nil || pushNode == nil || pushNode.Kind != yaml.MappingNode {
		findings = append(findings, fmt.Sprintf("docs workflow: %s has no on.push mapping", file))
	} else {
		_, branchesNode := yamlField(pushNode, "branches")
		if branches, ok := yamlScalars(branchesNode); !ok || !slices.Equal(branches, []string{"main"}) {
			findings = append(findings, fmt.Sprintf("docs workflow: %s:%d on.push.branches must be [main]", file, pushKey.Line))
		}
		_, pathsNode := yamlField(pushNode, "paths")
		paths, ok := yamlScalars(pathsNode)
		sortedPaths := slices.Clone(paths)
		slices.Sort(sortedPaths)
		if !ok || !slices.Equal(sortedPaths, []string{"site/**", "src/authserver/web/openapi.yaml"}) {
			findings = append(findings, fmt.Sprintf("docs workflow: %s:%d on.push.paths must be ['site/**', 'src/authserver/web/openapi.yaml']", file, pushKey.Line))
		}
	}
	if relKey, relNode := yamlField(onNode, "release"); relKey == nil || relNode == nil || relNode.Kind != yaml.MappingNode {
		findings = append(findings, fmt.Sprintf("docs workflow: %s has no on.release mapping", file))
	} else {
		_, typesNode := yamlField(relNode, "types")
		if types, ok := yamlScalars(typesNode); !ok || !slices.Equal(types, []string{"published"}) {
			findings = append(findings, fmt.Sprintf("docs workflow: %s:%d on.release.types must be [published]", file, relKey.Line))
		}
	}
	if dispatchKey, _ := yamlField(onNode, "workflow_dispatch"); dispatchKey == nil {
		findings = append(findings, fmt.Sprintf("docs workflow: %s has no on.workflow_dispatch trigger", file))
	}
	return findings
}

func checkDocsVersionedJob(file string, job workflowJob, step workflowStep) []string {
	var findings []string
	_, ifNode := job.field("if")
	if ifVal, ok := yamlScalar(ifNode); !ok || normalizeWorkflowExpr(ifVal) != "github.event_name == 'release'" {
		findings = append(findings, fmt.Sprintf("docs workflow: %s:%d (%s) must gate the versioned job with if: github.event_name == 'release'", file, job.line, job.name))
	}
	_, stepEnv := yamlField(step.node, "env")
	_, tagNode := yamlField(stepEnv, "TAG_NAME")
	tagVal, hasTag := yamlScalar(tagNode)
	if !hasTag {
		_, jobEnv := yamlField(job.node, "env")
		_, tagNode = yamlField(jobEnv, "TAG_NAME")
		tagVal, hasTag = yamlScalar(tagNode)
	}
	if !hasTag || strings.TrimSpace(tagVal) != "${{ github.event.release.tag_name }}" {
		findings = append(findings, fmt.Sprintf("docs workflow: %s:%d (%s) must pass TAG_NAME: ${{ github.event.release.tag_name }} through env", file, step.line, job.name))
	}
	checkedOut := false
	for _, s := range job.steps {
		if s.index >= step.index {
			break
		}
		if uses, _ := s.uses(); !strings.HasPrefix(uses, "actions/checkout@") {
			continue
		}
		checkedOut = true
		if ifLine := s.conditional(); ifLine != 0 {
			findings = append(findings, fmt.Sprintf("docs workflow: %s:%d (%s) puts a conditional if: on actions/checkout", file, ifLine, job.name))
		}
		if ceLine, ceNode := s.field("continue-on-error"); toleratesFailure(ceLine, ceNode) != 0 {
			findings = append(findings, fmt.Sprintf("docs workflow: %s:%d (%s) sets continue-on-error on actions/checkout", file, ceLine, job.name))
		}
		if withLine, withNode := s.field("with"); withLine != 0 {
			if withNode == nil || withNode.Kind != yaml.MappingNode {
				findings = append(findings, fmt.Sprintf("docs workflow: %s:%d (%s) actions/checkout with: is not a mapping, which this check cannot read", file, withLine, job.name))
				continue
			}
			for _, forbidden := range []string{"ref", "repository", "path"} {
				if k, _ := yamlField(withNode, forbidden); k != nil {
					findings = append(findings, fmt.Sprintf("docs workflow: %s:%d (%s) sets with.%s on actions/checkout, where the versioned job must check out the triggering release commit at the workspace root", file, k.Line, job.name, forbidden))
				}
			}
		}
	}
	if !checkedOut {
		findings = append(findings, fmt.Sprintf("docs workflow: %s:%d (%s) must check out the triggering release commit with actions/checkout before running %s versioned", file, job.line, job.name, docsScript))
	}
	return findings
}

func checkDocsLatestJob(file string, job workflowJob, step workflowStep) []string {
	var findings []string
	if ifLine, _ := job.field("if"); ifLine != 0 {
		findings = append(findings, fmt.Sprintf("docs workflow: %s:%d (%s) must have no job-level if: so docs-latest refreshes on every trigger", file, ifLine, job.name))
	}
	if concLine, concNode := job.field("concurrency"); concLine == 0 || concNode == nil || concNode.Kind != yaml.MappingNode {
		findings = append(findings, fmt.Sprintf("docs workflow: %s:%d (%s) must run in one concurrency group with queue: max", file, job.line, job.name))
	} else {
		_, groupNode := yamlField(concNode, "group")
		if group, ok := yamlScalar(groupNode); !ok || strings.TrimSpace(group) == "" || strings.Contains(group, "${{") {
			findings = append(findings, fmt.Sprintf("docs workflow: %s:%d (%s) concurrency group must be one static name with no expression, not %q", file, concLine, job.name, group))
		}
		_, queueNode := yamlField(concNode, "queue")
		if queue, ok := yamlScalar(queueNode); !ok || strings.TrimSpace(queue) != "max" {
			findings = append(findings, fmt.Sprintf("docs workflow: %s:%d (%s) concurrency group without queue: max keeps only one waiting run: add queue: max", file, concLine, job.name))
		}
		if cipKey, cipNode := yamlField(concNode, "cancel-in-progress"); cipKey != nil {
			if cip, ok := yamlScalar(cipNode); !ok || strings.TrimSpace(cip) != "false" {
				findings = append(findings, fmt.Sprintf("docs workflow: %s:%d (%s) concurrency group must not cancel a run in progress", file, cipKey.Line, job.name))
			}
		}
	}
	_, stepEnv := yamlField(step.node, "env")
	_, tokenNode := yamlField(stepEnv, "GH_TOKEN")
	tokenVal, hasToken := yamlScalar(tokenNode)
	tokenTrimmed := strings.TrimSpace(tokenVal)
	if !hasToken || (tokenTrimmed != "${{ github.token }}" && tokenTrimmed != "${{ secrets.GITHUB_TOKEN }}") {
		findings = append(findings, fmt.Sprintf("docs workflow: %s:%d (%s) must pass GH_TOKEN: ${{ github.token }} through the %s step's env", file, step.line, job.name, docsScript))
	}
	findings = append(findings, findReleaseRefs(file, "("+job.name+")", job.node)...)
	findings = append(findings, checkNoReleaseEnv(file, "("+job.name+")", job.node, false)...)
	for _, s := range job.steps {
		findings = append(findings, checkNoReleaseEnv(file, "("+job.name+")", s.node, false)...)
	}
	return findings
}

func checkNoReleaseEnv(file, ownerDesc string, owner *yaml.Node, checkReleaseExpr bool) []string {
	k, envNode := yamlField(owner, "env")
	if k == nil {
		return nil
	}
	if envNode == nil || envNode.Kind != yaml.MappingNode {
		return []string{fmt.Sprintf("docs workflow: %s:%d %s is not a mapping, which this check cannot read", file, k.Line, ownerDesc)}
	}
	var findings []string
	if checkReleaseExpr {
		findings = append(findings, findReleaseRefs(file, ownerDesc, envNode)...)
	}
	for i := 0; i+1 < len(envNode.Content); i += 2 {
		if key := envNode.Content[i]; key.Value == "TAG_NAME" || key.Value == "PRERELEASE" {
			findings = append(findings, fmt.Sprintf("docs workflow: %s:%d %s sets %s in env, where the docs-latest job must receive no value from the release", file, key.Line, ownerDesc, key.Value))
		}
	}
	return findings
}

func findReleaseRefs(file, ownerDesc string, root *yaml.Node) []string {
	var findings []string
	seen := map[*yaml.Node]bool{}
	var walk func(*yaml.Node)
	walk = func(cur *yaml.Node) {
		cur = yamlResolved(cur)
		if cur == nil || seen[cur] {
			return
		}
		seen[cur] = true
		if cur.Kind == yaml.ScalarNode && strings.Contains(cur.Value, "github.event.release") {
			findings = append(findings, fmt.Sprintf("docs workflow: %s:%d %s references github.event.release, where the docs-latest job must receive no value from the release", file, cur.Line, ownerDesc))
		}
		for _, child := range cur.Content {
			walk(child)
		}
	}
	walk(root)
	return findings
}

func yamlScalars(n *yaml.Node) ([]string, bool) {
	if n = yamlResolved(n); n == nil || n.Kind != yaml.SequenceNode {
		return nil, false
	}
	out := make([]string, 0, len(n.Content))
	for _, item := range n.Content {
		v, ok := yamlScalar(yamlResolved(item))
		if !ok {
			return nil, false
		}
		out = append(out, v)
	}
	return out, true
}

func normalizeWorkflowExpr(s string) string {
	s = strings.TrimSpace(s)
	if inner, ok := strings.CutPrefix(s, "${{"); ok {
		if inner, ok = strings.CutSuffix(inner, "}}"); ok {
			return strings.TrimSpace(inner)
		}
	}
	return s
}

// assertDocsWorkflow is the Docs workflow structural guard's reporting half: each finding of
// docsWorkflowFindings is an error, and a workflow that cannot be read is fatal.
func assertDocsWorkflow(r Reporter, repoRoot string) {
	r.Helper()
	assertWorkflowFindings(r, "docs workflow", repoRoot, docsWorkflow, docsWorkflowFindings)
}

func TestDocsWorkflow_WiringAndConcurrency(t *testing.T) {
	assertDocsWorkflow(t, filepath.Dir(SourceRoot(t)))
}

// The reporting half passes the committed Docs workflow, reports a workflow breaking a rule as an
// error (not fatal), and is fatal on a tree without the workflow.
func TestDocsWorkflow_Reporting(t *testing.T) {
	t.Run("the committed workflow passes", func(t *testing.T) {
		report := Run(func(r Reporter) {
			assertDocsWorkflow(r, repositoryTree(t, []string{docsWorkflow}, nil))
		})
		assert.False(t, report.Failed(), "the committed workflow failed: %s", report.Text())
	})
	t.Run("a workflow breaking a rule fails", func(t *testing.T) {
		root := repositoryTree(t, []string{docsWorkflow}, map[string][2]string{
			docsWorkflow: {"      queue: max\n", ""},
		})
		report := Run(func(r Reporter) { assertDocsWorkflow(r, root) })
		assert.False(t, report.Stopped, "a finding is an error, not a fatal: %s", report.Text())
		require.NotEmpty(t, report.Errors, "a workflow without queue: max passed")
		assert.Contains(t, report.Text(), "without queue: max")
	})
	t.Run("a tree without the workflow is fatal", func(t *testing.T) {
		report := Run(func(r Reporter) { assertDocsWorkflow(r, t.TempDir()) })
		require.True(t, report.Stopped, "a tree without the workflow passed: %s", report.Text())
		assert.Contains(t, report.Fatal, docsWorkflow+" cannot be read, so this check read nothing")
	})
}

func TestDocsWorkflow_Findings(t *testing.T) {
	const validWorkflow = `name: Docs
on:
  push:
    branches: [main]
    paths: ['site/**', 'src/authserver/web/openapi.yaml']
  release:
    types: [published]
  workflow_dispatch:
permissions:
  contents: read
jobs:
  versioned:
    name: Docs (versioned)
    if: github.event_name == 'release'
    runs-on: ubuntu-latest
    environment: prod
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
      - name: Build and push versioned docs
        env:
          TAG_NAME: ${{ github.event.release.tag_name }}
        run: .github/docs/docs.sh versioned
  latest:
    name: Docs (latest)
    runs-on: ubuntu-latest
    environment: prod
    concurrency:
      group: docs-latest
      queue: max
      cancel-in-progress: false
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
      - name: Build and push latest docs
        env:
          GH_TOKEN: ${{ github.token }}
        run: .github/docs/docs.sh latest
`
	edit := func(t *testing.T, old, replacement string) string {
		t.Helper()
		require.Equal(t, 1, strings.Count(validWorkflow, old), old)
		return strings.Replace(validWorkflow, old, replacement, 1)
	}

	t.Run("valid workflow passes", func(t *testing.T) {
		assertFindings(t, docsWorkflowFindings("docs.yml", validWorkflow))
	})
	t.Run("versioned if wrapped in ${{ }} passes", func(t *testing.T) {
		src := edit(t, "if: github.event_name == 'release'", "if: ${{ github.event_name == 'release' }}")
		assertFindings(t, docsWorkflowFindings("docs.yml", src))
	})
	t.Run("cancel-in-progress omitted passes", func(t *testing.T) {
		src := edit(t, "      cancel-in-progress: false\n", "")
		assertFindings(t, docsWorkflowFindings("docs.yml", src))
	})
	t.Run("versioned checkout with persist-credentials passes", func(t *testing.T) {
		src := edit(t, "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n      - name: Build and push versioned docs", "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n        with:\n          persist-credentials: false\n      - name: Build and push versioned docs")
		assertFindings(t, docsWorkflowFindings("docs.yml", src))
	})
	t.Run("latest step passing secrets.GITHUB_TOKEN passes", func(t *testing.T) {
		src := edit(t, "GH_TOKEN: ${{ github.token }}", "GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}")
		assertFindings(t, docsWorkflowFindings("docs.yml", src))
	})

	cases := []struct {
		name string
		src  string
		want []string
	}{
		{
			"docs-latest job outside any concurrency group",
			edit(t, "    concurrency:\n      group: docs-latest\n      queue: max\n      cancel-in-progress: false\n", ""),
			[]string{"(latest) must run in one concurrency group with queue: max"},
		},
		{
			"concurrency group named with an expression",
			edit(t, "group: docs-latest", "group: docs-latest-${{ github.ref }}"),
			[]string{"concurrency group must be one static name with no expression"},
		},
		{
			"concurrency group keeps only one waiting run",
			edit(t, "      queue: max\n", ""),
			[]string{"concurrency group without queue: max"},
		},
		{
			"concurrency group cancels in progress",
			edit(t, "cancel-in-progress: false", "cancel-in-progress: true"),
			[]string{"concurrency group must not cancel a run in progress"},
		},
		{
			"workflow-level concurrency group",
			edit(t, "permissions:\n", "concurrency:\n  group: docs\n  queue: max\npermissions:\n"),
			[]string{"sets concurrency at the workflow level"},
		},
		{
			"script holding a GitHub expression",
			edit(t, "run: .github/docs/docs.sh versioned", "run: |\n          echo ${{ github.event.release.tag_name }}\n          .github/docs/docs.sh versioned"),
			[]string{
				"expands a GitHub expression inside a script",
				"(versioned) runs unsupported script",
				"(versioned) does not run .github/docs/docs.sh directly by its path",
				"has no job that runs .github/docs/docs.sh versioned",
			},
		},
		{
			"workflow-level env passes release value inherited by docs-latest",
			edit(t, "permissions:\n", "env:\n  RELEASE_TAG: ${{ github.event.release.tag_name }}\npermissions:\n"),
			[]string{"workflow env references github.event.release"},
		},
		{
			"workflow-level env sets TAG_NAME inherited by docs-latest",
			edit(t, "permissions:\n", "env:\n  TAG_NAME: ${{ github.ref_name }}\npermissions:\n"),
			[]string{"workflow env sets TAG_NAME"},
		},
		{
			"versioned checkout overrides ref to main",
			edit(t, "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n      - name: Build and push versioned docs", "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n        with:\n          ref: main\n      - name: Build and push versioned docs"),
			[]string{"(versioned) sets with.ref on actions/checkout"},
		},
		{
			"versioned checkout overrides path",
			edit(t, "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n      - name: Build and push versioned docs", "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n        with:\n          path: subdir\n      - name: Build and push versioned docs"),
			[]string{"(versioned) sets with.path on actions/checkout"},
		},
		{
			"versioned checkout is conditional",
			edit(t, "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n      - name: Build and push versioned docs", "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n        if: always()\n      - name: Build and push versioned docs"),
			[]string{"(versioned) puts a conditional if: on actions/checkout"},
		},
		{
			"versioned job missing actions/checkout before docs.sh",
			edit(t, "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n      - name: Build and push versioned docs", "      - name: Build and push versioned docs"),
			[]string{"(versioned) must check out the triggering release commit with actions/checkout"},
		},
		{
			"docs-latest step missing GH_TOKEN",
			edit(t, "        env:\n          GH_TOKEN: ${{ github.token }}\n        run: .github/docs/docs.sh latest", "        run: .github/docs/docs.sh latest"),
			[]string{"(latest) must pass GH_TOKEN: ${{ github.token }} through the .github/docs/docs.sh step's env"},
		},
		{
			"docs-latest step passes literal GH_TOKEN",
			edit(t, "GH_TOKEN: ${{ github.token }}", "GH_TOKEN: github.token"),
			[]string{"(latest) must pass GH_TOKEN: ${{ github.token }} through the .github/docs/docs.sh step's env"},
		},
		{
			"docs-latest step passes unrelated secret as GH_TOKEN",
			edit(t, "GH_TOKEN: ${{ github.token }}", "GH_TOKEN: ${{ secrets.OTHER_TOKEN }}"),
			[]string{"(latest) must pass GH_TOKEN: ${{ github.token }} through the .github/docs/docs.sh step's env"},
		},
		{
			"docs-latest job sets GH_TOKEN at job level instead of script step",
			strings.Replace(
				edit(t, "    name: Docs (latest)\n", "    name: Docs (latest)\n    env:\n      GH_TOKEN: ${{ github.token }}\n"),
				"        env:\n          GH_TOKEN: ${{ github.token }}\n        run: .github/docs/docs.sh latest",
				"        run: .github/docs/docs.sh latest",
				1,
			),
			[]string{"(latest) must pass GH_TOKEN: ${{ github.token }} through the .github/docs/docs.sh step's env"},
		},
		{
			"docs-latest job given the release tag via env",
			edit(t, "        env:\n          GH_TOKEN: ${{ github.token }}\n        run: .github/docs/docs.sh latest", "        env:\n          GH_TOKEN: ${{ github.token }}\n          TAG_NAME: ${{ github.event.release.tag_name }}\n        run: .github/docs/docs.sh latest"),
			[]string{
				"(latest) references github.event.release",
				"(latest) sets TAG_NAME in env",
			},
		},
		{
			"docs-latest job references release under another env name",
			edit(t, "        env:\n          GH_TOKEN: ${{ github.token }}\n        run: .github/docs/docs.sh latest", "        env:\n          GH_TOKEN: ${{ github.token }}\n          RELEASE_TAG: ${{ github.event.release.tag_name }}\n        run: .github/docs/docs.sh latest"),
			[]string{"(latest) references github.event.release"},
		},
		{
			"docs-latest job sets TAG_NAME from a non-release expression",
			edit(t, "        env:\n          GH_TOKEN: ${{ github.token }}\n        run: .github/docs/docs.sh latest", "        env:\n          GH_TOKEN: ${{ github.token }}\n          TAG_NAME: ${{ github.ref_name }}\n        run: .github/docs/docs.sh latest"),
			[]string{"(latest) sets TAG_NAME in env"},
		},
		{
			"script run through bash instead of directly by its path",
			edit(t, "run: .github/docs/docs.sh latest", "run: bash .github/docs/docs.sh latest"),
			[]string{
				`(latest) runs unsupported script "bash .github/docs/docs.sh latest"`,
				"(latest) does not run .github/docs/docs.sh directly by its path",
				"has no job that runs .github/docs/docs.sh latest",
			},
		},
		{
			"versioned script run through sh instead of directly by its path",
			edit(t, "run: .github/docs/docs.sh versioned", "run: sh .github/docs/docs.sh versioned"),
			[]string{
				`(versioned) runs unsupported script "sh .github/docs/docs.sh versioned"`,
				"(versioned) does not run .github/docs/docs.sh directly by its path",
				"has no job that runs .github/docs/docs.sh versioned",
			},
		},
		{
			"versioned job skips prereleases",
			edit(t, "if: github.event_name == 'release'", "if: github.event_name == 'release' && !github.event.release.prerelease"),
			[]string{"(versioned) must gate the versioned job with if: github.event_name == 'release'"},
		},
		{
			"versioned job missing TAG_NAME env",
			edit(t, "        env:\n          TAG_NAME: ${{ github.event.release.tag_name }}\n", ""),
			[]string{"(versioned) must pass TAG_NAME: ${{ github.event.release.tag_name }} through env"},
		},
		{
			"docs-latest job has a job-level if",
			edit(t, "    name: Docs (latest)\n", "    name: Docs (latest)\n    if: github.event_name != 'release'\n"),
			[]string{"(latest) must have no job-level if:"},
		},
		{
			"docs-latest job waits on versioned",
			edit(t, "    name: Docs (latest)\n", "    name: Docs (latest)\n    needs: versioned\n"),
			[]string{"(latest) declares needs, where versioned and docs-latest must be independent"},
		},
		{
			"missing prod environment",
			edit(t, "    name: Docs (latest)\n    runs-on: ubuntu-latest\n    environment: prod\n", "    name: Docs (latest)\n    runs-on: ubuntu-latest\n"),
			[]string{"(latest) must declare environment: prod"},
		},
		{
			"wrong push path filter",
			edit(t, "paths: ['site/**', 'src/authserver/web/openapi.yaml']", "paths: ['site/**']"),
			[]string{"on.push.paths must be ['site/**', 'src/authserver/web/openapi.yaml']"},
		},
		{
			"wrong push branch",
			edit(t, "branches: [main]", "branches: [main, develop]"),
			[]string{"on.push.branches must be [main]"},
		},
		{
			"wrong release trigger type",
			edit(t, "types: [published]", "types: [created, published]"),
			[]string{"on.release.types must be [published]"},
		},
		{
			"missing workflow_dispatch trigger",
			edit(t, "  workflow_dispatch:\n", ""),
			[]string{"has no on.workflow_dispatch trigger"},
		},
		{
			"unexpected pull_request trigger",
			edit(t, "  workflow_dispatch:\n", "  workflow_dispatch:\n  pull_request:\n"),
			[]string{"has unexpected trigger \"pull_request\""},
		},
		{
			"inline docker build",
			edit(t, "run: .github/docs/docs.sh latest", "run: |\n          docker build -f site/Dockerfile .\n          .github/docs/docs.sh latest"),
			[]string{
				"(latest) runs unsupported script",
				"(latest) does not run .github/docs/docs.sh directly by its path",
				"has no job that runs .github/docs/docs.sh latest",
			},
		},
		{
			"continue-on-error on docs.sh step",
			edit(t, "      - name: Build and push latest docs\n", "      - name: Build and push latest docs\n        continue-on-error: true\n"),
			[]string{"sets continue-on-error on the .github/docs/docs.sh step"},
		},
		{
			"nothing to read: empty file",
			"",
			[]string{"holds no YAML mapping, so this check read nothing"},
		},
		{
			"nothing to read: no on or jobs",
			"name: Docs\n",
			[]string{
				"holds no on: trigger mapping",
				"holds no jobs, so this check read nothing",
			},
		},
		{
			"invalid YAML",
			"on: [\n",
			[]string{"cannot be parsed as YAML"},
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assertFindings(t, docsWorkflowFindings("docs.yml", c.src), c.want...)
		})
	}
}
