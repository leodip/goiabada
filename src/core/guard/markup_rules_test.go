package guard

// The rules AssertWellFormedTemplates enforces, driven through the reporting half via guard.Run:
// a fixture failing each rule, a clean fixture covering the admitted forms (including SVG context
// carried into nested branches and if/else arms inside a start tag read apart), and the fatal
// empty-walk and missing-root cases.

import (
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWellFormedTemplates_TheGuardReportsEveryBrokenRule(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name     string
		template string
		want     string
	}{
		{
			name:     "element never closed",
			template: `<div><p>hello</p>`,
			want:     `<div>`,
		},
		{
			name:     "elements closed out of order",
			template: `<div><span></div></span>`,
			want:     `<span>`,
		},
		{
			name:     "element opened in if and closed after end",
			template: `{{ if .x }}<div>{{ end }}</div>`,
			want:     `<div>`,
		},
		{
			name:     "if/else branches open different elements",
			template: `{{ if .x }}<div>{{ else }}<span>{{ end }}</div>`,
			want:     `<span>`,
		},
		{
			name:     "closed void element",
			template: `<input name="a"></input>`,
			want:     `</input>`,
		},
		{
			name:     "trailing slash on non-void element outside svg",
			template: `<div/>`,
			want:     `<div/>`,
		},
		{
			name:     "attribute written twice",
			template: `<input name="a" name="b">`,
			want:     `name`,
		},
		{
			name:     "attribute written by tag and again by branch inside it",
			template: `<input name="a"{{ if .x }} name="b"{{ end }}>`,
			want:     `name`,
		},
		{
			name:     "attribute written by nested branch inside tag duplicates tag attribute",
			template: `<input name="a"{{ with .x }}{{ if .y }} name="b"{{ end }}{{ end }}>`,
			want:     `name`,
		},
		{
			name:     "attribute written twice inside a branch inside a tag",
			template: `<input{{ if .x }} name="a" name="b"{{ end }}>`,
			want:     `name`,
		},
		{
			name:     "attribute written by two independent branches inside a tag",
			template: `<input type="radio"{{ if .Selected }} aria-describedby="hint"{{ end }}{{ if .Invalid }} aria-describedby="error"{{ end }}>`,
			want:     `aria-describedby`,
		},
		{
			name:     "unfinished start tag at end of definition",
			template: `{{ define "btn" }}<button type="button"{{ end }}`,
			want:     `unfinished tag`,
		},
		{
			name:     "literal lang on html",
			template: `<!DOCTYPE html><html lang="en" dir="{{ .Dir }}"><body></body></html>`,
			want:     `lang`,
		},
		{
			name:     "html with no lang",
			template: `<!DOCTYPE html><html dir="{{ .Dir }}"><body></body></html>`,
			want:     `lang`,
		},
		{
			name:     "lang chosen between literals by a branch",
			template: `<!DOCTYPE html><html lang="{{ if .x }}en{{ else }}fr{{ end }}" dir="{{ .Dir }}"><body></body></html>`,
			want:     `lang`,
		},
		{
			name:     "html with no dir",
			template: `<!DOCTYPE html><html lang="{{ .Lang }}"><body></body></html>`,
			want:     `dir`,
		},
		{
			name:     "literal dir on html",
			template: `<!DOCTYPE html><html lang="{{ .Lang }}" dir="ltr"><body></body></html>`,
			want:     `dir`,
		},
		{
			name:     "template that does not parse",
			template: `{{ if .x }}<div></div>`,
			want:     `does not parse`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			fsys := fstest.MapFS{
				"template/page.html": {Data: []byte(tc.template)},
			}
			report := Run(func(r Reporter) {
				assertWellFormedTemplates(r, fsys, "template")
			})

			require.True(t, report.Failed(), "expected failure for %q", tc.template)
			require.False(t, report.Stopped, "unexpected fatal: %s", report.Fatal)
			assert.Contains(t, report.Text(), "template/page.html")
			assert.Contains(t, report.Text(), tc.want)
		})
	}
}

func TestWellFormedTemplates_TheGuardPassesACleanTree(t *testing.T) {
	t.Parallel()

	fsys := fstest.MapFS{
		"template/layouts/base.html": {Data: []byte(`{{- $theme := "" }}{{ with .theme }}{{ $theme = . }}{{ end -}}` +
			`<!DOCTYPE html><html lang="{{ Lang $.ctx }}" dir="{{ Dir $.ctx }}"{{ with $theme }} data-theme="{{ . }}"{{ end }}>` +
			`<head><meta charset="utf-8"><link rel="stylesheet" href="{{ asset "/static/main.css" }}"><title>{{ template "title" . }}</title></head>` +
			`<body{{ with .dataPage }} data-page="{{ . }}"{{ end }}><main>{{ template "body" . }}</main></body></html>`)},
		"template/page.html": {Data: []byte(`{{ define "title" }}Page{{ end }}` +
			`{{ define "body" }}` +
			`<form method="post">` +
			`<fieldset id="appsSection"{{ if .doc.Retired }} disabled{{ end }}>` +
			`<input type="text" value="{{ .val }}"{{ if .x }} name="a"{{ else }} name="b"{{ end }}>` +
			`<input type="checkbox"{{ if .checked }} checked{{ end }}{{ if .disabled }} disabled{{ end }}>` +
			`<input type="checkbox" {{ .extraAttr }} {{ .moreAttr }}>` +
			`<br><hr><img src="/logo.png" alt="">` +
			`</fieldset>` +
			`<svg viewBox="0 0 20 20"><path d="M0 0"/>{{ if .x }}<path d="M1 1"/>{{ end }}</svg>` +
			`<ul>{{ range .items }}<li class="item{{ if .active }} active{{ end }}">{{ .name }}</li>{{ else }}<li>None</li>{{ end }}</ul>` +
			`</form>` +
			`{{ end }}`)},
	}

	report := Run(func(r Reporter) {
		assertWellFormedTemplates(r, fsys, "template")
	})

	assert.False(t, report.Failed(), "clean template tree failed the guard: %s", report.Text())
}

func TestWellFormedTemplates_AWalkThatReachesNothingOrMissesItsRootIsFatal(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		fsys fstest.MapFS
		root string
		want string
	}{
		{
			name: "no html file under root",
			fsys: fstest.MapFS{"template/script.js": {Data: []byte("x()")}},
			root: "template",
			want: "walked no .html files under template",
		},
		{
			name: "missing root directory",
			fsys: fstest.MapFS{"other/page.html": {Data: []byte("<div></div>")}},
			root: "template",
			want: "walking templates under template",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			report := Run(func(r Reporter) {
				assertWellFormedTemplates(r, tc.fsys, tc.root)
			})

			require.True(t, report.Stopped, "expected fatal stop, got errors: %s", report.Text())
			assert.Contains(t, report.Fatal, tc.want)
		})
	}
}
