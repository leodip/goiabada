package guard

// The rules AssertWellFormedTemplates enforces, driven through the reporting half via guard.Run:
// a fixture failing each rule, a clean fixture covering the admitted forms (including SVG context
// carried into nested branches and if/else arms inside a start tag read apart), and the fatal
// empty-walk and missing-root cases.

import (
	"strings"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/html"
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
			name:     "attribute written twice differing only in ASCII case",
			template: `<input DATA-ID="a" data-id="b">`,
			want:     `data-id`,
		},
		{
			name:     "branch splitting an attribute name",
			template: `<input data-{{ if .On }}foo{{ else }}bar{{ end }}="a" data-foo="b">`,
			want:     `unsupported`,
		},
		{
			name:     "branch supplying an attribute name before equals",
			template: `<input {{ if .On }}foo{{ else }}bar{{ end }}="a">`,
			want:     `unsupported`,
		},
		{
			name:     "range branch in start-tag attribute list",
			template: `<input {{ range .Rows }} disabled {{ end }}>`,
			want:     `unsupported`,
		},
		{
			name:     "svg foreignObject element is unsupported",
			template: `<svg><foreignObject>{{ if .On }}<br>{{ end }}</foreignObject></svg>`,
			want:     `unsupported`,
		},
		{
			name:     "branch closing textarea text context is unsupported",
			template: `<textarea>{{ if .On }}</textarea><div>{{ end }}</textarea>`,
			want:     `unsupported`,
		},
		{
			name:     "unclosed element inside body-level noscript fallback",
			template: `<!DOCTYPE html><html lang="{{ .Lang }}" dir="{{ .Dir }}"><body><main><noscript><div><p>Enable JavaScript</p></noscript></main></body></html>`,
			want:     `<div>`,
		},
		{
			name:     "unclosed element in ordinary html branch",
			template: `<div>{{ if .On }}<b>{{ end }}</div>`,
			want:     `<b>`,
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
			`<input autofocus{{ if .error }} aria-invalid="true"{{ end }}>` +
			`<input data-Ü="a" data-ü="b">` +
			`<input{{ if .On }} data-foo="a"{{ else }} data-bar="a"{{ end }}>` +
			`<textarea>{{ if .On }}<b>{{ end }}</textarea>` +
			`<script type="application/json">{{ if .On }}"<div>"{{ end }}</script>` +
			`<noscript><p class="notice notice-caution">Enable JavaScript</p></noscript>` +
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

// AssertWellFormedTemplates reads Tokenizer.Raw for duplicate attributes because x/net/html's
// TagAttr deduplicates case-equivalent names, and calls NextIsNotRawText for body-level noscript.
// This pins both tokenizer behaviors against the pinned dependency itself.
func TestWellFormedTemplates_TokenizerContract(t *testing.T) {
	t.Parallel()

	t.Run("Raw retains duplicate attributes while TagAttr deduplicates", func(t *testing.T) {
		t.Parallel()

		z := html.NewTokenizer(strings.NewReader(`<input DATA-ID="a" data-id="b">`))
		require.Equal(t, html.StartTagToken, z.Next())

		raw := string(z.Raw())
		assert.Contains(t, raw, `DATA-ID="a"`)
		assert.Contains(t, raw, `data-id="b"`)

		var keys []string
		for {
			k, _, more := z.TagAttr()
			if len(k) > 0 {
				keys = append(keys, string(k))
			}
			if !more {
				break
			}
		}
		assert.Equal(t, []string{"data-id"}, keys)
	})

	t.Run("NextIsNotRawText switches noscript content from text to HTML", func(t *testing.T) {
		t.Parallel()

		zRaw := html.NewTokenizer(strings.NewReader(`<noscript><p>fallback</p></noscript>`))
		require.Equal(t, html.StartTagToken, zRaw.Next())
		assert.Equal(t, html.TextToken, zRaw.Next())

		zHTML := html.NewTokenizer(strings.NewReader(`<noscript><p>fallback</p></noscript>`))
		require.Equal(t, html.StartTagToken, zHTML.Next())
		zHTML.NextIsNotRawText()
		require.Equal(t, html.StartTagToken, zHTML.Next())
		name, _ := zHTML.TagName()
		assert.Equal(t, "p", string(name))
	})
}
