package guard

// The rules AssertStylingContract enforces, over fixture trees walked through the same finder and
// reporting half the two servers' web packages reach: a tree breaking each rule, one keeping them
// all, an outside entry naming nothing, and the walks that reach nothing.

import (
	"strings"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/html"
)

const (
	contractCard = `<!DOCTYPE html><html lang="en"><head><title>{{template "title" .}}</title></head>` +
		`<body{{ with .dataPage }} data-page="{{ . }}"{{ end }}><main class="auth-page">{{template "body" .}}</main>` +
		`{{ with .brandFooter }}<footer class="brand-footer{{ if .Panel }} brand-footer-panel{{ end }}"></footer>{{ end }}` +
		`{{template "notice" .}}</body></html>`
	contractNotice = `{{define "notice"}}<p class="notice">Saved</p>{{end}}` +
		`{{define "unused"}}<p class="auth-lead">Unused</p>{{end}}`
	contractCSS = `:root{--color-canvas:#fff;--radius-control:.5rem}.x{color:var(--color-ink)}`
)

func contractOf(pages []string, classes []string, variables []string, outside []string) StylingContract {
	return StylingContract{Pages: pages, Classes: classes, Variables: variables, Outside: outside}
}

// auth-lead is drawn by no page in the contract: only by a partial no contract page or layout
// reaches, and by a class an action completes, auth-lead{{ .suffix }}, which draws some other
// class. textarea-example-hook and textarea-partial-hook appear only inside a conditional within a
// <textarea>, which renders literal text rather than elements. unused-def-hook and
// unused-local-hook live only behind an uncalled page-local definition. other-page-helper-hook
// lives in consent.html's page-local helper matching a call inside a partial only sign_in.html
// invokes. split_entity.html splits an HTML character reference across a branch, and
// many_branches.html exceeds the bounded class-prefix cap. page-title is drawn only by an admin
// page, outside the contract, and email-hook only by an email layout outside the contract.
func TestStylingContract_TheGuardReportsEveryBrokenPromise(t *testing.T) {
	fsys := fstest.MapFS{
		"template/layouts/card.html":  {Data: []byte(contractCard)},
		"template/layouts/plain.html": {Data: []byte(`<!DOCTYPE html><html lang="en"><head><title>{{template "title" .}}</title></head><body>{{template "body" .}}</body></html>`)},
		"template/layouts/email_layout.html": {Data: []byte(`<!DOCTYPE html><html lang="en"><head><title>Email</title></head>` +
			`<body class="email-hook">{{template "body" .}}</body></html>`)},
		"template/partials/notice.html":           {Data: []byte(contractNotice)},
		"template/partials/admin_only.html":       {Data: []byte(`{{define "admin_only"}}<span class="admin-partial-hook">Admin</span>{{end}}`)},
		"template/partials/unused_chain.html":     {Data: []byte(`{{define "unused_outer"}}{{template "unused_inner" .}}{{end}}{{define "unused_inner"}}<span class="unused-def-hook">Unused</span>{{end}}`)},
		"template/partials/textarea_partial.html": {Data: []byte(`{{define "textarea_partial"}}<b class="textarea-partial-hook">Text</b>{{end}}`)},
		"template/partials/shared_callback.html":  {Data: []byte(`{{define "shared_callback"}}{{template "other_page_helper" .}}{{end}}`)},
		"template/sign_in.html": {Data: []byte(`{{define "title"}}Sign in{{end}}` + "\n" +
			`{{define "data-page"}}sgin-in{{end}}{{define "body"}}<h1 class="auth-title">Sign in</h1>{{template "shared_callback" .}}{{end}}` +
			`{{define "unused_page_def"}}{{template "unused_outer" .}}<div class="unused-local-hook"></div>{{end}}`)},
		"template/consent.html": {Data: []byte(`{{define "title"}}Consent{{end}}` +
			`{{define "body"}}<h1 class="auth-lead{{ .suffix }}">Consent</h1>` +
			`<textarea>{{ if .Example }}<i class="textarea-example-hook">example</i>{{ template "textarea_partial" . }}{{ end }}</textarea>{{end}}` +
			`{{define "other_page_helper"}}<span class="other-page-helper-hook">Other</span>{{end}}`)},
		"template/error.html": {Data: []byte(`{{define "title"}}Error{{end}}` +
			`{{define "data-page"}}error-{{ .code }}{{end}}{{define "body"}}<h1>Error</h1>{{end}}`)},
		"template/admin_clients.html": {Data: []byte(`{{define "title"}}Clients{{end}}` +
			`{{define "body"}}<h1 class="page-title">Clients</h1>{{template "admin_only" .}}{{end}}`)},
		"template/legal.html": {Data: []byte(`<!DOCTYPE html><html lang="en"><head><title>Legal</title></head>` +
			`<body data-page="{{ template "data-page" . }}"><h1>Legal</h1></body></html>{{define "data-page"}}legal-document{{end}}`)},
		"template/terms.html": {Data: []byte(`<!DOCTYPE html><html lang="en"><head><title>Terms</title></head>` +
			`<body data-page="{{ template "data-page" . }}"><h1>Terms</h1></body></html>{{define "data-page"}}legal-document{{end}}`)},
		"template/standalone.html": {Data: []byte(`{{define "data-page"}}standalone{{end}}<!DOCTYPE html><html lang="en">` +
			`<head><title>Standalone</title></head><body><h1>Standalone</h1></body></html>`)},
		"template/broken.html": {Data: []byte(`{{define "data-page"}}broken{{end}}{{if .x}}<h1>Unclosed</h1>`)},
		"template/split_entity.html": {Data: []byte(`{{define "title"}}Split{{end}}{{define "data-page"}}split-entity{{end}}` +
			`{{define "body"}}<div class="entity&#{{ if .Panel }}45{{ else }}95{{ end }};hook"></div>{{end}}`)},
		"template/many_branches.html": {Data: []byte(`{{define "title"}}Many{{end}}{{define "data-page"}}many-branches{{end}}` +
			`{{define "body"}}<div class="` + strings.Repeat(`{{ if .X }}a{{ else }}b{{ end }}`, 24) + `"></div>{{end}}`)},
	}
	contract := contractOf(
		[]string{"sign-in", "consent", "error", "legal-document", "standalone", "forgot-password", "split-entity", "many-branches"},
		[]string{"auth-page", "auth-title", "brand-footer-panel", "notice", "auth-lead", "textarea-example-hook", "textarea-partial-hook", "unused-def-hook", "unused-local-hook", "other-page-helper-hook", "page-title", "admin-partial-hook", "email-hook"},
		[]string{"--color-canvas", "--radius-control", "--color-ink", "--font-sans"},
		[]string{"admin_*.html", "layouts/email_layout.html", "settings_unavailable.html"},
	)

	report := Run(func(r Reporter) {
		assertStylingContract(r, fsys, "template", []byte(contractCSS), contract)
	})

	require.True(t, report.Failed())
	require.False(t, report.Stopped, "the guard stopped: %s", report.Fatal)
	for _, want := range []string{
		`template/broken.html: does not parse:`,
		`template/sign_in.html: line 2: names data-page "sgin-in", which the contract does not list for this server`,
		`template/consent.html: defines no "data-page" template; give it the page's data-page value`,
		`template/error.html: line 1: its "data-page" template writes more than the page's name; write the value alone`,
		`template/terms.html: line 1: names data-page "legal-document", which template/legal.html names too; give each page a value of its own`,
		`template/layouts/plain.html: <body> carries no data-page; write data-page="{{ . }}" from .dataPage`,
		`template/standalone.html: <body> carries no data-page; write data-page="{{ . }}" from .dataPage`,
		`data-page "sign-in": listed, and no page names it`,
		`data-page "consent": listed, and no page names it`,
		`data-page "forgot-password": listed, and no page names it`,
		`data-page "error": listed, and no page names it`,
		`hook class "auth-lead": promised, and no page in the contract draws it`,
		`hook class "textarea-example-hook": promised, and no page in the contract draws it`,
		`hook class "textarea-partial-hook": promised, and no page in the contract draws it`,
		`hook class "unused-def-hook": promised, and no page in the contract draws it`,
		`hook class "unused-local-hook": promised, and no page in the contract draws it`,
		`hook class "other-page-helper-hook": promised, and no page in the contract draws it`,
		`hook class "page-title": promised, and no page in the contract draws it`,
		`template/split_entity.html: unsupported`,
		`template/many_branches.html: unsupported`,
		`hook class "admin-partial-hook": promised, and no page in the contract draws it`,
		`hook class "email-hook": promised, and no page in the contract draws it`,
		`--color-ink: promised, and main.css declares no such variable`,
		`--font-sans: promised, and main.css declares no such variable`,
		`settings_unavailable.html: listed as outside the contract, and no template there was reached; remove it from the list`,
	} {
		assert.Contains(t, report.Text(), want)
	}
	for _, kept := range []string{`"auth-page"`, `"auth-title"`, `"brand-footer-panel"`, `"notice"`, `--color-canvas`,
		`--radius-control`, `admin_clients.html`, `email_layout.html`, `"legal-document":`, `"standalone":`, `admin_*.html`} {
		assert.NotContains(t, report.Text(), kept)
	}
}

func TestStylingContract_TheGuardPassesATreeKeepingEveryPromise(t *testing.T) {
	fsys := fstest.MapFS{
		"template/layouts/card.html": {Data: []byte(contractCard)},
		"template/layouts/email_layout.html": {Data: []byte(`<!DOCTYPE html><html lang="en"><head><title>Email</title></head>` +
			`<body>{{template "body" .}}</body></html>`)},
		"template/partials/notice.html": {Data: []byte(contractNotice)},
		"template/partials/chain.html": {Data: []byte(`{{define "outer_partial"}}{{template "inner_partial" .}}{{end}}` +
			`{{define "inner_partial"}}<div class="deep-hook">Deep</div>{{end}}` +
			`{{define "page_callback_partial"}}{{template "page_callback_helper" .}}{{end}}`)},
		"template/sign_in.html": {Data: []byte(`{{define "title"}}Sign in{{end}}` +
			"{{define \"data-page\"}}\n  sign-in\n{{end}}" +
			`{{define "body"}}{{ if .x }}<h1 class="auth-title">Sign in</h1>{{ else }}<h1 class="alt-branch">Again</h1>{{ end }}{{template "dispatch" .}}{{template "page_callback_partial" .}}{{end}}` +
			`{{define "page_callback_helper"}}<span class="partial-callback-hook">Callback</span>{{end}}`)},
		"template/consent.html": {Data: []byte(`{{define "title"}}Consent{{end}}{{define "data-page"}}consent{{end}}` +
			`{{define "body"}}{{ range .items }}<p class="range-hook">{{ . }}</p>{{ else }}<p class="range-else-hook">None</p>{{ end }}` +
			`<div{{ if .Panel }} class="alt-class-panel"{{ else }} class="alt-class-base"{{ end }}></div>` +
			`<div class="suffix-base{{ if .Panel }}-panel{{ end }}"></div>` +
			`<div class="entity&#45;hook"></div>` +
			`<div class="arm-entity{{ if .Panel }}&#45;{{ else }}&#95;{{ end }}hook"></div>` +
			`{{ template "local_helper" . }}{{ template "page_callback_partial" . }}<h1>Consent</h1>{{end}}` +
			`{{define "local_helper"}}<span class="local-helper-hook">Helper</span>{{end}}`)},
		"template/admin_clients.html": {Data: []byte(`{{define "title"}}Clients{{end}}` +
			`{{define "body"}}<h1 class="page-title">Clients</h1>{{end}}`)},
		"template/settings_unavailable.html": {Data: []byte(`<!DOCTYPE html><html lang="en"><head><title>Unavailable</title></head>` +
			`<body><h1>Unavailable</h1></body></html>`)},
		"template/form_post.html": {Data: []byte(`{{define "data-page"}}form-post{{end}}<!DOCTYPE html><html lang="en">` +
			`<head><title>Post</title></head><body data-page="{{ template "data-page" . }}"><h1 class="auth-lead">Post</h1></body></html>`)},
		"template/emails/hello.html": {Data: []byte(`<p class="email-only">Hello</p>`)},
	}
	contract := contractOf(
		[]string{"sign-in", "consent", "form-post"},
		[]string{"auth-page", "auth-title", "alt-branch", "range-hook", "range-else-hook", "alt-class-panel", "alt-class-base", "suffix-base", "suffix-base-panel", "entity-hook", "arm-entity-hook", "arm-entity_hook", "local-helper-hook", "partial-callback-hook", "brand-footer-panel", "notice", "deep-hook", "auth-lead"},
		[]string{"--color-canvas", "--radius-control"},
		[]string{"admin_*.html", "settings_unavailable.html", "layouts/email_layout.html", "emails/"},
	)

	contract.Dispatch = map[string][]string{"dispatch": {"outer_partial"}}
	report := Run(func(r Reporter) {
		assertStylingContract(r, fsys, "template", []byte(contractCSS), contract)
	})

	assert.False(t, report.Failed(), "a tree keeping every promise failed the guard: %s", report.Text())
}

// A walk that reaches no .html file, no page template, a contract every page is outside of, and a
// stylesheet declaring no variable each stop the guard, because it would be checking nothing.
func TestStylingContract_AWalkThatReachesNothingIsFatal(t *testing.T) {
	page := fstest.MapFS{
		"template/layouts/card.html": {Data: []byte(contractCard)},
		"template/sign_in.html":      {Data: []byte(`{{define "title"}}Sign in{{end}}{{define "data-page"}}sign-in{{end}}{{define "body"}}<h1>Sign in</h1>{{end}}`)},
	}
	onlyLayout := fstest.MapFS{
		"template/layouts/card.html": {Data: []byte(contractCard)},
	}
	contract := contractOf([]string{"sign-in"}, []string{"auth-page"}, []string{"--color-canvas"}, nil)

	for _, tc := range []struct {
		name     string
		fsys     fstest.MapFS
		css      string
		contract StylingContract
		want     string
	}{
		{"no html file under the root", fstest.MapFS{"template/page.js": {Data: []byte(`x()`)}},
			contractCSS, contract, "walked no .html files under template"},
		{"no page template under the root", onlyLayout,
			contractCSS, contract, "walked no page templates under template"},
		{"every page outside the contract", page, contractCSS,
			contractOf(contract.Pages, contract.Classes, contract.Variables, []string{"sign_in.html"}),
			"every page under template is outside the contract"},
		{"a stylesheet declaring no variable", page, `.x{color:red}`, contract,
			"the stylesheet declares no variable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := Run(func(r Reporter) {
				assertStylingContract(r, tc.fsys, "template", []byte(tc.css), tc.contract)
			})

			require.True(t, report.Stopped, "the guard did not stop: %s", report.Text())
			assert.Contains(t, report.Fatal, tc.want)
			assert.Contains(t, report.Fatal, "this guard is checking nothing")
		})
	}
}

// A variable is declared where a stylesheet sets it, and only there: a var() reading it, a
// comment or a string naming it, and a longer name beginning with it declare nothing.
func TestStylingContract_AVariableIsDeclaredWhereAStylesheetSetsIt(t *testing.T) {
	declared := declaredVariables(`/* --in-comment: 1 */ :root{--a:1; --b : 2;--a-longer:3}` +
		`.x{color:var(--read);content:"--in-string: 4"} @media (min-width:1px){:root{--c:5}}`)

	assert.Equal(t, map[string]bool{"--a": true, "--b": true, "--a-longer": true, "--c": true}, declared)
}

// AssertStylingContract relies on x/net/html tokenizing tag-like text inside <textarea> as a
// TextToken rather than a StartTagToken, so markup examples in a textarea do not credit hook
// classes. This pins that dependency behavior directly.
func TestStylingContract_TokenizerTreatsTextareaContentAsText(t *testing.T) {
	t.Parallel()

	zIn := html.NewTokenizer(strings.NewReader(`<textarea><i class="notice">x</i></textarea>`))
	require.Equal(t, html.StartTagToken, zIn.Next())
	require.Equal(t, html.TextToken, zIn.Next())
	assert.Equal(t, `<i class="notice">x</i>`, string(zIn.Raw()))

	zOut := html.NewTokenizer(strings.NewReader(`<i class="notice">x</i>`))
	require.Equal(t, html.StartTagToken, zOut.Next())
	name, _ := zOut.TagName()
	assert.Equal(t, "i", string(name))
}
