package render

import (
	"context"
	"html/template"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/buildinfo"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/leodip/goiabada/core/oauth"
)

func TestArgsFuncMap(t *testing.T) {
	tests := []struct {
		name     string
		input    []any
		expected []any
	}{
		{
			name:     "Empty input",
			input:    []any{},
			expected: []any{},
		},
		{
			name:     "Single argument",
			input:    []any{"test"},
			expected: []any{"test"},
		},
		{
			name:     "Multiple arguments",
			input:    []any{1, "two", 3.14},
			expected: []any{1, "two", 3.14},
		},
	}

	argsFunc, ok := templateFuncMap["args"].(func(...any) []any)
	if !ok {
		t.Fatalf("templateFuncMap[\"args\"] is not of type func(...any) []any")
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := argsFunc(tt.input...)
			if !reflect.DeepEqual(result, tt.expected) {
				t.Errorf("args() = %v, want %v", result, tt.expected)
			}
		})
	}
}

func TestVersionCommentFuncMap(t *testing.T) {
	expectedHTML := template.HTML("<!-- version: " + buildinfo.Version + "; build date: " + buildinfo.BuildDate + "; git commit: " + buildinfo.GitCommit + "-->")

	result := templateFuncMap["versionComment"].(func() template.HTML)()

	if result != expectedHTML {
		t.Errorf("versionComment() = %v, want %v", result, expectedHTML)
	}
}

// TestJSBootstrapFuncMap_HandsTheEngineAValueNotMarkup holds the bootstrap helper to returning the
// catalog as data. Each layout writes the script element around it, so the engine escapes the map
// for the script it lands in; written anywhere else it is escaped as text and opens no element. A
// helper returning its own script element as typed-safe markup would be copied out as it stands,
// wherever it was called (#120).
func TestJSBootstrapFuncMap_HandsTheEngineAValueNotMarkup(t *testing.T) {
	tmpl := template.Must(template.New("p").Funcs(templateFuncMap).Parse(`<p>{{ JSBootstrap .ctx }}</p>`))
	var out strings.Builder
	if err := tmpl.Execute(&out, map[string]any{"ctx": context.Background()}); err != nil {
		t.Fatalf("execute: %v", err)
	}
	if strings.Contains(out.String(), "<script") {
		t.Errorf("JSBootstrap wrote markup into an HTML text context: %s", out.String())
	}
	if !strings.Contains(out.String(), "js.error.unexpected") {
		t.Errorf("JSBootstrap wrote no catalog entry at all: %s", out.String())
	}
}

// TestDateTimeAndSinceFuncMap holds the two date entries to being registered
// under the names the templates call and to reaching the formatters in
// timefmt.go rather than any local copy of them. The formatters' own exhaustive
// table is in timefmt_test.go; these two wrappers own only the name and the
// clock (#373).
func TestDateTimeAndSinceFuncMap(t *testing.T) {
	ctx := context.Background()
	instant := time.Date(2026, 9, 14, 21, 3, 7, 0, time.UTC)

	dateTime, ok := templateFuncMap["DateTime"].(func(context.Context, any) string)
	if !ok {
		t.Fatalf(`templateFuncMap["DateTime"] is not func(context.Context, any) string`)
	}
	if got, want := dateTime(ctx, &instant), formatDateTime(ctx, &instant); got != want {
		t.Errorf("DateTime() = %q, want %q", got, want)
	}
	if got := dateTime(ctx, nil); got != "" {
		t.Errorf("DateTime(nil) = %q, want the empty string", got)
	}

	since, ok := templateFuncMap["Since"].(func(context.Context, any) string)
	if !ok {
		t.Fatalf(`templateFuncMap["Since"] is not func(context.Context, any) string`)
	}
	// Three days and an hour back, so the answer is "3 days" on either side of
	// the clock read Since performs for itself: the wrapper supplies
	// time.Now().UTC(), which this test cannot pass in.
	then := time.Now().UTC().Add(-73 * time.Hour)
	if got, want := since(ctx, &then), formatSince(ctx, &then, time.Now().UTC()); got != want {
		t.Errorf("Since() = %q, want %q", got, want)
	}
	if got := since(ctx, nil); got != "" {
		t.Errorf("Since(nil) = %q, want the empty string", got)
	}
}

// TCount draws a counted phrase in the form its count's plural category takes in the page's
// language, the count filling {{.count}} and its key-value pairs the rest, as T's do.
func TestTCountFuncMap(t *testing.T) {
	tmpl := template.Must(template.New("p").Funcs(templateFuncMap).Parse(
		`{{ TCount .ctx "adminconsole.admin_branding.delete.clients" .count "defaultBrand" "Acme" }}`))
	for _, tc := range []struct {
		lang  string
		count int
		want  string
	}{
		{"en", 1, "1 client uses it. It will move to the default brand, Acme."},
		{"en", 3, "3 clients use it. They will move to the default brand, Acme."},
		{"de", 1, "1 Client verwendet sie. Er wechselt zur Standardmarke Acme."},
	} {
		var out strings.Builder
		if err := tmpl.Execute(&out, map[string]any{"ctx": localeCtx(tc.lang), "count": tc.count}); err != nil {
			t.Fatalf("execute: %v", err)
		}
		if out.String() != tc.want {
			t.Errorf("TCount in %s at %d = %q, want %q", tc.lang, tc.count, out.String(), tc.want)
		}
	}
}

// TestInstantOf holds the adapter the two entries above normalize through. It
// exists because the responses the console binds carry both shapes deliberately:
// a nullable column reaches the wire as *time.Time, and an audit entry's
// createdAt as a time.Time, since its column cannot be null. A template cannot
// take the address of a value, so a page binding the second shape renders a
// blank cell rather than a date unless this switch answers it (#373).
func TestInstantOf(t *testing.T) {
	instant := time.Date(2026, 9, 14, 21, 3, 7, 0, time.UTC)
	var nilPointer *time.Time

	if got := instantOf(&instant); got == nil || !got.Equal(instant) {
		t.Errorf("instantOf(*time.Time) = %v, want %v", got, instant)
	}
	if got := instantOf(instant); got == nil || !got.Equal(instant) {
		t.Errorf("instantOf(time.Time) = %v, want %v", got, instant)
	}
	if got := instantOf(nilPointer); got != nil {
		t.Errorf("instantOf((*time.Time)(nil)) = %v, want nil", got)
	}
	if got := instantOf(nil); got != nil {
		t.Errorf("instantOf(nil) = %v, want nil", got)
	}
	// Anything else renders blank rather than reaching the formatter, which is
	// what deref does for a *bool: a template naming the wrong field is a bug
	// the renderintegration seam catches, not one worth a panic in a page.
	if got := instantOf("2026-09-14"); got != nil {
		t.Errorf("instantOf(string) = %v, want nil", got)
	}
}

// TestTemplateFuncMap_IsThisApplicationsFortyThree pins the split #385 made. The one map in core
// held twenty-two and the auth server parsed every template with all of them, though its pages
// call seven: T, Lang, Dir, Isolate, SentenceSeparator, args and versionComment, which are also
// here. The rest -- the page predicates over this console's own URL paths, the JS bootstrap
// catalog, the reference-data formatters -- are this application's alone, and a new entry here
// means one of its templates calls it. marshal, which typed the keys page's JSON as already safe, went in #120, the
// engine escaping that value itself, and CatalogLang, Lang under the name #559 gave it, in #819.
// ScopeList came in #617, the scopes the account consents page names in words.
// isAdminLegalDocumentPage came in #622, the sidebar's Legal documents section,
// isAdminBrandingPage in #810, the sidebar's Branding pages, and isAdminRolePage in #1117, the
// sidebar's Roles section. TCount came in #665, the counted phrase
// a template draws in its language's plural form; the auth server's templates draw none. FullName
// came in #662, the users lists' full name, written by core/personname. Dir came in #936, the
// direction the layouts write beside lang, and Isolate with it, a value isolated where markup cannot
// go, and DirectionOf, the direction of text in a named language other than the page's.
// LocaleOwnName came in #939, the native name of a locale's label. SentenceSeparator came in #931,
// what the page's language writes after a sentence or a colon-ended label before text or a link on
// the same line. LongDate came in #1126, a calendar date in the page language's long form.
// Can came in #1127, reporting whether the signed-in session holds a named core/abilities ability.
// SessionDevice came in #1170 (#1048), formatting a session's device label with localized
// categories and unknown fallbacks across all three sessions pages.
// RememberedBrowserLabel, RememberedBrowserName and RememberedBrowserOS came in #1170, formatting
// remembered-browser labels and approximate browser/OS cells with localized unknown fallbacks on
// isAdminSettingsRememberBrowserPage came in #1173, marking the sidebar's Remembered browsers
// settings page and its confirmation view. isAdminSettingsSignInMethodsPage came in #1110, marking
// the sidebar's Sign-in methods settings page and its confirmation view. BuiltInPermissionHelp
// and BuiltInPermissionHelpData came in #1192, resolving localized explanations for exact built-in
// authserver permission pairs on the fixed Grant to user page and in the shared permission picker.
// TSplit came in #1005, splitting a single-slot catalog sentence into plain-text fragments around a
// placeholder so a template can place its own escaped markup at the slot. SplitRowDescription came
// in #1202, bounding row descriptions to three logical lines with a shared whole-text direction for
// native in-place expansion. DurationBounds, DurationExact, DurationIsZero and DurationUnitLabel
// came in #1204, exposing the shared per-field duration bounds from core/durationbounds, localized exact
// durations, zero-inheritance checks, and localized fixed-unit fallback labels.
func TestTemplateFuncMap_IsThisApplicationsFifty(t *testing.T) {
	keys := make([]string, 0, len(templateFuncMap))
	for k := range templateFuncMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	want := []string{
		"BuiltInPermissionHelp", "BuiltInPermissionHelpData", "Can", "DateTime", "Dir", "DirectionOf", "DurationBounds", "DurationExact", "DurationIsZero", "DurationUnitLabel", "FullName", "IdentifierPolicy", "Isolate", "JSBootstrap", "Lang", "LocaleLabel", "LocaleOwnName", "LongDate", "OtherIdentifier", "RefCountry", "RefPhoneCountry",
		"RefTimezone", "RememberedBrowserLabel", "RememberedBrowserName", "RememberedBrowserOS", "ScopeList", "SentenceSeparator", "SessionDevice", "Since", "SplitRowDescription", "T", "TCount", "TSplit", "UserLabel", "add", "addURLParam", "args", "concat", "deref",
		"isAdminBrandingPage", "isAdminClientPage", "isAdminGroupPage", "isAdminLegalDocumentPage", "isAdminResourcePage", "isAdminRolePage", "isAdminSettingsEmailPage", "isAdminSettingsRememberBrowserPage", "isAdminSettingsSignInMethodsPage",
		"isAdminUserPage", "isLast", "versionComment",
	}
	if !reflect.DeepEqual(keys, want) {
		t.Errorf("templateFuncMap = %v, want %v", keys, want)
	}
}

func TestCanFuncMap(t *testing.T) {
	tmpl := template.Must(template.New("p").Funcs(templateFuncMap).Parse(`{{ if Can .ctx .ability }}yes{{ else }}no{{ end }}`))

	withScope := func(scope string) context.Context {
		return reqctx.WithJWTInfo(context.Background(), oauthclient.JWTInfo{
			TokenResponse: oauth.TokenResponse{Scope: scope},
		})
	}

	for _, tc := range []struct {
		name    string
		ctx     context.Context
		ability string
		want    string
		wantErr bool
	}{
		{
			name:    "held ability returns true",
			ctx:     withScope("openid authserver:manage"),
			ability: "full-administrator",
			want:    "yes",
		},
		{
			name:    "narrow scope satisfies its own ability",
			ctx:     withScope("openid authserver:manage-clients"),
			ability: "clients.write",
			want:    "yes",
		},
		{
			name:    "narrow scope does not satisfy full-administrator",
			ctx:     withScope("openid authserver:manage-clients"),
			ability: "full-administrator",
			want:    "no",
		},
		{
			name:    "anonymous session returns false",
			ctx:     context.Background(),
			ability: "full-administrator",
			want:    "no",
		},
		{
			name:    "unknown ability fails template execution",
			ctx:     withScope("openid authserver:manage"),
			ability: "not-a-real-ability",
			wantErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out strings.Builder
			err := tmpl.Execute(&out, map[string]any{"ctx": tc.ctx, "ability": tc.ability})
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for unknown ability %q, got none (output %q)", tc.ability, out.String())
				}
				return
			}
			if err != nil {
				t.Fatalf("execute: %v", err)
			}
			if out.String() != tc.want {
				t.Errorf("got %q, want %q", out.String(), tc.want)
			}
		})
	}
}

// The sidebar marks a section current on its list and on every page of one of its records, the tabs
// its predicate once missed included: the user picture and attribute forms, the client logo and the
// group attribute edit form. A path that only shares the section's prefix as text is not in it.
func TestTemplateFuncMap_TheSectionPredicatesCoverEveryPageOfARecord(t *testing.T) {
	for name, paths := range map[string][]string{
		"isAdminUserPage":     {"/admin/users", "/admin/users/7/picture", "/admin/users/7/attributes/add", "/admin/users/7/attributes/edit/3", "/admin/users/new"},
		"isAdminClientPage":   {"/admin/clients", "/admin/clients/7/logo", "/admin/clients/7/settings"},
		"isAdminGroupPage":    {"/admin/groups", "/admin/groups/4/attributes/edit/11", "/admin/groups/4/members/add"},
		"isAdminRolePage":     {"/admin/roles", "/admin/roles/new", "/admin/roles/4/details", "/admin/roles/4/delete"},
		"isAdminResourcePage": {"/admin/resources", "/admin/resources/3/users-with-permission/add/9"},
		"isAdminLegalDocumentPage": {"/admin/legal-documents", "/admin/legal-documents/new",
			"/admin/legal-documents/7/versions/2"},
		"isAdminBrandingPage": {"/admin/settings/branding", "/admin/settings/branding/new",
			"/admin/settings/branding/4/edit", "/admin/settings/branding/4/delete"},
		"isAdminSettingsEmailPage": {"/admin/settings/email", "/admin/settings/email/send-test-email",
			"/admin/settings/email/templates", "/admin/settings/email/templates/welcome/fr"},
	} {
		in, ok := templateFuncMap[name].(func(string) bool)
		if !ok {
			t.Errorf("%s is not registered in templateFuncMap", name)
			continue
		}
		for _, path := range paths {
			if !in(path) {
				t.Errorf("%s(%q) is false", name, path)
			}
		}
		for _, path := range []string{"/admin/usersx", "/admin/clientsx/7", "/admin/rolesx/4", "/admin/settings/general"} {
			if in(path) {
				t.Errorf("%s(%q) is true", name, path)
			}
		}
	}
}

// Isolate applies T's rule where markup cannot go, a page's <title> or an attribute: in a
// right-to-left page it wraps a value with no right-to-left letter in U+2066 LEFT-TO-RIGHT ISOLATE
// and one with such a letter in U+2068 FIRST STRONG ISOLATE, each closed by U+2069 POP DIRECTIONAL
// ISOLATE, and in a left-to-right page it writes the value as it is (#936 decisions 2 and 3).
func TestIsolateFuncMap(t *testing.T) {
	tmpl := template.Must(template.New("p").Funcs(templateFuncMap).Parse(
		`<title>{{ Isolate .ctx .value }}</title><a href="/" title="{{ Isolate .ctx .value }}">x</a>`))
	for _, tc := range []struct {
		name  string
		ctx   context.Context
		value string
		want  string
	}{
		{"an address right to left", i18n.WithLocale(context.Background(), true, "ar"), "user@example.com",
			"\u2066user@example.com\u2069"},
		{"an Arabic name right to left", i18n.WithLocale(context.Background(), true, "ar"), "ليلى",
			"\u2068ليلى\u2069"},
		{"empty right to left", i18n.WithLocale(context.Background(), true, "ar"), "", ""},
		{"an address left to right", i18n.WithPageLanguage(context.Background(), "en"), "user@example.com",
			"user@example.com"},
		{"an Arabic name left to right", i18n.WithPageLanguage(context.Background(), "fr"), "ليلى", "ليلى"},
	} {
		var out strings.Builder
		if err := tmpl.Execute(&out, map[string]any{"ctx": tc.ctx, "value": tc.value}); err != nil {
			t.Fatalf("%s: execute: %v", tc.name, err)
		}
		want := `<title>` + tc.want + `</title><a href="/" title="` + tc.want + `">x</a>`
		if out.String() != want {
			t.Errorf("%s: got %+q, want %+q", tc.name, out.String(), want)
		}
	}
}

// SentenceSeparator writes what the page's language puts after a sentence or a colon-ended label
// before text or a link on the same line: nothing in Japanese and Simplified Chinese, and a space
// in every other built-in language (#931).
func TestSentenceSeparatorFuncMap(t *testing.T) {
	tmpl, err := template.New("p").Funcs(templateFuncMap).Parse(
		`<p>{{ .first }}{{ SentenceSeparator .ctx }}{{ .second }}</p>`)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	for _, tc := range []struct {
		lang   string
		first  string
		second string
		want   string
	}{
		{"en", "First.", "Second.", "<p>First. Second.</p>"},
		{"ja", "最初の文。", "次の文。", "<p>最初の文。次の文。</p>"},
		{"zh-Hans", "第一句。", "第二句。", "<p>第一句。第二句。</p>"},
		{"ar", "الجملة الأولى.", "الجملة الثانية.", "<p>الجملة الأولى. الجملة الثانية.</p>"},
		{"sw", "Sentensi ya kwanza.", "Sentensi ya pili.", "<p>Sentensi ya kwanza. Sentensi ya pili.</p>"},
	} {
		var out strings.Builder
		if err := tmpl.Execute(&out, map[string]any{
			"ctx":    localeCtx(tc.lang),
			"first":  tc.first,
			"second": tc.second,
		}); err != nil {
			t.Fatalf("%s: execute: %v", tc.lang, err)
		}
		if out.String() != tc.want {
			t.Errorf("%s: got %+q, want %+q", tc.lang, out.String(), tc.want)
		}
	}
}

// addURLParam appends typed query parameters to valid URLs, leaves malformed URLs unchanged with a
// warning, and logs only the Go type name — never the raw value — when convertToString receives an
// unsupported type (#320 decision 3).
func TestAddURLParam_AppendsTypedParamsAndRedactsUnsupportedTypes(t *testing.T) {
	t.Run("supported value types append encoded query parameters", func(t *testing.T) {
		logged := logtest.CaptureSlog(t)

		if got := addURLParam("/admin/users?query=a+b", "page", 3); got != "/admin/users?page=3&query=a+b" {
			t.Errorf("int param: got %q, want %q", got, "/admin/users?page=3&query=a+b")
		}
		if got := addURLParam("/admin/users", "active", true); got != "/admin/users?active=true" {
			t.Errorf("bool param: got %q, want %q", got, "/admin/users?active=true")
		}
		if got := addURLParam("/admin/users", "q", "a&b=c"); got != "/admin/users?q=a%26b%3Dc" {
			t.Errorf("string param: got %q, want %q", got, "/admin/users?q=a%26b%3Dc")
		}
		if got := addURLParam("/admin/users", "ratio", 1.5); got != "/admin/users?ratio=1.5" {
			t.Errorf("float64 param: got %q, want %q", got, "/admin/users?ratio=1.5")
		}
		if len(logged.Records()) != 0 {
			t.Errorf("expected no warnings for valid inputs, got %d: %s", len(logged.Records()), logged.Text())
		}
	})

	t.Run("malformed URL warns and returns input unchanged", func(t *testing.T) {
		logged := logtest.CaptureSlog(t)
		const bad = "http://[::1]:namedport"

		if got := addURLParam(bad, "page", 2); got != bad {
			t.Errorf("got %q, want %q", got, bad)
		}
		if len(logged.Records()) != 1 || logged.Records()[0].Message != "unable to parse url" {
			t.Errorf("expected one parse-url warning, got %s", logged.Text())
		}
	})

	t.Run("unsupported value type logs Go type name without leaking value", func(t *testing.T) {
		logged := logtest.CaptureSlog(t)
		type secretStruct struct{ Token string }

		if got := addURLParam("/admin/users", "extra", secretStruct{Token: "top-secret-value"}); got != "/admin/users?extra=" {
			t.Errorf("got %q, want %q", got, "/admin/users?extra=")
		}
		records := logged.Records()
		if len(records) != 1 {
			t.Fatalf("expected one warning record, got %d: %s", len(records), logged.Text())
		}
		if records[0].Message != "unable to convert a value to a string, the type is not supported" {
			t.Errorf("message = %q", records[0].Message)
		}
		if gotType, _ := records[0].Attrs["type"].(string); gotType != "render.secretStruct" {
			t.Errorf("type attr = %q, want %q", gotType, "render.secretStruct")
		}
		if strings.Contains(logged.Text(), "top-secret-value") {
			t.Errorf("log leaked unconvertible value: %s", logged.Text())
		}
	})
}

func TestSplitSlot(t *testing.T) {
	for _, tc := range []struct {
		name  string
		raw   string
		param string
		want  TranslatedSlot
	}{
		{
			name:  "compact at end",
			raw:   "Edit attribute {{.key}}",
			param: "key",
			want:  TranslatedSlot{Before: "Edit attribute ", After: ""},
		},
		{
			name:  "compact in middle",
			raw:   "Attribut {{.key}} bearbeiten",
			param: "key",
			want:  TranslatedSlot{Before: "Attribut ", After: " bearbeiten"},
		},
		{
			name:  "compact at start",
			raw:   "{{.key}} 속성 편집",
			param: "key",
			want:  TranslatedSlot{Before: "", After: " 속성 편집"},
		},
		{
			name:  "spaced placeholder",
			raw:   "Attribut {{ .key }} bearbeiten",
			param: "key",
			want:  TranslatedSlot{Before: "Attribut ", After: " bearbeiten"},
		},
		{
			name:  "tab and newline whitespace in placeholder",
			raw:   "Attribut {{\t.key\n}} bearbeiten",
			param: "key",
			want:  TranslatedSlot{Before: "Attribut ", After: " bearbeiten"},
		},
		{
			name:  "stray opening braces before matching slot",
			raw:   "Prefix {{ {{ .key }} suffix",
			param: "key",
			want:  TranslatedSlot{Before: "Prefix {{ ", After: " suffix"},
		},
		{
			name:  "other placeholder before matching slot",
			raw:   "{{.other}} {{ .key }} end",
			param: "key",
			want:  TranslatedSlot{Before: "{{.other}} ", After: " end"},
		},
		{
			name:  "missing slot appends separating space",
			raw:   "Attribut bearbeiten",
			param: "key",
			want:  TranslatedSlot{Before: "Attribut bearbeiten ", After: ""},
		},
		{
			name:  "missing slot with trailing ASCII space adds no duplicate space",
			raw:   "Attribut bearbeiten ",
			param: "key",
			want:  TranslatedSlot{Before: "Attribut bearbeiten ", After: ""},
		},
		{
			name:  "missing slot with trailing non-breaking space adds no duplicate space",
			raw:   "Attribut bearbeiten\u00a0",
			param: "key",
			want:  TranslatedSlot{Before: "Attribut bearbeiten\u00a0", After: ""},
		},
		{
			name:  "missing slot on empty string returns empty fragments",
			raw:   "",
			param: "key",
			want:  TranslatedSlot{},
		},
		{
			name:  "bare JS placeholder does not match dotted slot",
			raw:   "Edit {{key}}",
			param: "key",
			want:  TranslatedSlot{Before: "Edit {{key}} ", After: ""},
		},
		{
			name:  "prefix-only placeholder name does not match",
			raw:   "Edit {{.key_extra}}",
			param: "key",
			want:  TranslatedSlot{Before: "Edit {{.key_extra}} ", After: ""},
		},
		{
			name:  "unclosed placeholder falls back without dropping text",
			raw:   "Edit {{.key",
			param: "key",
			want:  TranslatedSlot{Before: "Edit {{.key ", After: ""},
		},
		{
			name:  "empty param falls back without matching",
			raw:   "Edit {{.}}",
			param: "",
			want:  TranslatedSlot{Before: "Edit {{.}} ", After: ""},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := splitSlot(tc.raw, tc.param); got != tc.want {
				t.Errorf("splitSlot(%q, %q) = %+v, want %+v", tc.raw, tc.param, got, tc.want)
			}
		})
	}
}

func TestTSplitFuncMap(t *testing.T) {
	fn, ok := templateFuncMap["TSplit"].(func(context.Context, string, string) TranslatedSlot)
	if !ok {
		t.Fatalf(`templateFuncMap["TSplit"] has type %T, want func(context.Context, string, string) TranslatedSlot`, templateFuncMap["TSplit"])
	}
	if got := fn(localeCtx("de"), "adminconsole.admin_users.attributes_form.edit_title", "key"); got != (TranslatedSlot{Before: "Attribut ", After: " bearbeiten"}) {
		t.Fatalf("TSplit(de, edit_title, key) = %+v", got)
	}

	tmpl := template.Must(template.New("p").Funcs(templateFuncMap).Parse(
		`<h2 class="panel-title">{{ $h := TSplit .ctx .catalogKey "key" }}{{ $h.Before }}<span class="font-mono"><bdi dir="ltr">{{ .val }}</bdi></span>{{ $h.After }}</h2>`))

	for _, tc := range []struct {
		name       string
		lang       string
		catalogKey string
		val        string
		want       string
	}{
		{
			name:       "built-in English keeps Edit attribute department",
			lang:       "en",
			catalogKey: "adminconsole.admin_users.attributes_form.edit_title",
			val:        "department",
			want:       `<h2 class="panel-title">Edit attribute <span class="font-mono"><bdi dir="ltr">department</bdi></span></h2>`,
		},
		{
			name:       "built-in German places key in middle",
			lang:       "de",
			catalogKey: "adminconsole.admin_users.attributes_form.edit_title",
			val:        "department",
			want:       `<h2 class="panel-title">Attribut <span class="font-mono"><bdi dir="ltr">department</bdi></span> bearbeiten</h2>`,
		},
		{
			name:       "compact placeholder fixture",
			lang:       "de",
			catalogKey: "Attribut {{.key}} bearbeiten",
			val:        "department",
			want:       `<h2 class="panel-title">Attribut <span class="font-mono"><bdi dir="ltr">department</bdi></span> bearbeiten</h2>`,
		},
		{
			name:       "spaced placeholder fixture keeps key markup",
			lang:       "de",
			catalogKey: "Attribut {{ .key }} bearbeiten",
			val:        "department",
			want:       `<h2 class="panel-title">Attribut <span class="font-mono"><bdi dir="ltr">department</bdi></span> bearbeiten</h2>`,
		},
		{
			name:       "escapes HTML in both translated fragments and key",
			lang:       "de",
			catalogKey: `<b>Attribut & "A"</b> {{ .key }} <i>bearbeiten & "B"</i>`,
			val:        `<script>x&"y"</script>`,
			want:       `<h2 class="panel-title">&lt;b&gt;Attribut &amp; &#34;A&#34;&lt;/b&gt; <span class="font-mono"><bdi dir="ltr">&lt;script&gt;x&amp;&#34;y&#34;&lt;/script&gt;</bdi></span> &lt;i&gt;bearbeiten &amp; &#34;B&#34;&lt;/i&gt;</h2>`,
		},
		{
			name:       "missing slot fixture escapes translated text and styled key",
			lang:       "de",
			catalogKey: `<b>Attribut & "A"</b>`,
			val:        `<script>x</script>`,
			want:       `<h2 class="panel-title">&lt;b&gt;Attribut &amp; &#34;A&#34;&lt;/b&gt; <span class="font-mono"><bdi dir="ltr">&lt;script&gt;x&lt;/script&gt;</bdi></span></h2>`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out strings.Builder
			err := tmpl.Execute(&out, map[string]any{
				"ctx":        localeCtx(tc.lang),
				"catalogKey": tc.catalogKey,
				"val":        tc.val,
			})
			if err != nil {
				t.Fatalf("execute: %v", err)
			}
			if out.String() != tc.want {
				t.Errorf("got  %q\nwant %q", out.String(), tc.want)
			}
		})
	}
}

func TestOtherIdentifier(t *testing.T) {
	fn, ok := templateFuncMap["OtherIdentifier"].(func(context.Context, string, string) string)
	if !ok {
		t.Fatalf(`templateFuncMap["OtherIdentifier"] has type %T, want func(context.Context, string, string) string`, templateFuncMap["OtherIdentifier"])
	}

	ctxFor := func(mode, collection string) context.Context {
		return reqctx.WithSettings(context.Background(), &api.PublicSettingsResponse{
			SignInIdentifier: mode,
			EmailCollection:  collection,
		})
	}

	for _, tc := range []struct {
		name     string
		ctx      context.Context
		email    string
		username string
		want     string
	}{
		{name: "email mode returns username when both present", ctx: ctxFor("email", "required"), email: "ana@example.com", username: "Ana23", want: "Ana23"},
		{name: "default context resolves to email mode", ctx: context.Background(), email: "ana@example.com", username: "Ana23", want: "Ana23"},
		{name: "email mode with missing username returns empty", ctx: ctxFor("email", "required"), email: "ana@example.com", username: "", want: ""},
		{name: "email mode with missing email returns empty", ctx: ctxFor("email", "required"), email: "", username: "Ana23", want: ""},
		{name: "username mode returns email when both present", ctx: ctxFor("username", "optional"), email: "ana@example.com", username: "Ana23", want: "ana@example.com"},
		{name: "username mode with missing email returns empty", ctx: ctxFor("username", "optional"), email: "", username: "Ana23", want: ""},
		{name: "username mode with missing username returns empty", ctx: ctxFor("username", "optional"), email: "ana@example.com", username: "", want: ""},
		{name: "email_or_username mode returns email when both present", ctx: ctxFor("email_or_username", "optional"), email: "ana@example.com", username: "Ana23", want: "ana@example.com"},
		{name: "email_or_username mode with missing email returns empty", ctx: ctxFor("email_or_username", "optional"), email: "", username: "Ana23", want: ""},
		{name: "email_or_username mode with missing username returns empty", ctx: ctxFor("email_or_username", "optional"), email: "ana@example.com", username: "", want: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := fn(tc.ctx, tc.email, tc.username); got != tc.want {
				t.Errorf("OtherIdentifier(%q, %q) = %q, want %q", tc.email, tc.username, got, tc.want)
			}
		})
	}
}
