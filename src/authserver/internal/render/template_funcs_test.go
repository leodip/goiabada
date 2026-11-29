package render

import (
	"context"
	"html/template"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/leodip/goiabada/core/buildinfo"
	"github.com/leodip/goiabada/core/i18n"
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

// TestDateTimeAndSinceFuncMap holds the two date entries to being registered
// under the names the templates call and to reaching the i18n formatters
// rather than any local copy of them. The formatter's own exhaustive table
// lives beside it, in core/i18n; these two wrappers own only the name and the
// clock (#373).

// TestTemplateFuncMap_IsThisApplicationsSix pins the split #385 made. The one map in core held
// twenty-two entries and both binaries parsed every template with all of them; these are what
// src/authserver/web/template actually calls. A new entry here means an auth server template calls
// it, and one the admin console alone calls belongs in the console's copy of this file. Dir came in
// #936, the direction the layouts write beside lang, and Isolate with it, a value isolated where
// markup cannot go.
func TestTemplateFuncMap_IsThisApplicationsSix(t *testing.T) {
	keys := make([]string, 0, len(templateFuncMap))
	for k := range templateFuncMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	if !reflect.DeepEqual(keys, []string{"Dir", "Isolate", "Lang", "T", "args", "versionComment"}) {
		t.Errorf("templateFuncMap = %v, want exactly Dir, Isolate, Lang, T, args, versionComment", keys)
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
