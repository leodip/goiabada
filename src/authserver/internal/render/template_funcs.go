package render

import (
	"context"
	"database/sql"
	"html/template"
	"time"

	"github.com/leodip/goiabada/core/buildinfo"
	"github.com/leodip/goiabada/core/displayfmt"
	"github.com/leodip/goiabada/core/i18n"
)

// templateFuncMap holds the template functions that src/authserver/web/template calls.
// Every key here is used by at least one authserver template and pinned by
// TestTemplateFuncMap_IsWhatThisApplicationsTemplatesCall.
var templateFuncMap = template.FuncMap{
	// T translates key against the localizer carried on ctx. ctx is the
	// request context, injected into bind maps by RenderTemplateToBuffer
	// (see http_helper.go), so templates write {{ T $.ctx "auth.pwd.title" }}.
	//
	// Variadic kv pairs build a map[string]any for parameterized messages:
	//   {{ T $.ctx "validator.address.locality_too_long" "max" 60 }}
	// Each odd-indexed value is a key (must be a string); the next value is
	// the substitution. Pairs are dropped silently if mistyped.
	"T": func(ctx context.Context, key string, kv ...any) string {
		if len(kv) == 0 {
			return i18n.T(ctx, key)
		}
		args := map[string]any{}
		for i := 0; i+1 < len(kv); i += 2 {
			k, ok := kv[i].(string)
			if !ok {
				continue
			}
			args[k] = kv[i+1]
		}
		return i18n.T(ctx, key, args)
	},
	"TCount": func(ctx context.Context, key string, count int, kv ...any) string {
		args := map[string]any{}
		for i := 0; i+1 < len(kv); i += 2 {
			k, ok := kv[i].(string)
			if !ok {
				continue
			}
			args[k] = kv[i+1]
		}
		return i18n.TCount(ctx, key, count, args)
	},
	// Lang is the tag of the catalog the page rendered from, for the <html lang="..."> attribute,
	// so the document advertises the language it is written in (screen readers, hyphenation,
	// translation tools): a browser asking for sv-SE, with no Swedish catalog, reads an English page
	// marked en, not sv-SE (WCAG 2.2 SC 3.1.1, #645 decision 8).
	"Lang": i18n.CatalogTag,
	// Dir is the direction the language Lang names is read in, rtl or ltr, for the <html dir="...">
	// attribute beside lang, so a page drawn in a right-to-left language lays out right to left
	// (#936).
	"Dir": func(ctx context.Context) string {
		return i18n.Direction(i18n.CatalogTag(ctx))
	},
	// Isolate writes a value where markup such as <bdi> cannot go, a page's <title> or an
	// attribute, by T's rule for an interpolated value: isolated in a right-to-left page, as it is in
	// a left-to-right one (#936 decisions 2 and 3):
	//   <title>{{ Isolate $.ctx .client.ClientIdentifier }}</title>
	"Isolate": i18n.Isolate,
	// SentenceSeparator writes what the page's language puts after a sentence, or after a label
	// that ends in its colon, before text or a link that follows on the same line: nothing in
	// Japanese and Simplified Chinese, and a space in every other built-in language (#931).
	"SentenceSeparator": func(ctx context.Context) string {
		return i18n.T(ctx, "common.sentence_separator")
	},
	"DateTime": func(ctx context.Context, v any) string {
		return displayfmt.FormatDateTime(ctx, instantOf(v))
	},
	"LongDate": func(ctx context.Context, v any) string {
		return displayfmt.FormatLongDate(ctx, instantOf(v))
	},
	"Since": func(ctx context.Context, v any) string {
		return displayfmt.FormatSince(ctx, instantOf(v), time.Now().UTC())
	},
	"RefCountry":             displayfmt.RefCountry,
	"RefPhoneCountry":        displayfmt.RefPhoneCountry,
	"RefTimezone":            displayfmt.RefTimezone,
	"LocaleLabel":            displayfmt.LocaleLabel,
	"SessionDevice":          displayfmt.SessionDevice,
	"RememberedBrowserLabel": displayfmt.RememberedBrowserLabel,
	"ScopeList":              displayfmt.ScopeList,
	"args": func(els ...any) []any {
		return els
	},
	"versionComment": func() template.HTML {
		//nolint:gosec // G203: build-time constants stamped by the linker, never request input
		return template.HTML("<!-- version: " + buildinfo.Version + "; build date: " + buildinfo.BuildDate + "; git commit: " + buildinfo.GitCommit + "-->")
	},
}

func instantOf(v any) *time.Time {
	switch t := v.(type) {
	case time.Time:
		if t.IsZero() {
			return nil
		}
		return &t
	case *time.Time:
		if t == nil || t.IsZero() {
			return nil
		}
		return t
	case sql.NullTime:
		if !t.Valid || t.Time.IsZero() {
			return nil
		}
		return &t.Time
	default:
		return nil
	}
}
