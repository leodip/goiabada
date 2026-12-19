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
// TestTemplateFuncMap_MatchesAuthServerTemplates.
var templateFuncMap = template.FuncMap{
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
	"Lang": i18n.CatalogTag,
	"Dir": func(ctx context.Context) string {
		return i18n.Direction(i18n.CatalogTag(ctx))
	},
	"Isolate": i18n.Isolate,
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
