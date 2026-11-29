package renderintegration

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	web "github.com/leodip/goiabada/adminconsole/web"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// renderConsoleLayoutIn draws page in layout, requested at path, with the language ctx carries.
func renderConsoleLayoutIn(t *testing.T, ctx context.Context, path, layout, page string, bind map[string]interface{}) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req = req.WithContext(reqctx.WithSettings(ctx, &api.PublicSettingsResponse{AppName: "Test", SMTPEnabled: true}))
	w := httptest.NewRecorder()
	require.NoError(t, render.New(web.TemplateFS(), web.StaticFS()).RenderTemplate(w, req, layout, page, bind))
	return w.Body.String()
}

// Both console layouts write the direction of the language a page is drawn in beside its lang: left
// to right in every built-in language but Arabic, and right to left in Arabic and in the
// right-to-left stand-in.
func TestRender_ConsoleLayoutsAreMarkedWithTheDirectionOfTheirLanguage(t *testing.T) {
	for _, tc := range consoleLayouts {
		for _, tag := range i18n.CatalogTags() {
			t.Run(tc.layout+" "+tag, func(t *testing.T) {
				out := renderConsoleLayoutIn(t, i18n.WithLocale(context.Background(), true, tag), tc.path, tc.layout, tc.page, tc.bind)
				assert.Contains(t, out, `<html lang="`+tag+`" dir="`+directionOf(tag)+`" data-catalog-lang="`+tag+`"`)
			})
		}
		t.Run(tc.layout+" right to left", func(t *testing.T) {
			out := renderConsoleLayoutIn(t, i18n.WithRightToLeftStandIn(context.Background()), tc.path, tc.layout, tc.page, tc.bind)
			assert.Contains(t, out, `<html lang="he" dir="rtl" data-catalog-lang="he"`)
		})
	}
}

// directionOf is the direction a page drawn in the built-in language tag is read in: right to left
// in Arabic, left to right in every other.
func directionOf(tag string) string {
	if tag == "ar" {
		return "rtl"
	}
	return "ltr"
}

// The page for unreadable settings, parsed alone, writes the direction of its language beside its
// lang, as the layouts do.
func TestRender_SettingsUnavailableIsMarkedWithTheDirectionOfItsLanguage(t *testing.T) {
	draw := func(t *testing.T, ctx context.Context) string {
		t.Helper()
		w := httptest.NewRecorder()
		render.New(web.TemplateFS(), web.StaticFS()).SettingsUnavailable(w, httptest.NewRequest(http.MethodGet, "/", nil).WithContext(ctx),
			"adminconsole.error.settings_unavailable_title", "adminconsole.error.settings_unavailable")
		require.Equal(t, http.StatusInternalServerError, w.Code)
		return w.Body.String()
	}
	for _, tag := range i18n.CatalogTags() {
		t.Run(tag, func(t *testing.T) {
			assert.Contains(t, draw(t, i18n.WithLocale(context.Background(), true, tag)), `<html lang="`+tag+`" dir="`+directionOf(tag)+`">`)
		})
	}
	t.Run("right to left", func(t *testing.T) {
		assert.Contains(t, draw(t, i18n.WithRightToLeftStandIn(context.Background())), `<html lang="he" dir="rtl">`)
	})
}
