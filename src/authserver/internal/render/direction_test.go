package render

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/emailtemplate"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/web"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// pageLayouts are the auth server's two page layouts, each with a page drawn in it.
var pageLayouts = []struct{ layout, page string }{
	{"/layouts/auth_layout.html", "/logged_out.html"},
	{"/layouts/no_menu_layout.html", "/not_found.html"},
}

// renderLayoutIn draws page in layout with the language ctx carries, for a dark brand.
func renderLayoutIn(t *testing.T, ctx context.Context, layout, page string) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req = req.WithContext(reqctx.WithSettings(ctx, &record.Settings{AppName: "Test"}))
	brands := &defaultBrandStub{brand: &record.Brand{ID: 1, Appearance: record.BrandAppearanceDark, Theme: "blueberry"}}
	buf, err := New(web.TemplateFS(), web.StaticFS(), brands).RenderTemplateToBuffer(req, layout, page, map[string]interface{}{})
	require.NoError(t, err)
	return buf.String()
}

// Both page layouts write the direction of the language a page is drawn in beside its lang: left to
// right in every built-in language but Arabic, and right to left in Arabic and in the right-to-left
// stand-in.
func TestRender_LayoutsAreMarkedWithTheDirectionOfTheirLanguage(t *testing.T) {
	for _, tc := range pageLayouts {
		for _, tag := range i18n.CatalogTags() {
			t.Run(tc.layout+" "+tag, func(t *testing.T) {
				out := renderLayoutIn(t, i18n.WithLocale(context.Background(), true, tag), tc.layout, tc.page)
				dir := "ltr"
				if tag == "ar" {
					dir = "rtl"
				}
				assert.Contains(t, out, `<html lang="`+tag+`" dir="`+dir+`" data-theme="dark">`)
			})
		}
		t.Run(tc.layout+" right to left", func(t *testing.T) {
			out := renderLayoutIn(t, i18n.WithRightToLeftStandIn(context.Background()), tc.layout, tc.page)
			assert.Contains(t, out, `<html lang="he" dir="rtl" data-theme="dark">`)
		})
	}
}

// Every built-in email, in every language it is written in but Arabic, is marked left to right
// beside its lang, as the exported renderer sends it; in Arabic, right to left.
func TestRenderEmail_EveryBuiltInEmailButArabicIsMarkedLeftToRight(t *testing.T) {
	for _, email := range emailtemplate.BuiltIns() {
		for _, lang := range emailtemplate.Languages {
			t.Run(email.ID+"/"+lang, func(t *testing.T) {
				dir := "ltr"
				if lang == "ar" {
					dir = "rtl"
				}
				assert.Contains(t, renderDefinition(t, email, lang, nil).HTML, `<html lang="`+lang+`" dir="`+dir+`">`)
			})
		}
	}
}

// The exported renderer chooses an email's language among the languages the emails are written in,
// so a recipient reading the right-to-left stand-in gets the English email, left to right.
func TestRenderEmail_TheRightToLeftStandInGetsTheEnglishEmail(t *testing.T) {
	ctx := i18n.WithRightToLeftStandIn(reqctx.WithSettings(context.Background(), &record.Settings{AppName: "Acme Portal"}))
	req := httptest.NewRequest(http.MethodPost, "/", nil).WithContext(ctx)

	message, err := New(web.TemplateFS(), web.StaticFS(), nil).WithBaseURL(emailBaseURL).
		RenderEmail(req, emailtemplate.PasswordResetLink, definitionValues)

	require.NoError(t, err)
	assert.Contains(t, message.HTML, `<html lang="en" dir="ltr">`)
	assert.Contains(t, message.HTML, "Hello Ana,")
}

// An email drawn in a right-to-left language is marked right to left on its <html>: the stand-in,
// he, with the English text, drawn one step below the exported renderers, which accept only the
// languages the emails are written in.
func TestDrawEmail_ARightToLeftEmailIsMarkedRightToLeft(t *testing.T) {
	ctx := i18n.WithRightToLeftStandIn(reqctx.WithSettings(context.Background(), &record.Settings{AppName: "Acme Portal"}))
	email := emailtemplate.PasswordResetLink

	message, err := New(web.TemplateFS(), web.StaticFS(), nil).WithBaseURL(emailBaseURL).
		drawEmail(ctx, email, "he", email.BuiltIn["en"], definitionValues, DefaultPageBrand(ctx, nil))

	require.NoError(t, err)
	assert.Contains(t, message.HTML, `<html lang="he" dir="rtl">`)
	assert.Contains(t, message.HTML, `Hello <span dir="ltr">Ana</span>,`)
}
