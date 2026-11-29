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
// right in every built-in language but Arabic, and right to left in Arabic.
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

// The exported renderers choose an email's language among the languages the emails are written in:
// a recipient reading Hebrew, a language read right to left that no email is written in, gets the
// English email, left to right, and a sample asked for in Hebrew is refused.
func TestRenderEmail_ARightToLeftLanguageNoEmailIsWrittenInIsReplacedOrRefused(t *testing.T) {
	ctx := i18n.WithRecipientLanguage(reqctx.WithSettings(context.Background(), &record.Settings{AppName: "Acme Portal"}), "he", "he")
	req := httptest.NewRequest(http.MethodPost, "/", nil).WithContext(ctx)
	renderer := New(web.TemplateFS(), web.StaticFS(), nil).WithBaseURL(emailBaseURL)

	message, err := renderer.RenderEmail(req, emailtemplate.PasswordResetLink, definitionValues)
	require.NoError(t, err)
	assert.Contains(t, message.HTML, `<html lang="en" dir="ltr">`)
	assert.Contains(t, message.HTML, "Hello Ana,")

	_, err = renderer.RenderEmailSample(req, emailtemplate.PasswordResetLink, "he",
		emailtemplate.PasswordResetLink.BuiltIn["en"], definitionValues, nil)
	assert.EqualError(t, err, "the email password_reset_link has no built-in text in he")
}

// An email sent to a recipient reading Arabic is marked right to left on its <html>, and each value
// of its sentences is set apart by its own direction.
func TestRenderEmail_AnArabicEmailIsMarkedRightToLeft(t *testing.T) {
	message := renderDefinition(t, emailtemplate.PasswordResetLink, "ar-EG", nil)

	assert.Contains(t, message.HTML, `<html lang="ar" dir="rtl">`)
	assert.Contains(t, message.HTML, `مرحبًا <span dir="ltr">Ana</span>،`)
}
