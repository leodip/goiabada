package renderintegration

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"

	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminsettingshandlers"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	web "github.com/leodip/goiabada/adminconsole/web"
	"github.com/leodip/goiabada/core/api"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Where the console labels a language with its own name and then its English one, the native name
// is marked as its own language, in a span of that language's lang and dir, and the English name
// follows the page: on the email template editor's language tabs, on the email templates list's
// language tags and on the brand editor's footer-label headings, in an English console and in an
// Arabic one. English, whose own name is its English one, has no span. The list's needs-attention
// sentence takes the label as a plain-text value (#939, #667 decision 13).

// The labels as the three places write them, the native name in its span and the English name
// outside it, the same in every console. The English name and its brackets are isolated in a <bdi>
// with no lang of its own, so on a right-to-left page a label that wraps, "(Portuguese (Brazil))",
// keeps its brackets the right way round.
const (
	germanLanguageName = `<span lang="de" dir="ltr">Deutsch</span> <bdi>(German)</bdi>`
	arabicLanguageName = `<span lang="ar" dir="rtl">العربية</span> <bdi>(Arabic)</bdi>`
)

// languageNameConsoles are the consoles the labels are read in: one left to right, one right to left.
var languageNameConsoles = []string{"en", "ar"}

// serveLanguageNamePage draws a page through its real handler, in the console language named.
func serveLanguageNamePage(t *testing.T, handler http.HandlerFunc, target, locale string, options ...handlertest.Option) string {
	t.Helper()
	options = append([]handlertest.Option{withFullAdminJWT(),
		handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test"}), handlertest.WithLocale(locale)}, options...)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, handlertest.Request(http.MethodGet, target, options...))
	require.Equal(t, http.StatusOK, w.Code, "the page is drawn, not redirected: %s", w.Body.String())
	out := w.Body.String()
	require.Contains(t, out, `<html lang="`+locale+`"`, "the console is drawn in %s", locale)
	return out
}

func TestRender_TheEmailTemplateEditorsTabsMarkEachLanguagesOwnName(t *testing.T) {
	for _, locale := range languageNameConsoles {
		t.Run(locale, func(t *testing.T) {
			email := emailTemplate()
			out := serveLanguageNamePage(t, adminsettingshandlers.HandleEmailTemplateGet(render.New(web.TemplateFS(), web.StaticFS()),
				emailTemplatesStore(t), &emailTemplatesAPI{email: email}), "/admin/settings/email/templates/"+email.ID+"/fr", locale,
				handlertest.WithPathValue("email", email.ID), handlertest.WithPathValue("language", "fr"))

			nav := regexp.MustCompile(`(?s)<nav class="tab-bar" id="emailTemplateLanguages".*?</nav>`).FindString(out)
			require.NotEmpty(t, nav, "the language tabs are drawn")
			assert.Contains(t, nav, `href="/admin/settings/email/templates/password_reset_link/de">`+germanLanguageName+`</a>`)
			assert.Contains(t, nav, `href="/admin/settings/email/templates/password_reset_link/ar">`+arabicLanguageName+`</a>`)
			assert.Contains(t, nav, `href="/admin/settings/email/templates/password_reset_link/en">English</a>`)
			assert.NotContains(t, nav, `lang="en"`, "English has no span")
		})
	}
}

func TestRender_TheEmailTemplatesListsTagsMarkEachLanguagesOwnName(t *testing.T) {
	list := []api.EmailTemplateSummaryResponse{
		summary("welcome", map[string]string{"en": "edited", "de": "edited", "ar": "edited"}),
		summary("password_reset_link", map[string]string{"ar": "invalid", "de": "invalid"}),
	}
	for _, locale := range languageNameConsoles {
		t.Run(locale, func(t *testing.T) {
			out := serveLanguageNamePage(t, adminsettingshandlers.HandleEmailTemplatesGet(render.New(web.TemplateFS(), web.StaticFS()),
				&emailTemplatesAPI{list: list}), "/admin/settings/email/templates", locale)

			welcome := rowOf(t, out, "welcome")
			assert.Contains(t, welcome, `<span class="tag tag-note">`+germanLanguageName+`</span>`)
			assert.Contains(t, welcome, `<span class="tag tag-note">`+arabicLanguageName+`</span>`)
			assert.Contains(t, welcome, `<span class="tag tag-note">English</span>`)

			// The needs-attention sentence names the language as a plain-text value, with no span.
			reset := rowOf(t, out, "password_reset_link")
			cautions := regexp.MustCompile(`<span class="tag tag-caution">[^<]*</span>`).FindAllString(reset, -1)
			require.Len(t, cautions, 2, "each invalid language is one tag of plain text")
			assert.Contains(t, cautions[0]+cautions[1], "العربية (Arabic)")
			assert.Contains(t, cautions[0]+cautions[1], "Deutsch (German)")
		})
	}
}

func TestRender_TheBrandEditorsFooterLabelHeadingsMarkEachLanguagesOwnName(t *testing.T) {
	for _, locale := range languageNameConsoles {
		t.Run(locale, func(t *testing.T) {
			brand := adminsettingshandlers.BrandForm{Name: "Autumn", Appearance: "auto", Theme: "plum", Corners: "rounded", Font: "system-ui", BackgroundFit: "cover"}
			bind := map[string]interface{}{
				"isNew":               false,
				"storedBrand":         api.BrandResponse{ID: 4, Name: "Autumn", Appearance: "auto", Theme: "plum"},
				"callerCan":           api.BrandCallerCanResponse{ChangeContent: true},
				"brand":               brand,
				"brandThemes":         renderThemes,
				"appearanceTheme":     renderThemes[1],
				"footerLinkLanguages": adminsettingshandlers.NewBrandFooterLanguagesView(brand.FooterLinks, renderFooterLanguages, ""),
			}
			row := footerRow(t, renderMenuPageIn(t, "/admin_settings_branding_brand.html", bind, locale, true), 0)

			assert.Contains(t, row, `<label class="field-label" for="footerLinks-0-labels-de">`+germanLanguageName+`</label>`)
			assert.Contains(t, row, `<label class="field-label" for="footerLinks-0-labels-ar">`+arabicLanguageName+`</label>`)
			assert.Contains(t, row, `<label class="field-label" for="footerLinks-0-labels-en">English</label>`)

			// The picker's options write the plain-text LocaleLabel with each language's tag as value and lang.
			sel := pickerSelect(t, row, 0)
			assert.Contains(t, sel, `<option value="de" lang="de">Deutsch (German)</option>`)
			assert.Contains(t, sel, `<option value="ar" lang="ar">العربية (Arabic)</option>`)
			assert.Contains(t, sel, `<option value="en" lang="en">English</option>`)
		})
	}
}
