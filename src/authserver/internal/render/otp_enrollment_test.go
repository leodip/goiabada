package render

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/web"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

func renderAuthTemplateWithLang(t *testing.T, lang, path, templateName string, bind map[string]interface{}) string {
	t.Helper()
	return renderAuthTemplateWithSettings(t, lang, path, templateName, &record.Settings{AppName: "Test"}, bind)
}

func renderAuthTemplateWithSettings(t *testing.T, lang, path, templateName string, settings *record.Settings, bind map[string]interface{}) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("Accept-Language", lang)
	req = req.WithContext(reqctx.WithSettings(req.Context(), settings))
	req = req.WithContext(i18n.ResolveRequestLocale(req.Context(), req))
	buf, err := New(web.TemplateFS(), web.StaticFS(), nil).RenderTemplateToBuffer(req,
		"layouts/auth_layout.html", templateName, bind)
	require.NoError(t, err)
	return buf.String()
}

// The sign-in authenticator setup page and already-shown recovery codes page tell users where to
// get a new set of recovery codes, switching wording based on AccountHubEnabled across all 15
// built-in languages (#985, #1171 decision 8, #1277).
func TestOTPEnrollmentPage_ShowsRecoveryCodesReplacementHintBeforeSubmit(t *testing.T) {
	const wantEnglishHintHubOff = "Recovery codes are shown once after this step. If you miss them, get a new set from your application, or ask an administrator."
	const wantEnglishHintHubOn = "Recovery codes are shown once after this step. If you miss them, open your account page, go to Recovery codes, and choose Generate new recovery codes."
	const wantEnglishShownHubOff = "They're shown only once. If you didn't save them, get a new set from your application, or ask an administrator."
	const wantEnglishShownHubOn = "They're shown only once. If you didn't save them, open your account page, go to Recovery codes, and choose Generate new recovery codes."

	baseBind := func() map[string]interface{} {
		return map[string]interface{}{
			"ceremonyId":  "cer-otp-setup-1",
			"base64Image": "iVBORw0KGgo=",
			"secretKey":   "JBSWY3DPEHPK3PXP",
		}
	}

	assertHintBeforeSubmit := func(t *testing.T, page string) (*html.Node, *html.Node, *html.Node) {
		t.Helper()
		doc, err := html.Parse(strings.NewReader(page))
		require.NoError(t, err)

		form := findElement(doc, func(n *html.Node) bool {
			return n.DataAtom == atom.Form && attrVal(n, "method") == "post"
		})
		require.NotNil(t, form, "expected POST form on authenticator setup page")

		hint := findElement(form, func(n *html.Node) bool {
			return n.DataAtom == atom.P && attrVal(n, "id") == "recovery-codes-hint"
		})
		require.NotNil(t, hint, "expected #recovery-codes-hint paragraph inside form")
		assert.Contains(t, strings.Fields(attrVal(hint, "class")), "field-hint")

		submit := findElement(form, func(n *html.Node) bool {
			return n.DataAtom == atom.Button && attrVal(n, "type") == "submit"
		})
		require.NotNil(t, submit, "expected submit button inside form")
		assert.Contains(t, strings.Fields(attrVal(submit, "aria-describedby")), "recovery-codes-hint")

		stepsEndIdx := strings.Index(page, "</ol>")
		hintIdx := strings.Index(page, `id="recovery-codes-hint"`)
		submitIdx := strings.Index(page, `type="submit"`)
		require.Positive(t, stepsEndIdx, "expected closing </ol> for setup steps")
		require.Greater(t, hintIdx, stepsEndIdx, "recovery codes hint must appear after the setup steps")
		require.Greater(t, submitIdx, hintIdx, "recovery codes hint must appear before the submit button")

		return doc, hint, submit
	}

	t.Run("normal setup form in English defaults to Hub-off wording", func(t *testing.T) {
		page := renderAuthTemplateWithLang(t, "en", "/auth/otp", "auth_otp_enrollment.html", baseBind())
		doc, hint, _ := assertHintBeforeSubmit(t, page)

		assert.Equal(t, wantEnglishHintHubOff, strings.TrimSpace(textContent(hint)))

		otpInput := findElement(doc, func(n *html.Node) bool {
			return n.DataAtom == atom.Input && attrVal(n, "id") == "otp"
		})
		require.NotNil(t, otpInput)
		assert.Empty(t, attrVal(otpInput, "aria-invalid"))
		assert.Empty(t, attrVal(otpInput, "aria-describedby"))
	})

	t.Run("validation error keeps hint before submit and error on otp input", func(t *testing.T) {
		bind := baseBind()
		bind["error"] = "Incorrect code. Please try again."
		page := renderAuthTemplateWithSettings(t, "en", "/auth/otp", "auth_otp_enrollment.html",
			&record.Settings{AppName: "Test", AccountHubEnabled: true}, bind)
		doc, hint, _ := assertHintBeforeSubmit(t, page)

		assert.Equal(t, wantEnglishHintHubOn, strings.TrimSpace(textContent(hint)))

		alert := findElement(doc, func(n *html.Node) bool {
			return n.DataAtom == atom.Div && attrVal(n, "id") == "otp-error" && attrVal(n, "role") == "alert"
		})
		require.NotNil(t, alert)
		assert.Equal(t, "Incorrect code. Please try again.", strings.TrimSpace(textContent(alert)))

		otpInput := findElement(doc, func(n *html.Node) bool {
			return n.DataAtom == atom.Input && attrVal(n, "id") == "otp"
		})
		require.NotNil(t, otpInput)
		assert.Equal(t, "true", attrVal(otpInput, "aria-invalid"))
		assert.Equal(t, "otp-error", attrVal(otpInput, "aria-describedby"))
	})

	t.Run("all 15 built-in languages render Hub-on and Hub-off wordings on both templates", func(t *testing.T) {
		tags := i18n.CatalogTags()
		require.Len(t, tags, 15)

		for _, tag := range tags {
			t.Run(tag, func(t *testing.T) {
				ctx := i18n.WithLocale(context.Background(), true, tag)
				codesLabel := i18n.T(ctx, "account.hub.card.recovery_codes.title")
				newCodesLabel := i18n.T(ctx, "account.recovery_codes.replace_button")

				for _, hubEnabled := range []bool{false, true} {
					settings := &record.Settings{AppName: "Test", AccountHubEnabled: hubEnabled}
					enrollPage := renderAuthTemplateWithSettings(t, tag, "/auth/otp", "auth_otp_enrollment.html", settings, baseBind())
					doc, hint, _ := assertHintBeforeSubmit(t, enrollPage)
					hintText := strings.TrimSpace(textContent(hint))
					assert.NotEmpty(t, hintText)

					shownPage := renderAuthTemplateWithSettings(t, tag, "/auth/recovery-codes", "auth_recovery_codes.html", settings, map[string]interface{}{
						"ceremonyId": "cer-otp-setup-1",
					})
					shownDoc, err := html.Parse(strings.NewReader(shownPage))
					require.NoError(t, err)
					lead := findElement(shownDoc, func(n *html.Node) bool {
						return n.DataAtom == atom.P && strings.Contains(attrVal(n, "class"), "auth-lead")
					})
					require.NotNil(t, lead)
					leadText := strings.TrimSpace(textContent(lead))
					assert.NotEmpty(t, leadText)

					if hubEnabled {
						if tag == "en" {
							assert.Equal(t, wantEnglishHintHubOn, hintText)
							assert.Equal(t, wantEnglishShownHubOn, leadText)
						} else {
							assert.NotEqual(t, wantEnglishHintHubOn, hintText, "%s hub hint must be translated", tag)
							assert.NotEqual(t, wantEnglishShownHubOn, leadText, "%s hub shown lead must be translated", tag)
						}
						assert.Contains(t, hintText, codesLabel, "%s hub hint should name Recovery codes card", tag)
						assert.Contains(t, hintText, newCodesLabel, "%s hub hint should name Generate new recovery codes button", tag)
						assert.Contains(t, leadText, codesLabel, "%s hub shown lead should name Recovery codes card", tag)
						assert.Contains(t, leadText, newCodesLabel, "%s hub shown lead should name Generate new recovery codes button", tag)
					} else {
						if tag == "en" {
							assert.Equal(t, wantEnglishHintHubOff, hintText)
							assert.Equal(t, wantEnglishShownHubOff, leadText)
						} else {
							assert.NotEqual(t, wantEnglishHintHubOff, hintText, "%s hub-off hint must be translated", tag)
							assert.NotEqual(t, wantEnglishShownHubOff, leadText, "%s hub-off shown lead must be translated", tag)
						}
						assert.NotContains(t, hintText, newCodesLabel, "%s hub-off hint should not tell user to click Hub button", tag)
						assert.NotContains(t, leadText, newCodesLabel, "%s hub-off shown lead should not tell user to click Hub button", tag)
					}

					htmlEl := findElement(doc, func(n *html.Node) bool { return n.DataAtom == atom.Html })
					require.NotNil(t, htmlEl)
					if tag == "ar" {
						assert.Equal(t, "rtl", attrVal(htmlEl, "dir"))
					} else {
						assert.Equal(t, "ltr", attrVal(htmlEl, "dir"))
					}
				}
			})
		}
	})
}
