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
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("Accept-Language", lang)
	req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{AppName: "Test"}))
	req = req.WithContext(i18n.ResolveRequestLocale(req.Context(), req))
	buf, err := New(web.TemplateFS(), web.StaticFS(), nil).RenderTemplateToBuffer(req,
		"layouts/auth_layout.html", templateName, bind)
	require.NoError(t, err)
	return buf.String()
}

// The sign-in authenticator setup page tells users before submission where to get a new set of
// recovery codes if they miss the one-time display, accessible on the submit button and localized
// across all 15 built-in languages (#985, #1171 decision 8).
func TestOTPEnrollmentPage_ShowsRecoveryCodesReplacementHintBeforeSubmit(t *testing.T) {
	const wantEnglishHint = "Recovery codes are shown once after this step. If you miss them, open the admin console, go to Account, Two-factor authentication, and choose Get new recovery codes."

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

	t.Run("normal setup form in English", func(t *testing.T) {
		page := renderAuthTemplateWithLang(t, "en", "/auth/otp", "auth_otp_enrollment.html", baseBind())
		doc, hint, _ := assertHintBeforeSubmit(t, page)

		assert.Equal(t, wantEnglishHint, strings.TrimSpace(textContent(hint)))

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
		page := renderAuthTemplateWithLang(t, "en", "/auth/otp", "auth_otp_enrollment.html", bind)
		doc, hint, _ := assertHintBeforeSubmit(t, page)

		assert.Equal(t, wantEnglishHint, strings.TrimSpace(textContent(hint)))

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

	t.Run("all 15 built-in languages render localized replacement path before submit", func(t *testing.T) {
		tags := i18n.CatalogTags()
		require.Len(t, tags, 15)

		for _, tag := range tags {
			t.Run(tag, func(t *testing.T) {
				page := renderAuthTemplateWithLang(t, tag, "/auth/otp", "auth_otp_enrollment.html", baseBind())
				doc, hint, _ := assertHintBeforeSubmit(t, page)

				hintText := strings.TrimSpace(textContent(hint))
				assert.NotEmpty(t, hintText)

				if tag == "en" {
					assert.Equal(t, wantEnglishHint, hintText)
				} else {
					assert.NotEqual(t, wantEnglishHint, hintText, "%s hint must be translated", tag)
				}

				ctx := i18n.WithLocale(context.Background(), true, tag)
				accountLabel := i18n.T(ctx, "adminconsole.menu.account")
				otpLabel := i18n.T(ctx, "adminconsole.account_menu.otp")
				newCodesLabel := i18n.T(ctx, "adminconsole.account.otp.recovery_codes.new_set_button")
				assert.Contains(t, hintText, accountLabel, "%s hint should name Account label", tag)
				assert.Contains(t, hintText, otpLabel, "%s hint should name Two-factor authentication label", tag)
				assert.Contains(t, hintText, newCodesLabel, "%s hint should name Get new recovery codes label", tag)

				htmlEl := findElement(doc, func(n *html.Node) bool { return n.DataAtom == atom.Html })
				require.NotNil(t, htmlEl)
				if tag == "ar" {
					assert.Equal(t, "rtl", attrVal(htmlEl, "dir"))
				} else {
					assert.Equal(t, "ltr", attrVal(htmlEl, "dir"))
				}
			})
		}
	})
}
