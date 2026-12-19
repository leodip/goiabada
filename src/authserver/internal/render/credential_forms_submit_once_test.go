package render

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/PuerkitoBio/goquery"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/authserver/web"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Each page that posts a credential sends it once: the first POST rotates the sign-in, so a second
// one from a double click would land on "no longer active" instead of the app (#579, #581). The
// form carries data-submit-once, which the auth layout's utils.js acts on.
func TestRender_CredentialFormsAreSentOnce(t *testing.T) {
	for _, tc := range []struct {
		page string
		data map[string]interface{}
	}{
		{"auth_pwd.html", map[string]interface{}{}},
		{"auth_otp.html", map[string]interface{}{}},
		{"auth_otp_enrollment.html", map[string]interface{}{"base64Image": "iVBORw0KGgo=", "secretKey": "JBSWY3DPEHPK3PXP"}},
		{"auth_recovery_code.html", map[string]interface{}{}},
		{"auth_recovery_codes.html", map[string]interface{}{"recoveryCodes": []string{"ABCD-EFGH"}}},
		{"auth_keep_signed_in.html", map[string]interface{}{"ceremonyId": "cer-1", "keepSignedInNote": "note"}},
	} {
		t.Run(tc.page, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/auth/pwd", nil)
			req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{AppName: "Test"}))
			buf, err := New(web.TemplateFS(), web.StaticFS(), nil).RenderTemplateToBuffer(req,
				"layouts/auth_layout.html", tc.page, tc.data)
			require.NoError(t, err)

			doc, err := goquery.NewDocumentFromReader(buf)
			require.NoError(t, err)
			forms := doc.Find(`form[method="post"]`)
			require.Equal(t, 1, forms.Length(), "the page's one credential form")
			_, once := forms.Attr("data-submit-once")
			assert.True(t, once, "the credential form is sent once")
			if tc.page == "auth_pwd.html" {
				submit := forms.Find("button[type=submit]")
				require.Equal(t, 1, submit.Length())
				assert.False(t, submit.Is("[name], [formaction]"), "the sole button posts back to the password step without a selector")
			}
		})
	}
}

// Switching methods submits no code or remembered-browser choice and leaves
// Verify as the default button when typing a code.
func TestRender_Level2ChoiceForms(t *testing.T) {
	renderer := New(web.TemplateFS(), web.StaticFS(), nil)
	m, ok := signinmethods.Default().Method(signinmethods.IDOTP)
	require.True(t, ok)
	for _, page := range []string{"auth_otp.html", "auth_otp_enrollment.html", "auth_recovery_code.html", "auth_level2.html"} {
		t.Run(page, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/auth/level2", nil)
			req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{AppName: "Test"}))
			buf, err := renderer.RenderTemplateToBuffer(req, "layouts/auth_layout.html", page, map[string]any{
				"ceremonyId": "cer-1", "choices": []signinmethods.Level2Selection{{Method: m}},
			})
			require.NoError(t, err)
			doc, err := goquery.NewDocumentFromReader(buf)
			require.NoError(t, err)
			forms := doc.Find("form[method=post]")
			if page == "auth_level2.html" {
				require.Equal(t, 1, forms.Length())
			} else {
				require.Equal(t, 2, forms.Length())
				require.Equal(t, 1, forms.First().Find("button[type=submit]").Length())
			}
			choice := forms.Last()
			assert.Equal(t, "/auth/level2", choice.AttrOr("action", ""))
			assert.Equal(t, 2, choice.Find("[name]").Length())
			assert.Equal(t, "cer-1", choice.Find("input[name=ceremonyId]").AttrOr("value", ""))
			button := choice.Find("button[type=submit][name=method]")
			assert.Equal(t, "otp", button.AttrOr("value", ""))
			assert.NotEmpty(t, button.Text())
		})
	}
}

func TestRender_RegisteredSignInEntries(t *testing.T) {
	renderer := New(web.TemplateFS(), web.StaticFS(), nil)
	registry := signinmethods.Default()
	require.NoError(t, renderer.CheckSignInEntries(registry))
	for _, m := range registry.Methods() {
		if m.AllowsLevel(signinmethods.Level2) && (m.IsSelectable() || m.Flow.AccountFallback) {
			key := m.Flow.ChoiceLabel
			require.NotEmpty(t, key)
			assert.NotEqual(t, key, i18n.T(t.Context(), key))
		}
	}
	missing, _ := registry.Method(signinmethods.IDPassword)
	missing.Flow.EntryPartial = "sign_in_missing"
	reg, err := signinmethods.NewRegistry(missing)
	require.NoError(t, err)
	require.ErrorContains(t, renderer.CheckSignInEntries(reg), "missing sign-in block")
}
