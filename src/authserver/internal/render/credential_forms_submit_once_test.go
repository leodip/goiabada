package render

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/PuerkitoBio/goquery"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/web"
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
		{"auth_otp_recovery_code.html", map[string]interface{}{}},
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
		})
	}
}
