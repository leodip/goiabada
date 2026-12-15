package render

import (
	"context"
	"strings"
	"testing"

	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

const (
	expectedRememberBrowserHintEN   = "Don't use this on shared browsers. A cookie may let you skip the code even after you sign out."
	expectedRememberBrowserHintPtBR = "Não use em navegadores compartilhados. Um cookie pode pular o código mesmo após sair."
)

func inPortuguese(ctx context.Context) context.Context { return i18n.WithLocale(ctx, true, "pt-BR") }

// The enrolled OTP code form renders a native unchecked rememberBrowser checkbox inside a full
// clickable check-row only when an active offer is supplied, naming it from its counted label
// alone via aria-labelledby and associating its single visible shared-browser warning hint via
// aria-describedby, beside the hidden rememberBrowserOffer token (#1172 decisions 2 and 3, #1210).
func TestAuthOTPPage_RememberBrowserCheckRowAndAccessibility(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name      string
		language  func(context.Context) context.Context
		days      int
		offerID   string
		errorMsg  string
		wantLabel string
		wantHint  string
	}{
		{
			name:      "English 1 day",
			language:  inEnglish,
			days:      1,
			offerID:   "offer-1-day",
			wantLabel: "Remember this browser for 1 day",
			wantHint:  expectedRememberBrowserHintEN,
		},
		{
			name:      "English 30 days",
			language:  inEnglish,
			days:      30,
			offerID:   "offer-30-days",
			wantLabel: "Remember this browser for 30 days",
			wantHint:  expectedRememberBrowserHintEN,
		},
		{
			name:      "English refusal re-render stays unchecked with fresh offer",
			language:  inEnglish,
			days:      14,
			offerID:   "offer-after-error",
			errorMsg:  "Incorrect code.",
			wantLabel: "Remember this browser for 14 days",
			wantHint:  expectedRememberBrowserHintEN,
		},
		{
			name:     "Arabic 1 day RTL",
			language: inArabic,
			days:     1,
			offerID:  "offer-ar-1",
		},
		{
			name:     "Arabic 30 days RTL",
			language: inArabic,
			days:     30,
			offerID:  "offer-ar-30",
		},
		{
			name:      "Brazilian Portuguese 30 days",
			language:  inPortuguese,
			days:      30,
			offerID:   "offer-pt-br-30",
			wantLabel: "Lembrar este navegador por 30 dias",
			wantHint:  expectedRememberBrowserHintPtBR,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx := tc.language(context.Background())
			label := i18n.TCount(ctx, "auth.otp.remember_browser", tc.days)
			hint := i18n.T(ctx, "auth.otp.remember_browser_hint")
			if tc.wantLabel != "" {
				assert.Equal(t, tc.wantLabel, label)
			} else {
				assert.NotContains(t, label, "auth.otp.remember_browser")
			}
			if tc.wantHint != "" {
				assert.Equal(t, tc.wantHint, hint)
			} else {
				assert.NotContains(t, hint, "auth.otp.remember_browser_hint")
			}

			bind := map[string]interface{}{
				"ceremonyId":           "cer-otp-1",
				"error":                tc.errorMsg,
				"rememberBrowserOffer": tc.offerID,
				"rememberBrowserLabel": label,
			}

			page := drawValuesPage(t, tc.language, "Acme Portal", "/layouts/auth_layout.html", "/auth_otp.html", bind, nil)
			doc, err := html.Parse(strings.NewReader(page))
			require.NoError(t, err)

			form := findElement(doc, func(n *html.Node) bool {
				return n.DataAtom == atom.Form && attrVal(n, "method") == "post"
			})
			require.NotNil(t, form, "OTP form must render")

			offerInputs := findAllElements(form, func(n *html.Node) bool {
				return n.DataAtom == atom.Input && attrVal(n, "type") == "hidden" && attrVal(n, "name") == "rememberBrowserOffer"
			})
			require.Len(t, offerInputs, 1, "eligible OTP form must render one hidden rememberBrowserOffer input")
			assert.Equal(t, tc.offerID, attrVal(offerInputs[0], "value"))

			boxes := findAllElements(form, func(n *html.Node) bool {
				return n.DataAtom == atom.Input && attrVal(n, "type") == "checkbox"
			})
			require.Len(t, boxes, 1, "eligible OTP form must render one checkbox")
			box := boxes[0]
			assert.Equal(t, "rememberBrowser", attrVal(box, "id"))
			assert.Equal(t, "rememberBrowser", attrVal(box, "name"))
			assert.Equal(t, "yes", attrVal(box, "value"))
			assert.False(t, hasAttr(box, "checked"), "rememberBrowser checkbox must render unchecked")
			assert.False(t, hasAttr(box, "aria-invalid"))
			assert.Equal(t, 1, countElementsWithID(doc, "rememberBrowser"))

			lbl := ancestorElement(box, atom.Label)
			require.NotNil(t, lbl, "rememberBrowser checkbox must sit inside a native label")
			assert.True(t, hasClass(lbl, "check-row"))
			assert.Equal(t, "rememberBrowser", attrVal(lbl, "for"))

			labelledBy := strings.Fields(attrVal(box, "aria-labelledby"))
			require.Len(t, labelledBy, 1, "checkbox must name itself from the visible label element alone")
			labelID := labelledBy[0]
			assert.Equal(t, 1, countElementsWithID(doc, labelID))
			labelTarget := findElement(lbl, func(n *html.Node) bool {
				return hasAttr(n, "id") && attrVal(n, "id") == labelID
			})
			require.NotNil(t, labelTarget)
			assert.True(t, hasClass(labelTarget, "choice-label"))
			assert.Equal(t, label, normalizedText(labelTarget))

			describedBy := strings.Fields(attrVal(box, "aria-describedby"))
			require.Len(t, describedBy, 1, "checkbox must associate its description through aria-describedby")
			hintID := describedBy[0]
			assert.Equal(t, 1, countElementsWithID(doc, hintID))
			hints := findAllElements(lbl, func(n *html.Node) bool {
				return hasClass(n, "field-hint")
			})
			require.Len(t, hints, 1, "check-row must render one visible hint")
			hintTarget := findElement(lbl, func(n *html.Node) bool {
				return hasAttr(n, "id") && attrVal(n, "id") == hintID
			})
			require.NotNil(t, hintTarget)
			assert.True(t, hasClass(hintTarget, "field-hint"))
			assert.False(t, hasAttr(hintTarget, "hidden"), "rememberBrowserHint must remain visible")
			assert.NotEqual(t, "true", attrVal(hintTarget, "aria-hidden"), "rememberBrowserHint must remain exposed to assistive technology")
			assert.Equal(t, hint, normalizedText(hintTarget))
		})
	}
}

// When no offer is supplied, the OTP code form omits both the checkbox and hidden offer field.
// Setup, recovery-code, and Stay signed in templates never render either control (#1172 decision 2).
func TestAuthOTPPage_NoOfferAndExcludedFormsOmitRememberBrowserControl(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		template string
		bind     map[string]interface{}
	}{
		{
			name:     "OTP code form without offer",
			template: "/auth_otp.html",
			bind:     map[string]interface{}{"ceremonyId": "cer-1"},
		},
		{
			name:     "OTP enrolment setup form",
			template: "/auth_otp_enrollment.html",
			bind: map[string]interface{}{
				"ceremonyId":  "cer-2",
				"base64Image": "AAAA",
				"secretKey":   "JBSWY3DPEHPK3PXP",
			},
		},
		{
			name:     "OTP recovery-code form",
			template: "/auth_otp_recovery_code.html",
			bind:     map[string]interface{}{"ceremonyId": "cer-3"},
		},
		{
			name:     "Stay signed in form",
			template: "/auth_keep_signed_in.html",
			bind: map[string]interface{}{
				"ceremonyId":       "cer-4",
				"keepSignedInNote": "You will stay signed in for up to 30 days.",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			page := drawValuesPage(t, inEnglish, "Acme Portal", "/layouts/auth_layout.html", tc.template, tc.bind, nil)
			doc, err := html.Parse(strings.NewReader(page))
			require.NoError(t, err)

			assert.Nil(t, findElement(doc, func(n *html.Node) bool {
				return n.DataAtom == atom.Input && (attrVal(n, "name") == "rememberBrowser" || attrVal(n, "name") == "rememberBrowserOffer")
			}), "%s must not render rememberBrowser or rememberBrowserOffer", tc.name)
		})
	}
}
