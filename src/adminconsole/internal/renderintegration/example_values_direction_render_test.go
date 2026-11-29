package renderintegration

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// A hint's example, a date of birth or a phone number, is written into an Arabic sentence after an
// Arabic word, whose letters make its digits Arabic numbers: the hyphens of "1980-12-22" and the
// spaces of "+44 20 7946 0958" then hold nothing together, so the date drew as 22-12-1980 and the
// number's groups in reverse (#667 slice 8). Each example is the sentence's value, which a
// right-to-left catalog isolates left to right, U+2066 LEFT-TO-RIGHT ISOLATE to U+2069 POP
// DIRECTIONAL ISOLATE, and a left-to-right one writes as it is, so English reads as it did. The
// date is the same in every language; the phone number is each catalog's own, a key of its own.
func TestRender_AHintsExampleReadsLeftToRightInArabic(t *testing.T) {
	for _, page := range []string{"/account_profile.html", "/admin_users_profile.html"} {
		t.Run(page, func(t *testing.T) {
			english := renderMenuPageIn(t, page, profileBind(), "en", true)
			assert.Contains(t, english, `<p class="field-hint" id="dateOfBirthHint">Use the format YYYY-MM-DD, for example 1980-12-22.</p>`)

			arabic := renderMenuPageIn(t, page, profileBind(), "ar", true)
			example := map[string]string{
				"/account_profile.html":     "مثلًا",
				"/admin_users_profile.html": "على سبيل المثال",
			}[page]
			assert.Contains(t, arabic, `<p class="field-hint" id="dateOfBirthHint">يرجى استخدام التنسيق YYYY-MM-DD، `+
				example+" "+consoleLRI+"1980-12-22"+consolePDI+".</p>")
		})
	}

	t.Run("/admin_settings_branding_brand.html", func(t *testing.T) {
		assert.Contains(t, renderCustomCSSForm(t, "en", "", ""), `<p class="field-hint" id="supportPhoneHint">With the country code, `+
			`such as &#43;44 20 7946 0958. Spaces, hyphens, dots and parentheses are removed when saved.</p>`)
		// Each language gives a number of its own country, which its catalog keeps beside the hint. The
		// page escapes the plus sign.
		assert.Contains(t, renderCustomCSSForm(t, "de", "", ""), `<p class="field-hint" id="supportPhoneHint">Mit der Ländervorwahl, `+
			`etwa &#43;49 30 901820. Leerzeichen, Bindestriche, Punkte und Klammern werden beim Speichern entfernt.</p>`)
		assert.Contains(t, renderCustomCSSForm(t, "ar", "", ""), `<p class="field-hint" id="supportPhoneHint">مع رمز الدولة، مثل `+
			consoleLRI+"&#43;44 20 7946 0958"+consolePDI+". تزال المسافات والشرطات والنقاط والأقواس عند الحفظ.</p>")
	})
}
