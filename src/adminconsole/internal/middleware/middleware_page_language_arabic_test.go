package middleware

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
)

// A signed-in user whose page language is ar reads the console in Arabic over ?ui_locales and the
// browser, and Automatic follows a request asking for Arabic or a regional tag of it, or listing it
// after Persian, Emirati English or a language Goiabada does not ship, while Japanese listed before
// Arabic reads Japanese, Moroccan French listed before it reads French, American English listed
// before it reads English, and Arabic in Latin letters reads English (#667).
func TestArabic_ThePageLanguageWinsAndAutomaticFollowsTheRequest(t *testing.T) {
	for _, tc := range []struct {
		name           string
		pageLanguage   string
		target         string
		acceptLanguage string
		wantTitle      string
		wantCatalog    string
	}{
		{"ar chosen, over ui_locales and the browser", "ar", "/admin/users?ui_locales=de", "it", "تسجيل الدخول", "ar"},
		{"ar chosen, over the browser's ja", "ar", "/admin/users", "ja", "تسجيل الدخول", "ar"},
		{"Automatic, ui_locales=ar", "", "/admin/users?ui_locales=ar", "it", "تسجيل الدخول", "ar"},
		{"Automatic, ui_locales=ar-EG", "", "/admin/users?ui_locales=ar-EG", "it", "تسجيل الدخول", "ar"},
		{"Automatic, the browser's ar-EG", "", "/admin/users", "ar-EG", "تسجيل الدخول", "ar"},
		{"Automatic, Saudi Arabic then Arabic", "", "/admin/users", "ar-SA,ar;q=0.9,en;q=0.8", "تسجيل الدخول", "ar"},
		{"Automatic, Chrome set to Arabic (Egypt)", "", "/admin/users", "ar-EG,ar;q=0.9,en-US;q=0.8,en;q=0.7", "تسجيل الدخول", "ar"},
		{"Automatic, Persian then Arabic", "", "/admin/users", "fa,ar;q=0.9", "تسجيل الدخول", "ar"},
		{"Automatic, Emirati English then Arabic", "", "/admin/users", "en-AE,ar;q=0.9", "تسجيل الدخول", "ar"},
		{"Automatic, Swedish then Arabic", "", "/admin/users", "sv,ar;q=0.9", "تسجيل الدخول", "ar"},
		{"Automatic, Japanese then Arabic", "", "/admin/users", "ja,ar;q=0.9", "ログイン", "ja"},
		{"Automatic, Moroccan French then Arabic", "", "/admin/users", "fr-MA,ar;q=0.9", "Connexion", "fr"},
		{"Automatic, English then Arabic", "", "/admin/users", "en-US,en;q=0.9,ar;q=0.8", "Sign in", "en"},
		{"Automatic, Arabic in Latin letters", "", "/admin/users", "ar-Latn", "Sign in", "en"},
		{"German chosen over the browser's ar-EG", "de", "/admin/users", "ar-EG", "Anmelden", "de"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newSessionHarness(t)
			h.parser.On("DecodeAndValidateStoredIDToken", mock.Anything, storedIDTokenRaw).
				Return(verifiedStoredWithLocale, nil)
			cookies := h.seed(signedInWithPageLanguage(tc.pageLanguage, true))

			title, catalog := h.pageLanguageSeen(tc.target, tc.acceptLanguage, cookies)

			assert.Equal(t, tc.wantTitle, title)
			assert.Equal(t, tc.wantCatalog, catalog)
		})
	}
}
