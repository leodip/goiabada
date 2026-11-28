package middleware

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
)

// A signed-in user whose page language is hi reads the console in Hindi over ?ui_locales and the
// browser, and Automatic follows a request asking for Hindi, or listing it after Marathi, Indian
// English or a language Goiabada does not ship, while Japanese listed before Hindi reads Japanese,
// Indian English listed before it reads English, and Hindi in Latin script reads English (#670).
func TestHindi_ThePageLanguageWinsAndAutomaticFollowsTheRequest(t *testing.T) {
	for _, tc := range []struct {
		name           string
		pageLanguage   string
		target         string
		acceptLanguage string
		wantTitle      string
		wantCatalog    string
	}{
		{"hi chosen, over ui_locales and the browser", "hi", "/admin/users?ui_locales=de", "it", "लॉग इन", "hi"},
		{"hi chosen, over the browser's ja", "hi", "/admin/users", "ja", "लॉग इन", "hi"},
		{"Automatic, ui_locales=hi", "", "/admin/users?ui_locales=hi", "it", "लॉग इन", "hi"},
		{"Automatic, ui_locales=hi-IN", "", "/admin/users?ui_locales=hi-IN", "it", "लॉग इन", "hi"},
		{"Automatic, the browser's hi-IN", "", "/admin/users", "hi-IN", "लॉग इन", "hi"},
		{"Automatic, Chrome set to Hindi", "", "/admin/users", "hi-IN,hi;q=0.9,en-US;q=0.8,en;q=0.7", "लॉग इन", "hi"},
		{"Automatic, Marathi then Hindi", "", "/admin/users", "mr,hi;q=0.9", "लॉग इन", "hi"},
		{"Automatic, Indian English then Hindi", "", "/admin/users", "en-IN,hi;q=0.9", "लॉग इन", "hi"},
		{"Automatic, Swedish then Hindi", "", "/admin/users", "sv,hi;q=0.9", "लॉग इन", "hi"},
		{"Automatic, Japanese then Hindi", "", "/admin/users", "ja,hi;q=0.9", "ログイン", "ja"},
		{"Automatic, English then Hindi", "", "/admin/users", "en-IN,en;q=0.9,hi;q=0.8", "Sign in", "en"},
		{"Automatic, Hindi in Latin script", "", "/admin/users", "hi-Latn", "Sign in", "en"},
		{"German chosen over the browser's hi-IN", "de", "/admin/users", "hi-IN", "Anmelden", "de"},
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
