package middleware

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
)

// A signed-in user whose page language is ko reads the console in Korean over ?ui_locales and the
// browser, and Automatic follows a request asking for Korean, or listing it after a language
// Goiabada does not ship, while Japanese listed before Korean reads Japanese (#664).
func TestKorean_ThePageLanguageWinsAndAutomaticFollowsTheRequest(t *testing.T) {
	for _, tc := range []struct {
		name           string
		pageLanguage   string
		target         string
		acceptLanguage string
		wantTitle      string
		wantCatalog    string
	}{
		{"ko chosen, over ui_locales and the browser", "ko", "/admin/users?ui_locales=de", "it", "로그인", "ko"},
		{"ko chosen, over the browser's ja", "ko", "/admin/users", "ja", "로그인", "ko"},
		{"Automatic, ui_locales=ko", "", "/admin/users?ui_locales=ko", "it", "로그인", "ko"},
		{"Automatic, ui_locales=ko-KR", "", "/admin/users?ui_locales=ko-KR", "it", "로그인", "ko"},
		{"Automatic, Chrome set to Korean", "", "/admin/users", "ko-KR,ko;q=0.9,en-US;q=0.8,en;q=0.7", "로그인", "ko"},
		{"Automatic, the browser's ko-KP", "", "/admin/users", "ko-KP", "로그인", "ko"},
		{"Automatic, Swedish then Korean", "", "/admin/users", "sv,ko;q=0.9", "로그인", "ko"},
		{"Automatic, Japanese then Korean", "", "/admin/users", "ja,ko;q=0.9", "ログイン", "ja"},
		{"German chosen over the browser's ko-KR", "de", "/admin/users", "ko-KR", "Anmelden", "de"},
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
