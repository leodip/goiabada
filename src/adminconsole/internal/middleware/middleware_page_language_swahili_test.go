package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
)

// A signed-in user whose page language is sw reads the console in Kiswahili over requests asking
// for other languages, and on Automatic any of the five Swahili tags (sw, sw-KE, sw-TZ, sw-UG,
// sw-CD) matches standard Kiswahili (#1182 decision 2).
func TestSwahili_PageLanguageAndAutomaticFollowKiswahili(t *testing.T) {
	for _, tc := range []struct {
		name, pageLanguage, target, accept, wantTitle, wantCatalog string
	}{
		{"sw chosen, over ui_locales and the browser", "sw", "/admin/users?ui_locales=de", "it", "Ingia", "sw"},
		{"Automatic, ui_locales=sw-CD", "", "/admin/users?ui_locales=sw-CD", "it", "Ingia", "sw"},
		{"Automatic, the browser's sw-KE", "", "/admin/users", "sw-KE", "Ingia", "sw"},
		{"Automatic, the browser's sw-TZ", "", "/admin/users", "sw-TZ", "Ingia", "sw"},
		{"Automatic, the browser's sw-UG", "", "/admin/users", "sw-UG", "Ingia", "sw"},
		{"Automatic, the browser's sw-CD", "", "/admin/users", "sw-CD", "Ingia", "sw"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.target, nil)
			req.Header.Set("Accept-Language", tc.accept)
			req = req.WithContext(i18n.ResolveRequestLocale(req.Context(), req))
			req = req.WithContext(i18n.WithPageLanguage(req.Context(), tc.pageLanguage))

			assert.Equal(t, tc.wantCatalog, i18n.CatalogTag(req.Context()))
			assert.Equal(t, tc.wantTitle, i18n.T(req.Context(), "auth.pwd.title"))
		})
	}
}
