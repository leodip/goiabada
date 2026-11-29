package handlers

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/web"
	"github.com/leodip/goiabada/core/i18n"
)

// The form_post page is parsed alone, with no layout, so it marks its own language, and marks it as
// the layouts do: the tag of the catalog its sentences were rendered from, not the first preference
// asked for. sv-SE has no catalog and reads English; nl-BE first and pt-BR third reads pt-BR (WCAG
// 2.2 SC 3.1.1, #645 decision 8).
func TestFormPost_ThePageIsMarkedWithTheCatalogLanguage(t *testing.T) {
	for acceptLanguage, want := range map[string]string{
		"sv-SE":                      "en",
		"nl-BE,nl;q=0.9,pt-BR;q=0.8": "pt-BR",
	} {
		t.Run(acceptLanguage, func(t *testing.T) {
			r := withSessionSettings(httptest.NewRequest(http.MethodGet, "/auth/issue?ceremony="+testCeremonyID, nil))
			r.Header.Set("Accept-Language", acceptLanguage)
			r = r.WithContext(i18n.ResolveRequestLocale(r.Context(), r))
			w := httptest.NewRecorder()

			err := issueAuthCode(w, r, newFormPostTemplate(web.TemplateFS(), nil),
				&record.Code{Code: "c0de", State: "st", RedirectURI: "https://example.com/callback"}, "form_post")

			require.NoError(t, err)
			assert.Contains(t, w.Body.String(), `<html lang="`+want+`" dir="ltr">`)
		})
	}
}

// The form_post page writes the direction of its language beside its lang, as the layouts do: left
// to right in every built-in language but Arabic, and right to left in Arabic and in the
// right-to-left stand-in.
func TestFormPost_ThePageIsMarkedWithTheDirectionOfItsLanguage(t *testing.T) {
	post := func(t *testing.T, r *http.Request) string {
		t.Helper()
		w := httptest.NewRecorder()
		err := issueAuthCode(w, r, newFormPostTemplate(web.TemplateFS(), nil),
			&record.Code{Code: "c0de", State: "st", RedirectURI: "https://example.com/callback"}, "form_post")
		require.NoError(t, err)
		return w.Body.String()
	}
	for _, tag := range i18n.CatalogTags() {
		t.Run(tag, func(t *testing.T) {
			r := withSessionSettings(httptest.NewRequest(http.MethodGet, "/auth/issue?ceremony="+testCeremonyID, nil))
			r = r.WithContext(i18n.WithLocale(r.Context(), true, tag))
			dir := "ltr"
			if tag == "ar" {
				dir = "rtl"
			}
			assert.Contains(t, post(t, r), `<html lang="`+tag+`" dir="`+dir+`">`)
		})
	}
	t.Run("right to left", func(t *testing.T) {
		r := withSessionSettings(httptest.NewRequest(http.MethodGet, "/auth/issue?ceremony="+testCeremonyID, nil))
		r = r.WithContext(i18n.WithRightToLeftStandIn(r.Context()))
		assert.Contains(t, post(t, r), `<html lang="he" dir="rtl">`)
	})
}
