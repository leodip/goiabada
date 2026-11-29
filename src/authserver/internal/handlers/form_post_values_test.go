package handlers

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/PuerkitoBio/goquery"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/web"
	"github.com/leodip/goiabada/core/i18n"
)

// drawFormPostValues answers the form_post page drawn in the language language attaches, for the app
// Acme Portal! in a brand whose logo stands in for the app's name and whose footer has one link and
// a support address and number.
func drawFormPostValues(t *testing.T, language func(context.Context) context.Context) string {
	t.Helper()
	brand := record.NewBrand("Night", record.BrandAppearanceAuto, "plum")
	brand.ID = 7
	brand.LogoAssetID = sql.NullInt64{Int64: 11, Valid: true}
	brand.HideAppName = true
	brand.FooterLinks = record.BrandFooterLinks{{URL: "https://status.acme.example/", Label: "Status"}}
	brand.SupportEmail = "help@acme.example"
	brand.SupportPhone = "+442079460958"
	database := datamocks.NewDatabase(t)
	database.On("GetDefaultBrand", mock.Anything, (*sql.Tx)(nil)).Return(&brand, nil).Once()
	database.On("GetBrandAssetsByIDs", mock.Anything, (*sql.Tx)(nil), []int64{11}).Return([]record.BrandAsset{
		{ID: 11, Kind: record.BrandAssetKindLogo, ContentType: "image/png", Fingerprint: "111111111111", Width: 200, Height: 60},
	}, nil).Once()
	w := httptest.NewRecorder()
	r := withSettings(httptest.NewRequest(http.MethodGet, "/auth/issue", nil),
		&record.Settings{Issuer: testResponseIssuer, AppName: "Acme Portal!"})
	r = r.WithContext(language(r.Context()))

	require.NoError(t, issueAuthCode(w, r, newFormPostTemplate(web.TemplateFS(), database),
		&record.Code{Code: "c0de", State: "st", RedirectURI: "https://example.com/callback"}, "form_post"))
	return w.Body.String()
}

// The form_post page, parsed alone, marks its values as the layouts do (#936 decisions 3 and 4): the
// app's name isolated in its <title> and its logo's alt, by U+2066 LEFT-TO-RIGHT ISOLATE and U+2069
// POP DIRECTIONAL ISOLATE in a right-to-left page, Arabic's or the stand-in's, and as it is in a
// left-to-right one; the footer's
// link label in a <bdi> of its own; and the support address and number in a <bdi dir="ltr">.
func TestFormPost_ThePagesValuesAreMarkedByTheirDirection(t *testing.T) {
	languages := map[string]func(context.Context) context.Context{"right to left": i18n.WithRightToLeftStandIn}
	for _, tag := range i18n.CatalogTags() {
		languages[tag] = func(ctx context.Context) context.Context { return i18n.WithLocale(ctx, true, tag) }
	}
	for language, attach := range languages {
		t.Run(language, func(t *testing.T) {
			html := drawFormPostValues(t, attach)

			name := "Acme Portal!"
			if language == "right to left" || language == "ar" {
				name = "\u2066Acme Portal!\u2069"
			}
			assert.Regexp(t, "<title>[^<\u2066\u2069]* – "+name+"</title>", html)
			assert.Contains(t, html, `alt="`+name+`"`)
			doc, err := goquery.NewDocumentFromReader(strings.NewReader(html))
			require.NoError(t, err)
			for selector, want := range map[string]struct{ dir, text string }{
				"footer ul a > bdi":               {"", "Status"},
				`footer a[href^="mailto:"] > bdi`: {"ltr", "help@acme.example"},
				`footer a[href^="tel:"] > bdi`:    {"ltr", "+442079460958"},
			} {
				found := doc.Find(selector)
				require.Equal(t, 1, found.Length(), selector)
				dir, hasDir := found.Attr("dir")
				assert.Equal(t, want.dir != "", hasDir, "whether %s carries a dir", selector)
				assert.Equal(t, want.dir, dir, selector)
				assert.Equal(t, want.text, found.Text(), selector)
			}
		})
	}
}

// With the app's name shown, it is in a <bdi> of its own under the logo's place, so a name in any
// script keeps its own direction.
func TestFormPost_TheAppsNameIsShownInABdi(t *testing.T) {
	w := httptest.NewRecorder()
	r := withSettings(httptest.NewRequest(http.MethodGet, "/auth/issue", nil),
		&record.Settings{Issuer: testResponseIssuer, AppName: "Acme Portal!"})
	r = r.WithContext(i18n.WithRightToLeftStandIn(r.Context()))

	require.NoError(t, issueAuthCode(w, r, newFormPostTemplate(web.TemplateFS(), nil),
		&record.Code{Code: "c0de", State: "st", RedirectURI: "https://example.com/callback"}, "form_post"))

	assert.Contains(t, w.Body.String(), `<p class="auth-brand"><bdi>Acme Portal!</bdi></p>`)
}
