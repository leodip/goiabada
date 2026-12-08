package renderintegration

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/leodip/goiabada/adminconsole/internal/releasecheck"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	web "github.com/leodip/goiabada/adminconsole/web"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Compile-time check that *releasecheck.Checker satisfies render.ReleaseChecker.
var _ render.ReleaseChecker = (*releasecheck.Checker)(nil)

type stubReleaseChecker struct {
	latest  string
	ok      bool
	running string
}

func (s stubReleaseChecker) AvailableRelease() (string, bool) {
	return s.latest, s.ok
}

func (s stubReleaseChecker) RunningVersion() string {
	return s.running
}

const (
	releaseNoticeEnglishText = "Goiabada 1.13.0 is available. You&#39;re running 1.12.0. Upgrade to stay current with security fixes."
	releaseNotesLinkHTML     = `<a class="text-link" href="https://github.com/leodip/goiabada/releases/tag/v1.13.0">Release notes</a>`
	upgradeGuideLinkHTML     = `<a class="text-link" href="https://goiabada.dev/deploy/upgrade-goiabada/">How to upgrade</a>`
)

func renderConsolePageWithRelease(t *testing.T, p consolePage, lang string, brand *api.PublicBrandResponse, safe bool, checker render.ReleaseChecker) string {
	t.Helper()
	settings := &api.PublicSettingsResponse{AppName: "Acme Portal", SMTPEnabled: true, Brand: brand}
	req := httptest.NewRequest(http.MethodGet, p.path, nil)
	ctx := reqctx.WithSettings(req.Context(), settings)
	ctx = reqctx.WithSafeMode(ctx, safe)
	ctx = i18n.WithLocale(ctx, true, lang)
	w := httptest.NewRecorder()
	renderer := render.New(web.TemplateFS(), web.StaticFS())
	if checker != nil {
		renderer = renderer.WithReleaseChecker(checker)
	}
	require.NoError(t, renderer.RenderTemplate(w, req.WithContext(ctx), p.layout, p.page, p.bind()))
	return w.Body.String()
}

// An admin page draws the amber caution notice naming both versions and linking to the release's
// notes and the upgrade guide (same tab, not dismissible) when a newer stable release is known;
// with safe mode on, it appears after the safe-mode notice. Account, home and error pages, and an
// admin page with no newer release known, draw none (#1050 decision 4).
func TestRender_ReleaseNotice(t *testing.T) {
	newer := stubReleaseChecker{latest: "1.13.0", ok: true, running: "1.12.0"}
	none := stubReleaseChecker{latest: "", ok: false, running: "1.12.0"}

	t.Run("admin page with a newer release draws the notice and both same-tab links", func(t *testing.T) {
		out := renderConsolePageWithRelease(t, adminConsolePage, "en", safeKitBrand(), false, newer)

		assert.Contains(t, out, `<div class="notice notice-caution mb-6" role="status">`)
		assert.Contains(t, out, releaseNoticeEnglishText)
		assert.Contains(t, out, releaseNotesLinkHTML)
		assert.Contains(t, out, upgradeGuideLinkHTML)

		// Extract the notice block to verify same-tab links and no dismiss control.
		start := strings.Index(out, `<div class="notice notice-caution mb-6" role="status">`)
		require.NotEqual(t, -1, start)
		rest := out[start:]
		textIdx := strings.Index(rest, releaseNoticeEnglishText)
		require.NotEqual(t, -1, textIdx)
		upgradeIdx := strings.Index(rest, upgradeGuideLinkHTML)
		require.NotEqual(t, -1, upgradeIdx)
		block := rest[:upgradeIdx+len(upgradeGuideLinkHTML)]
		assert.NotContains(t, block, `target="_blank"`)
		assert.NotContains(t, block, "<button")
	})

	t.Run("admin page with safe mode on draws the release notice after the safe-mode notice", func(t *testing.T) {
		out := renderConsolePageWithRelease(t, adminConsolePage, "en", safeKitBrand(), true, newer)

		safeIdx := strings.Index(out, sessionNotice)
		releaseIdx := strings.Index(out, releaseNoticeEnglishText)
		require.NotEqual(t, -1, safeIdx, "safe-mode notice should be drawn")
		require.NotEqual(t, -1, releaseIdx, "release notice should be drawn")
		assert.Less(t, safeIdx, releaseIdx, "release notice must come after the safe-mode notice")
		assert.Contains(t, out, releaseNotesLinkHTML)
		assert.Contains(t, out, upgradeGuideLinkHTML)
	})

	t.Run("Account page draws no release notice", func(t *testing.T) {
		out := renderConsolePageWithRelease(t, accountConsolePage, "en", safeKitBrand(), false, newer)

		assert.NotContains(t, out, releaseNoticeEnglishText)
		assert.NotContains(t, out, "https://github.com/leodip/goiabada/releases/tag/")
		assert.NotContains(t, out, "https://goiabada.dev/deploy/upgrade-goiabada/")
	})

	t.Run("home and error pages draw no release notice", func(t *testing.T) {
		for _, p := range []consolePage{homeConsolePage, errorConsolePage} {
			out := renderConsolePageWithRelease(t, p, "en", safeKitBrand(), false, newer)
			assert.NotContains(t, out, releaseNoticeEnglishText)
			assert.NotContains(t, out, "https://github.com/leodip/goiabada/releases/tag/")
			assert.NotContains(t, out, "https://goiabada.dev/deploy/upgrade-goiabada/")
		}
	})

	t.Run("admin page with no newer release known draws no notice", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			checker render.ReleaseChecker
		}{
			{"checker reports no newer release", none},
			{"no checker attached", nil},
			{"disabled real checker", releasecheck.New("1.12.0", false)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				out := renderConsolePageWithRelease(t, adminConsolePage, "en", safeKitBrand(), false, tc.checker)
				assert.NotContains(t, out, releaseNoticeEnglishText)
				assert.NotContains(t, out, "https://github.com/leodip/goiabada/releases/tag/")
				assert.NotContains(t, out, "https://goiabada.dev/deploy/upgrade-goiabada/")
			})
		}
	})

	t.Run("Arabic admin page isolates both version numbers left to right and draws the links", func(t *testing.T) {
		out := renderConsolePageWithRelease(t, adminConsolePage, "ar", safeKitBrand(), false, newer)

		assert.Contains(t, out, `<html lang="ar" dir="rtl"`)
		assert.Contains(t, out, consoleLRI+"1.13.0"+consolePDI)
		assert.Contains(t, out, consoleLRI+"1.12.0"+consolePDI)
		assert.Contains(t, out, `href="https://github.com/leodip/goiabada/releases/tag/v1.13.0"`)
		assert.Contains(t, out, `href="https://goiabada.dev/deploy/upgrade-goiabada/"`)
	})
}
