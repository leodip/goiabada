package renderintegration

import (
	"net/http"
	"net/http/httptest"
	"regexp"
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
	releaseNotesHref         = "https://github.com/leodip/goiabada/releases/tag/v1.13.0"
	upgradeGuideHref         = "https://goiabada.dev/deploy/upgrade-goiabada/"
)

var (
	cautionNoticeOpenRe = regexp.MustCompile(`<div class="notice notice-caution mb-6" role="status">`)
	divTagRe            = regexp.MustCompile(`(?i)</?div(?:\s|>|/)`)
	anchorRe            = regexp.MustCompile(`(?is)<a\b([^>]*)>(.*?)</a>`)
	hrefAttrRe          = regexp.MustCompile(`(?i)\bhref="([^"]*)"`)
	targetAttrRe        = regexp.MustCompile(`(?i)\btarget=`)
	dismissControlRe    = regexp.MustCompile(`(?i)<(?:button|input|form)\b|\brole\s*=\s*"button"|\bonclick\s*=`)
)

// extractCautionNotices returns every complete <div class="notice notice-caution mb-6" role="status">...</div>
// element in out, balancing nested <div> elements so each returned block runs through its matching
// closing </div>.
func extractCautionNotices(t *testing.T, out string) []string {
	t.Helper()
	var notices []string
	offset := 0
	for {
		loc := cautionNoticeOpenRe.FindStringIndex(out[offset:])
		if loc == nil {
			return notices
		}
		start := offset + loc[0]
		depth := 0
		end := -1
		for _, m := range divTagRe.FindAllStringIndex(out[start:], -1) {
			tag := out[start+m[0] : start+m[1]]
			if strings.HasPrefix(tag, "</") {
				depth--
				if depth == 0 {
					closeEnd := strings.IndexByte(out[start+m[0]:], '>')
					require.NotEqual(t, -1, closeEnd, "unclosed </div> tag in caution notice")
					end = start + m[0] + closeEnd + 1
					break
				}
			} else {
				depth++
			}
		}
		require.NotEqual(t, -1, end, "caution notice opening <div> has no matching closing </div>")
		notices = append(notices, out[start:end])
		offset = end
	}
}

func assertReleaseNoticeLinksAndNoDismiss(t *testing.T, notice string, wantTexts []string) {
	t.Helper()

	assert.False(t, dismissControlRe.MatchString(notice), "release notice must not contain dismiss controls")

	anchors := anchorRe.FindAllStringSubmatch(notice, -1)
	require.Len(t, anchors, 2, "release notice must contain only the release notes and upgrade guide links")

	wantHrefs := []string{releaseNotesHref, upgradeGuideHref}
	for i, a := range anchors {
		attrs, text := a[1], strings.TrimSpace(a[2])
		hrefMatch := hrefAttrRe.FindStringSubmatch(attrs)
		require.Len(t, hrefMatch, 2, "link %d must have an href attribute", i)
		assert.Equal(t, wantHrefs[i], hrefMatch[1], "link %d href", i)
		assert.False(t, targetAttrRe.MatchString(attrs), "link %d must open in the same tab", i)
		if len(wantTexts) == len(anchors) {
			assert.Equal(t, wantTexts[i], text, "link %d label", i)
		}
	}
}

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

		notices := extractCautionNotices(t, out)
		require.Len(t, notices, 1)
		notice := notices[0]

		assert.Contains(t, notice, releaseNoticeEnglishText)
		assertReleaseNoticeLinksAndNoDismiss(t, notice, []string{"Release notes", "How to upgrade"})
	})

	t.Run("admin page with safe mode on draws the release notice after the safe-mode notice", func(t *testing.T) {
		out := renderConsolePageWithRelease(t, adminConsolePage, "en", safeKitBrand(), true, newer)

		notices := extractCautionNotices(t, out)
		require.Len(t, notices, 2, "safe-mode notice and release notice should both be drawn")
		assert.Contains(t, notices[0], sessionNotice, "safe-mode notice should come first")
		assert.Contains(t, notices[1], releaseNoticeEnglishText, "release notice must come after the safe-mode notice")
		assertReleaseNoticeLinksAndNoDismiss(t, notices[1], []string{"Release notes", "How to upgrade"})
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
		notices := extractCautionNotices(t, out)
		require.Len(t, notices, 1)
		assert.Contains(t, notices[0], consoleLRI+"1.13.0"+consolePDI)
		assert.Contains(t, notices[0], consoleLRI+"1.12.0"+consolePDI)
		assertReleaseNoticeLinksAndNoDismiss(t, notices[0], nil)
	})
}
