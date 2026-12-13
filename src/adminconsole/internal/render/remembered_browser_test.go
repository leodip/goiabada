package render

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRememberedBrowserFormatting(t *testing.T) {
	const (
		lri = "\u2066"
		fsi = "\u2068"
		pdi = "\u2069"
	)

	inLang := func(tag string) context.Context {
		return i18n.WithLocale(context.Background(), true, tag)
	}

	t.Run("name and OS fallbacks vs real and unfamiliar values", func(t *testing.T) {
		en := inLang("en")
		ja := inLang("ja")
		ar := inLang("ar")

		assert.Equal(t, "Chrome 131", RememberedBrowserName(en, "Chrome 131"))
		assert.Equal(t, "Unknown browser", RememberedBrowserName(en, ""))
		assert.Equal(t, "Unknown browser", RememberedBrowserName(en, "   "))
		assert.Equal(t, "Unknown browser", RememberedBrowserName(en, "Unknown"))
		assert.Equal(t, "Unknown Browser", RememberedBrowserName(en, "Unknown Browser"))
		assert.Equal(t, "<script>x</script>", RememberedBrowserName(en, "<script>x</script>"))

		assert.Equal(t, "macOS", RememberedBrowserOS(en, "macOS"))
		assert.Equal(t, "Unknown OS", RememberedBrowserOS(en, ""))
		assert.Equal(t, "Unknown OS", RememberedBrowserOS(en, "\t"))
		assert.Equal(t, "Unknown OS", RememberedBrowserOS(en, "Unknown"))
		assert.Equal(t, "SmartOS", RememberedBrowserOS(en, "SmartOS"))

		assert.Equal(t, "不明なブラウザー", RememberedBrowserName(ja, ""))
		assert.Equal(t, "不明な OS", RememberedBrowserOS(ja, "Unknown"))
		assert.Equal(t, "Chrome 131（macOS）", RememberedBrowserLabel(ja, "Chrome 131", "macOS"))
		assert.Equal(t, "不明なブラウザー（不明な OS）", RememberedBrowserLabel(ja, "", ""))

		assert.Equal(t, lri+"Chrome 131"+pdi+" ("+lri+"Linux (x64)"+pdi+")", RememberedBrowserLabel(ar, "Chrome 131", "Linux (x64)"))
		assert.Equal(t, fsi+"متصفح غير معروف"+pdi+" ("+lri+"macOS"+pdi+")", RememberedBrowserLabel(ar, "Unknown", "macOS"))
		assert.Equal(t, fsi+"متصفح (v2)"+pdi+" ("+fsi+"نظام تشغيل غير معروف"+pdi+")", RememberedBrowserLabel(ar, "متصفح (v2)", ""))
	})

	t.Run("template func map exposes remembered browser formatters", func(t *testing.T) {
		ctx := inLang("ja")
		nameFn, ok := templateFuncMap["RememberedBrowserName"].(func(context.Context, string) string)
		require.True(t, ok)
		osFn, ok := templateFuncMap["RememberedBrowserOS"].(func(context.Context, string) string)
		require.True(t, ok)
		labelFn, ok := templateFuncMap["RememberedBrowserLabel"].(func(context.Context, string, string) string)
		require.True(t, ok)

		assert.Equal(t, "不明なブラウザー", nameFn(ctx, "Unknown"))
		assert.Equal(t, "不明な OS", osFn(ctx, ""))
		assert.Equal(t, "Firefox 132（Linux）", labelFn(ctx, "Firefox 132", "Linux"))
	})

	t.Run("RememberedBrowserInfos preserves API order and nullable LastUsedAt", func(t *testing.T) {
		t1 := time.Date(2026, 9, 16, 10, 0, 0, 0, time.UTC)
		t2 := time.Date(2026, 9, 17, 11, 30, 0, 0, time.UTC)
		exp1 := time.Date(2026, 10, 16, 10, 0, 0, 0, time.UTC)
		t0 := time.Date(2026, 9, 15, 8, 0, 0, 0, time.UTC)
		exp0 := time.Date(2026, 10, 15, 8, 0, 0, 0, time.UTC)

		infos := RememberedBrowserInfos([]api.RememberedBrowserResponse{
			{ManagementID: "0123456789abcdef0123456789abcdef", BrowserName: "Chrome 131", BrowserOS: "macOS", CreatedAt: t1, LastUsedAt: &t2, ExpiresAt: exp1},
			{ManagementID: "fedcba9876543210fedcba9876543210", BrowserName: "Firefox 132", BrowserOS: "Linux", CreatedAt: t0, LastUsedAt: nil, ExpiresAt: exp0},
		})
		require.Len(t, infos, 2)
		assert.Equal(t, "0123456789abcdef0123456789abcdef", infos[0].ManagementID)
		assert.Equal(t, t1, infos[0].CreatedAt)
		require.NotNil(t, infos[0].LastUsedAt)
		assert.Equal(t, t2, *infos[0].LastUsedAt)
		assert.Equal(t, exp1, infos[0].ExpiresAt)

		assert.Equal(t, "fedcba9876543210fedcba9876543210", infos[1].ManagementID)
		assert.Nil(t, infos[1].LastUsedAt)
	})
}

func TestIsPageStopAPIError(t *testing.T) {
	t.Parallel()

	stopErrors := []struct {
		name string
		err  error
	}{
		{"401 invalid token", &apiclient.APIError{StatusCode: http.StatusUnauthorized, Code: "INVALID_TOKEN"}},
		{"401 step up", &apiclient.APIError{StatusCode: http.StatusUnauthorized, Code: "INSUFFICIENT_USER_AUTHENTICATION"}},
		{"403 insufficient scope", &apiclient.APIError{StatusCode: http.StatusForbidden, Code: "INSUFFICIENT_SCOPE"}},
		{"403 manage scope required", &apiclient.APIError{StatusCode: http.StatusForbidden, Code: "MANAGE_SCOPE_REQUIRED"}},
		{"404 not found", &apiclient.APIError{StatusCode: http.StatusNotFound, Code: "NOT_FOUND"}},
	}
	for _, tc := range stopErrors {
		t.Run("stop/"+tc.name, func(t *testing.T) {
			t.Parallel()
			assert.True(t, IsPageStopAPIError(tc.err))
		})
	}

	sectionErrors := []struct {
		name string
		err  error
	}{
		{"500 internal error", &apiclient.APIError{StatusCode: http.StatusInternalServerError, Code: "INTERNAL_SERVER_ERROR"}},
		{"503 unavailable", &apiclient.APIError{StatusCode: http.StatusServiceUnavailable, Code: "SERVICE_UNAVAILABLE"}},
		{"400 bad request", &apiclient.APIError{StatusCode: http.StatusBadRequest, Code: "VALIDATION_ERROR"}},
		{"429 rate limited", &apiclient.APIError{StatusCode: http.StatusTooManyRequests, Code: "TOO_MANY_REQUESTS"}},
		{"403 other code", &apiclient.APIError{StatusCode: http.StatusForbidden, Code: "FORBIDDEN"}},
		{"transport error", errors.New("connection refused")},
	}
	for _, tc := range sectionErrors {
		t.Run("independent/"+tc.name, func(t *testing.T) {
			t.Parallel()
			assert.False(t, IsPageStopAPIError(tc.err))
		})
	}
}
