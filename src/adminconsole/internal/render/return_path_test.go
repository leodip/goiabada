package render

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSafeReturnPath(t *testing.T) {
	exactMax := "/admin/users?q=" + strings.Repeat("a", MaxReturnPathLen-len("/admin/users?q="))
	tooLong := exactMax + "a"

	testCases := []struct {
		name string
		raw  string
		want string
	}{
		{"root", "/", "/"},
		{"admin page", "/admin/users/7/authentication", "/admin/users/7/authentication"},
		{"admin page with query", "/admin/users?page=2&query=a%26b", "/admin/users?page=2&query=a%26b"},
		{"account page", "/account/profile", "/account/profile"},
		{"exact length bound", exactMax, exactMax},
		{"over length bound", tooLong, ""},
		{"empty", "", ""},
		{"relative without leading slash", "admin/users", ""},
		{"external https", "https://evil.example/admin", ""},
		{"external http", "http://evil.example/admin", ""},
		{"javascript scheme", "javascript:alert(1)", ""},
		{"protocol-relative", "//evil.example/admin", ""},
		{"backslash", `/\evil.example/admin`, ""},
		{"encoded slash creating empty segment", "/%2f/evil.example", ""},
		{"dot segment", "/admin/./users", ""},
		{"dot-dot traversal", "/admin/../account/profile", ""},
		{"fragment", "/admin/users#section", ""},
		{"CRLF injection", "/admin/users\r\nSet-Cookie: a=b", ""},
		{"NUL byte", "/admin/users\x00", ""},
		{"unauthorized exact", "/unauthorized", ""},
		{"unauthorized with query", "/unauthorized?return_to=%2Fadmin", ""},
		{"auth logout", "/auth/logout", ""},
		{"auth sign-in-again", "/auth/sign-in-again", ""},
		{"auth session-ended", "/auth/session-ended", ""},
		{"auth callback", "/auth/callback", ""},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, SafeReturnPath(tc.raw))
		})
	}
}

func TestUnauthorizedAndSessionEndedURLs(t *testing.T) {
	assert.Equal(t, "/unauthorized?return_to=%2Fadmin%2Fusers%3Fpage%3D2", UnauthorizedURL("/admin/users?page=2"))
	assert.Equal(t, "/unauthorized", UnauthorizedURL("https://evil.example/admin"))
	assert.Equal(t, "/unauthorized", UnauthorizedURL(""))

	assert.Equal(t, "/auth/session-ended?return_to=%2Fadmin%2Fusers%3Fpage%3D2", SessionEndedURL("/admin/users?page=2"))
	assert.Equal(t, "/auth/session-ended", SessionEndedURL("//evil.example/admin"))
	assert.Equal(t, "/auth/session-ended", SessionEndedURL("/auth/logout"))
}

func TestReturnPathFromRequest(t *testing.T) {
	t.Run("GET uses request path and query", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "https://console.example.test/admin/users?page=2", nil)
		req.Header.Set("Referer", "https://console.example.test/admin/clients")
		assert.Equal(t, "/admin/users?page=2", ReturnPathFromRequest(req))
	})

	t.Run("POST uses same-origin Referer page", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "https://console.example.test/admin/users/7/export", nil)
		req.Header.Set("Referer", "https://console.example.test/admin/users/7/details")
		assert.Equal(t, "/admin/users/7/details", ReturnPathFromRequest(req))
	})

	t.Run("POST ignores cross-origin Referer", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "https://console.example.test/admin/clients/7/settings", nil)
		req.Header.Set("Referer", "https://evil.example/admin/users")
		assert.Equal(t, "/admin/clients/7/settings", ReturnPathFromRequest(req))
	})

	t.Run("POST on /auth/logout drops disallowed path", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "https://console.example.test/auth/logout", nil)
		assert.Empty(t, ReturnPathFromRequest(req))
	})
}
