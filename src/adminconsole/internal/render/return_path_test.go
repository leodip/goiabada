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

func TestSafeStepUpReturnPath(t *testing.T) {
	exactMax := "/admin/users/" + strings.Repeat("a", MaxReturnPathLen-len("/admin/users/")-len("?signed_in_again=1"))
	tooLong := exactMax + "a"

	testCases := []struct {
		name string
		raw  string
		want string
	}{
		{"root", "/", "/"},
		{"account data", "/account/data", "/account/data"},
		{"admin user details", "/admin/users/7/details", "/admin/users/7/details"},
		{"admin sign-in methods settings GET page", "/admin/settings/sign-in-methods", "/admin/settings/sign-in-methods"},
		{"admin remember browser settings GET page", "/admin/settings/remember-browser", "/admin/settings/remember-browser"},
		{"admin send test email GET page", "/admin/settings/email/send-test-email", "/admin/settings/email/send-test-email"},
		{"admin resource add users GET page", "/admin/resources/2/users-with-permission/add/5", "/admin/resources/2/users-with-permission/add/5"},
		{"admin email template editor GET page", "/admin/settings/email/templates/verification_code/pt-BR", "/admin/settings/email/templates/verification_code/pt-BR"},
		{"exact 512-byte bound including signed_in_again=1", exactMax, exactMax},
		{"one byte over 512-byte bound with signed_in_again=1", tooLong, ""},
		{"arbitrary query rejected", "/account/data?foo=bar", ""},
		{"signed_in_again query rejected by path validator", "/account/data?signed_in_again=1", ""},
		{"non-root trailing slash rejected", "/account/data/", ""},
		{"percent encoding rejected", "/admin/users/%37/details", ""},
		{"external URL rejected", "https://evil.example/account/data", ""},
		{"protocol-relative rejected", "//evil.example/account/data", ""},
		{"backslash rejected", `/\evil.example/account/data`, ""},
		{"dot-dot rejected", "/admin/../account/data", ""},
		{"auth route rejected", "/auth/logout", ""},
		{"unauthorized route rejected", "/unauthorized", ""},
		{"account deleted rejected", "/account/deleted", ""},
		{"email cancel pending rejected", "/account/email-cancel-pending", ""},
		{"email send verification rejected", "/account/email-send-verification", ""},
		{"role permissions confirm rejected", "/admin/roles/5/permissions/confirm", ""},
		{"sign-in methods confirm rejected", "/admin/settings/sign-in-methods/confirm", ""},
		{"remember browser confirm rejected", "/admin/settings/remember-browser/confirm", ""},
		{"admin user export POST route rejected", "/admin/users/7/export", ""},
		{"key rotation POST route rejected", "/admin/settings/keys/rotate", ""},
		{"key revocation POST route rejected", "/admin/settings/keys/revoke", ""},
		{"email template send-test POST route rejected", "/admin/settings/email/templates/verify_email/en/send-test", ""},
		{"email template reset POST route rejected", "/admin/settings/email/templates/verify_email/en/reset", ""},
		{"email template preview POST route rejected", "/admin/settings/email/templates/verify_email/en/preview", ""},
		{"email template preview-frame POST route rejected", "/admin/settings/email/templates/verify_email/en/preview-frame", ""},
		{"account remembered browser forget POST route rejected", "/account/sessions/remembered-browsers/forget", ""},
		{"account remembered browsers forget-all POST route rejected", "/account/sessions/remembered-browsers/forget-all", ""},
		{"admin user remembered browser forget POST route rejected", "/admin/users/7/sessions/remembered-browsers/forget", ""},
		{"admin user remembered browsers forget-all POST route rejected", "/admin/users/7/sessions/remembered-browsers/forget-all", ""},
		{"client user sessions delete POST route rejected", "/admin/clients/3/user-sessions/delete", ""},
		{"new user defaults POST route rejected", "/admin/settings/new-user-defaults", ""},
		{"brand asset upload POST route rejected", "/admin/settings/branding/assets/logo", ""},
		{"brand palette check POST route rejected", "/admin/settings/branding/palette-check", ""},
		{"brand make default POST route rejected", "/admin/settings/branding/4/make-default", ""},
		{"legal document publish POST route rejected", "/admin/legal-documents/4/publish", ""},
		{"legal document retire POST route rejected", "/admin/legal-documents/4/retire", ""},
		{"legal document restore POST route rejected", "/admin/legal-documents/4/restore", ""},
		{"legal document preview POST route rejected", "/admin/legal-documents/preview", ""},
		{"validate permission POST route rejected", "/admin/resources/validate-permission", ""},
		{"group attribute remove POST route rejected", "/admin/groups/2/attributes/remove/9", ""},
		{"group member remove POST route rejected", "/admin/groups/2/members/remove/9", ""},
		{"role user remove POST route rejected", "/admin/roles/2/users/remove/9", ""},
		{"user attribute remove POST route rejected", "/admin/users/2/attributes/remove/9", ""},
		{"resource users-with-permission add POST route rejected", "/admin/resources/2/users-with-permission/add/9/5", ""},
		{"resource users-with-permission remove POST route rejected", "/admin/resources/2/users-with-permission/remove/9/5", ""},
		{"resource groups-with-permission add POST route rejected", "/admin/resources/2/groups-with-permission/add/9/5", ""},
		{"resource groups-with-permission remove POST route rejected", "/admin/resources/2/groups-with-permission/remove/9/5", ""},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, SafeStepUpReturnPath(tc.raw))
		})
	}
}

func TestSafeStepUpReturnTarget(t *testing.T) {
	exactMax := "/admin/users/" + strings.Repeat("a", MaxReturnPathLen-len("/admin/users/")-len("?signed_in_again=1")) + "?signed_in_again=1"
	tooLong := "/admin/users/" + strings.Repeat("a", MaxReturnPathLen-len("/admin/users/")-len("?signed_in_again=1")+1) + "?signed_in_again=1"

	testCases := []struct {
		name string
		raw  string
		want string
	}{
		{"canonical path alone", "/account/data", "/account/data"},
		{"canonical path with signed_in_again=1", "/account/data?signed_in_again=1", "/account/data?signed_in_again=1"},
		{"exact 512-byte bound", exactMax, exactMax},
		{"over 512-byte bound", tooLong, ""},
		{"extra arbitrary query rejected", "/account/data?signed_in_again=1&next=evil", ""},
		{"other query rejected", "/account/data?foo=1", ""},
		{"confirmation target rejected", "/admin/roles/5/permissions/confirm?signed_in_again=1", ""},
		{"auth target rejected", "/auth/logout?signed_in_again=1", ""},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, SafeStepUpReturnTarget(tc.raw))
		})
	}
}
