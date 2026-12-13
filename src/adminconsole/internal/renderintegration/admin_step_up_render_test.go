package renderintegration

import (
	"html"
	"regexp"
	"testing"

	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminclienthandlers"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminrolehandlers"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminsettingshandlers"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/core/api"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Returning to an admin page after step-up (?signed_in_again=1) draws the shared localized
// step-up notice banner while keeping destructive/secret confirmations intact, secret fields empty,
// and role permission drafts discarded (#1171 decisions 5 and 6).
func TestRender_AdminStepUp_ReturnPages(t *testing.T) {
	const englishNotice = "You've signed in again. Review the current details, re-enter any changes, and submit the action again."

	settings := deletionOn(true)

	t.Run("client authentication keeps confirm dialogs and shows signed-in-again banner", func(t *testing.T) {
		client := adminclienthandlers.ClientAuthentication{
			ClientID:         7,
			ClientIdentifier: "portal",
			IsPublic:         false,
			ClientSecret:     "stored-secret-value",
		}
		out := html.UnescapeString(renderPageWith(t, "/admin/clients/7/authentication?signed_in_again=1",
			"/layouts/menu_layout.html", "/admin_clients_authentication.html",
			map[string]interface{}{
				"client":       client,
				"storedClient": client,
				"callerCan":    api.ClientCallerCanResponse{Change: true, ReadOrReplaceSecret: true},
			}, nil, "en", settings))

		assert.Contains(t, out, `<div class="notice notice-positive mb-6" role="status">`)
		assert.Contains(t, out, englishNotice)
		assert.Contains(t, out, `data-confirm-dialog`, "confirmation dialog wiring stays intact on return")
	})

	t.Run("user authentication renders empty password input, confirm dialog, and signed-in-again banner", func(t *testing.T) {
		user := &api.UserResponse{
			ID:         7,
			Email:      "user@example.com",
			OTPEnabled: true,
		}
		out := html.UnescapeString(renderPageWith(t, "/admin/users/7/authentication?signed_in_again=1",
			"/layouts/menu_layout.html", "/admin_users_authentication.html",
			map[string]interface{}{
				"user":          user,
				"callerCan":     api.UserCallerCanResponse{Change: true},
				"otpEnabled":    true,
				"passwordRules": "At least 8 characters.",
			}, nil, "en", settings))

		assert.Contains(t, out, `<div class="notice notice-positive mb-6" role="status">`)
		assert.Contains(t, out, englishNotice)
		pwInput := regexp.MustCompile(`<input [^>]*name="newPassword"[^>]*>`).FindString(out)
		require.NotEmpty(t, pwInput, "newPassword input renders")
		assert.Contains(t, pwInput, `value=""`, "password input is empty on GET return")
		assert.Contains(t, out, `data-confirm-dialog`)
	})

	t.Run("role permissions tab shows signed-in-again banner with no restored confirmation draft", func(t *testing.T) {
		out := html.UnescapeString(renderPageWith(t, "/admin/roles/5/permissions?signed_in_again=1",
			"/layouts/menu_layout.html", "/admin_roles_permissions.html",
			map[string]interface{}{
				"role": adminrolehandlers.RolePermissionsDisplay{
					RoleID:         5,
					RoleIdentifier: "support",
				},
				"callerCan":         api.RoleCallerCanResponse{Change: true},
				"granted":           []adminrolehandlers.GrantedPermission{},
				"resources":         []render.Choice{},
				"draftExpired":      false,
				"roleCreated":       false,
				"savedSuccessfully": false,
			}, nil, "en", settings))

		assert.Contains(t, out, `<div class="notice notice-positive mb-6" role="status">`)
		assert.Contains(t, out, englishNotice)
		assert.NotContains(t, out, "/permissions/confirm?draft=")
	})

	t.Run("email settings renders empty SMTP password box and signed-in-again banner", func(t *testing.T) {
		out := html.UnescapeString(renderPageWith(t, "/admin/settings/email?signed_in_again=1",
			"/layouts/menu_layout.html", "/admin_settings_email.html",
			map[string]interface{}{
				"settings": adminsettingshandlers.SettingsEmailGet{
					SMTPEnabled:     true,
					SMTPHost:        "smtp.example.com",
					SMTPPort:        587,
					SMTPEncryption:  "starttls",
					HasSMTPPassword: true,
					SavedSMTPHost:   "smtp.example.com",
				},
			}, nil, "en", settings))

		assert.Contains(t, out, `<div class="notice notice-positive mb-6" role="status">`)
		assert.Contains(t, out, englishNotice)
		pwInput := regexp.MustCompile(`<input [^>]*name="password"[^>]*>`).FindString(out)
		require.NotEmpty(t, pwInput, "SMTP password input renders")
		assert.Contains(t, pwInput, `value=""`, "SMTP password box is empty on GET return")
	})

	t.Run("turnstile settings renders empty secret key box and signed-in-again banner", func(t *testing.T) {
		out := html.UnescapeString(renderPageWith(t, "/admin/settings/turnstile?signed_in_again=1",
			"/layouts/menu_layout.html", "/admin_settings_turnstile.html",
			map[string]interface{}{
				"settings": adminsettingshandlers.SettingsTurnstile{
					TurnstileEnabled:      true,
					TurnstileSiteKey:      "0x4AAAAAA-site",
					HasTurnstileSecretKey: true,
					SavedTurnstileEnabled: true,
				},
				"authServerHost": "sso.example.com",
			}, nil, "en", settings))

		assert.Contains(t, out, `<div class="notice notice-positive mb-6" role="status">`)
		assert.Contains(t, out, englishNotice)
		secretInput := regexp.MustCompile(`<input [^>]*name="turnstileSecretKey"[^>]*>`).FindString(out)
		require.NotEmpty(t, secretInput, "Turnstile secret key input renders")
		assert.Contains(t, secretInput, `value=""`, "Turnstile secret key box is empty on GET return")
	})

	t.Run("RTL Arabic renders localized banner with dir=rtl on admin page", func(t *testing.T) {
		client := adminclienthandlers.ClientAuthentication{
			ClientID:         7,
			ClientIdentifier: "portal",
			IsPublic:         false,
		}
		out := html.UnescapeString(renderPageWith(t, "/admin/clients/7/authentication?signed_in_again=1",
			"/layouts/menu_layout.html", "/admin_clients_authentication.html",
			map[string]interface{}{
				"client":       client,
				"storedClient": client,
				"callerCan":    api.ClientCallerCanResponse{Change: true, ReadOrReplaceSecret: true},
			}, nil, "ar", settings))

		assert.Contains(t, out, `dir="rtl"`)
		assert.Contains(t, out, `<div class="notice notice-positive mb-6" role="status">`)
		assert.NotContains(t, out, englishNotice, "Arabic page must draw translated banner, not English")
	})
}
