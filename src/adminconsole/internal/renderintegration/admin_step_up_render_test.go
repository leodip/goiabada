package renderintegration

import (
	"html"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminclienthandlers"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminrolehandlers"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminsettingshandlers"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/identity"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Returning to an admin page after step-up (?signed_in_again=1) draws the shared localized
// step-up notice banner while keeping destructive/secret confirmations intact, secret fields empty,
// and role permission drafts discarded (#1171 decisions 5 and 6).
func TestRender_AdminStepUp_ReturnPages(t *testing.T) {
	const englishNotice = "You've signed in again. If you had unsaved changes, re-enter them and save."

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

func TestRender_ProfileAdvanceVerificationBanner(t *testing.T) {
	recentAuth := float64(time.Now().Add(-time.Minute).Unix())
	skippedClaims := map[string]any{
		"sub":       "me",
		"amr":       []string{"pwd", "remembered_browser"},
		"auth_time": recentAuth,
	}

	t.Run("account profile draws banner only when username sign-in is active", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			mode       string
			collection string
			want       bool
		}{
			{"email_or_username", identity.Mixed, identity.Optional, true},
			{"username", identity.Username, identity.None, true},
			{"email", identity.Email, identity.Required, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				out := renderPageWithPolicy(t, sharedRenderer, "/account/profile", "/layouts/menu_layout.html", "/account_profile.html", map[string]any{
					"user": &api.UserResponse{ID: 7, Subject: "me", Username: "alice", Email: "alice@example.com"},
				}, skippedClaims, "openid authserver:manage-account", "en",
					&api.PublicSettingsResponse{AppName: "Test", SignInIdentifier: tc.mode, EmailCollection: tc.collection}, "trust")
				assert.Equal(t, tc.want, strings.Contains(out, `action="/auth/verify"`))
				if tc.want {
					assert.Contains(t, out, `name="return_to" value="/account/profile"`)
				}
			})
		}
	})

	t.Run("admin user profile draws selective banner when username sign-in is active and verification is due", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			mode       string
			collection string
			due        bool
			want       bool
		}{
			{"username mode with verification due", identity.Username, identity.Optional, true, true},
			{"email_or_username mode with verification due", identity.Mixed, identity.Optional, true, true},
			{"username mode without verification due", identity.Username, identity.Optional, false, false},
			{"email mode with verification due", identity.Email, identity.Required, true, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				out := renderPageWithPolicy(t, sharedRenderer, "/admin/users/42/profile", "/layouts/menu_layout.html", "/admin_users_profile.html", map[string]any{
					"user":              &api.UserResponse{ID: 42, Subject: "other", Username: "bob", Email: "bob@example.com"},
					"callerCan":         api.UserCallerCanResponse{Change: true, CredentialVerificationRequired: tc.due},
					"verifyCredentials": tc.due,
				}, skippedClaims, "openid authserver:manage", "en",
					&api.PublicSettingsResponse{AppName: "Test", SignInIdentifier: tc.mode, EmailCollection: tc.collection}, "selective")
				assert.Equal(t, tc.want, strings.Contains(out, `action="/auth/verify"`))
				if tc.want {
					assert.Contains(t, out, `name="return_to" value="/admin/users/42/profile"`)
				}
			})
		}
	})
}
