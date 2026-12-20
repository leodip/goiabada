package renderintegration

import (
	"html"
	"strings"
	"testing"

	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
)

func TestRender_AdminUsersEmail_SelfService(t *testing.T) {
	for _, smtp := range []bool{true, false} {
		out := renderPageAt(t, "/admin/users/42/email", "/layouts/menu_layout.html", "/admin_users_email.html", map[string]any{
			"user":      &api.UserResponse{ID: 42, Subject: "me", Email: "me@example.com", EmailVerified: true},
			"callerCan": api.UserCallerCanResponse{Change: true},
		}, map[string]any{"sub": "me"}, "en", smtp)
		assert.Contains(t, out, `<bdi dir="ltr">me@example.com</bdi></dd>`)
		assert.Contains(t, out, `<dd>Yes</dd>`)
		assert.Contains(t, out, "Use Account to change your own email address")
		assert.Contains(t, out, `<form method="post" action="/auth/account/email">`)
		assert.Contains(t, out, `name="return_to" value="/admin/users/42/email"`)
		assert.NotContains(t, out, `href="/account/email"`)
		assert.NotContains(t, out, `href="/account/email-verification"`)
		assert.NotContains(t, out, `name="emailVerified"`)
		assert.NotContains(t, out, `id="btnSave"`)
	}

	out := renderPageAt(t, "/admin/users/42/email", "/layouts/menu_layout.html", "/admin_users_email.html", map[string]any{
		"user":      &api.UserResponse{ID: 42, Subject: "me", Username: "adminnomail", Email: ""},
		"callerCan": api.UserCallerCanResponse{Change: true},
	}, map[string]any{"sub": "me"}, "en", true)
	assert.Contains(t, out, `<dd class="break-words"><span class="text-ink-muted">Not set</span></dd>`)
	assert.NotContains(t, out, `<bdi dir="ltr"></bdi>`)
}

func TestRender_AdminUsersEmail_SelectiveWarning(t *testing.T) {
	for _, due := range []bool{true, false} {
		out := renderPageWithPolicy(t, sharedRenderer, "/admin/users/42/email", "/layouts/menu_layout.html", "/admin_users_email.html", map[string]any{
			"user":              &api.UserResponse{ID: 42, Subject: "other", Email: "other@example.com"},
			"callerCan":         api.UserCallerCanResponse{Change: true, CredentialVerificationRequired: due},
			"verifyCredentials": due,
		}, map[string]any{"sub": "me", "amr": []string{"pwd", "remembered_browser"}}, "openid authserver:manage", "en",
			&api.PublicSettingsResponse{AppName: "Test"}, "selective")
		assert.Equal(t, due, strings.Contains(out, `action="/auth/verify"`))
		assert.Contains(t, out, `name="emailVerified"`)
	}
}

// A user's Email tab in the admin console shows a discreet read-only notice above the form while a
// self-service email change is pending, naming the pending address and saying that saving the form
// discards it, with no confirm or cancel action (#947 decision 11).
func TestRender_AdminUsersEmail_PendingChange(t *testing.T) {
	baseBind := func(pendingEmail string) map[string]interface{} {
		return map[string]interface{}{
			"user":          &api.UserResponse{ID: 42, Email: "current@example.com", EmailVerified: true, PendingEmail: pendingEmail},
			"callerCan":     api.UserCallerCanResponse{Change: true},
			"email":         "current@example.com",
			"emailVerified": true,
			"pendingEmail":  pendingEmail,
			"page":          "1",
			"query":         "",
		}
	}

	t.Run("with a pending change draws a read-only notice above the form naming the pending address", func(t *testing.T) {
		out := html.UnescapeString(renderMenuPageIn(t, "/admin_users_email.html", baseBind("pending@example.com"), "en", true))

		noticeText := "A change to pending@example.com is pending. Saving this form discards it."
		assert.Contains(t, out, `<div class="notice notice-note">`)
		assert.Contains(t, out, noticeText)
		noticePos := strings.Index(out, noticeText)
		emailFieldPos := strings.Index(out, `id="email"`)
		assert.Greater(t, noticePos, -1)
		assert.Greater(t, emailFieldPos, noticePos, "the pending notice sits above the form fields")

		// Read-only: no confirm or cancel action on the tab, only the existing Save button.
		assert.NotContains(t, out, "Cancel change")
		assert.NotContains(t, out, "/account/email-cancel-pending")
		assert.NotContains(t, out, "/account/email-verification")
		assert.Contains(t, out, `id="btnSave"`)
	})

	t.Run("without a pending change draws no pending notice", func(t *testing.T) {
		out := html.UnescapeString(renderMenuPageIn(t, "/admin_users_email.html", baseBind(""), "en", true))

		assert.NotContains(t, out, "notice-note")
		assert.NotContains(t, out, "Saving this form discards it.")
	})

	t.Run("keeps the pending notice above a refused form", func(t *testing.T) {
		bind := baseBind("pending@example.com")
		bind["email"] = "taken@example.com"
		bind["error"] = "This email address is already registered"
		out := html.UnescapeString(renderMenuPageIn(t, "/admin_users_email.html", bind, "en", true))

		assert.Contains(t, out, "A change to pending@example.com is pending. Saving this form discards it.")
		assert.Contains(t, out, `id="email-error">This email address is already registered</p>`)
	})

	t.Run("isolates the pending address left to right in Arabic", func(t *testing.T) {
		out := html.UnescapeString(renderMenuPageIn(t, "/admin_users_email.html", baseBind("pending@example.com"), "ar", true))

		assert.Contains(t, out, `<div class="notice notice-note">`)
		assert.Contains(t, out, consoleLRI+"pending@example.com"+consolePDI)
	})

	t.Run("renders the pending notice in every built-in language without leaking keys", func(t *testing.T) {
		for _, tag := range i18n.CatalogTags() {
			t.Run(tag, func(t *testing.T) {
				out := html.UnescapeString(renderMenuPageIn(t, "/admin_users_email.html", baseBind("pending@example.com"), tag, true))
				assert.Contains(t, out, `<div class="notice notice-note">`)
				assert.Contains(t, out, "pending@example.com")
			})
		}
	})
}

func TestRender_AdminUsersEmail_CheckboxRowNamesOnlyItsVisibleLabel(t *testing.T) {
	for _, checked := range []bool{true, false} {
		out := renderMenuPageIn(t, "/admin_users_email.html", map[string]interface{}{
			"user":          &api.UserResponse{ID: 42, Email: "current@example.com", EmailVerified: checked},
			"callerCan":     api.UserCallerCanResponse{Change: true},
			"email":         "current@example.com",
			"emailVerified": checked,
			"page":          "1",
			"query":         "",
		}, "en", true)

		assertCheckRow(t, out, checkRowWant{
			inputID:   "emailVerified",
			name:      "emailVerified",
			checked:   checked,
			labelID:   "emailVerifiedLabel",
			labelText: "Email verified",
			describedBy: []checkRowDescription{{
				id:    "emailVerifiedHint",
				class: "field-hint",
				text:  "Whether the user has shown they own this address. Clients receive it in the email_verified claim.",
			}},
		})
	}
}

func TestRender_AdminUsersEmail_RemoveFormVisibility(t *testing.T) {
	for _, tc := range []struct {
		name       string
		mode       string
		collection string
		user       *api.UserResponse
		wantForm   bool
	}{
		{
			name:       "username optional disabled user without username renders remove form",
			mode:       "username",
			collection: "optional",
			user:       &api.UserResponse{ID: 42, Subject: "other", Email: "alice@example.com", Username: "", Enabled: false},
			wantForm:   true,
		},
		{
			name:       "username optional user with username renders remove form",
			mode:       "username",
			collection: "optional",
			user:       &api.UserResponse{ID: 42, Subject: "other", Email: "alice@example.com", Username: "alice", Enabled: true},
			wantForm:   true,
		},
		{
			name:       "username optional enabled user without username hides remove form",
			mode:       "username",
			collection: "optional",
			user:       &api.UserResponse{ID: 42, Subject: "other", Email: "alice@example.com", Username: "", Enabled: true},
			wantForm:   false,
		},
		{
			name:       "username required hides remove form even with username",
			mode:       "username",
			collection: "required",
			user:       &api.UserResponse{ID: 42, Subject: "other", Email: "alice@example.com", Username: "alice", Enabled: true},
			wantForm:   false,
		},
		{
			name:       "email required hides remove form even with username",
			mode:       "email",
			collection: "required",
			user:       &api.UserResponse{ID: 42, Subject: "other", Email: "alice@example.com", Username: "alice", Enabled: true},
			wantForm:   false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			settings := &api.PublicSettingsResponse{
				AppName:          "Test",
				SMTPEnabled:      true,
				SignInIdentifier: tc.mode,
				EmailCollection:  tc.collection,
			}
			out := renderPageWith(t, "/admin/users/42/email", "/layouts/menu_layout.html", "/admin_users_email.html", map[string]any{
				"user":          tc.user,
				"callerCan":     api.UserCallerCanResponse{Change: true},
				"email":         tc.user.Email,
				"emailVerified": tc.user.EmailVerified,
				"page":          "1",
				"query":         "",
			}, map[string]any{"sub": "me"}, "en", settings)

			assert.Equal(t, tc.wantForm, strings.Contains(out, `name="confirmRemoval"`), "confirmRemoval checkbox visibility")
			assert.Equal(t, tc.wantForm, strings.Contains(out, `name="remove" value="yes"`), "remove submit button visibility")
		})
	}
}
