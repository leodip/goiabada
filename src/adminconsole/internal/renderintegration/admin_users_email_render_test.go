package renderintegration

import (
	"html"
	"strings"
	"testing"

	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
)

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
