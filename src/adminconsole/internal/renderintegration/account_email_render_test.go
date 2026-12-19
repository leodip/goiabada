package renderintegration

import (
	"html"
	"strings"
	"testing"

	"github.com/leodip/goiabada/core/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Account > Email draws its form while SMTP is on, shows a pending change above its form with a
// link to Email verification, and with SMTP off shows the current address and a sentence with no
// form -- naming a change already pending beside a Cancel change button and no link (#947 decisions
// 2, 10 and 16).
func TestRender_AccountEmail_States(t *testing.T) {
	t.Run("SMTP on with a pending change draws the pending notice and link above the form", func(t *testing.T) {
		out := html.UnescapeString(renderMenuPageIn(t, "/account_email.html", map[string]interface{}{
			"accountEmail":      "old@example.com",
			"email":             "old@example.com",
			"emailConfirmation": "",
			"pendingEmail":      "new@example.com",
			"smtpEnabled":       true,
		}, "en", true))

		assert.Contains(t, out, "A change to new@example.com is pending. Enter the code sent to it to confirm.")
		assert.Contains(t, out, `<a class="text-link" href="/account/email-verification">Email verification</a>`)
		assert.Contains(t, out, `action="/account/email"`)
		assert.Contains(t, out, `id="email"`)
		assert.Contains(t, out, `id="currentPassword"`)
		assert.NotContains(t, out, `action="/account/email-cancel-pending"`)
	})

	t.Run("SMTP off with no pending change shows the address and sentence with no form", func(t *testing.T) {
		out := html.UnescapeString(renderMenuPageIn(t, "/account_email.html", map[string]interface{}{
			"accountEmail": "old@example.com",
			"email":        "old@example.com",
			"smtpEnabled":  false,
		}, "en", false))

		assert.Contains(t, out, `<bdi dir="ltr">old@example.com</bdi>`)
		assert.Contains(t, out, "This server can't send email, so only an administrator can change your email address.")
		assert.NotContains(t, out, `id="email"`)
		assert.NotContains(t, out, `id="emailConfirmation"`)
		assert.NotContains(t, out, `id="currentPassword"`)
		assert.NotContains(t, out, "Change email")
		assert.NotContains(t, out, `action="/account/email-cancel-pending"`)
		assert.NotContains(t, out, `href="/account/email-verification"`)
	})

	t.Run("SMTP off with a pending change names it beside Cancel change and no link", func(t *testing.T) {
		out := html.UnescapeString(renderMenuPageIn(t, "/account_email.html", map[string]interface{}{
			"accountEmail": "old@example.com",
			"email":        "old@example.com",
			"pendingEmail": "new@example.com",
			"smtpEnabled":  false,
		}, "en", false))

		assert.Contains(t, out, `<bdi dir="ltr">old@example.com</bdi>`)
		assert.Contains(t, out, "This server can't send email, so only an administrator can change your email address.")
		assert.Contains(t, out, "A change to new@example.com is pending, but it can't be confirmed while this server can't send email.")
		assert.Contains(t, out, `action="/account/email-cancel-pending"`)
		assert.Contains(t, out, `name="returnTo" value="/account/email"`)
		assert.Contains(t, out, `>Cancel change</button>`)
		assert.NotContains(t, out, `href="/account/email-verification"`)
		assert.NotContains(t, out, `id="email"`)
	})

	t.Run("cancellation flash draws the cancelled notice", func(t *testing.T) {
		out := html.UnescapeString(renderMenuPageIn(t, "/account_email.html", map[string]interface{}{
			"accountEmail":         "old@example.com",
			"email":                "old@example.com",
			"emailChangeCancelled": true,
			"smtpEnabled":          false,
		}, "en", false))

		assert.Contains(t, out, "Email change cancelled.")
	})

	t.Run("email removal confirmation renders inside the panel with its icon and removal wording", func(t *testing.T) {
		for _, smtp := range []bool{true, false} {
			settings := &api.PublicSettingsResponse{
				AppName: "Test", SMTPEnabled: smtp,
				SignInIdentifier: "username", EmailCollection: "optional",
			}
			out := html.UnescapeString(renderPageWith(t, "/account/email", "/layouts/menu_layout.html", "/account_email.html", map[string]interface{}{
				"accountUsername": "alice",
				"accountEmail":    "",
				"email":           "",
				"emailRemoved":    true,
				"smtpEnabled":     smtp,
			}, nil, "en", settings))

			panelPos := strings.Index(out, `class="panel-body stacked"`)
			noticePos := strings.Index(out, "Email removed.")
			require.Greater(t, panelPos, -1)
			require.Greater(t, noticePos, panelPos, "removal notice must sit inside .panel-body stacked (smtp=%v)", smtp)
			assert.Contains(t, out[panelPos:noticePos], `<svg`, "removal notice must include its standard icon (smtp=%v)", smtp)
			assert.NotContains(t, out, "Email changed.")
		}
	})

	t.Run("identifier error renders inside the remove-email panel with icon, or main panel when form is absent", func(t *testing.T) {
		settings := &api.PublicSettingsResponse{
			AppName: "Test", SMTPEnabled: true,
			SignInIdentifier: "username", EmailCollection: "optional",
		}
		withForm := html.UnescapeString(renderPageWith(t, "/account/email", "/layouts/menu_layout.html", "/account_email.html", map[string]interface{}{
			"accountUsername": "alice",
			"accountEmail":    "alice@example.com",
			"email":           "alice@example.com",
			"identifierError": "That password isn't right.",
			"smtpEnabled":     true,
		}, nil, "en", settings))
		removeFormPos := strings.Index(withForm, `action="/account/email-remove"`)
		errPos := strings.Index(withForm, "That password isn't right.")
		require.Greater(t, removeFormPos, -1)
		require.Greater(t, errPos, removeFormPos, "identifierError must sit inside the remove-email panel")
		assert.Contains(t, withForm[removeFormPos:errPos], `<svg`, "identifierError must include its standard icon")

		withoutForm := html.UnescapeString(renderPageWith(t, "/account/email", "/layouts/menu_layout.html", "/account_email.html", map[string]interface{}{
			"accountUsername": "alice",
			"accountEmail":    "",
			"email":           "",
			"identifierError": "Your email address was already removed.",
			"smtpEnabled":     true,
		}, nil, "en", settings))
		mainPanelPos := strings.Index(withoutForm, `class="panel-body stacked"`)
		fallbackErrPos := strings.Index(withoutForm, "Your email address was already removed.")
		require.Greater(t, mainPanelPos, -1)
		require.Greater(t, fallbackErrPos, mainPanelPos, "fallback identifierError must sit inside main .panel-body stacked")
		assert.Contains(t, withoutForm[mainPanelPos:fallbackErrPos], `<svg`)
	})

	t.Run("account profile username identifierError includes its standard danger icon", func(t *testing.T) {
		settings := &api.PublicSettingsResponse{
			AppName: "Test", SMTPEnabled: true,
			SignInIdentifier: "username", EmailCollection: "optional",
		}
		out := html.UnescapeString(renderPageWith(t, "/account/profile", "/layouts/menu_layout.html", "/account_profile.html", map[string]interface{}{
			"user":            &api.UserResponse{ID: 7, Username: "alice"},
			"identifierError": "That username is already in use.",
		}, nil, "en", settings))
		usernameFormPos := strings.Index(out, `action="/account/username"`)
		errPos := strings.Index(out, "That username is already in use.")
		require.Greater(t, usernameFormPos, -1)
		require.Greater(t, errPos, usernameFormPos)
		assert.Contains(t, out[usernameFormPos:errPos], `<svg`, "account profile identifierError must include its standard icon")
	})

	t.Run("account profile isolates usernameSaved and savedSuccessfully to their own panels and distinguishes headings and buttons", func(t *testing.T) {
		usernameSettings := &api.PublicSettingsResponse{
			AppName: "Test", SMTPEnabled: true,
			SignInIdentifier: "username", EmailCollection: "optional",
		}
		outUsernameSaved := html.UnescapeString(renderPageWith(t, "/account/profile", "/layouts/menu_layout.html", "/account_profile.html", map[string]interface{}{
			"user":          &api.UserResponse{ID: 7, Username: "alice"},
			"usernameSaved": true,
		}, nil, "en", usernameSettings))
		profileFormPos := strings.Index(outUsernameSaved, `id="formAccountProfile"`)
		usernameFormPos := strings.Index(outUsernameSaved, `id="formAccountUsername"`)
		usernameSavedPos := strings.Index(outUsernameSaved, "Username saved.")
		require.Greater(t, profileFormPos, -1)
		require.Greater(t, usernameFormPos, profileFormPos)
		require.Greater(t, usernameSavedPos, usernameFormPos, "usernameSaved must render inside #formAccountUsername")
		assert.Equal(t, 1, strings.Count(outUsernameSaved, "Username saved."))
		assert.Contains(t, outUsernameSaved[usernameFormPos:usernameSavedPos], `<svg`, "usernameSaved notice must include its standard icon")
		assert.NotContains(t, outUsernameSaved[:usernameFormPos], "notice-positive", "usernameSaved must not render inside #formAccountProfile")
		assert.Contains(t, outUsernameSaved[profileFormPos:usernameFormPos], `<h2 class="panel-title">Profile</h2>`)
		assert.Contains(t, outUsernameSaved[profileFormPos:usernameFormPos], `>Save profile</button>`)
		assert.Contains(t, outUsernameSaved[usernameFormPos:], `<h2 class="panel-title">Sign-in username</h2>`)
		assert.Contains(t, outUsernameSaved[usernameFormPos:], `>Save username</button>`)

		outProfileSaved := html.UnescapeString(renderPageWith(t, "/account/profile", "/layouts/menu_layout.html", "/account_profile.html", map[string]interface{}{
			"user":              &api.UserResponse{ID: 7, Username: "alice"},
			"savedSuccessfully": true,
		}, nil, "en", usernameSettings))
		pFormPos := strings.Index(outProfileSaved, `id="formAccountProfile"`)
		uFormPos := strings.Index(outProfileSaved, `id="formAccountUsername"`)
		pSavedPos := strings.Index(outProfileSaved, "Profile saved.")
		require.Greater(t, pFormPos, -1)
		require.Greater(t, uFormPos, pFormPos)
		require.Greater(t, pSavedPos, pFormPos)
		assert.Less(t, pSavedPos, uFormPos, "savedSuccessfully must render inside #formAccountProfile")
		assert.NotContains(t, outProfileSaved[uFormPos:], "notice-positive", "savedSuccessfully must not render inside #formAccountUsername")

		emailOnlySettings := &api.PublicSettingsResponse{
			AppName: "Test", SMTPEnabled: true,
			SignInIdentifier: "email", EmailCollection: "required",
		}
		outFallback := html.UnescapeString(renderPageWith(t, "/account/profile", "/layouts/menu_layout.html", "/account_profile.html", map[string]interface{}{
			"user":          &api.UserResponse{ID: 7, Email: "alice@example.com"},
			"usernameSaved": true,
		}, nil, "en", emailOnlySettings))
		assert.Equal(t, 1, strings.Count(outFallback, "Username saved."), "usernameSaved fallback must render once in email-only mode")
		assert.Equal(t, 1, strings.Count(outFallback, `id="account-username-saved"`))
		assert.NotContains(t, outFallback, `<h2 class="panel-title">Profile</h2>`, "single-card email mode omits redundant Profile h2")
	})
}

// Account > Email verification shows both current and pending addresses while a change is pending,
// targets Send code at the pending address, has Cancel change and Verify, and shows "Email changed."
// after confirmation (#947 decision 10).
func TestRender_AccountEmailVerification_PendingChange(t *testing.T) {
	t.Run("pending change for a verified account shows both addresses, code form, Send code and Cancel change", func(t *testing.T) {
		out := html.UnescapeString(renderMenuPageIn(t, "/account_email_verification.html", map[string]interface{}{
			"email":         "old@example.com",
			"emailVerified": true,
			"pendingEmail":  "new@example.com",
			"smtpEnabled":   true,
		}, "en", true))

		assert.Contains(t, out, `<bdi dir="ltr">old@example.com</bdi>`)
		assert.Contains(t, out, `<bdi dir="ltr">new@example.com</bdi>`)
		assert.Contains(t, out, `>Pending</span>`)
		assert.Contains(t, out, `<p class="wrap-anywhere">We sent a code to new@example.com. Enter it below to confirm the change.</p>`)
		assert.Contains(t, out, `data-target="new@example.com"`)
		assert.Contains(t, out, `data-sent="We sent a code to new@example.com. Check your inbox and spam folder."`)
		assert.Contains(t, out, `id="verificationCode"`)
		assert.Contains(t, out, `form="cancelEmailChangeForm">Cancel change</button>`)
		assert.Contains(t, out, `id="cancelEmailChangeForm" method="post" action="/account/email-cancel-pending"`)
		assert.Contains(t, out, `name="returnTo" value="/account/email-verification"`)
		assert.Contains(t, out, `>Verify</button>`)
	})

	t.Run("no pending change keeps the existing page with no Cancel change", func(t *testing.T) {
		out := html.UnescapeString(renderMenuPageIn(t, "/account_email_verification.html", map[string]interface{}{
			"email":         "old@example.com",
			"emailVerified": false,
			"smtpEnabled":   true,
		}, "en", true))

		assert.Contains(t, out, `<bdi dir="ltr">old@example.com</bdi>`)
		assert.Contains(t, out, "Send a code to this address, then enter it below.")
		assert.Contains(t, out, `data-sent="We sent a code to old@example.com. Check your inbox and spam folder."`)
		assert.NotContains(t, out, "Cancel change")
		assert.NotContains(t, out, "cancelEmailChangeForm")
	})

	t.Run("confirmed pending change shows Email changed.", func(t *testing.T) {
		out := html.UnescapeString(renderMenuPageIn(t, "/account_email_verification.html", map[string]interface{}{
			"email":         "new@example.com",
			"emailVerified": true,
			"emailChanged":  true,
			"smtpEnabled":   true,
		}, "en", true))

		assert.Contains(t, out, "Email changed.")
		assert.NotContains(t, out, "Email address verified.")
	})

	t.Run("cancelled pending change shows Email change cancelled.", func(t *testing.T) {
		out := html.UnescapeString(renderMenuPageIn(t, "/account_email_verification.html", map[string]interface{}{
			"email":                "old@example.com",
			"emailVerified":        true,
			"emailChangeCancelled": true,
			"smtpEnabled":          true,
		}, "en", true))

		assert.Contains(t, out, "Email change cancelled.")
	})
}
