package renderintegration

import (
	"html"
	"testing"

	"github.com/stretchr/testify/assert"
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
