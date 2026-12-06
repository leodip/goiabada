package emaillinks

import (
	"net/url"
	"strings"
	"testing"

	"github.com/leodip/goiabada/core/securerandom"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// codeAlphabet restates the alphabet GenerateSecurityRandomString draws from. It is
// unexported there, so this copy is checked against real output in
// TestLinkCodeAlphabetIsUnreserved rather than trusted.
const codeAlphabet = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-_."

// testBaseURL is the auth server base URL the cases without an explicit port build their
// links under.
const testBaseURL = "https://auth.example.com"

// ResetPasswordLink and AccountActivateLink own the shape of the two links Goiabada emails.
// Neither link carries an email address, which is what closes #112: no address means no
// address to mangle. Both links land on the path the consuming handler redirects to once
// the first hop validates and drops the code.
//
// A reset requested on a forgot-password page that names a sign-in mails a link that names
// it too, which the first hop keeps when it drops the code; a request naming none, and the
// setup link, carry the code alone (#812 decision 9).
func TestResetPasswordLinkAndContinuation(t *testing.T) {
	const ceremonyID = "aBcDeFgHiJkLmNoPqRsTuVwXyZ012345"
	assert.Equal(t, "https://auth.example.com/reset-password?ceremony="+ceremonyID+"&code=abc123",
		ResetPasswordLink(testBaseURL, "abc123", ceremonyID))
	assert.Equal(t, "http://localhost:9090/reset-password?code=abc123",
		ResetPasswordLink("http://localhost:9090", "abc123", ""))
	assert.Equal(t, "/reset-password?ceremony="+ceremonyID, ResetPasswordContinuation(ceremonyID))
	assert.Equal(t, "/reset-password", ResetPasswordContinuation(""))
}

// A registration from an app's sign-in mails a link that names the sign-in too, which the
// first hop keeps when it drops the code; a registration reached without a sign-in carries
// the code alone (#622 decision 9).
func TestAccountActivateLinkAndContinuation(t *testing.T) {
	const ceremonyID = "aBcDeFgHiJkLmNoPqRsTuVwXyZ012345"
	assert.Equal(t, "https://auth.example.com/account/activate?ceremony="+ceremonyID+"&code=abc123",
		AccountActivateLink(testBaseURL, "abc123", ceremonyID))
	assert.Equal(t, "http://localhost:9090/account/activate?code=abc123",
		AccountActivateLink("http://localhost:9090", "abc123", ""))
	assert.Equal(t, "/account/activate?ceremony="+ceremonyID, AccountActivateContinuation(ceremonyID))
	assert.Equal(t, "/account/activate", AccountActivateContinuation(""))
}

// The property the whole design rests on: the code recovered from the link is the
// code that was put in it.
//
// Section 1 measured the old shape corrupting 1 of 14 email local-part characters,
// and it was '+'. This is that measurement pointed at the only value the link still
// carries. The adversarial codes are not values GenerateSecurityRandomString can
// produce; they are here because the helper is exported and a future caller could
// pass anything.
func TestLinkCodeSurvivesTheRoundTrip(t *testing.T) {
	codes := []string{
		codeAlphabet,            // every character the generator can emit, at once
		securerandom.String(32), // a real code, at the length both flows issue
		"a+b",                   // the character #112 is about: a bare '+' decodes to a space
		"a%2b",                  // a '%' that begins a valid escape, the second broken class
		"a%26code%3dX",          // an attempt to smuggle a second parameter
		"a@b",                   // would put an '@' back into a link
		"a b",                   // a literal space
		"a&b=c",                 // a bare separator
		"",                      // no code at all
	}

	for _, code := range codes {
		for _, build := range []struct {
			name string
			fn   func(baseURL, code string) string
		}{
			{name: "reset", fn: func(baseURL, code string) string { return ResetPasswordLink(baseURL, code, "") }},
			{name: "reset from a sign-in", fn: func(baseURL, code string) string {
				return ResetPasswordLink(baseURL, code, "aBcDeFgHiJkLmNoPqRsTuVwXyZ012345")
			}},
			{name: "activate", fn: func(baseURL, code string) string { return AccountActivateLink(baseURL, code, "") }},
			{name: "activate from a sign-in", fn: func(baseURL, code string) string {
				return AccountActivateLink(baseURL, code, "aBcDeFgHiJkLmNoPqRsTuVwXyZ012345")
			}},
		} {
			t.Run(build.name+"/"+code, func(t *testing.T) {
				link := build.fn(testBaseURL, code)

				// No link ever carries a literal '@', whatever it was handed.
				assert.NotContains(t, link, "@")

				parsed, err := url.Parse(link)
				require.NoError(t, err)

				// Query() applies form-urlencoded parsing, which is exactly what the
				// consuming handlers do and exactly what broke the old links.
				assert.Equal(t, code, parsed.Query().Get("code"))
			})
		}
	}
}

// The alphabet restated at the top of this file is the one the generator actually
// uses, so the round-trip case above really does cover every character a code can
// contain. Every character is RFC 3986 unreserved, which is the reason section 4
// gives for the design being safe.
func TestLinkCodeAlphabetIsUnreserved(t *testing.T) {
	const unreserved = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"

	for _, c := range codeAlphabet {
		assert.True(t, strings.ContainsRune(unreserved, c),
			"code alphabet character %q is not RFC 3986 unreserved", c)
	}

	// Sampled rather than exhaustive: this is only guarding against the generator's
	// alphabet drifting away from the copy above, and 8000 characters covers all 65
	// with overwhelming probability.
	generated := securerandom.String(8000)
	require.Len(t, generated, 8000)
	for _, c := range generated {
		assert.True(t, strings.ContainsRune(codeAlphabet, c),
			"generated code contains %q, which codeAlphabet does not list", c)
	}
}
