//go:build !race

package handlers

import (
	"testing"

	"github.com/leodip/goiabada/core/guard"
)

// TestHandlers_NoCredentialQueryFallback is the admin console half of the guard #202 asked for. Its
// authserver twin lives at src/authserver/internal/handlers/credential_read_lint_test.go with a
// deliberately different name list, for the reason spelled out below.
// guard.AssertNoCredentialQueryFallback carries the walk, the four accessor shapes it refuses and
// the reasoning for each; what stays here is this module's policy, which is the half that must
// differ between the two (#333).
//
// This guard runs a source-text scan across this module's internal/ tree for the listed field
// spellings in direct merged-form accessors (.FormValue, .Form.Get, .Form.Has and .Form[...]),
// catching those direct regressions before they accept a credential from a URL query string.
// Because it matches exact argument text, it cannot resolve unlisted constant identifiers, computed
// keys, or reads through an alias of the form map.
//
// The list below is this module's, not a shared one. It carries
// "code", "state", "error" and "error_description" on top of the eleven credential names because this
// module has no authorization endpoint: those four reach it only at /auth/callback, which
// auth_helper.go arranges by asking for response_mode=form_post precisely so they arrive in a body,
// and which reads them only from a POST, every other method getting HandleAuthCallbackWrongMethod's
// page. The authserver's list must not carry "state", because the authorization endpoint reads
// state from the query and a form body merged (authorizeParameters): OIDC Core 3.1.2.1 requires
// the authorization endpoint to accept both GET and POST, so there that name has a lawful query source.
//
// The walk is this module's internal/ tree, so a credential read that appeared in src/core would be
// seen by neither this file nor its authserver twin. No such merged-form credential read exists
// today; the auth server's own walk covers its rate limiter account keys.
//
// handlers and middleware are named again beneath that tree as coverage floors. They are the two
// trees in this module whose code is handed an *http.Request: handlers holds every credential read
// there is, and middleware is where a form read would be just as invisible and just as unguarded by
// anything else. Naming them means a rename or a move that empties either one fails here instead of
// shrinking the walk in silence.
func TestHandlers_NoCredentialQueryFallback(t *testing.T) {
	// The eleven credential-bearing names, as quoted literals. A value under any of them
	// authenticates, authorizes or configures on its own.
	forbidden := []string{
		`"password"`,
		`"passwordConfirmation"`,
		`"currentPassword"`,
		`"newPassword"`,
		`"newPasswordConfirmation"`,
		`"otp"`,
		`"secretKey"`,
		`"base64Image"`,
		`"verificationCode"`,
		// Kept guarded as a credential field name (#783 decision 2) so no handler reads a
		// recovery code through FormValue.
		`"recoveryCode"`,
		`"clientSecret"`,
		// The four form_post arrivals at /auth/callback. The authorization code is a
		// credential on the same terms as the rest; state, error and error_description travel
		// with it and are read in the same function, so splitting them would leave four reads
		// in one place divided two ways with nothing saying why.
		`"code"`,
		`"state"`,
		`"error"`,
		`"error_description"`,
	}

	guard.AssertNoCredentialQueryFallback(t, forbidden,
		"adminconsole/internal",
		"adminconsole/internal/handlers",
		"adminconsole/internal/middleware")
}
