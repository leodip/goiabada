package oidc

// AuthMethod is one authentication method in the amr claim's vocabulary (OIDC Core 1.0 section 2).
// Two places produce one: the ceremony's accumulator, AuthContext.AuthMethods, and the password
// grant, which mints its tokens with pwd. It is here rather than in ceremony because #385's reason
// for putting it there, that the ceremony was the one collector, stopped holding when the password
// grant began naming it, and issuance should not import the ceremony for a claim value (#437).
type AuthMethod int

const (
	AuthMethodPassword AuthMethod = iota
	AuthMethodOTP
	// AuthMethodRecoveryCode is a recovery code entered in place of an authenticator code. No
	// value in the IANA registry (RFC 8176) names one, and otp would claim an authenticator code
	// that was never entered, so it is Goiabada's own value, documented on the ACR and AMR page as
	// OIDC Core 1.0 section 2 asks of an unregistered one (#257 decision 5).
	AuthMethodRecoveryCode
)

// AMRRememberedBrowser is Goiabada's private amr marker for an optional second-factor step skipped
// via a remembered browser (#1168 decision 8). It is defined separately from AuthMethod because it
// is neither a selectable sign-in method nor a proof-bearing factor: it contributes zero factor
// kinds, supplies no enrollment or last allowed method for lockout checks, earns no otp, mfa or
// level2_mandatory credit, and cannot make a password grant eligible.
//
// No value in the IANA Authentication Method Reference Values registry (RFC 8176) names this
// exception. RFC 8176 sections 2-3 distinguish policy satisfied (acr) from methods used (amr), and
// reporting a prior otp as current proof would misstate assurance. The ID and user access tokens
// of a skipped sign-in carry acr "urn:goiabada:level2_optional", amr ["pwd", "remembered_browser"],
// and auth_time set to password verification time, recorded despite the registered-value
// recommendation in OIDC Core 1.0 section 2.
const AMRRememberedBrowser = "remembered_browser"

// String returns the amr value, or "" for an AuthMethod outside the declared range, rather than
// panicking on the slice index. Not reachable from any int conversion today -- both call sites
// name a constant -- but the guard goes on the type so a value read back from a session row cannot
// step on it (#385).
func (am AuthMethod) String() string {
	if am < AuthMethodPassword || am > AuthMethodRecoveryCode {
		return ""
	}
	return []string{"pwd", "otp", "recovery_code"}[am]
}
