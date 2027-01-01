// Package sessionkeys names the keys of the admin console's browser session and of its sealed
// sign-in handshake. Every value here is stored data. Request-scoped values are not session keys
// and live in reqctx (#440).
//
// The signed-in session keys are written and read by this process alone: the authenticated-session
// key with the access token's recorded expiry beside it, the signed-in user's page language, and
// the session-ended return path. A live session carries these spellings, so renaming JWT or its
// expiry signs every administrator out at deploy, and renaming PageLanguage puts every signed-in
// user on Automatic until they sign in again, save their own user Profile page, or return from the
// launched Profile card. The pending confirmation-draft keys (RolePermissionsDrafts,
// RememberBrowserSettingsDrafts, SignInMethodsSettingsDrafts) and the account-card launch keys
// (AccountLaunchState, AccountLaunchCard, AccountLaunchReturnTo) also live in the session;
// renaming one loses only what is pending. The auth server stores that session server-side but
// never opens it, so there is nothing for the two binaries to agree on beyond the session's name,
// which core/builtin declares (#385).
//
// The sealed-handshake keys (State, Nonce, RedirectURI, CodeVerifier, RedirectBack,
// RequestedScope, ExpectedSubject, and SafeMode) name the values the OAuth ceremony carries
// between the authorize redirect and the callback. Since #620 they ride in the sealed handshake
// cookie rather than the session, so renaming one fails only the sign-ins in flight at the deploy.
// They stay declared here because they key the sealed map, and because the callback deletes the
// stale copies a session written before #620 can still hold.
//
// SafeMode is in both: the handshake carries it to the callback, which writes it into the session
// (#816 decision 2). Renaming it takes the sessions in safe mode at the deploy out of it.
//
// StoredTokenResponse is the value stored under JWT, a shape of its own whose registered gob name
// and field names are stored data in the same way (#482).
package sessionkeys

// JWT is the authenticated-session key. Its string value, like every one here, is the
// one core declared, byte for byte: a session written before #385 moved them and read after it
// must still resolve, since the admin console's sessions outlive a deployment.
const JWT string = "Jwt"

// JWTExpiresAt is the Unix second the stored access token lapses at, computed from
// the token response's expires_in when it arrives, or 0 when the response gave none and the
// expiry is unknown. It is written beside JWT at sign-in and at every refresh and
// deleted wherever JWT is, because the console never decodes its access token to
// read an expiry out of it (#427).
const JWTExpiresAt string = "JwtExpiresAt"

// PageLanguage is the console's copy of the signed-in user's page language: the tag of the catalog
// they chose for Goiabada's own pages, or empty for Automatic. It is read from the Account API at
// sign-in and when returning with status=done from the console-launched auth server Profile card,
// and written when an administrator saves their own user Profile page; every signed-in page reads it, so a save shows on the user's next page without an auth
// server round trip per page (#631 decision 7).
const PageLanguage string = "PageLanguage"

const State string = "State"
const Nonce string = "Nonce"
const RedirectURI string = "RedirectURI"
const CodeVerifier string = "CodeVerifier"
const RedirectBack string = "RedirectBack"

// RequestedScope is the scope the authorize request asked for. The callback takes the
// grant to equal it when the token response carries no scope parameter, which RFC 6749 section
// 3.3 allows only when the two are identical (#427).
const RequestedScope string = "RequestedScope"

// SafeMode keys safe mode in two places (#816 decision 2). In the sealed handshake it is "true"
// when the sign-in was started in safe mode, and the authorization request asked for it; it is left
// out otherwise. In the browser session it is true while the signed-in session is in safe mode,
// written by the callback from the handshake or by middleware.SafeMode from a console URL, and left
// out otherwise. Signing out ends it with the tokens.
const SafeMode string = "SafeMode"

// RolePermissionsDrafts holds the signed-in administrator's pending role-permission confirmation
// drafts as a JSON string, keyed inside that payload by short session-bound draft identifiers
// (#1117 decision 14). Stored as a plain string so gob needs no type registration and drafts expire
// and stay within a bounded budget.
const RolePermissionsDrafts string = "RolePermissionsDrafts"

// RememberBrowserSettingsDrafts holds the signed-in administrator's pending remembered-browser
// policy confirmation drafts as a JSON string, bounded to five short-lived session- and
// subject-bound drafts (#1173 decision 5). Stored as a plain string so gob needs no type
// registration.
const RememberBrowserSettingsDrafts string = "RememberBrowserSettingsDrafts"

// SignInMethodsSettingsDrafts holds the signed-in administrator's pending sign-in methods policy
// confirmation drafts as a JSON string, bounded to five short-lived session- and subject-bound
// drafts (#1110 decision 9). Stored as a plain string so gob needs no type registration.
const SignInMethodsSettingsDrafts string = "SignInMethodsSettingsDrafts"

// ConfirmationDraftKeys returns the session keys holding pending confirmation drafts. Every key
// returned here is cleared during sign-in when the browser session does not already belong to the
// same verified subject, so confirmation drafts never transfer across identities.
func ConfirmationDraftKeys() []string {
	return []string{
		RolePermissionsDrafts,
		RememberBrowserSettingsDrafts,
		SignInMethodsSettingsDrafts,
	}
}

// SessionEndedReturnTo holds the bounded console path (and optional query) saved when a refused
// access token ends the session, so the next sign-in started from the home page returns there even
// if the home page is reloaded before starting sign-in (#1127 decision 20). Cleared once a sign-in
// succeeds or a new session-ended redirect replaces it.
const SessionEndedReturnTo string = "SessionEndedReturnTo"

// ExpectedSubject is sealed inside the sign-in handshake cookie for step-up sign-ins only (#1171
// decision 5). The callback compares it against the verified ID token's sub claim so a different
// account cannot take over a step-up return. Ordinary sign-in handshakes omit it.
const ExpectedSubject string = "ExpectedSubject"

// AccountLaunchState, AccountLaunchCard, and AccountLaunchReturnTo bind an administrator's
// single-card account launch from the admin console to its return on GET / (#1277).
// AccountLaunchState is an unguessable random nonce compared against ?state= on return;
// AccountLaunchCard records which authserver card was launched (so returning with status=done
// from "profile" refreshes PageLanguage); AccountLaunchReturnTo holds the validated local
// console path to return the administrator to once the card finishes. All three are consumed
// on the first matching return and cleared whenever a fresh sign-in replaces the session.
const (
	AccountLaunchState    string = "AccountLaunchState"
	AccountLaunchCard     string = "AccountLaunchCard"
	AccountLaunchReturnTo string = "AccountLaunchReturnTo"
)
