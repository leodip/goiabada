package protocolvalidation

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/passwordhash"
	"github.com/leodip/goiabada/authserver/internal/permissions"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/core/oauth"
)

// ROPCNotAuthorizedErrorMsg is the refusal for a client that may not use the resource owner
// password credentials grant. Two places emit it: the password grant below, which refuses a
// new login, and the token handler's refresh responder, which answers with it when the refresh
// redemption refuses a token ROPC issued. They have to say the same thing, because an operator turning the switch off is
// doing one act with two consequences, and a reader told two different stories about it will
// think only new logins stopped. Exported and package-level because the second user lives in
// the authserver module (#250). The global switch is named as reaching only a client that inherits
// it, for the reason ImplicitNotAuthorizedErrorMsg gives.
const ROPCNotAuthorizedErrorMsg = "The client is not authorized to use the resource owner password credentials grant type. " +
	"To enable it, go to the client's settings in the admin console under 'OAuth2 flows'. " +
	"The switch in 'Admin > General' enables it only for a client set to inherit the global setting."

// LegalDocumentsOwedErrorMsg is the password grant's refusal for a user who owes the acceptance step
// a legal document for a client that has a browser sign-in (#622 decision 7, #909 decision 2).
const LegalDocumentsOwedErrorMsg = "The user has not accepted a legal document this app requires. " +
	"Sign in to the app in a browser to accept it, then try again."

// legalDocumentsOwedNoBrowserSignInErrorMsg is the password grant's refusal when the user owes a
// legal document for a client with no browser sign-in (#909 decision 2). It stays inside the
// 512-byte bound the server enforces on error_description and within RFC 6749 section 5.2's
// allowed characters.
const legalDocumentsOwedNoBrowserSignInErrorMsg = "The user has not accepted a legal document this app requires. " +
	"This app has no browser sign-in. " +
	"Have the user sign in to another app the document applies to, accept it, then try again. " +
	"If needed, add a browser app those users can sign in to alongside the apps already selected on the document's 'Applies to' tab. " +
	"'All apps' already covers it. " +
	"To offer sign-in here instead, turn on 'Authorization code with PKCE' under 'OAuth2 flows', register a redirect URI, and have this app start a browser sign-in."

// PasswordGrantTwoFactorRefusal is the password grant's refusal for a user who holds a level-2
// sign-in method (two-factor authentication). Two places emit it: validatePasswordGrant when the
// user already holds a level-2 method, and the token handler's password responder when a level-2
// enrollment committed between password validation and the grant's first refresh token (#949
// decision 8, #1109 decision 7). Neither is a WrongCredentialsError, so neither charges the
// wrong-password budgets.
func PasswordGrantTwoFactorRefusal() *oauth.ErrorDetail {
	return oauth.NewErrorDetailWithHTTPStatus("invalid_grant",
		"Resource owner password credentials grant is not available for accounts with "+
			"two-factor authentication enabled. Please use the authorization code flow instead.",
		http.StatusBadRequest)
}

// WrongCredentialsError is the password grant's refusal of a wrong guess: a wrong password, an
// address with no account, or an account with no password yet. It is the only refusal of this grant
// the token handler charges to the rate limiter's failure budgets, which the browser's sign-in form
// shares, so a refusal after a right password (a disabled user, two-factor authentication, a legal
// document owed) spends none of them (#908 decision 2). invalid_grant on the wire, with the
// description the three cases share, so the answer says none of them apart.
type WrongCredentialsError struct {
	Detail *oauth.ErrorDetail
}

func (e *WrongCredentialsError) Error() string {
	return e.Detail.Error()
}

// Unwrap puts Detail on the chain, as UserDisabledError's does, so errors.As reaches the
// *oauth.ErrorDetail every writer and classifier in this tree matches with.
func (e *WrongCredentialsError) Unwrap() error {
	return e.Detail
}

// wrongCredentials is the one place a WrongCredentialsError is made.
func wrongCredentials() *WrongCredentialsError {
	return &WrongCredentialsError{Detail: PasswordGrantCredentialsRefusal()}
}

// PasswordGrantCredentialsRefusal also answers a grant whose authentication was revoked
// after validation. Only a wrong guess wraps this answer in WrongCredentialsError.
func PasswordGrantCredentialsRefusal() *oauth.ErrorDetail {
	return oauth.NewErrorDetailWithHTTPStatus("invalid_grant",
		"Invalid resource owner credentials.", http.StatusBadRequest)
}

// PasswordGrant is a validated resource owner password credentials request: the client, the user
// whose password was just checked, and the scope granted to them.
type PasswordGrant struct {
	Client *record.Client
	User   *record.User
	Scope  string
}

func (*PasswordGrant) GrantType() oidc.GrantType { return oidc.GrantTypePassword }

// validatePasswordGrant validates a resource owner password credentials request (RFC 6749
// section 4.3.2) for a client ValidateTokenRequest has already found, authenticated, as section
// 4.3.2 requires of a confidential client, and held to its DPoP requirement. So the grant's switch
// and its parameters are answered only to the authenticated client, and no password is compared,
// charged to the account's rate-limit budget or audited as a failed guess for a request refused
// before this method (#905, #42 decision 12).
func (val *TokenValidator) validatePasswordGrant(ctx context.Context, settings *record.Settings,
	client *record.Client, input *ValidateTokenRequestInput) (*PasswordGrant, error) {
	// RFC 6749 Section 4.3 - Resource Owner Password Credentials Grant
	// SECURITY NOTE: ROPC is deprecated in OAuth 2.1 due to credential exposure risks.

	// Check if ROPC is enabled for this client
	ropcEnabled := client.IsResourceOwnerPasswordCredentialsEnabled(settings.ResourceOwnerPasswordCredentialsEnabled)
	if !ropcEnabled {
		return nil, oauth.NewErrorDetailWithHTTPStatus("unauthorized_client",
			ROPCNotAuthorizedErrorMsg, http.StatusBadRequest)
	}

	// Validate required parameters (RFC 6749 Section 4.3.2)
	if len(input.Username) == 0 {
		return nil, oauth.NewErrorDetailWithHTTPStatus("invalid_request",
			"Missing required username parameter.", http.StatusBadRequest)
	}
	if len(input.Password) == 0 {
		return nil, oauth.NewErrorDetailWithHTTPStatus("invalid_request",
			"Missing required password parameter.", http.StatusBadRequest)
	}

	// A client whose default ACR level is level 2 (mandatory) asks every sign-in for a second
	// factor, and a password is all this grant ever checks, so the client's floor cannot be
	// met: refuse rather than issue a level 1 token below it. The level is read only while the
	// authorization code flow is on, as the admin console and the Admin API read it: with the
	// flow off it is not applicable, neither shown nor writable, and the answer's advice would
	// name a flow the client cannot use. Before the account is looked up, since the answer
	// depends on the client alone: unauthorized_client (RFC 6749 section 5.2), as the switch
	// above is, so no password is compared, none is charged to the account's rate-limit budget
	// or audited as a failed guess, and the answer says nothing of the account (#533).
	if client.AuthorizationCodeEnabled && client.DefaultACRLevel == record.ACRLevel2Mandatory {
		return nil, oauth.NewErrorDetailWithHTTPStatus("unauthorized_client",
			"Resource owner password credentials grant is not available for a client whose "+
				"default ACR level is urn:goiabada:level2_mandatory. "+
				"Please use the authorization code flow instead.",
			http.StatusBadRequest)
	}

	// Validate resource owner credentials.
	//
	// Resolved through the shared policy-aware sign-in resolver (trimmed and lowercased via
	// signinmethods.NormalizeSignInIdentifier), matching /auth/pwd, the shared rate limiter's
	// account key and audit digests (#219, #1109 decision 8).
	//
	// Deliberately not applied to the missing-username check above, which stays on the
	// raw value: normalizing first would turn a whitespace-only username from
	// a wrong guess into invalid_request, and only a wrong guess is charged to the account's
	// rate-limit budget.
	user, err := val.accountResolver.ResolveCredential(ctx, settings.Identity(), input.Username)
	if err != nil {
		return nil, err
	}
	// A missing account, and an account with no password yet (one an administrator created with
	// the setup email keeps an empty hash until its user sets one, and bcrypt refuses an empty
	// hash without doing any work), are compared against the dummy hash, so they take as long to
	// refuse as a wrong password and the response time says neither whether an address has an
	// account nor whether its user has set a password. The comparison's result is ignored: the
	// dummy hash's plaintext signs no one in. The answer is the wrong password's (#681).
	if user == nil || user.PasswordHash == "" {
		val.verifyPassword(passwordhash.DummyHash(), input.Password)
		return nil, wrongCredentials()
	}

	if !val.verifyPassword(user.PasswordHash, input.Password) {
		return nil, wrongCredentials()
	}

	// Past this line the password has matched, so no refusal below is a wrong guess: each answers
	// invalid_grant without being a WrongCredentialsError, and the token handler charges none of
	// them to the failure budgets (#908 decision 1).

	// Named plainly, unlike a disabled user's code or refresh token (#137): this caller has just
	// proved the account's password, so the account's state is its own to know.
	if !user.Enabled {
		return nil, userDisabled("The user account is disabled.", user.ID)
	}

	// Block ROPC for users who hold any registered level-2 sign-in method, independent of
	// selection policy, lockout and skip markers (#1109 decision 7). ROPC cannot securely support a
	// second factor, so allowing it would bypass two-factor security.
	if val.registryOrDefault().HoldsAnyRegisteredAtLevel(signinmethods.Level2, user) {
		return nil, PasswordGrantTwoFactorRefusal()
	}

	// The acceptance step is a page, which this grant can never show, so a user who owes it a
	// legal document for this client is refused until they accept it by signing in through the
	// browser at an app the document applies to; left open, the grant would be a way around the
	// step (#622 decision 7). A client with a browser sign-in gets the advice to sign in to this
	// app; one with none gets the advice to accept at another covered app or add a browser flow
	// (#909 decision 2). invalid_grant, as the two-factor refusal above: the grant the user's
	// credentials stand for cannot be issued as things are. After the password, so the answer
	// says nothing to whoever does not know it.
	owed, err := val.legalDocuments.Owed(ctx, client, user.ID)
	if err != nil {
		return nil, err
	}
	if len(owed) > 0 {
		description := legalDocumentsOwedNoBrowserSignInErrorMsg
		if client.HasBrowserSignIn(settings.ImplicitFlowEnabled) {
			description = LegalDocumentsOwedErrorMsg
		}
		return nil, oauth.NewErrorDetailWithHTTPStatus("invalid_grant",
			description, http.StatusBadRequest)
	}

	// Validate scopes - follow authorization code flow pattern
	// Note: consent_required is BYPASSED for ROPC (user providing credentials = implicit consent)
	validatedScope, err := val.validateROPCScopes(ctx, input.Scope, client, user)
	if err != nil {
		return nil, tokenScopeRefusal(err, client.ID, user.ID)
	}

	return &PasswordGrant{
		Client: client,
		User:   user,
		Scope:  validatedScope,
	}, nil
}

// validateROPCScopes validates scopes for Resource Owner Password Credentials grant.
// It follows the authorization code flow pattern for scope validation.
// OIDC scopes (openid, profile, email, etc.) are allowed, and offline_access is allowed beside at
// least one other scope (offline_access alone is refused with invalid_scope).
// Resource scopes (resource:permission) require the user to have the permission.
// Note: consent_required is BYPASSED for ROPC - user providing credentials = implicit consent.
// An administrative scope is refused first unless the client may request one.
func (val *TokenValidator) validateROPCScopes(ctx context.Context, scope string, client *record.Client,
	user *record.User) (string, error) {
	if len(scope) == 0 {
		// Default to openid scope if none provided
		return "openid", nil
	}

	// The token endpoint has normalized the scope, so this counts what the refresh token row
	// stores (record.ScopeMaxBytes). Here and not above the password check: everything before this
	// line is the caller proving the grant, and a request that has not proved it is told nothing
	// about its scope, so a wrong password with an over-long scope is still invalid_grant and is
	// still charged to the rate limiter (#137, #219, #437).
	if err := scopeBound.check(scope); err != nil {
		return "", err
	}

	// offline_access asks only for a refresh token that outlives the user's session (OpenID
	// Connect Core 1.0 section 11) and names no claim and no permission. Refused after the
	// password is verified so an unauthenticated caller learns nothing about the scope, with the
	// authorization endpoint's sentence and invalid_scope (RFC 6749 section 5.2, #903 decision 4).
	// Not ErrMalformedScope, so HandleTokenPost audits it as token_scope_denied (decision 7).
	if oidc.ScopeGrantsNothing(scope) {
		return "", oauth.NewErrorDetailWithHTTPStatus("invalid_scope",
			offlineAccessOnlyScopeMessage, http.StatusBadRequest)
	}

	// Only a client allowed to request the administrative scopes may obtain one on a user's behalf,
	// on this grant as at the authorization endpoint (#499 decision 6): invalid_scope, as a scope
	// the user does not hold is answered below, with the authorization endpoint's sentence
	// (decision 7). Before any scope is resolved or the user's permissions are asked about, because
	// it is the client's to answer whatever the user holds.
	if refused := RefusedAdministrativeScopes(client, scope); len(refused) > 0 {
		return "", &AdministrativeScopeRefusedError{
			Detail: AdministrativeScopeRefusal(refused),
			Client: client,
			Scopes: refused,
			UserID: user.ID,
		}
	}

	validatedScopes := []string{}

	for _, scopeStr := range oidc.SplitScope(scope) {
		// Allow OIDC scopes and offline_access
		if oidc.IsClaimScope(scopeStr) || oidc.IsOfflineAccessScope(scopeStr) {
			validatedScopes = append(validatedScopes, scopeStr)
			continue
		}

		// Resolve resource:permission against the database. The malformed-pair wording here is
		// this grant's own - it names the OIDC scopes, which the other two sites do not - so the
		// resolver answers with an outcome and each site writes its own message (#124).
		resolution, err := permissions.ResolveScope(ctx, val.database, scopeStr)
		if err != nil {
			return "", err
		}

		switch resolution.Outcome {
		case permissions.ScopeMalformed:
			return "", oauth.NewErrorDetailWithHTTPStatus("invalid_scope",
				fmt.Sprintf("Invalid scope format: '%v'. Scopes must be either OIDC scopes (openid, profile, email, address, phone, groups, attributes, roles) or resource-identifier:permission-identifier format.", scopeStr),
				http.StatusBadRequest)
		case permissions.ScopeResourceUnknown:
			return "", oauth.NewErrorDetailWithHTTPStatus("invalid_scope",
				fmt.Sprintf("Invalid scope: '%v'. Could not find a resource with identifier '%v'.", scopeStr, resolution.ResourceIdentifier),
				http.StatusBadRequest)
		case permissions.ScopePermissionUnknown:
			return "", oauth.NewErrorDetailWithHTTPStatus("invalid_scope",
				fmt.Sprintf("Scope '%v' is not recognized. The resource identified by '%v' doesn't grant the '%v' permission.", scopeStr, resolution.ResourceIdentifier, resolution.PermissionIdentifier),
				http.StatusBadRequest)
		}

		// Check whether the user holds this permission directly, through a role or through a group.
		userHasPermission, err := val.permissionChecker.UserHasScopePermission(ctx, user.ID, scopeStr)
		if err != nil {
			return "", err
		}
		if !userHasPermission {
			return "", oauth.NewErrorDetailWithHTTPStatus("invalid_scope",
				fmt.Sprintf("The user does not have permission for scope '%v'.", scopeStr),
				http.StatusBadRequest)
		}

		// An explicitly requested resource scope is retained in the grant.
		validatedScopes = append(validatedScopes, scopeStr)
	}

	if len(validatedScopes) == 0 {
		return "openid", nil
	}

	return strings.Join(validatedScopes, " "), nil
}
