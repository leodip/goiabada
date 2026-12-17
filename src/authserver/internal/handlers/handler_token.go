package handlers

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/dpop"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/protocolvalidation"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/revocation"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/authserver/internal/tokenmetrics"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/hashutil"
	"github.com/leodip/goiabada/core/oauth"
)

// HandleTokenPost is the token endpoint, RFC 6749 section 3.2. It parses the request, has the
// validator turn it into one typed grant, and hands that grant to its own responder in
// handler_token_<grant>.go, which redeems it through the issuer, audits it and answers. A refusal
// is audited and answered here, whatever the grant (#437).
//
// database is the revocation port alone, because the one write this file makes is revoking the
// grant descended from a reused authorization code; every other write of a grant is its issuer's.
//
// tokenMetrics counts every token response by its grant and every refusal this endpoint answers by
// the grant asked for and the error code answered (#400 decision 5). The grant a refusal is counted
// under is the request's grant_type parameter, mapped into the four this endpoint redeems, so a
// request refused before it was parsed or validated is still counted under the grant it named.
//
// proofs checks a DPoP proof (RFC 9449). A request carrying a DPoP header is a DPoP request, and
// every answer to it carries exactly one DPoP-Nonce header with a fresh nonce, whatever the answer
// (sections 8 and 8.2): TokenDPoPNonce, mounted ahead of this handler and of the ROPC limiter,
// sets it. Its proof is checked once the form is parsed, before the client's credentials are read
// and the grant looked at, so the nonce round trip never counts as a failed client authentication
// or a failed password (#42 decision 7). Once the grant has validated, the proof is
// recorded in the replay store, just before anything is minted: a proof used before is refused,
// and a store that cannot answer is a 500 (decision 9). A valid proof binds the access token of
// every grant to its key (decision 2), and a public client's refresh token too; a refresh token
// bound to a key is refused without a proof by it (decision 11). A request without the header is
// answered as before, but for a bound refresh token.
// tokenEndpointDatabase is what HandleTokenPost needs: revoking a reused authorization code's
// grant and recording fresh admin sign-in verification during a pending admin-console-client
// secret rotation (#1033).
type tokenEndpointDatabase interface {
	revocation.Database
	RecordAdminConsoleSecretRotationUsage(ctx context.Context, tx *sql.Tx, rotationID int64, usedStaged bool, verifiedFreshAdminSignIn bool, at time.Time) (bool, error)
}

func HandleTokenPost(
	jsonWriter JSONWriter,
	database tokenEndpointDatabase,
	tokenIssuer TokenIssuer,
	tokenValidator TokenValidator,
	auditLogger AuditLogger,
	credentialFailures CredentialFailureRecorder,
	tokenMetrics *tokenmetrics.Recorder,
	proofs TokenProofs,
) http.HandlerFunc {
	responder := tokenResponder{jsonWriter: jsonWriter, database: database, issuer: tokenIssuer, auditLogger: auditLogger, metrics: tokenMetrics}

	return func(w http.ResponseWriter, r *http.Request) {
		var proof *dpop.Proof
		if proofValues := r.Header.Values("DPoP"); len(proofValues) > 0 {
			// The proof first, once the form is read, and before the client's credentials are: a
			// nonce round trip, or a proof refused, is never answered as a client authentication
			// refusal, however the credentials read (#42 decision 7).
			if err := r.ParseForm(); err != nil {
				responder.refuse(w, r, requestedGrantType(r), protocolvalidation.UnparseableRequest())
				return
			}
			// The client the request names, for the record of a refused proof alone: credentials that
			// cannot be read name none here, and are refused below as they are without a proof.
			namedClient, _, _, _ := extractClientCredentials(r)
			var err error
			proof, err = proofs.checkTokenProof(r, proofValues, namedClient)
			if err != nil {
				responder.refuse(w, r, requestedGrantType(r), err)
				return
			}
		}

		input, err := parseTokenRequest(r)
		if err != nil {
			responder.refuse(w, r, requestedGrantType(r), err)
			return
		}

		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			responder.refuse(w, r, input.GrantType, reqctx.ErrNoSettings)
			return
		}

		if proof != nil {
			// The proof key, for the refresh grant to hold a bound refresh token to and the code grant a
			// bound code (#42 decisions 11 and 14).
			input.DPoPThumbprint = proof.Thumbprint
		}

		grant, err := tokenValidator.ValidateTokenRequest(r.Context(), settings, input)
		if err != nil {
			responder.refuse(w, r, input.GrantType, auditTokenRefusal(r, database, auditLogger, credentialFailures, input, err))
			return
		}

		var dpopThumbprint string
		if proof != nil {
			if err := proofs.recordTokenProof(r, proof, input.ClientID); err != nil {
				responder.refuse(w, r, input.GrantType, err)
				return
			}
			dpopThumbprint = proof.Thumbprint
		}

		switch grant := grant.(type) {
		case *protocolvalidation.AuthorizationCodeGrant:
			responder.respondAuthorizationCode(w, r, settings, input.ClientID, grant, dpopThumbprint)
		case *protocolvalidation.ClientCredentialsGrant:
			responder.respondClientCredentials(w, r, settings, grant, dpopThumbprint)
		case *protocolvalidation.RefreshTokenGrant:
			responder.respondRefreshToken(w, r, settings, grant, dpopThumbprint)
		case *protocolvalidation.PasswordGrant:
			responder.respondPassword(w, r, settings, grant, dpopThumbprint)
		default:
			// Reachable only if the validator returns a grant this endpoint has no responder for.
			responder.refuse(w, r, input.GrantType, errs.Errorf("the token validator returned a grant (%T) the token endpoint does not answer", grant))
		}
	}
}

// requestedGrantType is the grant_type the request's body named, read for a request refused before
// it was parsed into the validator's input. net/http keeps the pairs that parsed before a malformed
// one, and an empty form names none.
func requestedGrantType(r *http.Request) oidc.GrantType {
	return oidc.GrantType(r.PostForm.Get("grant_type"))
}

// tokenRequestParameters are every form parameter the token endpoint reads, and so every one that
// may appear at most once. TestTokenRequestParameters_EveryReadIsListed holds the list to the reads (#228).
var tokenRequestParameters = []string{
	"grant_type", "code", "redirect_uri", "code_verifier", "client_id", "client_secret",
	"scope", "refresh_token", "username", "password",
}

// parseTokenRequest reads the token request's form into the validator's input, refusing what can be
// refused before any client is known: a body that cannot be parsed, a repeated parameter, two
// Authorization headers, Basic credentials that cannot be read or name no client, and two client
// authentication methods at once. Nothing else of the request is judged here: the validator
// authenticates the client before it reads the rest (#905).
func parseTokenRequest(r *http.Request) (*protocolvalidation.ValidateTokenRequestInput, error) {
	// A body that cannot be parsed is the client's malformed request, RFC 6749 section 5.2's
	// invalid_request, and not a server fault: a url-encoding broken by the client, or a body cut
	// at the request-body limit (#426). Answered as a 500 it wrote an Error record for every one.
	// On the production route the ROPC limiter's own ParseForm meets the failure first, whatever the
	// rate limiter switch says (#503), and answers it with this same refusal. It cannot forward the request: net/http keeps the pairs that did parse, and this
	// ParseForm would then answer nil over them (#437).
	if err := r.ParseForm(); err != nil {
		return nil, protocolvalidation.UnparseableRequest()
	}

	// RFC 6749 5.2 names a request that "repeats a parameter" or "includes multiple credentials"
	// as invalid_request. Checked before anything is read, so a repeated grant_type cannot pick the
	// grant and a repeated client_id or client_secret cannot pick the client. The body only, as every
	// read below is; copies that agree are refused too (#228).
	if err := protocolvalidation.ValidateNoRepeatedParameters(r.PostForm, tokenRequestParameters); err != nil {
		return nil, err
	}

	// Extract client credentials - supports both client_secret_basic and client_secret_post
	clientID, clientSecret, method, err := extractClientCredentials(r)
	if err != nil {
		// Basic credentials that cannot be read or name no client are an invalid_client naming no
		// client, logged as every one is.
		atTokenEndpoint.logClientAuthenticationRefusal(r, "", err)
		return nil, err
	}

	// The scope goes to the validator as the request gave it: its syntax is a fault of the request,
	// judged and normalized there once the client has authenticated (#905 decisions 2 and 4).
	return &protocolvalidation.ValidateTokenRequestInput{
		GrantType:        oidc.GrantType(r.PostForm.Get("grant_type")),
		Code:             r.PostForm.Get("code"),
		RedirectURI:      r.PostForm.Get("redirect_uri"),
		CodeVerifier:     r.PostForm.Get("code_verifier"),
		ClientID:         clientID,
		ClientSecret:     clientSecret,
		ClientAuthMethod: method,
		Scope:            r.PostForm.Get("scope"),
		RefreshToken:     r.PostForm.Get("refresh_token"),
		// ROPC parameters (RFC 6749 Section 4.3)
		Username: r.PostForm.Get("username"),
		Password: r.PostForm.Get("password"),
	}, nil
}

// auditTokenRefusal records what a refused token request calls for, the audit events, the
// password-guess charge and the reuse revocation, and returns the error the client is answered
// with: the validator's own, or the revocation's failure when it could not commit.
//
// input is the validator's input as the validator left it, so the scope an audit row records for a
// client credentials request is the scope the validator expanded an omitted one to.
func auditTokenRefusal(r *http.Request, database revocation.Database, auditLogger AuditLogger,
	credentialFailures CredentialFailureRecorder,
	input *protocolvalidation.ValidateTokenRequestInput, err error) error {

	// RFC 6749 §4.1.2: when an authorization code is reused by an
	// authenticated requester, the server MUST deny the request and
	// SHOULD revoke all tokens previously issued from that code.
	// The validator returns AuthCodeReusedError only after the request
	// has authenticated against the used code (client_id, redirect_uri,
	// client_secret/PKCE), so revocation here cannot be triggered by
	// an unauthenticated attacker.
	var reused *protocolvalidation.AuthCodeReusedError
	if errors.As(err, &reused) {
		// The audit row waits for the transaction to commit: it lists JTIs that were
		// really revoked, and on SQLite an audit write inside the transaction would wait
		// on the one connection the transaction holds.
		result, revokeErr := revocation.RevokeOnAuthCodeReuseTx(r.Context(), database, reused.Code)
		if revokeErr != nil {
			return revokeErr
		}
		revocation.LogAuthCodeReuse(r.Context(), auditLogger, reused.Code, result)
		return reused.Detail
	}
	// A grant refused because its user is disabled, on the code, refresh or password grant.
	// Matched by type, never by the answer's value: a code or refresh grant answers with its
	// generic refusal, which other failures share, so that the answer tells an unauthenticated
	// presenter nothing about the account (#137).
	var userDisabled *protocolvalidation.UserDisabledError
	if errors.As(err, &userDisabled) {
		auditLogger.Log(r.Context(), audit.EventUserDisabled, map[string]interface{}{
			"client_identifier": input.ClientID,
			"user_id":           userDisabled.UserID,
		})
	}

	// Administrative scopes refused on the authorization code, refresh token or password grant to a
	// client that may not request one (#499 decision 9). Matched by type, as a disabled user is: the
	// code and refresh grants' answer is invalid_grant, which their other refusals share. The validator returns it only once
	// the client has authenticated, so the client recorded is the one that called; the grant is the
	// checkpoint.
	var administrativeScopeRefused *protocolvalidation.AdministrativeScopeRefusedError
	if errors.As(err, &administrativeScopeRefused) {
		protocolvalidation.LogAdministrativeScopeRefused(r.Context(), auditLogger, administrativeScopeRefused.Client,
			administrativeScopeRefused.Scopes, input.GrantType.String(), administrativeScopeRefused.UserID)
	}

	// The redemption half of #241's registration boundary. The validator refuses an
	// authorization code whose own redirect URI has been deregistered since it was
	// minted, and this is what makes that refusal answerable from the admin console
	// and GET /api/v1/admin/audit-logs rather than only from a server log file
	// (decision 10). Matched by value against the sentinel, because the code is
	// invalid_grant, which 22 unrelated failures also carry, so a bare code test would
	// name the wrong ones; the value is unique to this refusal.
	//
	// client_identifier, the string from the request, and no client_id, the client's row
	// id, for the reason EventTokenScopeDenied gives: the validator discards the client
	// model on failure. Unlike that event, this one is reached only below client
	// authentication and PKCE, so the identifier here has been proved rather than merely
	// asserted.
	if errors.Is(err, protocolvalidation.ErrCodeRedirectURIDeregistered) {
		auditLogger.Log(r.Context(), audit.EventRedemptionRefusedRedirectURI, map[string]interface{}{
			"client_identifier": input.ClientID,
		})
	}

	// A password grant refused invalid_grant: record the event RFC 6749 Section 4.3.2
	// contemplates when it names "generating alerts" beside rate limitation, and charge the rate
	// limiter's reservation when the refusal was a wrong guess.
	//
	// The charge is by inclusion: only a protocolvalidation.WrongCredentialsError, the
	// validator's answer to a wrong password, an address with no account and an account with no
	// password yet, spends the failure budgets (#908 decision 2). That is the section's "MUST
	// protect the endpoint against brute force attacks", and the same rule the sign-in form keeps,
	// whose budgets these are. A refusal after a right password (a disabled user, two-factor
	// authentication, a legal document owed) is no guess, and charging it would let an app that
	// retries the right password lock its user out of the browser sign-in the refusal sends them
	// to, and its other users behind the same address out of this grant (#908 decision 1). The
	// limiter reserved the slots before the handler ran and drops them unless told otherwise.
	//
	// The audit event keeps its own, wider rule: every invalid_grant of a password grant, the
	// wrong guess and the right password's refusals alike, which is the set EventROPCAuthFailed is
	// documented to mean. The validator's other password-grant failures are unauthorized_client
	// (the grant is switched off, or the client's default ACR level is one it cannot meet),
	// invalid_request (a missing username or password) and invalid_client (client
	// authentication, or a disabled client, #437), none of which compared a credential against an
	// account, so recording them would fill the audit log with rows naming a username nothing
	// checked.
	var errDetail *oauth.ErrorDetail
	if errors.As(err, &errDetail) &&
		input.GrantType == oidc.GrantTypePassword && errDetail.Code() == "invalid_grant" {

		var wrongCredentials *protocolvalidation.WrongCredentialsError
		if errors.As(err, &wrongCredentials) {
			credentialFailures.RecordCredentialFailure(r)
		}
		auditLogger.Log(r.Context(), audit.EventROPCAuthFailed, map[string]interface{}{
			// The address the caller typed, recorded only as its digest, as every address
			// typed into an unauthenticated form is (#522 decision 10). Normalized through the
			// shared sign-in rule so the audit row, lookup and limiter budget name one account
			// (#1109 decision 8).
			"email_digest": hashutil.HashString(signinmethods.NormalizeSignInIdentifier(input.Username)),
			// client_identifier, the string from the request, for the reason
			// EventTokenScopeDenied gives: the validator discards the client model on
			// failure. A public client's identifier is caller-supplied, so read it as
			// the client the caller named rather than as proof of who called.
			"client_identifier": input.ClientID,
		})
	}

	// Record scope validation failures, on any grant type. Nothing recorded them before.
	//
	// **What this is and is not.** It is every authenticated invalid_scope failure: the two
	// scope validators', and the refresh arm's requests for a scope its grant does not hold or
	// narrowed to offline_access alone (#903 decision 7). That is a POSITIONAL boundary, not a
	// semantic one. Only four of the fifteen branches it covers are authorization denials in any
	// strict sense: "not granted to the client", an administrative scope the client may not
	// request, "the user does not have permission" and the refresh request beyond its grant. The
	// rest are over-long scope, offline_access alone on the password grant or a narrowed refresh,
	// malformed format, unknown resource or permission, an OpenID Connect scope on the client
	// credentials grant and a client credentials request with nothing to grant, which usually mean
	// a misconfigured client rather than a caller probing for access it was not granted. So read a
	// row as "a request that got past authentication and then asked for a scope the server would
	// not give", and check the message before treating it as an authorization probe.
	//
	// Keyed on the error code rather than the grant type, deliberately: within the validator
	// invalid_scope is returned only by the two scope validators, the refresh arm's
	// beyond-the-grant and offline_access-only checks and the scope's syntax check, so the
	// predicate cannot pick up unrelated failures and stays correct if any of them gains another
	// branch. It covers fifteen of the sixteen scope denial branches, among them a client
	// credentials request that omits scope from a client holding no permissions, so that nothing is
	// left to grant, the same grant's refusal of an OpenID Connect scope (which answered
	// invalid_request until #529), and offline_access alone on the password grant or a narrowed
	// refresh (#903). One is outside it, by value: ErrMalformedScope, the scope's syntax check,
	// which the validator makes right after the client authenticates and before any grant
	// authenticates its principal, a user's password or a refresh token, so for a public client its
	// row would record a client_id nothing proved. It ran in the handler before the client was
	// known until #905, and was not audited there either. The refresh request beyond its grant was
	// outside it too, and the one genuine authorization denial this missed, until #425 answered it
	// with the invalid_scope RFC 6749 section 5.2 names for it rather than invalid_grant, a code 22
	// unrelated failures share. The refresh arm's refusals of the grant itself (consent withdrawn,
	// a permission since revoked, a stored value this server does not issue, a grant holding only
	// offline_access) stay invalid_grant, and are not scope denials of the request.
	//
	// THIS IS THE ONLY CALL SITE, and auditing the malformed scope is the obvious-looking
	// completeness fix and is wrong, for the reason above: it would write a caller-chosen
	// client_id into the audit log and let anyone manufacture rows implicating a legitimate public
	// client. That degrades the exact signal this event exists to provide. A handler test asserts
	// the ABSENCE of an event there; if it fails, do not "fix" it by dropping the exclusion.
	if errors.As(err, &errDetail) && errDetail.Code() == "invalid_scope" &&
		!errors.Is(err, protocolvalidation.ErrMalformedScope) {
		auditLogger.Log(r.Context(), audit.EventTokenScopeDenied, map[string]interface{}{
			// client_identifier, the string from the request, and no client_id, the client's
			// row id: the validator discards the client model on failure. See the constant's
			// doc comment for what this attests to per grant type.
			"client_identifier": input.ClientID,
			"grant_type":        input.GrantType.String(),
			"scope":             input.Scope,
		})
	}

	// A client that could not be authenticated: a Warn record, and no audit event, for the reason
	// the scope denial above gives for its prelude.
	atTokenEndpoint.logClientAuthenticationRefusal(r, input.ClientID, err)

	return err
}

// tokenResponder answers a validated grant: one method per grant, each in handler_token_<grant>.go,
// redeeming the grant through the issuer, writing its audit events and answering with the token
// response (#437).
type tokenResponder struct {
	jsonWriter  JSONWriter
	database    tokenEndpointDatabase
	issuer      TokenIssuer
	auditLogger AuditLogger
	metrics     *tokenmetrics.Recorder
}

// writeTokenResponse answers a successful grant, counting it as tokens issued under grantType. The
// response carries tokens, so RFC 6749 section 5.1 requires Cache-Control: no-store and Pragma:
// no-cache on it.
func (tr tokenResponder) writeTokenResponse(w http.ResponseWriter, r *http.Request, grantType oidc.GrantType,
	tokenResponse *oauth.TokenResponse) {

	tr.metrics.Issued(grantType)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	tr.jsonWriter.EncodeJSON(w, r, tokenResponse)
}

// refuse answers a token request with err, as RFC 6749 section 5.2's error response, counting it as
// refused under grantType and the error code err is answered with. Every refusal this handler
// writes goes through here, so none is answered uncounted; one written before the handler runs, by
// the token branch's faults or by LimitROPC, is counted by the tokenmetrics.RefusalWriter it is
// written through.
func (tr tokenResponder) refuse(w http.ResponseWriter, r *http.Request, grantType oidc.GrantType, err error) {
	tr.metrics.Refused(grantType, err)
	tr.jsonWriter.JSONError(w, r, err)
}
