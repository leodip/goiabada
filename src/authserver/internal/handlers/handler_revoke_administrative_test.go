package handlers

import (
	"net/http"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
)

// Explicit revocation of an access token refused only for lost permission authority (#944
// decision 10, #969 decision 6): because restoring the permission or the client's allowance would
// otherwise make the token live again, /auth/revoke carries out the revocation under the existing
// ownership rules, whether the token is a user's with a grant or without one, or a client's own
// token.

func TestHandleRevokePost_RevokesGrantWhenUserLostAdministrativePermission(t *testing.T) {
	e := newRevokeEndpoint(t)
	caller := confidentialCaller(t)
	caller.AdministrativeScopesAllowed = true
	implicitOn := true
	caller.ImplicitGrantEnabled = &implicitOn
	e.callerFound(caller)

	token := grantAccessToken(revokeCallerName)
	token.Claims["scope"] = "openid authserver:manage"
	e.parses(token)
	e.accessTokenLive(caller)
	e.database.On("GetUserPermissionScopes", mock.Anything, mock.Anything, revokeUserID).
		Return([]string{"authserver:manage-account"}, nil).Once()
	e.grantRevoked()
	e.auditLogger.On("Log", mock.Anything, "revoked_grant", map[string]interface{}{
		"client_id":                  revokeCallerID,
		"user_id":                    revokeUserID,
		"grant_id":                   revokeGrantID,
		"token_type":                 "access_token",
		"revoked_refresh_token_jtis": []string{revokeRefreshJTI},
	}).Return().Once()

	rr := e.post(t, callerForm())

	assertRevokedAnswer(t, rr)
	assert.Equal(t, revokeOutcome("revoked"), e.samples(t))
}

func TestHandleRevokePost_RevokesGrantWhenClientAllowanceWithdrawn(t *testing.T) {
	e := newRevokeEndpoint(t)
	caller := confidentialCaller(t)
	caller.ClientCredentialsEnabled = true
	caller.AdministrativeScopesAllowed = false
	e.callerFound(caller)

	token := grantAccessToken(revokeCallerName)
	token.Claims["scope"] = "openid authserver:manage"
	e.parses(token)
	e.accessTokenLive(caller)
	e.grantRevoked()
	e.auditLogger.On("Log", mock.Anything, "revoked_grant", map[string]interface{}{
		"client_id":                  revokeCallerID,
		"user_id":                    revokeUserID,
		"grant_id":                   revokeGrantID,
		"token_type":                 "access_token",
		"revoked_refresh_token_jtis": []string{revokeRefreshJTI},
	}).Return().Once()

	rr := e.post(t, callerForm())

	assertRevokedAnswer(t, rr)
	assert.Equal(t, revokeOutcome("revoked"), e.samples(t))
}

func TestHandleRevokePost_RevokesGrantlessUserTokenByJTIWhenPermissionLost(t *testing.T) {
	e := newRevokeEndpoint(t)
	caller := confidentialCaller(t)
	caller.AdministrativeScopesAllowed = true
	implicitOn := true
	caller.ImplicitGrantEnabled = &implicitOn
	e.callerFound(caller)

	expires := time.Now().UTC().Add(5 * time.Minute).Truncate(time.Second)
	token := &oauth.JWTToken{
		TokenBase64: revokeTokenString,
		Header:      map[string]interface{}{"alg": "RS256", "typ": "at+jwt"},
		Claims: map[string]interface{}{
			"iss": revokeIssuer, "sub": "the-subject", "client_id": revokeCallerName,
			"jti": revokeAccessJTI, "typ": "Bearer", "auth_time": float64(time.Now().Unix()),
			"auth_state_generation": float64(0), "exp": float64(expires.Unix()),
			"scope": "openid authserver:manage",
		},
	}
	e.parses(token)
	e.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, revokeCallerName).Return(caller, nil).Once()
	e.database.On("GetUserBySubject", mock.Anything, mock.Anything, "the-subject").
		Return(&record.User{ID: revokeUserID, Subject: "the-subject", Enabled: true}, nil).Once()
	e.database.On("IsAccessTokenRevoked", mock.Anything, mock.Anything, revokeAccessJTI).Return(false, nil).Once()
	e.database.On("GetUserPermissionScopes", mock.Anything, mock.Anything, revokeUserID).
		Return([]string{"authserver:manage-account"}, nil).Once()
	e.database.On("RecordAccessTokenRevoked", mock.Anything, mock.Anything, revokeAccessJTI, expires).
		Return(true, nil).Once()
	e.auditLogger.On("Log", mock.Anything, "revoked_access_token", map[string]interface{}{
		"client_id": revokeCallerID,
		"user_id":   revokeUserID,
		"jti":       revokeAccessJTI,
	}).Return().Once()

	rr := e.post(t, callerForm())

	assertRevokedAnswer(t, rr)
	assert.Equal(t, revokeOutcome("revoked"), e.samples(t))
}

func TestHandleRevokePost_RefusesAnotherClientDuringAdministrativeAuthorityRefusal(t *testing.T) {
	e := newRevokeEndpoint(t)
	caller := confidentialCaller(t)
	e.callerFound(caller)

	owner := &record.Client{
		ID:                          revokeOwnerID,
		ClientIdentifier:            revokeOwnerName,
		Enabled:                     true,
		AuthorizationCodeEnabled:    true,
		AdministrativeScopesAllowed: true,
	}
	token := grantAccessToken(revokeOwnerName)
	token.Claims["scope"] = "openid authserver:manage"
	e.parses(token)
	e.accessTokenLive(owner)
	e.database.On("GetUserPermissionScopes", mock.Anything, mock.Anything, revokeUserID).
		Return([]string{"authserver:manage-account"}, nil).Once()
	e.auditLogger.On("Log", mock.Anything, "token_revocation_refused", map[string]interface{}{
		"client_id":       revokeCallerID,
		"token_client_id": revokeOwnerID,
		"token_type":      "access_token",
	}).Return().Once()

	rr := e.post(t, callerForm())

	assertErrorAnswer(t, rr, http.StatusBadRequest, "invalid_grant", "The token was issued to another client.")
	assert.Equal(t, revokeOutcome("refused"), e.samples(t))
}

func TestHandleRevokePost_RevokesClientCredentialsTokenByJTIWhenPermissionLost(t *testing.T) {
	e := newRevokeEndpoint(t)
	caller := confidentialCaller(t)
	caller.ClientCredentialsEnabled = true
	caller.AdministrativeScopesAllowed = false
	e.callerFound(caller)

	expires := time.Now().UTC().Add(5 * time.Minute).Truncate(time.Second)
	token := &oauth.JWTToken{
		TokenBase64: revokeTokenString,
		Header:      map[string]interface{}{"alg": "RS256", "typ": "at+jwt"},
		Claims: map[string]interface{}{
			"iss": revokeIssuer, "sub": revokeCallerName, "client_id": revokeCallerName,
			"jti": revokeAccessJTI, "typ": "Bearer", "exp": float64(expires.Unix()),
			"scope": "authserver:manage",
		},
	}
	e.parses(token)
	e.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, revokeCallerName).Return(caller, nil).Once()
	e.database.On("IsAccessTokenRevoked", mock.Anything, mock.Anything, revokeAccessJTI).Return(false, nil).Once()
	e.database.On("GetClientPermissionScopes", mock.Anything, mock.Anything, revokeCallerID).
		Return([]string{}, nil).Once()
	e.database.On("RecordAccessTokenRevoked", mock.Anything, mock.Anything, revokeAccessJTI, expires).
		Return(true, nil).Once()
	e.auditLogger.On("Log", mock.Anything, "revoked_access_token", map[string]interface{}{
		"client_id": revokeCallerID,
		"jti":       revokeAccessJTI,
	}).Return().Once()

	rr := e.post(t, callerForm())

	assertRevokedAnswer(t, rr)
	assert.Equal(t, revokeOutcome("revoked"), e.samples(t))
}

func TestHandleRevokePost_RefusesAnotherClientForClientCredentialsTokenDuringPermissionRefusal(t *testing.T) {
	e := newRevokeEndpoint(t)
	caller := confidentialCaller(t)
	e.callerFound(caller)

	owner := &record.Client{
		ID:                          revokeOwnerID,
		ClientIdentifier:            revokeOwnerName,
		Enabled:                     true,
		ClientCredentialsEnabled:    true,
		AdministrativeScopesAllowed: false,
	}
	expires := time.Now().UTC().Add(5 * time.Minute).Truncate(time.Second)
	token := &oauth.JWTToken{
		TokenBase64: revokeTokenString,
		Header:      map[string]interface{}{"alg": "RS256", "typ": "at+jwt"},
		Claims: map[string]interface{}{
			"iss": revokeIssuer, "sub": revokeOwnerName, "client_id": revokeOwnerName,
			"jti": revokeAccessJTI, "typ": "Bearer", "exp": float64(expires.Unix()),
			"scope": "authserver:manage",
		},
	}
	e.parses(token)
	e.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, revokeOwnerName).Return(owner, nil).Once()
	e.database.On("IsAccessTokenRevoked", mock.Anything, mock.Anything, revokeAccessJTI).Return(false, nil).Once()
	e.database.On("GetClientPermissionScopes", mock.Anything, mock.Anything, revokeOwnerID).
		Return([]string{}, nil).Once()
	e.auditLogger.On("Log", mock.Anything, "token_revocation_refused", map[string]interface{}{
		"client_id":       revokeCallerID,
		"token_client_id": revokeOwnerID,
		"token_type":      "access_token",
	}).Return().Once()

	rr := e.post(t, callerForm())

	assertErrorAnswer(t, rr, http.StatusBadRequest, "invalid_grant", "The token was issued to another client.")
	assert.Equal(t, revokeOutcome("refused"), e.samples(t))
}

func TestHandleRevokePost_RevokesGrantWhenUserLostNonAdministrativePermission(t *testing.T) {
	e := newRevokeEndpoint(t)
	caller := confidentialCaller(t)
	caller.AdministrativeScopesAllowed = false
	e.callerFound(caller)

	token := grantAccessToken(revokeCallerName)
	token.Claims["scope"] = "openid product-api:read"
	e.parses(token)
	e.accessTokenLive(caller)
	e.database.On("GetUserPermissionScopes", mock.Anything, mock.Anything, revokeUserID).
		Return([]string{}, nil).Once()
	e.grantRevoked()
	e.auditLogger.On("Log", mock.Anything, "revoked_grant", map[string]interface{}{
		"client_id":                  revokeCallerID,
		"user_id":                    revokeUserID,
		"grant_id":                   revokeGrantID,
		"token_type":                 "access_token",
		"revoked_refresh_token_jtis": []string{revokeRefreshJTI},
	}).Return().Once()

	rr := e.post(t, callerForm())

	assertRevokedAnswer(t, rr)
	assert.Equal(t, revokeOutcome("revoked"), e.samples(t))
}

func TestHandleRevokePost_RevokesGrantlessUserTokenByJTIWhenNonAdministrativePermissionLost(t *testing.T) {
	e := newRevokeEndpoint(t)
	caller := confidentialCaller(t)
	caller.AdministrativeScopesAllowed = false
	implicitOn := true
	caller.ImplicitGrantEnabled = &implicitOn
	e.callerFound(caller)

	expires := time.Now().UTC().Add(5 * time.Minute).Truncate(time.Second)
	token := &oauth.JWTToken{
		TokenBase64: revokeTokenString,
		Header:      map[string]interface{}{"alg": "RS256", "typ": "at+jwt"},
		Claims: map[string]interface{}{
			"iss": revokeIssuer, "sub": "the-subject", "client_id": revokeCallerName,
			"jti": revokeAccessJTI, "typ": "Bearer", "auth_time": float64(time.Now().Unix()),
			"auth_state_generation": float64(0), "exp": float64(expires.Unix()),
			"scope": "openid product-api:read",
		},
	}
	e.parses(token)
	e.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, revokeCallerName).Return(caller, nil).Once()
	e.database.On("GetUserBySubject", mock.Anything, mock.Anything, "the-subject").
		Return(&record.User{ID: revokeUserID, Subject: "the-subject", Enabled: true}, nil).Once()
	e.database.On("IsAccessTokenRevoked", mock.Anything, mock.Anything, revokeAccessJTI).Return(false, nil).Once()
	e.database.On("GetUserPermissionScopes", mock.Anything, mock.Anything, revokeUserID).
		Return([]string{}, nil).Once()
	e.database.On("RecordAccessTokenRevoked", mock.Anything, mock.Anything, revokeAccessJTI, expires).
		Return(true, nil).Once()
	e.auditLogger.On("Log", mock.Anything, "revoked_access_token", map[string]interface{}{
		"client_id": revokeCallerID,
		"user_id":   revokeUserID,
		"jti":       revokeAccessJTI,
	}).Return().Once()

	rr := e.post(t, callerForm())

	assertRevokedAnswer(t, rr)
	assert.Equal(t, revokeOutcome("revoked"), e.samples(t))
}

func TestHandleRevokePost_RefusesAnotherClientWhenUserLostNonAdministrativePermission(t *testing.T) {
	e := newRevokeEndpoint(t)
	caller := confidentialCaller(t)
	e.callerFound(caller)

	owner := &record.Client{
		ID:                          revokeOwnerID,
		ClientIdentifier:            revokeOwnerName,
		Enabled:                     true,
		AuthorizationCodeEnabled:    true,
		AdministrativeScopesAllowed: false,
	}
	token := grantAccessToken(revokeOwnerName)
	token.Claims["scope"] = "openid product-api:read"
	e.parses(token)
	e.accessTokenLive(owner)
	e.database.On("GetUserPermissionScopes", mock.Anything, mock.Anything, revokeUserID).
		Return([]string{}, nil).Once()
	e.auditLogger.On("Log", mock.Anything, "token_revocation_refused", map[string]interface{}{
		"client_id":       revokeCallerID,
		"token_client_id": revokeOwnerID,
		"token_type":      "access_token",
	}).Return().Once()

	rr := e.post(t, callerForm())

	assertErrorAnswer(t, rr, http.StatusBadRequest, "invalid_grant", "The token was issued to another client.")
	assert.Equal(t, revokeOutcome("refused"), e.samples(t))
}

func TestHandleRevokePost_RevokesClientCredentialsTokenByJTIWhenNonAdminPermissionLost(t *testing.T) {
	e := newRevokeEndpoint(t)
	caller := confidentialCaller(t)
	caller.ClientCredentialsEnabled = true
	caller.AdministrativeScopesAllowed = false
	e.callerFound(caller)

	expires := time.Now().UTC().Add(5 * time.Minute).Truncate(time.Second)
	token := &oauth.JWTToken{
		TokenBase64: revokeTokenString,
		Header:      map[string]interface{}{"alg": "RS256", "typ": "at+jwt"},
		Claims: map[string]interface{}{
			"iss": revokeIssuer, "sub": revokeCallerName, "client_id": revokeCallerName,
			"jti": revokeAccessJTI, "typ": "Bearer", "exp": float64(expires.Unix()),
			"scope": "product-api:read",
		},
	}
	e.parses(token)
	e.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, revokeCallerName).Return(caller, nil).Once()
	e.database.On("IsAccessTokenRevoked", mock.Anything, mock.Anything, revokeAccessJTI).Return(false, nil).Once()
	e.database.On("GetClientPermissionScopes", mock.Anything, mock.Anything, revokeCallerID).
		Return([]string{}, nil).Once()
	e.database.On("RecordAccessTokenRevoked", mock.Anything, mock.Anything, revokeAccessJTI, expires).
		Return(true, nil).Once()
	e.auditLogger.On("Log", mock.Anything, "revoked_access_token", map[string]interface{}{
		"client_id": revokeCallerID,
		"jti":       revokeAccessJTI,
	}).Return().Once()

	rr := e.post(t, callerForm())

	assertRevokedAnswer(t, rr)
	assert.Equal(t, revokeOutcome("revoked"), e.samples(t))
}

func TestHandleRevokePost_RefusesAnotherClientForClientCredentialsTokenWhenNonAdminPermissionLost(t *testing.T) {
	e := newRevokeEndpoint(t)
	caller := confidentialCaller(t)
	e.callerFound(caller)

	owner := &record.Client{
		ID:                          revokeOwnerID,
		ClientIdentifier:            revokeOwnerName,
		Enabled:                     true,
		ClientCredentialsEnabled:    true,
		AdministrativeScopesAllowed: false,
	}
	expires := time.Now().UTC().Add(5 * time.Minute).Truncate(time.Second)
	token := &oauth.JWTToken{
		TokenBase64: revokeTokenString,
		Header:      map[string]interface{}{"alg": "RS256", "typ": "at+jwt"},
		Claims: map[string]interface{}{
			"iss": revokeIssuer, "sub": revokeOwnerName, "client_id": revokeOwnerName,
			"jti": revokeAccessJTI, "typ": "Bearer", "exp": float64(expires.Unix()),
			"scope": "product-api:read",
		},
	}
	e.parses(token)
	e.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, revokeOwnerName).Return(owner, nil).Once()
	e.database.On("IsAccessTokenRevoked", mock.Anything, mock.Anything, revokeAccessJTI).Return(false, nil).Once()
	e.database.On("GetClientPermissionScopes", mock.Anything, mock.Anything, revokeOwnerID).
		Return([]string{}, nil).Once()
	e.auditLogger.On("Log", mock.Anything, "token_revocation_refused", map[string]interface{}{
		"client_id":       revokeCallerID,
		"token_client_id": revokeOwnerID,
		"token_type":      "access_token",
	}).Return().Once()

	rr := e.post(t, callerForm())

	assertErrorAnswer(t, rr, http.StatusBadRequest, "invalid_grant", "The token was issued to another client.")
	assert.Equal(t, revokeOutcome("refused"), e.samples(t))
}
