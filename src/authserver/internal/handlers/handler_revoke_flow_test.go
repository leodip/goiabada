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

// Explicit revocation and introspection of access tokens while their issuing flow is off
// (#968 decisions 1 to 5):
//
//   - Introspection answers exactly {"active": false} when any issuing flow is off.
//   - /auth/revoke carries out revocation (by jti without a grant, or by ending the grant with one)
//     for a token refused only for its flow (alone or together with #944's lost administrative
//     authority) under the existing ownership rules.
//   - Another client attempting to revoke during the refusal still meets 400 invalid_grant.
//   - A token refused by an earlier check (a disabled client, or an already-revoked grant) is
//     answered 200 with nothing revoked or recorded.

func TestHandleIntrospectPost_InactiveWhenIssuingFlowDisabled(t *testing.T) {
	t.Run("client credentials token inactive when client credentials flow is off", func(t *testing.T) {
		e := newIntrospectEndpoint(t)
		e.callerFound(introspectingCaller(t))

		owner := tokenOwner()
		owner.ClientCredentialsEnabled = false
		token := &oauth.JWTToken{
			TokenBase64: introspectTokenString,
			Header:      map[string]interface{}{"alg": "RS256", "typ": "at+jwt"},
			Claims: map[string]interface{}{
				"iss": introspectIssuer, "sub": introspectOwnerName, "client_id": introspectOwnerName,
				"jti": introspectAccessJTI, "typ": "Bearer", "aud": introspectResource, "scope": "product-api:read",
			},
		}
		e.parses(token)
		e.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, introspectOwnerName).
			Return(owner, nil).Once()
		e.database.On("IsAccessTokenRevoked", mock.Anything, mock.Anything, introspectAccessJTI).
			Return(false, nil).Once()

		rr := e.post(t, apiForm())

		assertIntrospection(t, rr, inactiveAnswer)
		assert.Equal(t, introspectOutcome("inactive"), e.samples(t))
	})

	t.Run("implicit-flow token inactive when implicit flow is off", func(t *testing.T) {
		e := newIntrospectEndpoint(t)
		e.settings.ImplicitFlowEnabled = false
		e.callerFound(introspectingCaller(t))

		owner := tokenOwner()
		owner.ImplicitGrantEnabled = nil
		token := &oauth.JWTToken{
			TokenBase64: introspectTokenString,
			Header:      map[string]interface{}{"alg": "RS256", "typ": "at+jwt"},
			Claims: map[string]interface{}{
				"iss": introspectIssuer, "sub": "the-subject", "client_id": introspectOwnerName,
				"jti": introspectAccessJTI, "typ": "Bearer", "aud": introspectResource, "scope": "openid product-api:read",
				"auth_time": float64(1799999990), "auth_state_generation": float64(0),
			},
		}
		e.parses(token)
		e.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, introspectOwnerName).
			Return(owner, nil).Once()
		e.database.On("GetUserBySubject", mock.Anything, mock.Anything, "the-subject").
			Return(&record.User{ID: introspectUserID, Subject: "the-subject", Enabled: true}, nil).Once()
		e.database.On("IsAccessTokenRevoked", mock.Anything, mock.Anything, introspectAccessJTI).
			Return(false, nil).Once()

		rr := e.post(t, apiForm())

		assertIntrospection(t, rr, inactiveAnswer)
		assert.Equal(t, introspectOutcome("inactive"), e.samples(t))
	})

	t.Run("authorization code token inactive when authorization code flow is off", func(t *testing.T) {
		e := newIntrospectEndpoint(t)
		e.callerFound(introspectingCaller(t))

		owner := tokenOwner()
		owner.AuthorizationCodeEnabled = false
		e.parses(apiAccessToken(introspectResource))
		e.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, introspectOwnerName).
			Return(owner, nil).Once()
		e.database.On("GetUserBySubject", mock.Anything, mock.Anything, "the-subject").
			Return(&record.User{ID: introspectUserID, Subject: "the-subject", Enabled: true}, nil).Once()
		e.database.On("GetRefreshTokenFamilyLiveness", mock.Anything, mock.Anything, introspectGrantID).
			Return(record.RefreshTokenFamilyLiveness{Live: true, IsROPC: false}, nil).Once()

		rr := e.post(t, apiForm())

		assertIntrospection(t, rr, inactiveAnswer)
		assert.Equal(t, introspectOutcome("inactive"), e.samples(t))
	})

	t.Run("password-grant token inactive when password flow is off", func(t *testing.T) {
		e := newIntrospectEndpoint(t)
		e.settings.ResourceOwnerPasswordCredentialsEnabled = false
		e.callerFound(introspectingCaller(t))

		owner := tokenOwner()
		owner.AuthorizationCodeEnabled = true
		owner.ResourceOwnerPasswordCredentialsEnabled = nil
		e.parses(apiAccessToken(introspectResource))
		e.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, introspectOwnerName).
			Return(owner, nil).Once()
		e.database.On("GetUserBySubject", mock.Anything, mock.Anything, "the-subject").
			Return(&record.User{ID: introspectUserID, Subject: "the-subject", Enabled: true}, nil).Once()
		e.database.On("GetRefreshTokenFamilyLiveness", mock.Anything, mock.Anything, introspectGrantID).
			Return(record.RefreshTokenFamilyLiveness{Live: true, IsROPC: true}, nil).Once()

		rr := e.post(t, apiForm())

		assertIntrospection(t, rr, inactiveAnswer)
		assert.Equal(t, introspectOutcome("inactive"), e.samples(t))
	})
}

func TestHandleRevokePost_RevokesGrantlessTokensWhenIssuingFlowDisabled(t *testing.T) {
	t.Run("revokes client credentials token by jti when client credentials flow is off", func(t *testing.T) {
		e := newRevokeEndpoint(t)
		caller := confidentialCaller(t)
		caller.ClientCredentialsEnabled = false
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
		e.database.On("RecordAccessTokenRevoked", mock.Anything, mock.Anything, revokeAccessJTI, expires).
			Return(true, nil).Once()
		e.auditLogger.On("Log", mock.Anything, "revoked_access_token", map[string]interface{}{
			"client_id": revokeCallerID,
			"jti":       revokeAccessJTI,
		}).Return().Once()

		rr := e.post(t, callerForm())

		assertRevokedAnswer(t, rr)
		assert.Equal(t, revokeOutcome("revoked"), e.samples(t))
		e.database.AssertNotCalled(t, "GetClientPermissionIdentifiersForResource", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("revokes implicit-flow token by jti when implicit flow is off and allowance is withdrawn", func(t *testing.T) {
		e := newRevokeEndpoint(t)
		e.settings.ImplicitFlowEnabled = false
		caller := confidentialCaller(t)
		caller.ImplicitGrantEnabled = nil
		caller.AdministrativeScopesAllowed = false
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
		e.database.AssertNotCalled(t, "GetUserPermissionIdentifiersForResource", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("another client trying to revoke during flow refusal meets 400 invalid_grant", func(t *testing.T) {
		e := newRevokeEndpoint(t)
		caller := confidentialCaller(t)
		e.callerFound(caller)

		owner := &record.Client{
			ID:                       revokeOwnerID,
			ClientIdentifier:         revokeOwnerName,
			Enabled:                  true,
			ClientCredentialsEnabled: false,
		}
		expires := time.Now().UTC().Add(5 * time.Minute).Truncate(time.Second)
		token := &oauth.JWTToken{
			TokenBase64: revokeTokenString,
			Header:      map[string]interface{}{"alg": "RS256", "typ": "at+jwt"},
			Claims: map[string]interface{}{
				"iss": revokeIssuer, "sub": revokeOwnerName, "client_id": revokeOwnerName,
				"jti": revokeAccessJTI, "typ": "Bearer", "exp": float64(expires.Unix()),
			},
		}
		e.parses(token)
		e.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, revokeOwnerName).Return(owner, nil).Once()
		e.database.On("IsAccessTokenRevoked", mock.Anything, mock.Anything, revokeAccessJTI).Return(false, nil).Once()
		e.auditLogger.On("Log", mock.Anything, "token_revocation_refused", map[string]interface{}{
			"client_id":       revokeCallerID,
			"token_client_id": revokeOwnerID,
			"token_type":      "access_token",
		}).Return().Once()

		rr := e.post(t, callerForm())

		assertErrorAnswer(t, rr, http.StatusBadRequest, "invalid_grant", "The token was issued to another client.")
		assert.Equal(t, revokeOutcome("refused"), e.samples(t))
	})

	t.Run("disabled client's token presented by another enabled client answers 200 with nothing revoked", func(t *testing.T) {
		e := newRevokeEndpoint(t)
		caller := confidentialCaller(t)
		e.callerFound(caller)

		owner := &record.Client{
			ID:                       revokeOwnerID,
			ClientIdentifier:         revokeOwnerName,
			Enabled:                  false,
			ClientCredentialsEnabled: false,
		}
		token := &oauth.JWTToken{
			TokenBase64: revokeTokenString,
			Header:      map[string]interface{}{"alg": "RS256", "typ": "at+jwt"},
			Claims: map[string]interface{}{
				"iss": revokeIssuer, "sub": revokeOwnerName, "client_id": revokeOwnerName,
				"jti": revokeAccessJTI, "typ": "Bearer", "exp": float64(time.Now().Add(time.Hour).Unix()),
			},
		}
		e.parses(token)
		e.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, revokeOwnerName).Return(owner, nil).Once()

		rr := e.post(t, callerForm())

		assertRevokedAnswer(t, rr)
		assert.Equal(t, revokeOutcome("invalid_token"), e.samples(t))
		e.database.AssertNotCalled(t, "RecordAccessTokenRevoked", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})
}

func TestHandleRevokePost_RevokesGrantTokensWhenIssuingFlowDisabled(t *testing.T) {
	t.Run("revokes authorization code grant when authorization code is off and allowance is withdrawn", func(t *testing.T) {
		e := newRevokeEndpoint(t)
		caller := confidentialCaller(t)
		caller.AuthorizationCodeEnabled = false
		caller.AdministrativeScopesAllowed = false
		e.callerFound(caller)

		token := grantAccessToken(revokeCallerName)
		token.Claims["scope"] = "openid authserver:manage"
		e.parses(token)
		e.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, revokeCallerName).Return(caller, nil).Once()
		e.database.On("GetUserBySubject", mock.Anything, mock.Anything, "the-subject").
			Return(&record.User{ID: revokeUserID, Subject: "the-subject", Enabled: true}, nil).Once()
		e.database.On("GetRefreshTokenFamilyLiveness", mock.Anything, mock.Anything, revokeGrantID).
			Return(record.RefreshTokenFamilyLiveness{Live: true, IsROPC: false}, nil).Once()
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
		e.database.AssertNotCalled(t, "GetUserPermissionIdentifiersForResource", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("revokes password grant when password flow is off", func(t *testing.T) {
		e := newRevokeEndpoint(t)
		e.settings.ResourceOwnerPasswordCredentialsEnabled = false
		caller := confidentialCaller(t)
		caller.AuthorizationCodeEnabled = true
		caller.ResourceOwnerPasswordCredentialsEnabled = nil
		e.callerFound(caller)

		token := grantAccessToken(revokeCallerName)
		e.parses(token)
		e.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, revokeCallerName).Return(caller, nil).Once()
		e.database.On("GetUserBySubject", mock.Anything, mock.Anything, "the-subject").
			Return(&record.User{ID: revokeUserID, Subject: "the-subject", Enabled: true}, nil).Once()
		e.database.On("GetRefreshTokenFamilyLiveness", mock.Anything, mock.Anything, revokeGrantID).
			Return(record.RefreshTokenFamilyLiveness{Live: true, IsROPC: true}, nil).Once()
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
	})

	t.Run("another client trying to revoke a grant token during flow refusal meets 400 invalid_grant", func(t *testing.T) {
		e := newRevokeEndpoint(t)
		caller := confidentialCaller(t)
		e.callerFound(caller)

		owner := &record.Client{
			ID:                       revokeOwnerID,
			ClientIdentifier:         revokeOwnerName,
			Enabled:                  true,
			AuthorizationCodeEnabled: false,
		}
		e.parses(grantAccessToken(revokeOwnerName))
		e.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, revokeOwnerName).Return(owner, nil).Once()
		e.database.On("GetUserBySubject", mock.Anything, mock.Anything, "the-subject").
			Return(&record.User{ID: revokeUserID, Subject: "the-subject", Enabled: true}, nil).Once()
		e.database.On("GetRefreshTokenFamilyLiveness", mock.Anything, mock.Anything, revokeGrantID).
			Return(record.RefreshTokenFamilyLiveness{Live: true, IsROPC: false}, nil).Once()
		e.auditLogger.On("Log", mock.Anything, "token_revocation_refused", map[string]interface{}{
			"client_id":       revokeCallerID,
			"token_client_id": revokeOwnerID,
			"token_type":      "access_token",
		}).Return().Once()

		rr := e.post(t, callerForm())

		assertErrorAnswer(t, rr, http.StatusBadRequest, "invalid_grant", "The token was issued to another client.")
		assert.Equal(t, revokeOutcome("refused"), e.samples(t))
	})

	t.Run("revoked grant wins over disabled flow and answers 200 with nothing revoked", func(t *testing.T) {
		e := newRevokeEndpoint(t)
		caller := confidentialCaller(t)
		caller.AuthorizationCodeEnabled = false
		e.callerFound(caller)

		e.parses(grantAccessToken(revokeCallerName))
		e.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, revokeCallerName).Return(caller, nil).Once()
		e.database.On("GetUserBySubject", mock.Anything, mock.Anything, "the-subject").
			Return(&record.User{ID: revokeUserID, Subject: "the-subject", Enabled: true}, nil).Once()
		e.database.On("GetRefreshTokenFamilyLiveness", mock.Anything, mock.Anything, revokeGrantID).
			Return(record.RefreshTokenFamilyLiveness{}, nil).Once()

		rr := e.post(t, callerForm())

		assertRevokedAnswer(t, rr)
		assert.Equal(t, revokeOutcome("invalid_token"), e.samples(t))
		assertNotAttempted(t, e.database, "RunInTransaction")
	})
}
