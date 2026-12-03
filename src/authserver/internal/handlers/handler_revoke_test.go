package handlers

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/liveness"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/render"
	"github.com/leodip/goiabada/authserver/internal/revocationmetrics"
	"github.com/leodip/goiabada/authserver/internal/signingkeys"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/leodip/goiabada/core/metrics"
	"github.com/leodip/goiabada/core/oauth"
)

// The revocation endpoint's handler (#676 decisions 1, 8, 10 and 12, RFC 7009): what a running server
// cannot be made to do on demand, a fault reading the keys or the database, which answers 503 and
// never the 200 of an invalid token, and what each outcome writes: the audit events with their
// payloads, the warning record of a refused client and the metric's label. The integration tier
// holds what the revocation does to the grant across endpoints.

const (
	revokeIssuer      = "https://auth.example.com"
	revokeCallerID    = int64(71)
	revokeOwnerID     = int64(72)
	revokeUserID      = int64(73)
	revokeGrantID     = "fam-of-the-grant"
	revokeRefreshJTI  = "rt-presented"
	revokeAccessJTI   = "at-presented"
	revokeTokenString = "the.presented.token"
	revokeCallerName  = "the-caller"
	revokeOwnerName   = "the-owner"
)

// revokeUnavailable is the answer to a fault: RFC 7009 section 2.2.1's 503, on which the client
// assumes the token still exists and may retry.
const revokeUnavailableCode = "temporarily_unavailable"

// revokeEndpoint is the handler over a mocked database, token parser and audit logger, answering
// through the real JSON writer, so each test reads the status, headers and body a client would.
type revokeEndpoint struct {
	database    *datamocks.Database
	parser      *handlersmocks.TokenParser
	auditLogger *handlersmocks.AuditLogger
	registry    *metrics.Registry
	settings    *record.Settings
	handler     http.HandlerFunc
}

func newRevokeEndpoint(t *testing.T) *revokeEndpoint {
	t.Helper()
	e := &revokeEndpoint{
		database:    datamocks.NewDatabase(t),
		parser:      handlersmocks.NewTokenParser(t),
		auditLogger: handlersmocks.NewAuditLogger(t),
		registry:    metrics.NewRegistry(),
		settings:    &record.Settings{ID: 1, Issuer: revokeIssuer},
	}
	e.handler = HandleRevokePost(render.New(nil, nil, nil), e.database, e.parser, testDataCipher, e.auditLogger,
		revocationmetrics.Register(e.registry))
	return e
}

// confidentialCaller is the calling client, a confidential one whose secret is "caller-secret".
func confidentialCaller(t *testing.T) *record.Client {
	t.Helper()
	encrypted, err := testDataCipher.Encrypt("caller-secret")
	require.NoError(t, err)
	return &record.Client{ID: revokeCallerID, ClientIdentifier: revokeCallerName, Enabled: true,
		AuthorizationCodeEnabled: true, ClientSecretEncrypted: encrypted}
}

// callerFound has the caller's lookup by its identifier answer client.
func (e *revokeEndpoint) callerFound(client *record.Client) {
	e.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, client.ClientIdentifier).
		Return(client, nil).Once()
}

// parses has the parser accept the presented token as token.
func (e *revokeEndpoint) parses(token *oauth.JWTToken) {
	e.parser.On("DecodeAndValidateTokenString", mock.Anything, revokeTokenString, true).Return(token, nil).Once()
}

// post submits form, with the caller's credentials in the body when secret is not empty.
func (e *revokeEndpoint) post(t *testing.T, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	return e.postBody(t, form.Encode(), nil)
}

// postBody posts body as it is, form-encoded or not, with the given Authorization header, if any.
func (e *revokeEndpoint) postBody(t *testing.T, body string, authorization *string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/auth/revoke", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if authorization != nil {
		req.Header.Set("Authorization", *authorization)
	}
	req = withSettings(req, e.settings)
	rr := httptest.NewRecorder()
	e.handler.ServeHTTP(rr, req)
	return rr
}

// samples answers the revocation family's sample lines in the registry's exposition.
func (e *revokeEndpoint) samples(t *testing.T) []string {
	t.Helper()
	rec := httptest.NewRecorder()
	e.registry.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	var samples []string
	for _, line := range strings.Split(rec.Body.String(), "\n") {
		if strings.HasPrefix(line, "goiabada_revocation_requests_total{") {
			samples = append(samples, line)
		}
	}
	return samples
}

func revokeOutcome(outcome string) []string {
	return []string{`goiabada_revocation_requests_total{outcome="` + outcome + `"} 1`}
}

// callerForm is a revocation of the presented token by the confidential caller, in the body.
func callerForm(extra ...string) url.Values {
	form := url.Values{"token": {revokeTokenString}, "client_id": {revokeCallerName}, "client_secret": {"caller-secret"}}
	for i := 0; i+1 < len(extra); i += 2 {
		form.Set(extra[i], extra[i+1])
	}
	return form
}

// grantAccessToken is a live access token of an offline authorization code grant, naming its grant
// and its client's internal row id, with no session, issued to clientIdentifier.
func grantAccessToken(clientIdentifier string, clientID int64) *oauth.JWTToken {
	return &oauth.JWTToken{
		TokenBase64: revokeTokenString,
		Header:      map[string]interface{}{"alg": "RS256", "typ": "at+jwt"},
		Claims: map[string]interface{}{
			"iss": revokeIssuer, "sub": "the-subject", "client_id": clientIdentifier,
			"client_internal_id": float64(clientID), "grant_id": revokeGrantID,
			"jti": revokeAccessJTI, "typ": "Bearer", "auth_time": float64(time.Now().Unix()),
			"auth_state_generation": float64(0),
		},
	}
}

// sessionRefreshToken is a session-bound refresh token of an authorization code grant.
func sessionRefreshToken() *oauth.JWTToken {
	return &oauth.JWTToken{
		TokenBase64: revokeTokenString,
		Header:      map[string]interface{}{"alg": "RS256", "typ": "JWT"},
		Claims: map[string]interface{}{
			"iss": revokeIssuer, "aud": revokeIssuer, "sub": "the-subject", "jti": revokeRefreshJTI, "typ": "Refresh",
		},
	}
}

// offlineRefreshToken is a live offline refresh token of the password grant.
func offlineRefreshToken() *oauth.JWTToken {
	return &oauth.JWTToken{
		TokenBase64: revokeTokenString,
		Header:      map[string]interface{}{"alg": "RS256", "typ": "JWT"},
		Claims: map[string]interface{}{
			"iss": revokeIssuer, "aud": revokeIssuer, "sub": "the-subject", "jti": revokeRefreshJTI, "typ": "Offline",
			"offline_access_max_lifetime": float64(time.Now().Add(time.Hour).Unix()),
		},
	}
}

// accessTokenLive arms the reads the access-token check makes of a live offline authorization code
// access token issued to owner, of an enabled user on generation 0, whose grant is live.
func (e *revokeEndpoint) accessTokenLive(owner *record.Client) {
	e.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, owner.ClientIdentifier).
		Return(owner, nil).Once()
	e.database.On("GetUserBySubject", mock.Anything, mock.Anything, "the-subject").
		Return(&record.User{ID: revokeUserID, Subject: "the-subject", Enabled: true}, nil).Once()
	e.database.On("GetRefreshTokenFamilyLiveness", mock.Anything, mock.Anything, revokeGrantID).
		Return(record.RefreshTokenFamilyLiveness{Live: true, IsROPC: false}, nil).Once()
}

// refreshTokenLive arms the reads the refresh-token check makes of a live password grant token of
// the client whose row id is ownerID.
func (e *revokeEndpoint) refreshTokenLive(ownerID int64) {
	row := &record.RefreshToken{
		ID: 9, RefreshTokenJTI: revokeRefreshJTI, FirstRefreshTokenJTI: revokeGrantID, RefreshTokenType: "Offline",
		UserID:          sql.NullInt64{Int64: revokeUserID, Valid: true},
		ClientID:        sql.NullInt64{Int64: ownerID, Valid: true},
		AuthenticatedAt: sql.NullTime{Time: time.Now().Add(-time.Minute), Valid: true},
	}
	e.database.On("GetRefreshTokenByJTI", mock.Anything, mock.Anything, revokeRefreshJTI).Return(row, nil).Once()
	e.database.On("RefreshTokenLoadUser", mock.Anything, mock.Anything, row).Run(func(args mock.Arguments) {
		args.Get(2).(*record.RefreshToken).User = record.User{ID: revokeUserID, Enabled: true}
	}).Return(nil).Once()
	e.database.On("RefreshTokenLoadClient", mock.Anything, mock.Anything, row).Return(nil).Once()
	e.database.On("IsRefreshTokenFamilyRevoked", mock.Anything, mock.Anything, revokeGrantID).Return(false, nil).Once()
}

// grantRevoked arms the sixth revocation operation over the grant, with one live member to sweep.
func (e *revokeEndpoint) grantRevoked() {
	datamocks.ExpectRunInTransaction(e.database, revokeTx)
	e.database.On("RecordRefreshTokenFamilyRevoked", mock.Anything, revokeTx, revokeGrantID, "client_revoked").
		Return(true, nil).Once()
	e.database.On("GetRefreshTokensByFirstRefreshTokenJTI", mock.Anything, revokeTx, revokeGrantID).
		Return([]*record.RefreshToken{{ID: 9, RefreshTokenJTI: revokeRefreshJTI, FirstRefreshTokenJTI: revokeGrantID}}, nil).Once()
	e.database.On("UpdateRefreshToken", mock.Anything, revokeTx, mock.Anything).Return(nil).Once()
}

// assertRevokedAnswer asserts the 200 with an empty body RFC 7009 section 2.2 answers.
func assertRevokedAnswer(t *testing.T, rr *httptest.ResponseRecorder) {
	t.Helper()
	assert.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	assert.Empty(t, rr.Body.String())
}

// assertErrorAnswer asserts status and the error code and description of an RFC 6749 section 5.2
// error response; a description ending in "..." is matched as a prefix.
func assertErrorAnswer(t *testing.T, rr *httptest.ResponseRecorder, status int, code, description string) {
	t.Helper()
	require.Equal(t, status, rr.Code, rr.Body.String())
	assert.Equal(t, "application/json", rr.Header().Get("Content-Type"))
	var body map[string]string
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body), rr.Body.String())
	assert.Equal(t, code, body["error"])
	if prefix, ok := strings.CutSuffix(description, "..."); ok {
		assert.True(t, strings.HasPrefix(body["error_description"], prefix), body["error_description"])
	} else {
		assert.Equal(t, description, body["error_description"])
	}
}

// A refresh token's grant is revoked: 200 with nothing in the body, revoked_grant with the jtis the
// operation moved, and the revoked outcome.
func TestHandleRevokePost_RevokesTheGrantOfARefreshToken(t *testing.T) {
	e := newRevokeEndpoint(t)
	e.callerFound(confidentialCaller(t))
	e.parses(offlineRefreshToken())
	e.refreshTokenLive(revokeCallerID)
	e.grantRevoked()
	e.auditLogger.On("Log", mock.Anything, "revoked_grant", map[string]interface{}{
		"client_id":                  revokeCallerID,
		"user_id":                    revokeUserID,
		"grant_id":                   revokeGrantID,
		"token_type":                 "refresh_token",
		"revoked_refresh_token_jtis": []string{revokeRefreshJTI},
	}).Return().Once()

	rr := e.post(t, callerForm())

	assertRevokedAnswer(t, rr)
	assert.Equal(t, revokeOutcome("revoked"), e.samples(t))
}

// An access token carrying grant_id revokes its whole grant, the refresh token included.
func TestHandleRevokePost_RevokesTheGrantOfAnAccessToken(t *testing.T) {
	e := newRevokeEndpoint(t)
	caller := confidentialCaller(t)
	e.callerFound(caller)
	e.parses(grantAccessToken(revokeCallerName, revokeCallerID))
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

// token_type_hint is ignored (RFC 7009 section 2.1 MAY, section 5): a wrong hint and an unknown one
// change nothing, the token says what it is.
func TestHandleRevokePost_IgnoresTheHint(t *testing.T) {
	for _, hint := range []string{"access_token", "refresh_token", "not_a_hint"} {
		t.Run(hint, func(t *testing.T) {
			e := newRevokeEndpoint(t)
			e.callerFound(confidentialCaller(t))
			e.parses(offlineRefreshToken())
			e.refreshTokenLive(revokeCallerID)
			e.grantRevoked()
			e.auditLogger.On("Log", mock.Anything, "revoked_grant", mock.Anything).Return().Once()

			rr := e.post(t, callerForm("token_type_hint", hint))

			assertRevokedAnswer(t, rr)
		})
	}
}

// requireAccessTokenLive verifies that token evaluates to liveness.Live against settings and the
// armed database reads, independent of /auth/revoke accepting FlowDisabled tokens as revocable
// (#968 decision 4).
func requireAccessTokenLive(t *testing.T, settings *record.Settings, token *oauth.JWTToken, arm func(e *revokeEndpoint)) {
	t.Helper()
	check := newRevokeEndpoint(t)
	check.settings = settings
	arm(check)
	verdict, err := liveness.AccessToken(context.Background(), check.database, *token, settings, time.Now().UTC())
	require.NoError(t, err)
	require.Equal(t, liveness.Live, verdict.Refusal, "fixture must present a live access token, got refusal %v (flow=%q)", verdict.Refusal, verdict.Flow)
}

// A public client revokes with its client_id alone (RFC 7009 section 5).
func TestHandleRevokePost_APublicClientRevokesWithItsIdentifierAlone(t *testing.T) {
	e := newRevokeEndpoint(t)
	caller := &record.Client{ID: revokeCallerID, ClientIdentifier: revokeCallerName, Enabled: true, IsPublic: true, AuthorizationCodeEnabled: true}
	token := grantAccessToken(revokeCallerName, revokeCallerID)
	requireAccessTokenLive(t, e.settings, token, func(c *revokeEndpoint) { c.accessTokenLive(caller) })
	e.callerFound(caller)
	e.parses(token)
	e.accessTokenLive(caller)
	e.grantRevoked()
	e.auditLogger.On("Log", mock.Anything, "revoked_grant", mock.Anything).Return().Once()

	rr := e.post(t, url.Values{"token": {revokeTokenString}, "client_id": {revokeCallerName}})

	assertRevokedAnswer(t, rr)
}

// Another client's token is refused with 400 invalid_grant whether it works or not (#949 decision
// 4): nothing is revoked, nothing about the token's state is read, token_revocation_refused records
// the caller, the token's client and the type of token, and the outcome is refused.
func TestHandleRevokePost_RefusesAnotherClientsToken(t *testing.T) {
	passwordRow := func(revoked bool) *record.RefreshToken {
		return &record.RefreshToken{
			ID: 9, RefreshTokenJTI: revokeRefreshJTI, FirstRefreshTokenJTI: revokeGrantID, RefreshTokenType: "Offline",
			UserID:          sql.NullInt64{Int64: revokeUserID, Valid: true},
			ClientID:        sql.NullInt64{Int64: revokeOwnerID, Valid: true},
			AuthenticatedAt: sql.NullTime{Time: time.Now().Add(-time.Minute), Valid: true},
			Revoked:         revoked,
		}
	}
	codeRow := func(revoked bool, sid string) *record.RefreshToken {
		return &record.RefreshToken{
			ID: 9, RefreshTokenJTI: revokeRefreshJTI, FirstRefreshTokenJTI: revokeGrantID, RefreshTokenType: "Refresh",
			CodeID:            sql.NullInt64{Int64: 5, Valid: true},
			SessionIdentifier: sid,
			Revoked:           revoked,
		}
	}
	armCodeOwner := func(e *revokeEndpoint, row *record.RefreshToken) {
		e.database.On("GetRefreshTokenByJTI", mock.Anything, mock.Anything, revokeRefreshJTI).Return(row, nil).Once()
		e.database.On("RefreshTokenLoadCode", mock.Anything, mock.Anything, row).Run(func(args mock.Arguments) {
			args.Get(2).(*record.RefreshToken).Code = record.Code{
				ID: 5, ClientID: revokeOwnerID, UserID: revokeUserID, SessionIdentifier: row.SessionIdentifier,
			}
		}).Return(nil).Once()
	}

	cases := []struct {
		name      string
		tokenType string
		arm       func(e *revokeEndpoint)
	}{
		{"a live password-grant refresh token", "refresh_token", func(e *revokeEndpoint) {
			e.parses(offlineRefreshToken())
			e.database.On("GetRefreshTokenByJTI", mock.Anything, mock.Anything, revokeRefreshJTI).
				Return(passwordRow(false), nil).Once()
		}},
		{"a revoked password-grant refresh token", "refresh_token", func(e *revokeEndpoint) {
			e.parses(offlineRefreshToken())
			e.database.On("GetRefreshTokenByJTI", mock.Anything, mock.Anything, revokeRefreshJTI).
				Return(passwordRow(true), nil).Once()
		}},
		{"a disabled-user refresh token", "refresh_token", func(e *revokeEndpoint) {
			e.parses(offlineRefreshToken())
			e.database.On("GetRefreshTokenByJTI", mock.Anything, mock.Anything, revokeRefreshJTI).
				Return(passwordRow(false), nil).Once()
		}},
		{"a live code-descended refresh token", "refresh_token", func(e *revokeEndpoint) {
			e.parses(sessionRefreshToken())
			armCodeOwner(e, codeRow(false, "live-sid"))
		}},
		{"a revoked code-descended refresh token", "refresh_token", func(e *revokeEndpoint) {
			e.parses(sessionRefreshToken())
			armCodeOwner(e, codeRow(true, "live-sid"))
		}},
		{"an ended-session refresh token", "refresh_token", func(e *revokeEndpoint) {
			e.parses(sessionRefreshToken())
			armCodeOwner(e, codeRow(false, "ended-sid"))
		}},
		{"a disabled-owner refresh token", "refresh_token", func(e *revokeEndpoint) {
			e.parses(offlineRefreshToken())
			e.database.On("GetRefreshTokenByJTI", mock.Anything, mock.Anything, revokeRefreshJTI).
				Return(passwordRow(false), nil).Once()
		}},
		{"a live access token with a grant", "access_token", func(e *revokeEndpoint) {
			e.parses(grantAccessToken(revokeOwnerName, revokeOwnerID))
		}},
		{"a revoked access token with a grant", "access_token", func(e *revokeEndpoint) {
			e.parses(grantAccessToken(revokeOwnerName, revokeOwnerID))
		}},
		{"a disabled-owner access token with a grant", "access_token", func(e *revokeEndpoint) {
			e.parses(grantAccessToken(revokeOwnerName, revokeOwnerID))
		}},
		{"a live access token without a grant", "access_token", func(e *revokeEndpoint) {
			e.parses(grantlessAccessToken(revokeOwnerName, revokeOwnerID, false, time.Now().Add(time.Hour)))
		}},
		{"a revoked access token without a grant", "access_token", func(e *revokeEndpoint) {
			e.parses(grantlessAccessToken(revokeOwnerName, revokeOwnerID, true, time.Now().Add(time.Hour)))
		}},
		{"a disabled-owner access token without a grant", "access_token", func(e *revokeEndpoint) {
			e.parses(grantlessAccessToken(revokeOwnerName, revokeOwnerID, false, time.Now().Add(time.Hour)))
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newRevokeEndpoint(t)
			e.callerFound(confidentialCaller(t))
			tc.arm(e)
			e.auditLogger.On("Log", mock.Anything, "token_revocation_refused", map[string]interface{}{
				"client_id":       revokeCallerID,
				"token_client_id": revokeOwnerID,
				"token_type":      tc.tokenType,
			}).Return().Once()

			rr := e.post(t, callerForm())

			assertErrorAnswer(t, rr, http.StatusBadRequest, "invalid_grant", "The token was issued to another client.")
			assert.Equal(t, revokeOutcome("refused"), e.samples(t))
			assertNotAttempted(t, e.database, "RunInTransaction")
			assertNotAttempted(t, e.database, "RecordAccessTokenRevoked")
		})
	}
}

// Ownership of another client's refresh token reads only the owner (the row itself for a password
// grant token, and the row plus its code for a code-descended token), never the user, client row,
// session or family (#949 decision 4). A failing user read cannot turn the 400 into a 503.
func TestHandleRevokePost_AnotherClientsRefreshTokenReadsOwnerAlone(t *testing.T) {
	userBoom := errors.New("user table unavailable")

	t.Run("password grant shape does not read user, client, session or family", func(t *testing.T) {
		e := newRevokeEndpoint(t)
		e.callerFound(confidentialCaller(t))
		e.parses(offlineRefreshToken())
		row := &record.RefreshToken{
			ID: 9, RefreshTokenJTI: revokeRefreshJTI, FirstRefreshTokenJTI: revokeGrantID, RefreshTokenType: "Offline",
			UserID:          sql.NullInt64{Int64: revokeUserID, Valid: true},
			ClientID:        sql.NullInt64{Int64: revokeOwnerID, Valid: true},
			AuthenticatedAt: sql.NullTime{Time: time.Now().Add(-time.Minute), Valid: true},
		}
		e.database.On("GetRefreshTokenByJTI", mock.Anything, mock.Anything, revokeRefreshJTI).Return(row, nil).Once()
		e.database.On("RefreshTokenLoadUser", mock.Anything, mock.Anything, row).Return(userBoom).Maybe()
		e.auditLogger.On("Log", mock.Anything, "token_revocation_refused", map[string]interface{}{
			"client_id":       revokeCallerID,
			"token_client_id": revokeOwnerID,
			"token_type":      "refresh_token",
		}).Return().Once()

		rr := e.post(t, callerForm())

		assertErrorAnswer(t, rr, http.StatusBadRequest, "invalid_grant", "The token was issued to another client.")
		assert.Equal(t, revokeOutcome("refused"), e.samples(t))
		e.database.AssertNotCalled(t, "RefreshTokenLoadUser", mock.Anything, mock.Anything, mock.Anything)
		e.database.AssertNotCalled(t, "RefreshTokenLoadClient", mock.Anything, mock.Anything, mock.Anything)
		e.database.AssertNotCalled(t, "IsRefreshTokenFamilyRevoked", mock.Anything, mock.Anything, mock.Anything)
		e.database.AssertNotCalled(t, "GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, mock.Anything)
		e.database.AssertNotCalled(t, "GetClientByID", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("code-descended shape does not read user, session or family", func(t *testing.T) {
		e := newRevokeEndpoint(t)
		e.callerFound(confidentialCaller(t))
		e.parses(sessionRefreshToken())
		row := &record.RefreshToken{
			ID: 9, RefreshTokenJTI: revokeRefreshJTI, FirstRefreshTokenJTI: revokeGrantID, RefreshTokenType: "Refresh",
			CodeID:            sql.NullInt64{Int64: 5, Valid: true},
			SessionIdentifier: "ended-sid",
		}
		e.database.On("GetRefreshTokenByJTI", mock.Anything, mock.Anything, revokeRefreshJTI).Return(row, nil).Once()
		e.database.On("RefreshTokenLoadCode", mock.Anything, mock.Anything, row).Run(func(args mock.Arguments) {
			args.Get(2).(*record.RefreshToken).Code = record.Code{
				ID: 5, ClientID: revokeOwnerID, UserID: revokeUserID, SessionIdentifier: "ended-sid",
			}
		}).Return(nil).Once()
		e.database.On("CodeLoadUser", mock.Anything, mock.Anything, mock.Anything).Return(userBoom).Maybe()
		e.auditLogger.On("Log", mock.Anything, "token_revocation_refused", map[string]interface{}{
			"client_id":       revokeCallerID,
			"token_client_id": revokeOwnerID,
			"token_type":      "refresh_token",
		}).Return().Once()

		rr := e.post(t, callerForm())

		assertErrorAnswer(t, rr, http.StatusBadRequest, "invalid_grant", "The token was issued to another client.")
		assert.Equal(t, revokeOutcome("refused"), e.samples(t))
		e.database.AssertNotCalled(t, "CodeLoadUser", mock.Anything, mock.Anything, mock.Anything)
		e.database.AssertNotCalled(t, "IsRefreshTokenFamilyRevoked", mock.Anything, mock.Anything, mock.Anything)
		e.database.AssertNotCalled(t, "GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, mock.Anything)
		e.database.AssertNotCalled(t, "GetClientByID", mock.Anything, mock.Anything, mock.Anything)
	})
}

// An older access token without client_internal_id is matched by the identity-only checks (#949
// decision 9): identifier lookup, client creation time and, for a token issued in that same second,
// the record of deleted identifiers, reading nothing about the token's state.
func TestHandleRevokePost_OlderAccessTokenWithoutInternalID(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	olderToken := func(clientIdentifier string, issuedAt time.Time) *oauth.JWTToken {
		token := grantAccessToken(clientIdentifier, 0)
		delete(token.Claims, "client_internal_id")
		token.Claims["iat"] = float64(issuedAt.Unix())
		return token
	}

	t.Run("another client's token, including a disabled owner, is refused before reading state", func(t *testing.T) {
		e := newRevokeEndpoint(t)
		e.callerFound(confidentialCaller(t))
		owner := &record.Client{
			ID: revokeOwnerID, ClientIdentifier: revokeOwnerName, Enabled: false,
			CreatedAt: sql.NullTime{Time: now.Add(-time.Hour), Valid: true},
		}
		e.parses(olderToken(revokeOwnerName, now))
		e.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, revokeOwnerName).
			Return(owner, nil).Once()
		e.auditLogger.On("Log", mock.Anything, "token_revocation_refused", map[string]interface{}{
			"client_id":       revokeCallerID,
			"token_client_id": revokeOwnerID,
			"token_type":      "access_token",
		}).Return().Once()

		rr := e.post(t, callerForm())

		assertErrorAnswer(t, rr, http.StatusBadRequest, "invalid_grant", "The token was issued to another client.")
		assert.Equal(t, revokeOutcome("refused"), e.samples(t))
		e.database.AssertNotCalled(t, "GetUserBySubject", mock.Anything, mock.Anything, mock.Anything)
		e.database.AssertNotCalled(t, "GetRefreshTokenFamilyLiveness", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("same-second token of another client with no deletion in that second is refused", func(t *testing.T) {
		e := newRevokeEndpoint(t)
		e.callerFound(confidentialCaller(t))
		owner := &record.Client{
			ID: revokeOwnerID, ClientIdentifier: revokeOwnerName, Enabled: false,
			CreatedAt: sql.NullTime{Time: now, Valid: true},
		}
		e.parses(olderToken(revokeOwnerName, now))
		e.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, revokeOwnerName).
			Return(owner, nil).Once()
		e.database.On("GetDeletedClientByClientIdentifier", mock.Anything, mock.Anything, revokeOwnerName).
			Return(nil, nil).Once()
		e.auditLogger.On("Log", mock.Anything, "token_revocation_refused", map[string]interface{}{
			"client_id":       revokeCallerID,
			"token_client_id": revokeOwnerID,
			"token_type":      "access_token",
		}).Return().Once()

		rr := e.post(t, callerForm())

		assertErrorAnswer(t, rr, http.StatusBadRequest, "invalid_grant", "The token was issued to another client.")
		assert.Equal(t, revokeOutcome("refused"), e.samples(t))
	})

	t.Run("same-second token whose identifier was deleted in that second cannot establish an owner", func(t *testing.T) {
		e := newRevokeEndpoint(t)
		e.callerFound(confidentialCaller(t))
		owner := &record.Client{
			ID: revokeOwnerID, ClientIdentifier: revokeOwnerName, Enabled: true,
			CreatedAt: sql.NullTime{Time: now, Valid: true},
		}
		e.parses(olderToken(revokeOwnerName, now))
		e.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, revokeOwnerName).
			Return(owner, nil).Once()
		e.database.On("GetDeletedClientByClientIdentifier", mock.Anything, mock.Anything, revokeOwnerName).
			Return(&record.DeletedClient{ClientIdentifier: revokeOwnerName, DeletedAt: now}, nil).Once()

		rr := e.post(t, callerForm())

		assertRevokedAnswer(t, rr)
		assert.Equal(t, revokeOutcome("invalid_token"), e.samples(t))
	})

	t.Run("token issued before the current holder's creation cannot establish an owner", func(t *testing.T) {
		e := newRevokeEndpoint(t)
		e.callerFound(confidentialCaller(t))
		owner := &record.Client{
			ID: revokeOwnerID, ClientIdentifier: revokeOwnerName, Enabled: true,
			CreatedAt: sql.NullTime{Time: now, Valid: true},
		}
		e.parses(olderToken(revokeOwnerName, now.Add(-time.Minute)))
		e.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, revokeOwnerName).
			Return(owner, nil).Once()

		rr := e.post(t, callerForm())

		assertRevokedAnswer(t, rr)
		assert.Equal(t, revokeOutcome("invalid_token"), e.samples(t))
	})

	t.Run("owner revokes its own older access token", func(t *testing.T) {
		e := newRevokeEndpoint(t)
		caller := confidentialCaller(t)
		caller.CreatedAt = sql.NullTime{Time: now.Add(-time.Hour), Valid: true}
		e.callerFound(caller)
		e.parses(olderToken(revokeCallerName, now))
		e.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, revokeCallerName).
			Return(caller, nil).Times(2)
		e.database.On("GetUserBySubject", mock.Anything, mock.Anything, "the-subject").
			Return(&record.User{ID: revokeUserID, Subject: "the-subject", Enabled: true}, nil).Once()
		e.database.On("GetRefreshTokenFamilyLiveness", mock.Anything, mock.Anything, revokeGrantID).
			Return(record.RefreshTokenFamilyLiveness{Live: true, IsROPC: false}, nil).Once()
		e.grantRevoked()
		e.auditLogger.On("Log", mock.Anything, "revoked_grant", mock.Anything).Return().Once()

		rr := e.post(t, callerForm())

		assertRevokedAnswer(t, rr)
		assert.Equal(t, revokeOutcome("revoked"), e.samples(t))
	})
}

// Another client's token can be replayed under any enabled public client's identifier, whether live
// or revoked. All of an owner's tokens share one audit budget, including access and refresh tokens
// and tokens without a grant. Every request is still refused and counted, and the owner can still
// revoke its own grant.
func TestHandleRevokePost_ForeignTokenAuditIsBoundedPerOwner(t *testing.T) {
	e := newRevokeEndpoint(t)
	e.settings.UserSessionIdleTimeoutInSeconds = 3600
	e.settings.UserSessionMaxLifetimeInSeconds = 86400
	implicitOn := true
	owner := &record.Client{
		ID:                       revokeOwnerID,
		ClientIdentifier:         revokeOwnerName,
		Enabled:                  true,
		IsPublic:                 true,
		AuthorizationCodeEnabled: true,
		ImplicitGrantEnabled:     &implicitOn,
	}
	e.auditLogger.On("Log", mock.Anything, "token_revocation_refused", map[string]interface{}{
		"client_id": int64(1001), "token_client_id": revokeOwnerID, "token_type": "access_token",
	}).Return().Once()

	now := time.Now().UTC()
	const implicitSessionID = "implicit-session-id"
	implicitToken := grantlessAccessToken(revokeOwnerName, revokeOwnerID, true, now.Add(time.Hour))
	implicitToken.Claims["sid"] = implicitSessionID

	cases := []struct {
		token *oauth.JWTToken
		arm   func(target *revokeEndpoint)
	}{
		{grantAccessToken(revokeOwnerName, revokeOwnerID), func(target *revokeEndpoint) {}},
		{offlineRefreshToken(), func(target *revokeEndpoint) {
			row := &record.RefreshToken{
				ID: 9, RefreshTokenJTI: revokeRefreshJTI, FirstRefreshTokenJTI: revokeGrantID, RefreshTokenType: "Offline",
				UserID:   sql.NullInt64{Int64: revokeUserID, Valid: true},
				ClientID: sql.NullInt64{Int64: revokeOwnerID, Valid: true},
			}
			target.database.On("GetRefreshTokenByJTI", mock.Anything, mock.Anything, revokeRefreshJTI).Return(row, nil).Once()
		}},
		{implicitToken, func(target *revokeEndpoint) {}},
	}
	for i, tc := range cases {
		for j := range 2 {
			caller := &record.Client{ID: int64(1001 + j), ClientIdentifier: fmt.Sprintf("public-caller-%d", j),
				Enabled: true, IsPublic: true}
			e.callerFound(caller)
			// Different signed representations must not get separate audit budgets.
			presented := fmt.Sprintf("presented.token.%d.%d", i, j)
			e.parser.On("DecodeAndValidateTokenString", mock.Anything, presented, true).Return(tc.token, nil).Once()
			tc.arm(e)

			rr := e.post(t, url.Values{
				"client_id": {caller.ClientIdentifier}, "token": {presented},
				"token_type_hint": {fmt.Sprintf("ignored-hint-%d", j)},
			})
			assertErrorAnswer(t, rr, http.StatusBadRequest, "invalid_grant", "The token was issued to another client.")
		}
	}
	assert.Equal(t, []string{`goiabada_revocation_requests_total{outcome="refused"} 6`}, e.samples(t))
	assertNotAttempted(t, e.database, "RunInTransaction")
	assertNotAttempted(t, e.database, "RecordAccessTokenRevoked")

	e.callerFound(owner)
	e.parses(grantAccessToken(revokeOwnerName, revokeOwnerID))
	e.accessTokenLive(owner)
	e.grantRevoked()
	e.auditLogger.On("Log", mock.Anything, "revoked_grant", mock.Anything).Return().Once()
	assertRevokedAnswer(t, e.post(t, url.Values{"client_id": {revokeOwnerName}, "token": {revokeTokenString}}))
}

func TestHandleRevokePost_ForeignTokenAuditKeepsIndependentOwners(t *testing.T) {
	e := newRevokeEndpoint(t)
	caller := &record.Client{ID: revokeCallerID, ClientIdentifier: revokeCallerName, Enabled: true, IsPublic: true}
	for i := range 2 {
		owner := &record.Client{ID: int64(2001 + i), ClientIdentifier: fmt.Sprintf("owner-%d", i), Enabled: true, ClientCredentialsEnabled: true}
		token := grantlessAccessToken(owner.ClientIdentifier, owner.ID, false, time.Now().Add(time.Hour))
		token.Claims["jti"] = fmt.Sprintf("owner-token-%d", i)
		e.callerFound(caller)
		e.parses(token)
		e.auditLogger.On("Log", mock.Anything, "token_revocation_refused", map[string]interface{}{
			"client_id": revokeCallerID, "token_client_id": owner.ID, "token_type": "access_token",
		}).Return().Once()

		assertErrorAnswer(t, e.post(t, url.Values{"client_id": {revokeCallerName}, "token": {revokeTokenString}}),
			http.StatusBadRequest, "invalid_grant", "The token was issued to another client.")
	}
}

func TestHandleRevokePost_ConcurrentForeignTokenAuditIsBounded(t *testing.T) {
	e := newRevokeEndpoint(t)
	caller := &record.Client{ID: revokeCallerID, ClientIdentifier: revokeCallerName, Enabled: true, IsPublic: true}
	token := grantlessAccessToken(revokeOwnerName, revokeOwnerID, false, time.Now().Add(time.Hour))
	e.auditLogger.On("Log", mock.Anything, "token_revocation_refused", mock.Anything).Return().Once()

	const requests = 32
	responses := make([]*httptest.ResponseRecorder, requests)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range requests {
		e.callerFound(caller)
		e.parses(token)
		request := httptest.NewRequest(http.MethodPost, "/auth/revoke", strings.NewReader(url.Values{
			"client_id": {revokeCallerName}, "token": {revokeTokenString},
		}.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request = withSettings(request, e.settings)
		responses[i] = httptest.NewRecorder()
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			e.handler.ServeHTTP(responses[i], request)
		}()
	}
	close(start)
	wg.Wait()
	for _, response := range responses {
		assertErrorAnswer(t, response, http.StatusBadRequest, "invalid_grant", "The token was issued to another client.")
	}
	assert.Equal(t, []string{`goiabada_revocation_requests_total{outcome="refused"} 32`}, e.samples(t))
	assertNotAttempted(t, e.database, "RecordAccessTokenRevoked")
}

// A token the parser refuses, a token that is neither an access nor a refresh token, a refresh
// token with no stored row, an access token whose owner cannot be established, and an owner's own
// non-revocable token are each answered 200 with nothing revoked and nothing audited (RFC 7009
// section 2.2), and the invalid_token outcome. No audit expectation is set, so any event fails the
// test.
func TestHandleRevokePost_AnInvalidTokenIsAnsweredOK(t *testing.T) {
	refusedByParser := errs.Wrap(signingkeys.ErrTokenRefused, "token is malformed")

	cases := []struct {
		name string
		arm  func(e *revokeEndpoint)
	}{
		{"a token the parser refuses: malformed, forged, expired or foreign", func(e *revokeEndpoint) {
			e.parser.On("DecodeAndValidateTokenString", mock.Anything, revokeTokenString, true).
				Return(nil, refusedByParser).Once()
		}},
		{"an access token issued before the upgrade", func(e *revokeEndpoint) {
			token := grantAccessToken(revokeCallerName, revokeCallerID)
			token.Header["typ"] = "JWT"
			delete(token.Claims, "client_id")
			delete(token.Claims, "client_internal_id")
			delete(token.Claims, "grant_id")
			e.parses(token)
		}},
		{"an ID token", func(e *revokeEndpoint) {
			e.parses(&oauth.JWTToken{TokenBase64: revokeTokenString, Header: map[string]interface{}{"typ": "JWT"},
				Claims: map[string]interface{}{"iss": revokeIssuer, "sub": "the-subject", "typ": "ID", "jti": "id-1"}})
		}},
		{"an access token with a malformed client_internal_id", func(e *revokeEndpoint) {
			token := grantAccessToken(revokeOwnerName, revokeOwnerID)
			token.Claims["client_internal_id"] = "not-a-number"
			e.parses(token)
		}},
		{"an access token from another issuer, owned by the caller", func(e *revokeEndpoint) {
			token := grantAccessToken(revokeCallerName, revokeCallerID)
			token.Claims["iss"] = "https://other.example.com"
			e.parses(token)
		}},
		{"an access token whose grant was revoked already", func(e *revokeEndpoint) {
			e.parses(grantAccessToken(revokeCallerName, revokeCallerID))
			e.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, revokeCallerName).
				Return(confidentialCaller(t), nil).Once()
			e.database.On("GetUserBySubject", mock.Anything, mock.Anything, "the-subject").
				Return(&record.User{ID: revokeUserID, Enabled: true}, nil).Once()
			e.database.On("GetRefreshTokenFamilyLiveness", mock.Anything, mock.Anything, revokeGrantID).
				Return(record.RefreshTokenFamilyLiveness{}, nil).Once()
		}},
		{"an access token without a grant, revoked already", func(e *revokeEndpoint) {
			e.parses(grantlessAccessToken(revokeCallerName, revokeCallerID, false, time.Now().Add(time.Hour)))
			e.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, revokeCallerName).
				Return(confidentialCaller(t), nil).Once()
			e.database.On("IsAccessTokenRevoked", mock.Anything, mock.Anything, revokeAccessJTI).Return(true, nil).Once()
		}},
		{"a refresh token with no row", func(e *revokeEndpoint) {
			e.parses(offlineRefreshToken())
			e.database.On("GetRefreshTokenByJTI", mock.Anything, mock.Anything, revokeRefreshJTI).Return(nil, nil).Once()
		}},
		{"a code-descended refresh token whose code row is gone", func(e *revokeEndpoint) {
			e.parses(sessionRefreshToken())
			row := &record.RefreshToken{ID: 9, RefreshTokenJTI: revokeRefreshJTI, FirstRefreshTokenJTI: revokeGrantID,
				CodeID: sql.NullInt64{Int64: 5, Valid: true}}
			e.database.On("GetRefreshTokenByJTI", mock.Anything, mock.Anything, revokeRefreshJTI).Return(row, nil).Once()
			e.database.On("RefreshTokenLoadCode", mock.Anything, mock.Anything, row).Return(nil).Once()
		}},
		{"a refresh token already revoked", func(e *revokeEndpoint) {
			e.parses(offlineRefreshToken())
			row := &record.RefreshToken{ID: 9, RefreshTokenJTI: revokeRefreshJTI, FirstRefreshTokenJTI: revokeGrantID,
				UserID: sql.NullInt64{Int64: revokeUserID, Valid: true}, ClientID: sql.NullInt64{Int64: revokeCallerID, Valid: true},
				AuthenticatedAt: sql.NullTime{Time: time.Now(), Valid: true}, Revoked: true}
			e.database.On("GetRefreshTokenByJTI", mock.Anything, mock.Anything, revokeRefreshJTI).Return(row, nil).Once()
			e.database.On("RefreshTokenLoadUser", mock.Anything, mock.Anything, row).Run(func(args mock.Arguments) {
				args.Get(2).(*record.RefreshToken).User = record.User{ID: revokeUserID, Enabled: true}
			}).Return(nil).Once()
			e.database.On("RefreshTokenLoadClient", mock.Anything, mock.Anything, row).Return(nil).Once()
		}},
		{"a live refresh token of an earlier issuer", func(e *revokeEndpoint) {
			token := offlineRefreshToken()
			token.Claims["iss"] = "https://other.example.com"
			token.Claims["aud"] = "https://other.example.com"
			e.parses(token)
			row := &record.RefreshToken{ID: 9, RefreshTokenJTI: revokeRefreshJTI, FirstRefreshTokenJTI: revokeGrantID,
				UserID: sql.NullInt64{Int64: revokeUserID, Valid: true}, ClientID: sql.NullInt64{Int64: revokeCallerID, Valid: true},
				AuthenticatedAt: sql.NullTime{Time: time.Now(), Valid: true}}
			e.database.On("GetRefreshTokenByJTI", mock.Anything, mock.Anything, revokeRefreshJTI).Return(row, nil).Once()
			e.database.On("RefreshTokenLoadUser", mock.Anything, mock.Anything, row).Run(func(args mock.Arguments) {
				args.Get(2).(*record.RefreshToken).User = record.User{ID: revokeUserID, Enabled: true}
			}).Return(nil).Once()
			e.database.On("RefreshTokenLoadClient", mock.Anything, mock.Anything, row).Return(nil).Once()
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newRevokeEndpoint(t)
			e.callerFound(confidentialCaller(t))
			tc.arm(e)

			rr := e.post(t, callerForm())

			assertRevokedAnswer(t, rr)
			assert.Equal(t, revokeOutcome("invalid_token"), e.samples(t))
			assertNotAttempted(t, e.database, "RunInTransaction")
			assertNotAttempted(t, e.database, "RecordAccessTokenRevoked")
		})
	}
}

// A fault reading the keys or the database answers 503, never the 200 of an invalid token, which
// would tell the client its token was revoked when it may still be live (RFC 7009 section 2.2.1).
// It is logged once at Error, nothing is audited, and the outcome is error.
func TestHandleRevokePost_AFaultAnswersServiceUnavailable(t *testing.T) {
	boom := errors.New("connection refused")

	cases := []struct {
		name string
		arm  func(e *revokeEndpoint)
	}{
		{"the caller cannot be looked up", func(e *revokeEndpoint) {
			e.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, revokeCallerName).
				Return(nil, boom).Once()
		}},
		{"the signing keys cannot be read", func(e *revokeEndpoint) {
			e.callerFound(confidentialCaller(t))
			e.parser.On("DecodeAndValidateTokenString", mock.Anything, revokeTokenString, true).Return(nil, boom).Once()
		}},
		{"the access token's state cannot be read", func(e *revokeEndpoint) {
			e.callerFound(confidentialCaller(t))
			e.parses(grantAccessToken(revokeCallerName, revokeCallerID))
			e.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, revokeCallerName).
				Return(confidentialCaller(t), nil).Once()
			e.database.On("GetUserBySubject", mock.Anything, mock.Anything, "the-subject").
				Return(&record.User{ID: revokeUserID, Enabled: true}, nil).Once()
			e.database.On("GetRefreshTokenFamilyLiveness", mock.Anything, mock.Anything, revokeGrantID).
				Return(record.RefreshTokenFamilyLiveness{}, boom).Once()
		}},
		{"an older access token's client cannot be read", func(e *revokeEndpoint) {
			e.callerFound(confidentialCaller(t))
			token := grantAccessToken(revokeOwnerName, revokeOwnerID)
			delete(token.Claims, "client_internal_id")
			e.parses(token)
			e.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, revokeOwnerName).
				Return(nil, boom).Once()
		}},
		{"an older access token's deleted client record cannot be read", func(e *revokeEndpoint) {
			now := time.Now().UTC().Truncate(time.Second)
			e.callerFound(confidentialCaller(t))
			token := grantAccessToken(revokeOwnerName, revokeOwnerID)
			delete(token.Claims, "client_internal_id")
			token.Claims["iat"] = float64(now.Unix())
			e.parses(token)
			e.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, revokeOwnerName).
				Return(&record.Client{ID: revokeOwnerID, ClientIdentifier: revokeOwnerName,
					CreatedAt: sql.NullTime{Time: now, Valid: true}}, nil).Once()
			e.database.On("GetDeletedClientByClientIdentifier", mock.Anything, mock.Anything, revokeOwnerName).
				Return(nil, boom).Once()
		}},
		{"an access token's stored jti cannot be read", func(e *revokeEndpoint) {
			e.callerFound(confidentialCaller(t))
			e.parses(grantlessAccessToken(revokeCallerName, revokeCallerID, false, time.Now().Add(time.Hour)))
			e.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, revokeCallerName).
				Return(confidentialCaller(t), nil).Once()
			e.database.On("IsAccessTokenRevoked", mock.Anything, mock.Anything, revokeAccessJTI).Return(false, boom).Once()
		}},
		{"an access token's jti cannot be stored", func(e *revokeEndpoint) {
			caller := confidentialCaller(t)
			caller.ClientCredentialsEnabled = true
			e.callerFound(caller)
			e.parses(grantlessAccessToken(revokeCallerName, revokeCallerID, false, time.Now().Add(time.Hour)))
			e.grantlessAccessTokenLive(caller, false)
			e.database.On("RecordAccessTokenRevoked", mock.Anything, mock.Anything, revokeAccessJTI, mock.Anything).
				Return(false, boom).Once()
		}},
		{"the refresh token's row cannot be read", func(e *revokeEndpoint) {
			e.callerFound(confidentialCaller(t))
			e.parses(offlineRefreshToken())
			e.database.On("GetRefreshTokenByJTI", mock.Anything, mock.Anything, revokeRefreshJTI).Return(nil, boom).Once()
		}},
		{"a code-descended refresh token's code cannot be read", func(e *revokeEndpoint) {
			e.callerFound(confidentialCaller(t))
			e.parses(sessionRefreshToken())
			row := &record.RefreshToken{ID: 9, RefreshTokenJTI: revokeRefreshJTI, FirstRefreshTokenJTI: revokeGrantID,
				CodeID: sql.NullInt64{Int64: 5, Valid: true}}
			e.database.On("GetRefreshTokenByJTI", mock.Anything, mock.Anything, revokeRefreshJTI).Return(row, nil).Once()
			e.database.On("RefreshTokenLoadCode", mock.Anything, mock.Anything, row).Return(boom).Once()
		}},
		{"the refresh token's family cannot be read", func(e *revokeEndpoint) {
			e.callerFound(confidentialCaller(t))
			e.parses(offlineRefreshToken())
			row := &record.RefreshToken{ID: 9, RefreshTokenJTI: revokeRefreshJTI, FirstRefreshTokenJTI: revokeGrantID,
				UserID: sql.NullInt64{Int64: revokeUserID, Valid: true}, ClientID: sql.NullInt64{Int64: revokeCallerID, Valid: true},
				AuthenticatedAt: sql.NullTime{Time: time.Now(), Valid: true}}
			e.database.On("GetRefreshTokenByJTI", mock.Anything, mock.Anything, revokeRefreshJTI).Return(row, nil).Once()
			e.database.On("RefreshTokenLoadUser", mock.Anything, mock.Anything, row).Run(func(args mock.Arguments) {
				args.Get(2).(*record.RefreshToken).User = record.User{ID: revokeUserID, Enabled: true}
			}).Return(nil).Once()
			e.database.On("RefreshTokenLoadClient", mock.Anything, mock.Anything, row).Return(nil).Once()
			e.database.On("IsRefreshTokenFamilyRevoked", mock.Anything, mock.Anything, revokeGrantID).Return(false, boom).Once()
		}},
		{"the revocation cannot commit", func(e *revokeEndpoint) {
			e.callerFound(confidentialCaller(t))
			e.parses(offlineRefreshToken())
			e.refreshTokenLive(revokeCallerID)
			datamocks.ExpectRunInTransactionRefused(e.database, boom)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newRevokeEndpoint(t)
			tc.arm(e)
			logged := logtest.CaptureSlog(t)

			rr := e.post(t, callerForm())

			assertErrorAnswer(t, rr, http.StatusServiceUnavailable, revokeUnavailableCode,
				"The token could not be revoked. Retry later...")
			assert.Equal(t, revokeOutcome("error"), e.samples(t))
			var errorRecords []logtest.CapturedRecord
			for _, record := range logged.Records() {
				if record.Level == slog.LevelError {
					errorRecords = append(errorRecords, record)
				}
			}
			require.Len(t, errorRecords, 1, logged.Text())
			assert.Equal(t, "unable to answer a token revocation request", errorRecords[0].Message)
			assert.Contains(t, fmt.Sprint(errorRecords[0].Attrs["error"]), "connection refused")
		})
	}
}

// A client that cannot be authenticated is refused as at the token endpoint, before the token is
// read: 401 invalid_client with the Basic challenge, one Warn record naming the revocation endpoint,
// no audit event, and the refused outcome.
func TestHandleRevokePost_ClientAuthenticationRefusal(t *testing.T) {
	cases := []struct {
		name   string
		arm    func(e *revokeEndpoint)
		form   url.Values
		basic  string
		reason string
		method string
	}{
		{"an unknown client, through the Authorization header", func(e *revokeEndpoint) {
			e.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "no-such-client").Return(nil, nil).Once()
		}, url.Values{"token": {revokeTokenString}}, "no-such-client:a-secret", "Client does not exist.", "client_secret_basic"},
		{"a wrong secret, in the body", func(e *revokeEndpoint) {
			e.callerFound(confidentialCaller(t))
		}, url.Values{"token": {revokeTokenString}, "client_id": {revokeCallerName}, "client_secret": {"wrong"}}, "",
			"Client authentication failed. Please review your client_secret.", "client_secret_post"},
		{"a confidential client with no secret", func(e *revokeEndpoint) {
			e.callerFound(confidentialCaller(t))
		}, url.Values{"token": {revokeTokenString}, "client_id": {revokeCallerName}}, "",
			"This client is configured as confidential (not public), which means a client_secret is required for authentication. Please provide a valid client_secret to proceed.",
			"none"},
		{"a disabled client", func(e *revokeEndpoint) {
			caller := confidentialCaller(t)
			caller.Enabled = false
			e.callerFound(caller)
		}, callerForm(), "", "Client is disabled.", "client_secret_post"},
		// Clients that registered themselves, held to the method they registered (#708).
		{"a client held to client_secret_basic, its right secret in the body", func(e *revokeEndpoint) {
			caller := confidentialCaller(t)
			caller.TokenEndpointAuthMethod = "client_secret_basic"
			e.callerFound(caller)
		}, callerForm(), "", "Client authentication failed: this client is registered for client_secret_basic. Send the client_secret in the Authorization header.", "client_secret_post"},
		{"a client held to client_secret_post, its right secret in the header", func(e *revokeEndpoint) {
			caller := confidentialCaller(t)
			caller.TokenEndpointAuthMethod = "client_secret_post"
			e.callerFound(caller)
		}, url.Values{"token": {revokeTokenString}}, revokeCallerName + ":caller-secret", "Client authentication failed: this client is registered for client_secret_post. Send the client_secret in the request body.", "client_secret_basic"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newRevokeEndpoint(t)
			tc.arm(e)
			logged := logtest.CaptureSlog(t)

			req := httptest.NewRequest(http.MethodPost, "/auth/revoke", strings.NewReader(tc.form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if tc.basic != "" {
				req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(tc.basic)))
			}
			req = withSettings(req, e.settings)
			rr := httptest.NewRecorder()
			e.handler.ServeHTTP(rr, req)

			assertErrorAnswer(t, rr, http.StatusUnauthorized, "invalid_client", tc.reason)
			assert.Equal(t, `Basic realm="goiabada"`, rr.Header().Get("WWW-Authenticate"))
			assert.Equal(t, revokeOutcome("refused"), e.samples(t))

			records := logged.Records()
			require.Len(t, records, 1, logged.Text())
			assert.Equal(t, slog.LevelWarn, records[0].Level)
			assert.Equal(t, "client authentication refused at the revocation endpoint", records[0].Message)
			assert.Equal(t, tc.reason, records[0].Attrs["reason"])
			assert.Equal(t, tc.method, records[0].Attrs["client_auth_method"])
			assert.NotContains(t, records[0].Attrs, "grant_type")
		})
	}
}

// What can be refused before any token is read is answered 400 invalid_request, as RFC 7009 section
// 2.1 and RFC 6749 section 5.2 have it, and counted as refused: no token, a repeated parameter, two
// client authentication methods at once.
func TestHandleRevokePost_AMalformedRequestIsRefused(t *testing.T) {
	t.Run("no token", func(t *testing.T) {
		e := newRevokeEndpoint(t)
		e.callerFound(confidentialCaller(t))

		rr := e.post(t, url.Values{"client_id": {revokeCallerName}, "client_secret": {"caller-secret"}})

		assertErrorAnswer(t, rr, http.StatusBadRequest, "invalid_request", "Missing required token parameter.")
		assert.Equal(t, revokeOutcome("refused"), e.samples(t))
	})

	t.Run("a repeated token", func(t *testing.T) {
		e := newRevokeEndpoint(t)
		form := callerForm()
		form.Add("token", "another.token")

		rr := e.post(t, form)

		require.Equal(t, http.StatusBadRequest, rr.Code)
		assert.Contains(t, rr.Body.String(), `"error":"invalid_request"`)
		assert.Equal(t, revokeOutcome("refused"), e.samples(t))
	})

	t.Run("a repeated hint is ignored with the hint", func(t *testing.T) {
		e := newRevokeEndpoint(t)
		e.callerFound(confidentialCaller(t))
		e.parser.On("DecodeAndValidateTokenString", mock.Anything, revokeTokenString, true).
			Return(nil, errs.Wrap(signingkeys.ErrTokenRefused, "malformed")).Once()
		form := callerForm("token_type_hint", "access_token")
		form.Add("token_type_hint", "refresh_token")

		rr := e.post(t, form)

		assertRevokedAnswer(t, rr)
	})

	// Both refused before the client or the token is read: no lookup is armed, so one would fail.
	t.Run("a body that cannot be parsed", func(t *testing.T) {
		e := newRevokeEndpoint(t)

		rr := e.postBody(t, "token=%zz", nil)

		assertErrorAnswer(t, rr, http.StatusBadRequest, "invalid_request", "The request body could not be parsed.")
		assert.Equal(t, revokeOutcome("refused"), e.samples(t))
	})

	t.Run("client credentials sent both as Basic and in the body", func(t *testing.T) {
		e := newRevokeEndpoint(t)
		basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("a-client:a-secret"))

		rr := e.postBody(t, callerForm().Encode(), &basic)

		assertErrorAnswer(t, rr, http.StatusBadRequest, "invalid_request",
			"Client authentication failed: multiple authentication methods provided. "+
				"Use either HTTP Basic authentication OR client_secret in the request body, but not both.")
		assert.Equal(t, revokeOutcome("refused"), e.samples(t))
	})
}

// grantlessAccessToken is a live access token without grant_id, issued to clientIdentifier and
// clientID, expiring at expiresAt: a client's, of the client credentials grant, or, with user
// true, a user's, of the implicit flow.
func grantlessAccessToken(clientIdentifier string, clientID int64, user bool, expiresAt time.Time) *oauth.JWTToken {
	claims := map[string]interface{}{
		"iss": revokeIssuer, "sub": clientIdentifier, "client_id": clientIdentifier,
		"client_internal_id": float64(clientID), "jti": revokeAccessJTI,
		"typ": "Bearer", "exp": float64(expiresAt.Unix()),
	}
	if user {
		claims["sub"] = "the-subject"
		claims["auth_time"] = float64(time.Now().Unix())
		claims["auth_state_generation"] = float64(0)
	}
	return &oauth.JWTToken{TokenBase64: revokeTokenString, Header: map[string]interface{}{"alg": "RS256", "typ": "at+jwt"},
		Claims: claims}
}

// grantlessAccessTokenLive arms the reads the access-token check makes of a live token without a
// grant issued to owner: its client, its user when it has one, and its jti, not stored.
func (e *revokeEndpoint) grantlessAccessTokenLive(owner *record.Client, user bool) {
	e.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, owner.ClientIdentifier).
		Return(owner, nil).Once()
	if user {
		e.database.On("GetUserBySubject", mock.Anything, mock.Anything, "the-subject").
			Return(&record.User{ID: revokeUserID, Subject: "the-subject", Enabled: true}, nil).Once()
	}
	e.database.On("IsAccessTokenRevoked", mock.Anything, mock.Anything, revokeAccessJTI).Return(false, nil).Once()
}

// An access token without grant_id is revoked by its own jti (#676 decision 1): the jti is stored
// with the token's expiry, revoked_access_token records the client, the jti and the user when the
// token has one, and the answer is 200 with nothing in the body, counted as revoked. No grant is
// revoked.
func TestHandleRevokePost_RevokesAnAccessTokenWithoutAGrant(t *testing.T) {
	expiresAt := time.Now().Add(time.Hour).Truncate(time.Second).UTC()

	for _, tc := range []struct {
		name    string
		user    bool
		payload map[string]interface{}
	}{
		{"of the client credentials grant", false,
			map[string]interface{}{"client_id": revokeCallerID, "jti": revokeAccessJTI}},
		{"of the implicit flow", true,
			map[string]interface{}{"client_id": revokeCallerID, "user_id": revokeUserID, "jti": revokeAccessJTI}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newRevokeEndpoint(t)
			caller := confidentialCaller(t)
			caller.ClientCredentialsEnabled = true
			implicitOn := true
			caller.ImplicitGrantEnabled = &implicitOn
			e.callerFound(caller)
			e.parses(grantlessAccessToken(revokeCallerName, revokeCallerID, tc.user, expiresAt))
			e.grantlessAccessTokenLive(caller, tc.user)
			e.database.On("RecordAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), revokeAccessJTI, expiresAt).
				Return(true, nil).Once()
			e.auditLogger.On("Log", mock.Anything, "revoked_access_token", tc.payload).Return().Once()

			rr := e.post(t, callerForm())

			assertRevokedAnswer(t, rr)
			assert.Equal(t, revokeOutcome("revoked"), e.samples(t))
			assertNotAttempted(t, e.database, "RunInTransaction")
		})
	}
}

// A revocation that loses the jti to an overlapping one stores nothing, so it is answered as a token
// already revoked is: 200, nothing audited, counted as invalid_token. The client is told the same
// either way, and the event is the other revocation's.
func TestHandleRevokePost_AnAccessTokenRevokedMeanwhileIsAnsweredOK(t *testing.T) {
	expiresAt := time.Now().Add(time.Hour).Truncate(time.Second).UTC()
	e := newRevokeEndpoint(t)
	caller := confidentialCaller(t)
	caller.ClientCredentialsEnabled = true
	e.callerFound(caller)
	e.parses(grantlessAccessToken(revokeCallerName, revokeCallerID, false, expiresAt))
	e.grantlessAccessTokenLive(caller, false)
	e.database.On("RecordAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), revokeAccessJTI, expiresAt).
		Return(false, nil).Once()

	rr := e.post(t, callerForm())

	assertRevokedAnswer(t, rr)
	assert.Equal(t, revokeOutcome("invalid_token"), e.samples(t))
}

// Another client's access token without a grant is refused as another client's grant token is
// (#949 decision 4): 400 invalid_grant, token_revocation_refused, and no jti read or stored.
func TestHandleRevokePost_RefusesAnotherClientsAccessTokenWithoutAGrant(t *testing.T) {
	e := newRevokeEndpoint(t)
	e.callerFound(confidentialCaller(t))
	e.parses(grantlessAccessToken(revokeOwnerName, revokeOwnerID, false, time.Now().Add(time.Hour)))
	e.auditLogger.On("Log", mock.Anything, "token_revocation_refused", map[string]interface{}{
		"client_id":       revokeCallerID,
		"token_client_id": revokeOwnerID,
		"token_type":      "access_token",
	}).Return().Once()

	rr := e.post(t, callerForm())

	assertErrorAnswer(t, rr, http.StatusBadRequest, "invalid_grant", "The token was issued to another client.")
	assert.Equal(t, revokeOutcome("refused"), e.samples(t))
	assertNotAttempted(t, e.database, "RecordAccessTokenRevoked")
}

// A fault met before the handler, on the revocation branch, is answered as the handler answers its
// own: 503, counted as error.
func TestRevocationFaults_AnswerServiceUnavailable(t *testing.T) {
	registry := metrics.NewRegistry()
	writer := RevocationFaults(render.New(nil, nil, nil), revocationmetrics.Register(registry))
	logtest.CaptureSlog(t)

	rr := httptest.NewRecorder()
	writer.JSONError(rr, httptest.NewRequest(http.MethodPost, "/auth/revoke", nil), errors.New("no settings"))

	assertErrorAnswer(t, rr, http.StatusServiceUnavailable, revokeUnavailableCode, "The token could not be revoked. Retry later...")
	e := &revokeEndpoint{registry: registry}
	assert.Equal(t, revokeOutcome("error"), e.samples(t))
}
