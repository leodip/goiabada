package middleware

import (
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/render"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// RequireValidSession refuses an administrative token (user or client credentials) whose
// permission is no longer held or, for a user's token, whose client's allowance was withdrawn
// (#944 decisions 1, 3 and 4): 401 with the invalid_token challenge and "The access token is
// invalid." in each surface's existing body, plus one Warn record naming the holder's identifier
// and the scope and stating which cause it was.
func TestRequireValidSession_AdministrativeAuthorityRefusals(t *testing.T) {
	const (
		grantID = "grant-admin-1"
		scope   = "authserver:manage-users"
	)
	user := &record.User{
		ID:        42,
		Subject:   "user-admin-42",
		Email:     "demoted@example.com",
		GivenName: "Ada",
		Enabled:   true,
	}

	surfaces := []struct {
		name      string
		build     func() *BearerToken
		checkBody func(t *testing.T, body []byte)
	}{
		{
			name:  "api",
			build: func() *BearerToken { return NewBearerTokenForAPI(nil, ResourceProofs{}) },
			checkBody: func(t *testing.T, body []byte) {
				var resp api.ErrorResponse
				require.NoError(t, json.Unmarshal(body, &resp))
				assert.Equal(t, api.ErrorResponse{
					ErrorCode:        "INVALID_TOKEN",
					ErrorDescription: "The access token is invalid.",
				}, resp)
			},
		},
		{
			name: "userinfo",
			build: func() *BearerToken {
				return NewBearerTokenForUserInfo(nil, render.New(nil, nil, nil), ResourceProofs{})
			},
			checkBody: func(t *testing.T, body []byte) {
				var resp map[string]string
				require.NoError(t, json.Unmarshal(body, &resp))
				assert.Equal(t, map[string]string{
					"error":             "invalid_token",
					"error_description": "The access token is invalid.",
				}, resp)
			},
		},
	}

	causes := []struct {
		name        string
		allowed     bool
		wantMessage string
		checkAttrs  func(t *testing.T, attrs map[string]any)
	}{
		{
			name:        "permission no longer held",
			allowed:     true,
			wantMessage: "rejecting bearer token: user no longer holds permission",
			checkAttrs: func(t *testing.T, attrs map[string]any) {
				assert.Equal(t, user.ID, attrs["user_id"])
				assert.Equal(t, scope, attrs["scope"])
				assert.NotContains(t, attrs, "email")
				assert.NotContains(t, attrs, "name")
			},
		},
		{
			name:        "client allowance withdrawn",
			allowed:     false,
			wantMessage: "rejecting bearer token: client is no longer allowed to request administrative scopes",
			checkAttrs: func(t *testing.T, attrs map[string]any) {
				assert.Equal(t, guardClientIdentifier, attrs["client_id"])
				assert.Equal(t, user.ID, attrs["user_id"])
				assert.Equal(t, scope, attrs["scope"])
				assert.NotContains(t, attrs, "email")
				assert.NotContains(t, attrs, "name")
			},
		},
	}

	for _, surface := range surfaces {
		for _, cause := range causes {
			t.Run(surface.name+"/"+cause.name, func(t *testing.T) {
				logs := logtest.CaptureSlog(t)
				mockDB := datamocks.NewDatabase(t)
				mockDB.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), guardClientIdentifier).
					Return(&record.Client{
						ID:                          7,
						ClientIdentifier:            guardClientIdentifier,
						Enabled:                     true,
						AuthorizationCodeEnabled:    true,
						AdministrativeScopesAllowed: cause.allowed,
					}, nil).Once()
				mockDB.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), user.Subject).
					Return(user, nil).Once()
				mockDB.On("GetRefreshTokenFamilyLiveness", mock.Anything, (*sql.Tx)(nil), grantID).
					Return(record.RefreshTokenFamilyLiveness{Live: true}, nil).Once()
				if cause.allowed {
					mockDB.On("GetUserPermissionScopes", mock.Anything, (*sql.Tx)(nil), user.ID).
						Return([]string{"authserver:manage-account"}, nil).Once()
				}

				token := issuedAccessToken(map[string]interface{}{
					"auth_time": float64(1),
					"sub":       user.Subject,
					"grant_id":  grantID,
					"scope":     "openid " + scope,
				})
				req := httptest.NewRequest(http.MethodGet, "/test", nil)
				ctx := reqctx.WithBearerToken(req.Context(), token)
				req = req.WithContext(reqctx.WithSettings(ctx, guardSettings()))
				rr := httptest.NewRecorder()
				nextCalled := false

				surface.build().RequireValidSession(mockDB)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
					nextCalled = true
				})).ServeHTTP(rr, req)

				assert.Equal(t, http.StatusUnauthorized, rr.Code)
				assert.False(t, nextCalled, "a refused token must not reach the handler")
				assert.Equal(t, challengeInvalidToken, rr.Header().Get("WWW-Authenticate"))
				surface.checkBody(t, rr.Body.Bytes())

				records := logs.Records()
				require.Len(t, records, 1, "one warning per refused request")
				assert.Equal(t, slog.LevelWarn, records[0].Level)
				assert.Equal(t, cause.wantMessage, records[0].Message)
				cause.checkAttrs(t, records[0].Attrs)
				assert.NotContains(t, logs.Text(), user.Email, "warning must never log email")
				assert.NotContains(t, logs.Text(), user.GivenName, "warning must never log name")
			})
		}
	}
}

func TestRequireValidSession_LiveAdministrativeTokenPassesAndSetsActingUser(t *testing.T) {
	logs := logtest.CaptureSlog(t)
	mockDB := datamocks.NewDatabase(t)
	user := &record.User{ID: 43, Subject: "user-admin-43", Enabled: true}
	mockDB.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), guardClientIdentifier).
		Return(&record.Client{
			ID:                          7,
			ClientIdentifier:            guardClientIdentifier,
			Enabled:                     true,
			AuthorizationCodeEnabled:    true,
			AdministrativeScopesAllowed: true,
		}, nil).Once()
	mockDB.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), user.Subject).Return(user, nil).Once()
	mockDB.On("GetRefreshTokenFamilyLiveness", mock.Anything, (*sql.Tx)(nil), "grant-ok").
		Return(record.RefreshTokenFamilyLiveness{Live: true}, nil).Once()
	mockDB.On("GetUserPermissionScopes", mock.Anything, (*sql.Tx)(nil), user.ID).
		Return([]string{"authserver:manage"}, nil).Once()

	token := issuedAccessToken(map[string]interface{}{
		"auth_time": float64(1),
		"sub":       user.Subject,
		"grant_id":  "grant-ok",
		"scope":     "openid authserver:manage",
	})
	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	req = req.WithContext(reqctx.WithSettings(reqctx.WithBearerToken(req.Context(), token), guardSettings()))
	rr := httptest.NewRecorder()
	var actingUserID int64
	var hasActingUser bool

	apiBearerForTest.RequireValidSession(mockDB)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		actingUserID, hasActingUser = reqctx.ActingUserIDFrom(r.Context())
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(rr, req)

	assert.Equal(t, http.StatusOK, rr.Code)
	assert.True(t, hasActingUser)
	assert.Equal(t, user.ID, actingUserID)
	assert.Empty(t, logs.Records())
}

func TestRequireValidSession_AdministrativePermissionLookupFaultAnswers500(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	user := &record.User{ID: 44, Subject: "user-admin-44", Enabled: true}
	mockDB.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), guardClientIdentifier).
		Return(&record.Client{
			ID:                          7,
			ClientIdentifier:            guardClientIdentifier,
			Enabled:                     true,
			AuthorizationCodeEnabled:    true,
			AdministrativeScopesAllowed: true,
		}, nil).Once()
	mockDB.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), user.Subject).Return(user, nil).Once()
	mockDB.On("GetRefreshTokenFamilyLiveness", mock.Anything, (*sql.Tx)(nil), "grant-err").
		Return(record.RefreshTokenFamilyLiveness{Live: true}, nil).Once()
	mockDB.On("GetUserPermissionScopes", mock.Anything, (*sql.Tx)(nil), user.ID).
		Return(nil, errors.New("database unreachable")).Once()

	token := issuedAccessToken(map[string]interface{}{
		"auth_time": float64(1),
		"sub":       user.Subject,
		"grant_id":  "grant-err",
		"scope":     "openid authserver:manage",
	})
	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	req = req.WithContext(reqctx.WithSettings(reqctx.WithBearerToken(req.Context(), token), guardSettings()))
	rr := httptest.NewRecorder()

	apiBearerForTest.RequireValidSession(mockDB)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("handler must not run on a database fault")
	})).ServeHTTP(rr, req)

	assert.Equal(t, http.StatusInternalServerError, rr.Code)
}

func TestRequireValidSession_ScopeGuardAheadStillRefusesFirst(t *testing.T) {
	// Mirrors /userinfo's chain: scope "openid" -> user-bound -> RequireValidSession. A token
	// carrying a lost administrative scope but lacking "openid" is still answered 403
	// insufficient_scope before RequireValidSession reads anything (#944 decision 1).
	mockDB := datamocks.NewDatabase(t)
	userinfoBearer := NewBearerTokenForUserInfo(nil, render.New(nil, nil, nil), ResourceProofs{})

	token := issuedAccessToken(map[string]interface{}{
		"auth_time": float64(1),
		"sub":       "user-1",
		"grant_id":  "grant-1",
		"scope":     "authserver:manage",
	})
	req := httptest.NewRequest(http.MethodGet, "/userinfo", nil)
	req = req.WithContext(reqctx.WithSettings(reqctx.WithBearerToken(req.Context(), token), guardSettings()))
	rr := httptest.NewRecorder()

	chain := userinfoBearer.RequireBearerTokenScope("openid")(
		userinfoBearer.RequireUserBoundToken()(
			userinfoBearer.RequireValidSession(mockDB)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Fatal("handler must not run")
			})),
		),
	)
	chain.ServeHTTP(rr, req)

	assert.Equal(t, http.StatusForbidden, rr.Code)
	mockDB.AssertExpectations(t)
}

func TestRequireValidSession_ClientCredentialsAdministrativePermissionRefusal(t *testing.T) {
	const scope = "authserver:browser-sessions"
	logs := logtest.CaptureSlog(t)
	mockDB := datamocks.NewDatabase(t)
	client := &record.Client{
		ID:                          9,
		ClientIdentifier:            guardClientIdentifier,
		Description:                 "Admin Console Session Store",
		Enabled:                     true,
		ClientCredentialsEnabled:    true,
		AdministrativeScopesAllowed: false,
	}
	mockDB.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), guardClientIdentifier).
		Return(client, nil).Once()
	mockDB.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), guardJTI).
		Return(false, nil).Once()
	mockDB.On("GetClientPermissionScopes", mock.Anything, (*sql.Tx)(nil), client.ID).
		Return([]string{}, nil).Once()

	token := issuedAccessToken(map[string]interface{}{
		"sub":   guardClientIdentifier,
		"scope": scope,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/sessions/load", nil)
	req = req.WithContext(reqctx.WithSettings(reqctx.WithBearerToken(req.Context(), token), guardSettings()))
	rr := httptest.NewRecorder()
	nextCalled := false

	apiBearerForTest.RequireValidSession(mockDB)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		nextCalled = true
	})).ServeHTTP(rr, req)

	assert.Equal(t, http.StatusUnauthorized, rr.Code)
	assert.False(t, nextCalled, "a refused client token must not reach the handler")
	assert.Equal(t, challengeInvalidToken, rr.Header().Get("WWW-Authenticate"))
	var resp api.ErrorResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
	assert.Equal(t, api.ErrorResponse{
		ErrorCode:        "INVALID_TOKEN",
		ErrorDescription: "The access token is invalid.",
	}, resp)

	records := logs.Records()
	require.Len(t, records, 1, "one warning per refused request")
	assert.Equal(t, slog.LevelWarn, records[0].Level)
	assert.Equal(t, "rejecting bearer token: client no longer holds permission", records[0].Message)
	assert.Equal(t, guardClientIdentifier, records[0].Attrs["client_identifier"])
	assert.NotContains(t, records[0].Attrs, "client_id")
	assert.Equal(t, scope, records[0].Attrs["scope"])
	assert.NotContains(t, records[0].Attrs, "user_id")
	assert.NotContains(t, logs.Text(), client.Description, "warning must not log client description")
}

func TestRequireValidSession_LiveClientCredentialsAdministrativeTokenPasses(t *testing.T) {
	logs := logtest.CaptureSlog(t)
	mockDB := datamocks.NewDatabase(t)
	client := &record.Client{
		ID:                          10,
		ClientIdentifier:            guardClientIdentifier,
		Enabled:                     true,
		ClientCredentialsEnabled:    true,
		AdministrativeScopesAllowed: false,
	}
	mockDB.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), guardClientIdentifier).
		Return(client, nil).Once()
	mockDB.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), guardJTI).
		Return(false, nil).Once()
	mockDB.On("GetClientPermissionScopes", mock.Anything, (*sql.Tx)(nil), client.ID).
		Return([]string{"authserver:manage"}, nil).Once()

	token := issuedAccessToken(map[string]interface{}{
		"sub":   guardClientIdentifier,
		"scope": "authserver:manage",
	})
	req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/users", nil)
	req = req.WithContext(reqctx.WithSettings(reqctx.WithBearerToken(req.Context(), token), guardSettings()))
	rr := httptest.NewRecorder()
	var hasActingUser bool

	apiBearerForTest.RequireValidSession(mockDB)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, hasActingUser = reqctx.ActingUserIDFrom(r.Context())
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(rr, req)

	assert.Equal(t, http.StatusOK, rr.Code)
	assert.False(t, hasActingUser)
	assert.Empty(t, logs.Records())
}

func TestRequireValidSession_ClientCredentialsPermissionLookupFaultAnswers500(t *testing.T) {
	mockDB := datamocks.NewDatabase(t)
	client := &record.Client{
		ID:                       11,
		ClientIdentifier:         guardClientIdentifier,
		Enabled:                  true,
		ClientCredentialsEnabled: true,
	}
	mockDB.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), guardClientIdentifier).
		Return(client, nil).Once()
	mockDB.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), guardJTI).
		Return(false, nil).Once()
	mockDB.On("GetClientPermissionScopes", mock.Anything, (*sql.Tx)(nil), client.ID).
		Return(nil, errors.New("database unreachable")).Once()

	token := issuedAccessToken(map[string]interface{}{
		"sub":   guardClientIdentifier,
		"scope": "authserver:manage",
	})
	req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/users", nil)
	req = req.WithContext(reqctx.WithSettings(reqctx.WithBearerToken(req.Context(), token), guardSettings()))
	rr := httptest.NewRecorder()

	apiBearerForTest.RequireValidSession(mockDB)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("handler must not run on a database fault")
	})).ServeHTTP(rr, req)

	assert.Equal(t, http.StatusInternalServerError, rr.Code)
}

func TestRequireValidSession_UserPermissionRefusals(t *testing.T) {
	const grantID = "grant-perm-1"
	user := &record.User{
		ID:        52,
		Subject:   "user-perm-52",
		Email:     "member@example.com",
		GivenName: "Grace",
		Enabled:   true,
	}

	surfaces := []struct {
		name      string
		build     func() *BearerToken
		checkBody func(t *testing.T, body []byte)
	}{
		{
			name:  "api",
			build: func() *BearerToken { return NewBearerTokenForAPI(nil, ResourceProofs{}) },
			checkBody: func(t *testing.T, body []byte) {
				var resp api.ErrorResponse
				require.NoError(t, json.Unmarshal(body, &resp))
				assert.Equal(t, api.ErrorResponse{
					ErrorCode:        "INVALID_TOKEN",
					ErrorDescription: "The access token is invalid.",
				}, resp)
			},
		},
		{
			name: "userinfo",
			build: func() *BearerToken {
				return NewBearerTokenForUserInfo(nil, render.New(nil, nil, nil), ResourceProofs{})
			},
			checkBody: func(t *testing.T, body []byte) {
				var resp map[string]string
				require.NoError(t, json.Unmarshal(body, &resp))
				assert.Equal(t, map[string]string{
					"error":             "invalid_token",
					"error_description": "The access token is invalid.",
				}, resp)
			},
		},
	}

	scopes := []string{"product-api:read", "authserver:manage-account"}

	for _, surface := range surfaces {
		for _, scope := range scopes {
			t.Run(surface.name+"/"+scope, func(t *testing.T) {
				logs := logtest.CaptureSlog(t)
				mockDB := datamocks.NewDatabase(t)
				mockDB.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), guardClientIdentifier).
					Return(&record.Client{
						ID:                          7,
						ClientIdentifier:            guardClientIdentifier,
						Enabled:                     true,
						AuthorizationCodeEnabled:    true,
						AdministrativeScopesAllowed: false,
					}, nil).Once()
				mockDB.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), user.Subject).
					Return(user, nil).Once()
				mockDB.On("GetRefreshTokenFamilyLiveness", mock.Anything, (*sql.Tx)(nil), grantID).
					Return(record.RefreshTokenFamilyLiveness{Live: true}, nil).Once()
				mockDB.On("GetUserPermissionScopes", mock.Anything, (*sql.Tx)(nil), user.ID).
					Return([]string{}, nil).Once()

				token := issuedAccessToken(map[string]interface{}{
					"auth_time": float64(1),
					"sub":       user.Subject,
					"grant_id":  grantID,
					"scope":     "openid " + scope,
				})
				req := httptest.NewRequest(http.MethodGet, "/test", nil)
				ctx := reqctx.WithBearerToken(req.Context(), token)
				req = req.WithContext(reqctx.WithSettings(ctx, guardSettings()))
				rr := httptest.NewRecorder()
				nextCalled := false

				surface.build().RequireValidSession(mockDB)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
					nextCalled = true
				})).ServeHTTP(rr, req)

				assert.Equal(t, http.StatusUnauthorized, rr.Code)
				assert.False(t, nextCalled, "a refused token must not reach the handler")
				assert.Equal(t, challengeInvalidToken, rr.Header().Get("WWW-Authenticate"))
				surface.checkBody(t, rr.Body.Bytes())

				records := logs.Records()
				require.Len(t, records, 1, "one warning per refused request")
				assert.Equal(t, slog.LevelWarn, records[0].Level)
				assert.Equal(t, "rejecting bearer token: user no longer holds permission", records[0].Message)
				assert.Equal(t, user.ID, records[0].Attrs["user_id"])
				assert.Equal(t, scope, records[0].Attrs["scope"])
				assert.NotContains(t, records[0].Attrs, "email")
				assert.NotContains(t, records[0].Attrs, "name")
				assert.NotContains(t, logs.Text(), user.Email, "warning must never log email")
				assert.NotContains(t, logs.Text(), user.GivenName, "warning must never log name")
			})
		}
	}
}

func TestRequireValidSession_AccountAPIScopeGuardAheadStillRefusesFirst(t *testing.T) {
	// Mirrors the Account API chain: scope "authserver:manage-account" -> user-bound ->
	// RequireValidSession. A user token carrying a lost custom permission but lacking
	// authserver:manage-account is answered 403 INSUFFICIENT_SCOPE before RequireValidSession
	// reads anything (#969 decision 3).
	mockDB := datamocks.NewDatabase(t)

	token := issuedAccessToken(map[string]interface{}{
		"auth_time": float64(1),
		"sub":       "user-1",
		"grant_id":  "grant-1",
		"scope":     "openid product-api:read",
	})
	req := httptest.NewRequest(http.MethodGet, "/api/v1/account/profile", nil)
	req = req.WithContext(reqctx.WithSettings(reqctx.WithBearerToken(req.Context(), token), guardSettings()))
	rr := httptest.NewRecorder()

	chain := apiBearerForTest.RequireBearerTokenScope("authserver:manage-account")(
		apiBearerForTest.RequireUserBoundToken()(
			apiBearerForTest.RequireValidSession(mockDB)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Fatal("handler must not run")
			})),
		),
	)
	chain.ServeHTTP(rr, req)

	assert.Equal(t, http.StatusForbidden, rr.Code)
	mockDB.AssertExpectations(t)
}

func TestRequireValidSession_ClientCredentialsPermissionRefusal(t *testing.T) {
	const lostScope = "product-api:read"
	logs := logtest.CaptureSlog(t)
	mockDB := datamocks.NewDatabase(t)
	client := &record.Client{
		ID:                          12,
		ClientIdentifier:            guardClientIdentifier,
		Description:                 "Worker Service Client",
		Enabled:                     true,
		ClientCredentialsEnabled:    true,
		AdministrativeScopesAllowed: false,
	}
	mockDB.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), guardClientIdentifier).
		Return(client, nil).Once()
	mockDB.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), guardJTI).
		Return(false, nil).Once()
	mockDB.On("GetClientPermissionScopes", mock.Anything, (*sql.Tx)(nil), client.ID).
		Return([]string{"authserver:manage-users"}, nil).Once()

	token := issuedAccessToken(map[string]interface{}{
		"sub":   guardClientIdentifier,
		"scope": "authserver:manage-users " + lostScope,
	})
	req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/users/search", nil)
	req = req.WithContext(reqctx.WithSettings(reqctx.WithBearerToken(req.Context(), token), guardSettings()))
	rr := httptest.NewRecorder()
	nextCalled := false

	apiBearerForTest.RequireValidSession(mockDB)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		nextCalled = true
	})).ServeHTTP(rr, req)

	assert.Equal(t, http.StatusUnauthorized, rr.Code)
	assert.False(t, nextCalled, "a refused client token must not reach the handler")
	assert.Equal(t, challengeInvalidToken, rr.Header().Get("WWW-Authenticate"))
	var resp api.ErrorResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
	assert.Equal(t, api.ErrorResponse{
		ErrorCode:        "INVALID_TOKEN",
		ErrorDescription: "The access token is invalid.",
	}, resp)

	records := logs.Records()
	require.Len(t, records, 1, "one warning per refused request")
	assert.Equal(t, slog.LevelWarn, records[0].Level)
	assert.Equal(t, "rejecting bearer token: client no longer holds permission", records[0].Message)
	assert.Equal(t, guardClientIdentifier, records[0].Attrs["client_identifier"])
	assert.NotContains(t, records[0].Attrs, "client_id")
	assert.Equal(t, lostScope, records[0].Attrs["scope"])
	assert.NotContains(t, records[0].Attrs, "user_id")
	assert.NotContains(t, logs.Text(), client.Description, "warning must not log client description")
}

func TestRequireValidSession_ClientCredentialsGuardsAheadStillRefuseFirst(t *testing.T) {
	// A client's own token carrying authserver:manage-account is refused 403 ahead of
	// RequireValidSession at both the Account API (RequireUserBoundToken -> USER_CONTEXT_REQUIRED)
	// and /userinfo (RequireBearerTokenScope("openid") -> insufficient_scope), paying zero
	// database reads (#969 decision 3).
	token := issuedAccessToken(map[string]interface{}{
		"sub":   guardClientIdentifier,
		"scope": "authserver:manage-account",
	})

	t.Run("account api answers 403 USER_CONTEXT_REQUIRED before liveness", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		req := httptest.NewRequest(http.MethodGet, "/api/v1/account/profile", nil)
		req = req.WithContext(reqctx.WithSettings(reqctx.WithBearerToken(req.Context(), token), guardSettings()))
		rr := httptest.NewRecorder()

		chain := apiBearerForTest.RequireBearerTokenScope("authserver:manage-account")(
			apiBearerForTest.RequireUserBoundToken()(
				apiBearerForTest.RequireValidSession(mockDB)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
					t.Fatal("handler must not run")
				})),
			),
		)
		chain.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusForbidden, rr.Code)
		var resp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		assert.Equal(t, "USER_CONTEXT_REQUIRED", resp.ErrorCode)
		mockDB.AssertExpectations(t)
	})

	t.Run("userinfo answers 403 insufficient_scope before liveness", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		userinfoBearer := NewBearerTokenForUserInfo(nil, render.New(nil, nil, nil), ResourceProofs{})
		req := httptest.NewRequest(http.MethodGet, "/userinfo", nil)
		req = req.WithContext(reqctx.WithSettings(reqctx.WithBearerToken(req.Context(), token), guardSettings()))
		rr := httptest.NewRecorder()

		chain := userinfoBearer.RequireBearerTokenScope("openid")(
			userinfoBearer.RequireUserBoundToken()(
				userinfoBearer.RequireValidSession(mockDB)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
					t.Fatal("handler must not run")
				})),
			),
		)
		chain.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusForbidden, rr.Code)
		var resp map[string]string
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		assert.Equal(t, "insufficient_scope", resp["error"])
		mockDB.AssertExpectations(t)
	})
}
