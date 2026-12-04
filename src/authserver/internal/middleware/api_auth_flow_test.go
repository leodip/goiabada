package middleware

import (
	"database/sql"
	"encoding/json"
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

// RequireValidSession refuses any access token while its issuing flow is off for its client
// (#968 decisions 1 to 5): 401 with the invalid_token challenge and "The access token is invalid."
// in each surface's existing body, plus one Warn record saying the token's flow is off for its
// client and naming client_identifier and flow, never an email or a name.
func TestRequireValidSession_FlowDisabledRefusals(t *testing.T) {
	user := &record.User{
		ID:        51,
		Subject:   "user-implicit-51",
		Email:     "implicit@example.com",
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

	flows := []struct {
		name     string
		claims   map[string]interface{}
		isUser   bool
		grantID  string
		isROPC   bool
		wantFlow string
	}{
		{
			name:     "client credentials off",
			claims:   map[string]interface{}{"sub": guardClientIdentifier, "scope": "authserver:admin-read"},
			isUser:   false,
			wantFlow: "client_credentials",
		},
		{
			name:     "implicit off",
			claims:   map[string]interface{}{"auth_time": float64(1), "sub": user.Subject, "scope": "openid"},
			isUser:   true,
			wantFlow: "implicit",
		},
		{
			name:     "authorization code off",
			claims:   map[string]interface{}{"auth_time": float64(1), "sub": user.Subject, "grant_id": "grant-ac", "scope": "openid"},
			isUser:   true,
			grantID:  "grant-ac",
			isROPC:   false,
			wantFlow: "authorization_code",
		},
		{
			name:     "password off",
			claims:   map[string]interface{}{"auth_time": float64(1), "sub": user.Subject, "grant_id": "grant-pwd", "scope": "openid"},
			isUser:   true,
			grantID:  "grant-pwd",
			isROPC:   true,
			wantFlow: "password",
		},
	}

	for _, surface := range surfaces {
		for _, flow := range flows {
			t.Run(surface.name+"/"+flow.name, func(t *testing.T) {
				logs := logtest.CaptureSlog(t)
				mockDB := datamocks.NewDatabase(t)
				client := &record.Client{
					ID:                                      7,
					ClientIdentifier:                        guardClientIdentifier,
					DisplayName:                             "Secret Client Display Name",
					Enabled:                                 true,
					AuthorizationCodeEnabled:                false,
					ClientCredentialsEnabled:                false,
					ImplicitGrantEnabled:                    nil,
					ResourceOwnerPasswordCredentialsEnabled: nil,
				}
				mockDB.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), guardClientIdentifier).
					Return(client, nil).Once()
				if flow.isUser {
					mockDB.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), user.Subject).
						Return(user, nil).Once()
				}
				if flow.grantID != "" {
					mockDB.On("GetRefreshTokenFamilyLiveness", mock.Anything, (*sql.Tx)(nil), flow.grantID).
						Return(record.RefreshTokenFamilyLiveness{Live: true, IsROPC: flow.isROPC}, nil).Once()
				} else {
					mockDB.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), guardJTI).
						Return(false, nil).Once()
				}

				token := issuedAccessToken(flow.claims)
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
				assert.Equal(t, "rejecting bearer token: issuing flow is disabled for client", records[0].Message)
				assert.Equal(t, guardClientIdentifier, records[0].Attrs["client_identifier"])
				assert.Equal(t, flow.wantFlow, records[0].Attrs["flow"])
				assert.NotContains(t, logs.Text(), user.Email, "warning must never log email")
				assert.NotContains(t, logs.Text(), user.GivenName, "warning must never log user name")
				assert.NotContains(t, logs.Text(), client.DisplayName, "warning must never log client display name")
			})
		}
	}
}

// Decision 5 guard-order checks:
//   - On /userinfo and Account API, scope and user-bound guards sit ahead of RequireValidSession
//     and still answer 403 first without reading storage.
//   - On Admin API and the session store, the per-route scope guard sits behind RequireValidSession,
//     so a token lacking the route's scope is answered 403 while its flow is on and 401 while its
//     flow is off.
func TestRequireValidSession_FlowDisabledGuardOrder(t *testing.T) {
	t.Run("admin api route scope behind liveness answers 403 while flow is on and 401 while flow is off", func(t *testing.T) {
		for _, flowOn := range []bool{true, false} {
			name := "flow off"
			if flowOn {
				name = "flow on"
			}
			t.Run(name, func(t *testing.T) {
				mockDB := datamocks.NewDatabase(t)
				client := &record.Client{
					ID:                       7,
					ClientIdentifier:         guardClientIdentifier,
					Enabled:                  true,
					ClientCredentialsEnabled: flowOn,
				}
				mockDB.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), guardClientIdentifier).
					Return(client, nil).Once()
				mockDB.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), guardJTI).
					Return(false, nil).Once()
				if flowOn {
					mockDB.On("GetClientPermissionScopes", mock.Anything, (*sql.Tx)(nil), client.ID).
						Return([]string{"other-api:read"}, nil).Once()
				}

				// Token lacks the route's required scope (authserver:manage-users).
				token := issuedAccessToken(map[string]interface{}{
					"sub":   guardClientIdentifier,
					"scope": "other-api:read",
				})
				req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/users", nil)
				req = req.WithContext(reqctx.WithSettings(reqctx.WithBearerToken(req.Context(), token), guardSettings()))
				rr := httptest.NewRecorder()

				// Admin API order: RequireValidSession -> RequireBearerTokenScope.
				chain := apiBearerForTest.RequireValidSession(mockDB)(
					apiBearerForTest.RequireBearerTokenScope("authserver:manage-users")(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
						t.Fatal("handler must not run")
					})),
				)
				chain.ServeHTTP(rr, req)

				if flowOn {
					assert.Equal(t, http.StatusForbidden, rr.Code)
				} else {
					assert.Equal(t, http.StatusUnauthorized, rr.Code)
					assert.Equal(t, challengeInvalidToken, rr.Header().Get("WWW-Authenticate"))
				}
			})
		}
	})

	t.Run("userinfo scope and user-bound guards ahead of liveness still answer 403 first", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		userinfoBearer := NewBearerTokenForUserInfo(nil, render.New(nil, nil, nil), ResourceProofs{})

		token := issuedAccessToken(map[string]interface{}{
			"auth_time": float64(1),
			"sub":       "user-1",
			"scope":     "other:read",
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
	})
}
