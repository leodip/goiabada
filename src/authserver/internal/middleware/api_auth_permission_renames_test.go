package middleware

import (
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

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

// RequireValidSession refuses an access token carrying a renamed authserver permission from before
// the rename (#1126 decision 15): 401 with the invalid_token WWW-Authenticate challenge and
// "The access token is invalid." in each surface's body (INVALID_TOKEN on APIs, invalid_token on
// /userinfo), plus one Warn record naming the holder and scope.
func TestRequireValidSession_PermissionRenamedRefusals(t *testing.T) {
	const (
		grantID = "grant-renamed-1"
		scope   = "authserver:read-users"
	)
	renamedAt := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	renameRow := record.PermissionRename{
		ID:                      1,
		PermissionID:            99,
		OldPermissionIdentifier: "read-users",
		NewPermissionIdentifier: "read-users-custom",
		RenamedAt:               renamedAt,
	}
	user := &record.User{
		ID:        61,
		Subject:   "user-renamed-61",
		Email:     "renamed@example.com",
		GivenName: "Linus",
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

	for _, surface := range surfaces {
		t.Run(surface.name+"/user token", func(t *testing.T) {
			logs := logtest.CaptureSlog(t)
			mockDB := datamocks.NewDatabase(t)
			mockDB.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), guardClientIdentifier).
				Return(&record.Client{
					ID:                          7,
					ClientIdentifier:            guardClientIdentifier,
					Enabled:                     true,
					AuthorizationCodeEnabled:    true,
					AdministrativeScopesAllowed: true,
				}, nil).Once()
			mockDB.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), user.Subject).
				Return(user, nil).Once()
			mockDB.On("GetRefreshTokenFamilyLiveness", mock.Anything, (*sql.Tx)(nil), grantID).
				Return(record.RefreshTokenFamilyLiveness{Live: true}, nil).Once()
			mockDB.On("GetPermissionRenamesByOldIdentifiers", mock.Anything, (*sql.Tx)(nil), []string{"read-users"}).
				Return([]record.PermissionRename{renameRow}, nil).Once()

			token := issuedAccessToken(map[string]interface{}{
				"auth_time": float64(1),
				"sub":       user.Subject,
				"grant_id":  grantID,
				"scope":     "openid " + scope,
				"iat":       float64(renamedAt.Unix() - 5),
			})
			req := httptest.NewRequest(http.MethodGet, "/test", nil)
			req = req.WithContext(reqctx.WithSettings(reqctx.WithBearerToken(req.Context(), token), guardSettings()))
			rr := httptest.NewRecorder()
			nextCalled := false

			surface.build().RequireValidSession(mockDB)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				nextCalled = true
			})).ServeHTTP(rr, req)

			assert.Equal(t, http.StatusUnauthorized, rr.Code)
			assert.False(t, nextCalled)
			assert.Equal(t, challengeInvalidToken, rr.Header().Get("WWW-Authenticate"))
			surface.checkBody(t, rr.Body.Bytes())

			records := logs.Records()
			require.Len(t, records, 1)
			assert.Equal(t, slog.LevelWarn, records[0].Level)
			assert.Equal(t, "rejecting bearer token: carries a renamed authserver permission from before the rename", records[0].Message)
			assert.Equal(t, user.ID, records[0].Attrs["user_id"])
			assert.Equal(t, scope, records[0].Attrs["scope"])
			assert.NotContains(t, logs.Text(), user.Email)
			assert.NotContains(t, logs.Text(), user.GivenName)
		})

		t.Run(surface.name+"/client credentials token", func(t *testing.T) {
			logs := logtest.CaptureSlog(t)
			mockDB := datamocks.NewDatabase(t)
			client := &record.Client{
				ID:                       8,
				ClientIdentifier:         guardClientIdentifier,
				Description:              "Sensitive Client Description",
				Enabled:                  true,
				ClientCredentialsEnabled: true,
			}
			mockDB.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), guardClientIdentifier).
				Return(client, nil).Once()
			mockDB.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), guardJTI).
				Return(false, nil).Once()
			mockDB.On("GetPermissionRenamesByOldIdentifiers", mock.Anything, (*sql.Tx)(nil), []string{"read-users"}).
				Return([]record.PermissionRename{renameRow}, nil).Once()

			token := issuedAccessToken(map[string]interface{}{
				"sub":   guardClientIdentifier,
				"scope": scope,
				"iat":   float64(renamedAt.Unix() - 5),
			})
			req := httptest.NewRequest(http.MethodGet, "/test", nil)
			req = req.WithContext(reqctx.WithSettings(reqctx.WithBearerToken(req.Context(), token), guardSettings()))
			rr := httptest.NewRecorder()
			nextCalled := false

			surface.build().RequireValidSession(mockDB)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				nextCalled = true
			})).ServeHTTP(rr, req)

			assert.Equal(t, http.StatusUnauthorized, rr.Code)
			assert.False(t, nextCalled)
			assert.Equal(t, challengeInvalidToken, rr.Header().Get("WWW-Authenticate"))
			surface.checkBody(t, rr.Body.Bytes())

			records := logs.Records()
			require.Len(t, records, 1)
			assert.Equal(t, slog.LevelWarn, records[0].Level)
			assert.Equal(t, "rejecting bearer token: carries a renamed authserver permission from before the rename", records[0].Message)
			assert.Equal(t, guardClientIdentifier, records[0].Attrs["client_identifier"])
			assert.Equal(t, scope, records[0].Attrs["scope"])
			assert.NotContains(t, records[0].Attrs, "user_id")
			assert.NotContains(t, logs.Text(), client.Description)
		})
	}

	t.Run("database fault answers 500", func(t *testing.T) {
		mockDB := datamocks.NewDatabase(t)
		mockDB.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), guardClientIdentifier).
			Return(&record.Client{
				ID:                       8,
				ClientIdentifier:         guardClientIdentifier,
				Enabled:                  true,
				ClientCredentialsEnabled: true,
			}, nil).Once()
		mockDB.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), guardJTI).
			Return(false, nil).Once()
		mockDB.On("GetPermissionRenamesByOldIdentifiers", mock.Anything, (*sql.Tx)(nil), []string{"read-users"}).
			Return(nil, errors.New("database unreachable")).Once()

		token := issuedAccessToken(map[string]interface{}{
			"sub":   guardClientIdentifier,
			"scope": scope,
		})
		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		req = req.WithContext(reqctx.WithSettings(reqctx.WithBearerToken(req.Context(), token), guardSettings()))
		rr := httptest.NewRecorder()

		apiBearerForTest.RequireValidSession(mockDB)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			t.Fatal("handler must not run on a database fault")
		})).ServeHTTP(rr, req)

		assert.Equal(t, http.StatusInternalServerError, rr.Code)
	})
}
