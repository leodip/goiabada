package middleware

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

const (
	trustedFirstPartyDescription = "This endpoint accepts only access tokens issued to a trusted first-party client."
	challengeTrustedFirstParty   = `Bearer realm="goiabada", error="insufficient_scope", error_description="` +
		trustedFirstPartyDescription + `"`
	adminAccountNotAllowedDescription = "Administrator accounts cannot use this Account API endpoint. Manage this setting directly on the auth server."
	challengeAdminAccountNotAllowed   = `Bearer realm="goiabada", error="insufficient_scope", error_description="` +
		adminAccountNotAllowedDescription + `"`
)

var (
	apiTrustedFirstPartyNotAllowed = chainAnswer{http.StatusForbidden, challengeTrustedFirstParty,
		`{"error_code":"CLIENT_NOT_ALLOWED","error_description":"` + trustedFirstPartyDescription + `"}`}
	apiAdminAccountNotAllowed = chainAnswer{http.StatusForbidden, challengeAdminAccountNotAllowed,
		`{"error_code":"ADMIN_ACCOUNT_NOT_ALLOWED","error_description":"` + adminAccountNotAllowedDescription + `"}`}
)

func TestRequireTrustedFirstPartyClient(t *testing.T) {
	t.Run("admits when issuing client is trusted first-party", func(t *testing.T) {
		token := accountTokenOf("first-party-app")
		req := httptest.NewRequest(http.MethodGet, "/api/v1/account/sessions", nil)
		ctx := reqctx.WithBearerToken(req.Context(), token)
		ctx = reqctx.WithValidatedClientTrustedFirstParty(ctx, true)
		rr := httptest.NewRecorder()

		NewBearerTokenForAPI(nil, ResourceProofs{}).RequireTrustedFirstPartyClient()(http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("admitted")) })).ServeHTTP(rr, req.WithContext(ctx))

		assertChainAnswer(t, answerAdmitted, rr)
	})

	for _, tc := range []struct {
		name    string
		setCtx  bool
		trusted bool
	}{
		{"refuses when switch is off", true, false},
		{"refuses when client flag not loaded", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := logtest.CaptureSlog(t)
			token := accountTokenOf("third-party-app")
			req := httptest.NewRequest(http.MethodGet, "/api/v1/account/sessions", nil)
			ctx := reqctx.WithBearerToken(req.Context(), token)
			if tc.setCtx {
				ctx = reqctx.WithValidatedClientTrustedFirstParty(ctx, tc.trusted)
			}
			rr := httptest.NewRecorder()

			NewBearerTokenForAPI(nil, ResourceProofs{}).RequireTrustedFirstPartyClient()(http.HandlerFunc(
				func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("admitted")) })).ServeHTTP(rr, req.WithContext(ctx))

			assertChainAnswer(t, apiTrustedFirstPartyNotAllowed, rr)
			records := logs.Records()
			require.Len(t, records, 1)
			assert.Equal(t, "rejecting bearer token: issuing client is not a trusted first-party client", records[0].Message)
		})
	}

	t.Run("missing token returns missing credential challenge", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/account/sessions", nil)
		rr := httptest.NewRecorder()

		NewBearerTokenForAPI(nil, ResourceProofs{}).RequireTrustedFirstPartyClient()(http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("admitted")) })).ServeHTTP(rr, req)

		assertChainAnswer(t, apiMissing, rr)
	})
}

func TestRefuseAdministratorAccountAPI(t *testing.T) {
	t.Run("admits non-administrator when loaded", func(t *testing.T) {
		token := accountTokenOf("first-party-app")
		req := httptest.NewRequest(http.MethodGet, "/api/v1/account/sessions", nil)
		ctx := reqctx.WithBearerToken(req.Context(), token)
		ctx = reqctx.WithActingUserIsAdministrator(ctx, false)
		rr := httptest.NewRecorder()

		NewBearerTokenForAPI(nil, ResourceProofs{}).RefuseAdministratorAccountAPI()(http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("admitted")) })).ServeHTTP(rr, req.WithContext(ctx))

		assertChainAnswer(t, answerAdmitted, rr)
	})

	t.Run("refuses administrator with 403 ADMIN_ACCOUNT_NOT_ALLOWED", func(t *testing.T) {
		logs := logtest.CaptureSlog(t)
		token := accountTokenOf("first-party-app")
		req := httptest.NewRequest(http.MethodGet, "/api/v1/account/sessions", nil)
		ctx := reqctx.WithBearerToken(req.Context(), token)
		ctx = reqctx.WithActingUserID(ctx, 42)
		ctx = reqctx.WithActingUserIsAdministrator(ctx, true)
		rr := httptest.NewRecorder()

		NewBearerTokenForAPI(nil, ResourceProofs{}).RefuseAdministratorAccountAPI()(http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("admitted")) })).ServeHTTP(rr, req.WithContext(ctx))

		assertChainAnswer(t, apiAdminAccountNotAllowed, rr)
		records := logs.Records()
		require.Len(t, records, 1)
		assert.Equal(t, "rejecting bearer token: administrator accounts cannot call tier-2 account api endpoints", records[0].Message)
	})

	t.Run("fails closed with 500 when administrator flag is missing from context", func(t *testing.T) {
		token := accountTokenOf("first-party-app")
		req := httptest.NewRequest(http.MethodGet, "/api/v1/account/sessions", nil)
		ctx := reqctx.WithBearerToken(req.Context(), token)
		rr := httptest.NewRecorder()

		NewBearerTokenForAPI(nil, ResourceProofs{}).RefuseAdministratorAccountAPI()(http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("admitted")) })).ServeHTTP(rr, req.WithContext(ctx))

		assert.Equal(t, http.StatusInternalServerError, rr.Code)
		assert.Contains(t, rr.Body.String(), `"INTERNAL_SERVER_ERROR"`)
	})

	t.Run("missing token returns missing credential challenge", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/account/sessions", nil)
		rr := httptest.NewRecorder()

		NewBearerTokenForAPI(nil, ResourceProofs{}).RefuseAdministratorAccountAPI()(http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("admitted")) })).ServeHTTP(rr, req)

		assertChainAnswer(t, apiMissing, rr)
	})
}

func TestRequireValidSession_PopulatesTrustedFirstPartyAndAdministratorContext(t *testing.T) {
	now := time.Now().UTC()
	for _, tc := range []struct {
		name        string
		trusted     bool
		userScopes  []string
		wantTrusted bool
		wantAdmin   bool
	}{
		{
			name:        "trusted first-party client and non-admin user",
			trusted:     true,
			userScopes:  []string{builtin.AuthServerResourceIdentifier + ":" + builtin.ManageAccountPermissionIdentifier},
			wantTrusted: true,
			wantAdmin:   false,
		},
		{
			name:        "trusted first-party client and user holding any admin permission",
			trusted:     true,
			userScopes:  []string{builtin.AuthServerResourceIdentifier + ":" + builtin.ManageAccountPermissionIdentifier, builtin.AuthServerResourceIdentifier + ":" + builtin.SupportUsersPermissionIdentifier},
			wantTrusted: true,
			wantAdmin:   true,
		},
		{
			name:        "non-trusted client and non-admin user",
			trusted:     false,
			userScopes:  []string{builtin.AuthServerResourceIdentifier + ":" + builtin.ManageAccountPermissionIdentifier},
			wantTrusted: false,
			wantAdmin:   false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mockDB := datamocks.NewDatabase(t)
			mockDB.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), "first-party-app").
				Return(&record.Client{ID: 9, ClientIdentifier: "first-party-app", Enabled: true, AuthorizationCodeEnabled: true, ImplicitGrantEnabled: &guardImplicitEnabled, TrustedFirstParty: tc.trusted}, nil).Once()
			mockDB.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), "user-77").
				Return(&record.User{ID: 77, Subject: "user-77", Enabled: true}, nil).Once()
			mockDB.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), "sid-77").
				Return(&record.UserSession{
					SessionIdentifier: "sid-77",
					UserID:            77,
					Started:           now.Add(-time.Hour),
					LastAccessed:      now.Add(-time.Minute),
				}, nil).Once()
			mockDB.On("IsAccessTokenRevoked", mock.Anything, (*sql.Tx)(nil), mock.Anything).
				Return(false, nil).Once()
			mockDB.On("GetUserPermissionScopes", mock.Anything, (*sql.Tx)(nil), int64(77)).
				Return(tc.userScopes, nil).Once()

			token := issuedAccessToken(map[string]interface{}{
				"client_id": "first-party-app",
				"sub":       "user-77",
				"sid":       "sid-77",
				"auth_time": float64(now.Unix()),
				"scope":     "openid authserver:manage-account",
			})
			var gotTrusted, trustedLoaded bool
			var gotAdmin, adminLoaded bool

			req := httptest.NewRequest(http.MethodGet, "/api/v1/account/sessions", nil)
			ctx := reqctx.WithSettings(req.Context(), guardSettings())
			ctx = reqctx.WithBearerToken(ctx, token)
			rr := httptest.NewRecorder()

			NewBearerTokenForAPI(nil, ResourceProofs{}).RequireValidSession(mockDB)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotTrusted, trustedLoaded = reqctx.ValidatedClientTrustedFirstPartyFrom(r.Context())
				gotAdmin, adminLoaded = reqctx.ActingUserIsAdministratorFrom(r.Context())
				w.WriteHeader(http.StatusOK)
			})).ServeHTTP(rr, req.WithContext(ctx))

			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			assert.True(t, trustedLoaded)
			assert.Equal(t, tc.wantTrusted, gotTrusted)
			assert.True(t, adminLoaded)
			assert.Equal(t, tc.wantAdmin, gotAdmin)
		})
	}
}
