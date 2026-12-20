package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

type accountTierRoute struct {
	method string
	path   string
	body   string
}

func newAccountTierServer(t *testing.T, clientTrusted bool, userScopes []string) *Server {
	t.Helper()
	s := newRoutesTestServer(t)
	// Override the client and permission-scope expectations cleanly on a fresh mock DB?
	// newRoutesTestServer sets Maybe() expectations for routesTestAPIClientID; to control
	// TrustedFirstParty and admin scopes deterministically per case, use distinct client/user IDs.
	db := s.database.(*datamocks.Database)
	implicitOn := true
	db.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "tier-test-client").
		Return(&record.Client{
			ID:                       99,
			ClientIdentifier:         "tier-test-client",
			Enabled:                  true,
			AuthorizationCodeEnabled: true,
			ImplicitGrantEnabled:     &implicitOn,
			TrustedFirstParty:        clientTrusted,
		}, nil).Maybe()
	db.On("GetUserBySubject", mock.Anything, mock.Anything, "tier-test-subject").
		Return(&record.User{ID: 99, Subject: "tier-test-subject", Enabled: true, Email: "user@example.com"}, nil).Maybe()
	db.On("GetUserByIDForUpdate", mock.Anything, mock.Anything, int64(99)).
		Return(&record.User{ID: 99, Subject: "tier-test-subject", Enabled: true, Email: "user@example.com"}, nil).Maybe()
	db.On("GetUserPermissionScopes", mock.Anything, mock.Anything, int64(99)).
		Return(userScopes, nil).Maybe()
	db.On("GetUserProfilePictureByUserID", mock.Anything, mock.Anything, int64(99)).
		Return((*record.UserProfilePicture)(nil), nil).Maybe()
	db.On("GetUserSessionsByUserID", mock.Anything, mock.Anything, int64(99)).
		Return([]record.UserSession{}, nil).Maybe()
	db.On("GetUserConsentsByUserID", mock.Anything, mock.Anything, int64(99)).
		Return([]record.UserConsent{}, nil).Maybe()
	db.On("GetRefreshTokensByUserID", mock.Anything, mock.Anything, int64(99)).
		Return([]*record.RefreshToken{}, nil).Maybe()
	db.On("GetClientPageBrand", mock.Anything, mock.Anything, mock.Anything).
		Return((*record.Brand)(nil), nil).Maybe()
	db.On("GetDefaultBrand", mock.Anything, mock.Anything).
		Return((*record.Brand)(nil), nil).Maybe()
	db.On("UserSessionsLoadClients", mock.Anything, mock.Anything, mock.Anything).
		Return(nil).Maybe()
	db.On("UserConsentsLoadClients", mock.Anything, mock.Anything, mock.Anything).
		Return(nil).Maybe()
	db.On("GetClientsByIDs", mock.Anything, mock.Anything, mock.Anything).
		Return([]record.Client{}, nil).Maybe()
	db.On("GetUsableRefreshTokenClientIDsByUserID", mock.Anything, mock.Anything, int64(99), mock.Anything).
		Return([]int64{}, nil).Maybe()
	db.On("GetRememberedBrowsersByUserID", mock.Anything, mock.Anything, int64(99)).
		Return([]record.RememberedBrowser{}, nil).Maybe()
	db.On("GetConsentsByUserID", mock.Anything, mock.Anything, int64(99)).
		Return([]record.UserConsent{}, nil).Maybe()
	db.On("DeleteUserProfilePicture", mock.Anything, mock.Anything, int64(99)).
		Return(nil).Maybe()
	db.On("DeleteRememberedBrowsersByUserID", mock.Anything, mock.Anything, int64(99)).
		Return(int64(0), nil).Maybe()
	db.On("UserHasProfilePicture", mock.Anything, mock.Anything, int64(99)).
		Return(false, nil).Maybe()
	db.On("UserLoadGroups", mock.Anything, mock.Anything, mock.Anything).
		Return(nil).Maybe()
	db.On("UserLoadPermissions", mock.Anything, mock.Anything, mock.Anything).
		Return(nil).Maybe()
	db.On("UserLoadAttributes", mock.Anything, mock.Anything, mock.Anything).
		Return(nil).Maybe()
	db.On("GetClientByIDForPolicyShare", mock.Anything, mock.Anything, int64(99)).
		Return(&record.Client{ID: 99, ClientIdentifier: "tier-test-client", Enabled: true, AuthorizationCodeEnabled: true, ImplicitGrantEnabled: &implicitOn, TrustedFirstParty: clientTrusted}, nil).Maybe()
	db.On("GetLiveGrantsByUserID", mock.Anything, mock.Anything, int64(99), mock.Anything).
		Return([]record.LiveGrant{}, nil).Maybe()
	db.On("AcquireManagePermissionRowForShare", mock.Anything, mock.Anything).
		Return(int64(1), nil).Maybe()
	db.On("RunInTransaction", mock.Anything, mock.Anything).
		Return(func(_ context.Context, fn func(*sql.Tx) error) error { return fn(&sql.Tx{}) }).Maybe()
	db.On("GetLegalDocumentAcceptancesByUserID", mock.Anything, mock.Anything, int64(99)).
		Return([]record.LegalDocumentAcceptance{}, nil).Maybe()
	db.On("GetUserAttributesByUserID", mock.Anything, mock.Anything, int64(99)).
		Return([]record.UserAttribute{}, nil).Maybe()
	db.On("GetUserRolesByUserID", mock.Anything, mock.Anything, int64(99)).
		Return([]record.UserRole{}, nil).Maybe()
	db.On("GetUserGroupsByUserID", mock.Anything, mock.Anything, int64(99)).
		Return([]record.UserGroup{}, nil).Maybe()
	db.On("GetUserPermissionsByUserID", mock.Anything, mock.Anything, int64(99)).
		Return([]record.UserPermission{}, nil).Maybe()
	db.On("GetSettingsByIDForShare", mock.Anything, mock.Anything, mock.Anything).
		Return(routesTestSettings(), nil).Maybe()
	db.On("CountUserRecoveryCodes", mock.Anything, mock.Anything, int64(99)).
		Return(0, nil).Maybe()
	return s
}

func tierRequest(r accountTierRoute, claims jwt.MapClaims) *http.Request {
	req := httptest.NewRequest(r.method, r.path, strings.NewReader(r.body))
	if r.body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	base := jwt.MapClaims{
		"iss":       routesTestIssuer,
		"client_id": "tier-test-client",
		"jti":       routesTestAccessJTI,
		"sub":       "tier-test-subject",
		"scope":     builtin.AuthServerResourceIdentifier + ":" + builtin.ManageAccountPermissionIdentifier,
		"exp":       float64(time.Now().Add(time.Hour).Unix()),
	}
	for k, v := range claims {
		base[k] = v
	}
	token := routesTestAccessToken(base)
	req = req.WithContext(reqctx.WithBearerToken(req.Context(), token))
	return withRoutesTestSettings(req)
}

func decodeAPIErrorCode(t *testing.T, rr *httptest.ResponseRecorder) string {
	t.Helper()
	var resp api.ErrorResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		return ""
	}
	return resp.ErrorCode
}

// TestInitRoutes_AccountAPITierMatrix verifies all 31 surviving Account API routes across Tier 1,
// Tier 2a (plain and RequireNoRememberedBrowser), and Tier 2b (RequireRecentAuthentication before
// rate limiters), plus 404 on the retired POST /api/v1/account/deletion route (#1278).
func TestInitRoutes_AccountAPITierMatrix(t *testing.T) {
	t.Parallel()

	tier1Routes := []accountTierRoute{
		{http.MethodGet, "/api/v1/account/profile", ""},
		{http.MethodPut, "/api/v1/account/profile", `{bad`},
		{http.MethodGet, "/api/v1/account/profile-picture", ""},
		{http.MethodPost, "/api/v1/account/profile-picture", ""},
		{http.MethodDelete, "/api/v1/account/profile-picture", ""},
		{http.MethodPut, "/api/v1/account/phone", `{bad`},
		{http.MethodPut, "/api/v1/account/address", `{bad`},
		{http.MethodGet, "/api/v1/account/legal-document-acceptances", ""},
		{http.MethodGet, "/api/v1/account/recovery-codes", ""},
		{http.MethodPost, "/api/v1/account/logout-request", `{bad`},
	}

	tier2aPlainRoutes := []accountTierRoute{
		{http.MethodGet, "/api/v1/account/sessions", ""},
		{http.MethodDelete, "/api/v1/account/sessions/not-an-id", ""},
		{http.MethodGet, "/api/v1/account/remembered-browsers", ""},
		{http.MethodDelete, "/api/v1/account/remembered-browsers/not-an-id", ""},
		{http.MethodPost, "/api/v1/account/remembered-browsers/forget-all", ""},
		{http.MethodGet, "/api/v1/account/connected-clients", ""},
		{http.MethodDelete, "/api/v1/account/connected-clients/not-an-id", ""},
		{http.MethodGet, "/api/v1/account/consents", ""},
		{http.MethodDelete, "/api/v1/account/consents/not-an-id", ""},
	}

	tier2aNoRemRoutes := []accountTierRoute{
		{http.MethodDelete, "/api/v1/account/email/pending", ""},
		{http.MethodPost, "/api/v1/account/email/verification/send", ""},
		{http.MethodPost, "/api/v1/account/email/verification", `{bad`},
	}

	tier2bRoutes := []accountTierRoute{
		{http.MethodPut, "/api/v1/account/email", `{bad`},
		{http.MethodDelete, "/api/v1/account/email", `{bad`},
		{http.MethodPut, "/api/v1/account/username", `{bad`},
		{http.MethodPut, "/api/v1/account/password", `{bad`},
		{http.MethodGet, "/api/v1/account/otp/enrollment", ""},
		{http.MethodPut, "/api/v1/account/otp", `{bad`},
		{http.MethodPost, "/api/v1/account/recovery-codes", `{bad`},
		{http.MethodDelete, "/api/v1/account/recovery-codes", `{bad`},
		{http.MethodGet, "/api/v1/account/export", ""},
	}

	require.Len(t, tier1Routes, 10)
	require.Len(t, tier2aPlainRoutes, 9)
	require.Len(t, tier2aNoRemRoutes, 3)
	require.Len(t, tier2bRoutes, 9)

	nonAdminScopes := []string{builtin.AuthServerResourceIdentifier + ":" + builtin.ManageAccountPermissionIdentifier}
	adminScopes := []string{
		builtin.AuthServerResourceIdentifier + ":" + builtin.ManageAccountPermissionIdentifier,
		builtin.AuthServerResourceIdentifier + ":" + builtin.SupportUsersPermissionIdentifier,
	}

	freshLevel2 := jwt.MapClaims{
		"auth_time": float64(time.Now().Add(-30 * time.Second).Unix()),
		"acr":       string(record.ACRLevel2Optional),
		"amr":       []any{"pwd"},
	}
	staleRemLevel1 := jwt.MapClaims{
		"auth_time": float64(time.Now().Add(-10 * time.Minute).Unix()),
		"acr":       string(record.ACRLevel1),
		"amr":       []any{"pwd", oidc.AMRRememberedBrowser},
	}
	staleLevel2 := jwt.MapClaims{
		"auth_time": float64(time.Now().Add(-305 * time.Second).Unix()),
		"acr":       string(record.ACRLevel2Optional),
		"amr":       []any{"pwd"},
	}
	freshRemLevel2 := jwt.MapClaims{
		"auth_time": float64(time.Now().Add(-30 * time.Second).Unix()),
		"acr":       string(record.ACRLevel2Optional),
		"amr":       []any{"pwd", oidc.AMRRememberedBrowser},
	}
	freshLevel1 := jwt.MapClaims{
		"auth_time": float64(time.Now().Add(-30 * time.Second).Unix()),
		"acr":       string(record.ACRLevel1),
		"amr":       []any{"pwd"},
	}

	t.Run("retired POST /api/v1/account/deletion returns 404", func(t *testing.T) {
		t.Parallel()
		s := newAccountTierServer(t, true, nonAdminScopes)
		rr := serve(s, tierRequest(accountTierRoute{http.MethodPost, "/api/v1/account/deletion", `{}`}, freshLevel2))
		assert.Equal(t, http.StatusNotFound, rr.Code)
	})

	t.Run("Tier 1 admits non-TFP clients and administrator accounts without step-up", func(t *testing.T) {
		t.Parallel()
		s := newAccountTierServer(t, false, adminScopes)
		for _, route := range tier1Routes {
			rr := serve(s, tierRequest(route, staleRemLevel1))
			assert.NotEqual(t, http.StatusForbidden, rr.Code, "%s %s should not be 403: %s", route.method, route.path, rr.Body.String())
			assert.NotEqual(t, http.StatusUnauthorized, rr.Code, "%s %s should not be 401: %s", route.method, route.path, rr.Body.String())
		}
	})

	allTier2 := append(append(append([]accountTierRoute{}, tier2aPlainRoutes...), tier2aNoRemRoutes...), tier2bRoutes...)
	require.Len(t, allTier2, 21)

	t.Run("All 21 Tier 2 routes refuse non-TFP client with 403 CLIENT_NOT_ALLOWED ahead of admin and step-up", func(t *testing.T) {
		t.Parallel()
		s := newAccountTierServer(t, false, adminScopes)
		for _, route := range allTier2 {
			rr := serve(s, tierRequest(route, staleRemLevel1))
			assert.Equal(t, http.StatusForbidden, rr.Code, "%s %s", route.method, route.path)
			assert.Equal(t, "CLIENT_NOT_ALLOWED", decodeAPIErrorCode(t, rr), "%s %s", route.method, route.path)
		}
	})

	t.Run("All 21 Tier 2 routes refuse administrator accounts with 403 ADMIN_ACCOUNT_NOT_ALLOWED ahead of step-up", func(t *testing.T) {
		t.Parallel()
		s := newAccountTierServer(t, true, adminScopes)
		for _, route := range allTier2 {
			rr := serve(s, tierRequest(route, staleRemLevel1))
			assert.Equal(t, http.StatusForbidden, rr.Code, "%s %s", route.method, route.path)
			assert.Equal(t, "ADMIN_ACCOUNT_NOT_ALLOWED", decodeAPIErrorCode(t, rr), "%s %s", route.method, route.path)
		}
	})

	t.Run("Tier 2a plain routes admit TFP non-admin even with stale auth_time and rem", func(t *testing.T) {
		t.Parallel()
		s := newAccountTierServer(t, true, nonAdminScopes)
		for _, route := range tier2aPlainRoutes {
			rr := serve(s, tierRequest(route, staleRemLevel1))
			assert.NotEqual(t, http.StatusForbidden, rr.Code, "%s %s: %s", route.method, route.path, rr.Body.String())
			assert.NotEqual(t, http.StatusUnauthorized, rr.Code, "%s %s: %s", route.method, route.path, rr.Body.String())
		}
	})

	t.Run("Tier 2a no-rem routes refuse rem with 401 and admit stale non-rem", func(t *testing.T) {
		t.Parallel()
		s := newAccountTierServer(t, true, nonAdminScopes)
		for _, route := range tier2aNoRemRoutes {
			rr := serve(s, tierRequest(route, freshRemLevel2))
			assert.Equal(t, http.StatusUnauthorized, rr.Code, "%s %s", route.method, route.path)
			assert.Equal(t, "INSUFFICIENT_USER_AUTHENTICATION", decodeAPIErrorCode(t, rr), "%s %s", route.method, route.path)

			rrAllowed := serve(s, tierRequest(route, staleLevel2))
			assert.NotEqual(t, http.StatusUnauthorized, rrAllowed.Code, "%s %s should admit stale non-rem: %s", route.method, route.path, rrAllowed.Body.String())
			assert.NotEqual(t, http.StatusForbidden, rrAllowed.Code, "%s %s should admit TFP non-admin: %s", route.method, route.path, rrAllowed.Body.String())
		}
	})

	t.Run("Tier 2a email verification send keeps rate limiter ahead of RequireNoRememberedBrowser", func(t *testing.T) {
		t.Parallel()
		s := newAccountTierServer(t, true, nonAdminScopes)
		route := accountTierRoute{http.MethodPost, "/api/v1/account/email/verification/send", ""}
		for i := 0; i < emailVerificationSendBudget; i++ {
			rr := serve(s, tierRequest(route, freshRemLevel2))
			assert.Equal(t, http.StatusUnauthorized, rr.Code, "attempt %d", i+1)
		}
		rr := serve(s, tierRequest(route, freshRemLevel2))
		assert.Equal(t, http.StatusTooManyRequests, rr.Code, "limiter runs before RequireNoRememberedBrowser on Tier-2a send")
	})

	t.Run("All 9 Tier 2b routes enforce RequireRecentAuthentication(300s, level2_optional)", func(t *testing.T) {
		t.Parallel()
		s := newAccountTierServer(t, true, nonAdminScopes)
		for _, route := range tier2bRoutes {
			for _, tc := range []struct {
				name   string
				claims jwt.MapClaims
			}{
				{"stale auth_time", staleLevel2},
				{"remembered browser rem", freshRemLevel2},
				{"level1 acr", freshLevel1},
			} {
				rr := serve(s, tierRequest(route, tc.claims))
				assert.Equal(t, http.StatusUnauthorized, rr.Code, "%s %s (%s)", route.method, route.path, tc.name)
				assert.Equal(t, "INSUFFICIENT_USER_AUTHENTICATION", decodeAPIErrorCode(t, rr), "%s %s (%s)", route.method, route.path, tc.name)
				assert.Contains(t, rr.Header().Get("WWW-Authenticate"), `max_age="300"`, "%s %s (%s)", route.method, route.path, tc.name)
				assert.Contains(t, rr.Header().Get("WWW-Authenticate"), `acr_values="urn:goiabada:level2_optional"`, "%s %s (%s)", route.method, route.path, tc.name)
			}
		}
	})

	t.Run("Tier 2b guard runs before rate limiters so refused step-up requests spend zero quota", func(t *testing.T) {
		t.Parallel()
		limitedTier2b := []accountTierRoute{
			{http.MethodPut, "/api/v1/account/email", `{bad`},
			{http.MethodDelete, "/api/v1/account/email", `{bad`},
			{http.MethodPut, "/api/v1/account/username", `{bad`},
			{http.MethodPut, "/api/v1/account/password", `{bad`},
			{http.MethodPut, "/api/v1/account/otp", `{bad`},
			{http.MethodPost, "/api/v1/account/recovery-codes", `{bad`},
			{http.MethodDelete, "/api/v1/account/recovery-codes", `{bad`},
			{http.MethodGet, "/api/v1/account/export", ""},
		}
		for _, route := range limitedTier2b {
			t.Run(route.method+" "+route.path, func(t *testing.T) {
				t.Parallel()
				s := newAccountTierServer(t, true, nonAdminScopes)
				// Send 15 stale requests (well above every Tier-2b rate-limit budget of 5 or 10).
				for i := 0; i < 15; i++ {
					rr := serve(s, tierRequest(route, staleLevel2))
					require.Equal(t, http.StatusUnauthorized, rr.Code, "stale attempt %d must get 401, never 429", i+1)
				}
				// Fresh level2_optional request must still pass the rate limiter and reach the handler.
				rrFresh := serve(s, tierRequest(route, freshLevel2))
				assert.NotEqual(t, http.StatusTooManyRequests, rrFresh.Code, "stale step-up refusals must not spend quota")
				assert.NotEqual(t, http.StatusUnauthorized, rrFresh.Code)
				assert.NotEqual(t, http.StatusForbidden, rrFresh.Code)
			})
		}
	})
}
