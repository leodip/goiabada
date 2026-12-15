package apihandlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/audit"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// updated_tokens_settings records who saved the token settings, each value before the save under
// old and each value after it under new, so a save changing all five records all five both ways
// (#522 decision 7).
func TestSettingsTokensPut_TheEventRecordsTheCallerAndEachValueBeforeAndAfter(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	var saved record.Settings
	expectSettingsSave(database)
	database.On("UpdateSettings", mock.Anything, settingsSaveTx, mock.AnythingOfType("*record.Settings")).
		Run(func(args mock.Arguments) { saved = *args.Get(2).(*record.Settings) }).
		Return(nil).Once()
	auditLogger.On("Log", mock.Anything, audit.EventUpdatedTokensSettings, map[string]interface{}{
		"logged_in_user": grantCaller,
		"old": map[string]interface{}{
			"token_expiration_in_seconds":                    300,
			"refresh_token_offline_idle_timeout_in_seconds":  1800,
			"refresh_token_offline_max_lifetime_in_seconds":  7200,
			"include_open_id_connect_claims_in_access_token": true,
			"include_open_id_connect_claims_in_id_token":     false,
		},
		"new": map[string]interface{}{
			"token_expiration_in_seconds":                    600,
			"refresh_token_offline_idle_timeout_in_seconds":  3600,
			"refresh_token_offline_max_lifetime_in_seconds":  86400,
			"include_open_id_connect_claims_in_access_token": false,
			"include_open_id_connect_claims_in_id_token":     true,
		},
	}).Return().Once()

	r := httptest.NewRequest(http.MethodPut, "/api/v1/admin/settings/tokens", strings.NewReader(`{
		"tokenExpirationInSeconds": 600,
		"refreshTokenOfflineIdleTimeoutInSeconds": 3600,
		"refreshTokenOfflineMaxLifetimeInSeconds": 86400,
		"includeOpenIDConnectClaimsInAccessToken": false,
		"includeOpenIDConnectClaimsInIdToken": true
	}`))
	r = r.WithContext(reqctx.WithSettings(r.Context(), &record.Settings{
		TokenExpirationInSeconds:                300,
		RefreshTokenOfflineIdleTimeoutInSeconds: 1800,
		RefreshTokenOfflineMaxLifetimeInSeconds: 7200,
		IncludeOpenIDConnectClaimsInAccessToken: true,
		IncludeOpenIDConnectClaimsInIDToken:     false,
	}))
	r = setTokenContextWithClaims(r, map[string]interface{}{"scope": "authserver:manage", "sub": grantCaller})
	rr := httptest.NewRecorder()

	HandleSettingsTokensPut(database, auditLogger).ServeHTTP(rr, r)

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	assert.Equal(t, 600, saved.TokenExpirationInSeconds)
	assert.Equal(t, 3600, saved.RefreshTokenOfflineIdleTimeoutInSeconds)
	assert.Equal(t, 86400, saved.RefreshTokenOfflineMaxLifetimeInSeconds)
	assert.False(t, saved.IncludeOpenIDConnectClaimsInAccessToken)
	assert.True(t, saved.IncludeOpenIDConnectClaimsInIDToken)
	auditLogger.AssertNumberOfCalls(t, "Log", 1)
}

func serveTokensPut(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPut, "/api/v1/admin/settings/tokens", strings.NewReader(body))
	r = r.WithContext(reqctx.WithSettings(r.Context(), &record.Settings{
		TokenExpirationInSeconds:                300,
		RefreshTokenOfflineIdleTimeoutInSeconds: 1800,
		RefreshTokenOfflineMaxLifetimeInSeconds: 7200,
	}))
	r = setTokenContextWithClaims(r, map[string]interface{}{"scope": "authserver:manage", "sub": grantCaller})
	rr := httptest.NewRecorder()
	HandleSettingsTokensPut(database, auditLogger).ServeHTTP(rr, r)
	return rr
}

// Global token duration bounds are 1..160,000,000 seconds with offline idle <= offline max,
// checked in their existing order (#1204 decision 2).
func TestSettingsTokensPut_DurationBoundaries(t *testing.T) {
	t.Run("accepted boundaries", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			tokenExp int
			idle     int
			maxLife  int
		}{
			{"minimum 1 second", 1, 1, 1},
			{"maximum 160000000 seconds", 160000000, 160000000, 160000000},
		} {
			t.Run(tc.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				var saved record.Settings
				expectSettingsSave(database)
				database.On("UpdateSettings", mock.Anything, settingsSaveTx, mock.AnythingOfType("*record.Settings")).
					Run(func(args mock.Arguments) { saved = *args.Get(2).(*record.Settings) }).
					Return(nil).Once()
				auditLogger.On("Log", mock.Anything, audit.EventUpdatedTokensSettings, mock.Anything).Return().Once()

				body, err := json.Marshal(api.UpdateSettingsTokensRequest{
					TokenExpirationInSeconds:                tc.tokenExp,
					RefreshTokenOfflineIdleTimeoutInSeconds: tc.idle,
					RefreshTokenOfflineMaxLifetimeInSeconds: tc.maxLife,
				})
				require.NoError(t, err)
				rr := serveTokensPut(database, auditLogger, string(body))

				require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
				assert.Equal(t, tc.tokenExp, saved.TokenExpirationInSeconds)
				assert.Equal(t, tc.idle, saved.RefreshTokenOfflineIdleTimeoutInSeconds)
				assert.Equal(t, tc.maxLife, saved.RefreshTokenOfflineMaxLifetimeInSeconds)
			})
		}
	})

	t.Run("refused boundaries and validation order", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			req     api.UpdateSettingsTokensRequest
			code    string
			message string
		}{
			{
				name:    "token expiration zero",
				req:     api.UpdateSettingsTokensRequest{TokenExpirationInSeconds: 0, RefreshTokenOfflineIdleTimeoutInSeconds: 3600, RefreshTokenOfflineMaxLifetimeInSeconds: 86400},
				code:    "handler.settings_tokens.token_expiration_not_positive",
				message: "The token lifetime must be greater than zero.",
			},
			{
				name:    "token expiration above ceiling",
				req:     api.UpdateSettingsTokensRequest{TokenExpirationInSeconds: 160000001, RefreshTokenOfflineIdleTimeoutInSeconds: 3600, RefreshTokenOfflineMaxLifetimeInSeconds: 86400},
				code:    "handler.settings_tokens.token_expiration_too_large",
				message: "The token lifetime can't be more than 160000000 seconds.",
			},
			{
				name:    "offline idle zero",
				req:     api.UpdateSettingsTokensRequest{TokenExpirationInSeconds: 300, RefreshTokenOfflineIdleTimeoutInSeconds: 0, RefreshTokenOfflineMaxLifetimeInSeconds: 86400},
				code:    "handler.settings_tokens.offline_idle_timeout_not_positive",
				message: "The offline idle timeout must be greater than zero.",
			},
			{
				name:    "offline idle above ceiling",
				req:     api.UpdateSettingsTokensRequest{TokenExpirationInSeconds: 300, RefreshTokenOfflineIdleTimeoutInSeconds: 160000001, RefreshTokenOfflineMaxLifetimeInSeconds: 160000001},
				code:    "handler.settings_tokens.offline_idle_timeout_too_large",
				message: "The offline idle timeout can't be more than 160000000 seconds.",
			},
			{
				name:    "offline max zero",
				req:     api.UpdateSettingsTokensRequest{TokenExpirationInSeconds: 300, RefreshTokenOfflineIdleTimeoutInSeconds: 3600, RefreshTokenOfflineMaxLifetimeInSeconds: 0},
				code:    "handler.settings_tokens.offline_max_lifetime_not_positive",
				message: "The offline maximum lifetime must be greater than zero.",
			},
			{
				name:    "offline max above ceiling",
				req:     api.UpdateSettingsTokensRequest{TokenExpirationInSeconds: 300, RefreshTokenOfflineIdleTimeoutInSeconds: 3600, RefreshTokenOfflineMaxLifetimeInSeconds: 160000001},
				code:    "handler.settings_tokens.offline_max_lifetime_too_large",
				message: "The offline maximum lifetime can't be more than 160000000 seconds.",
			},
			{
				name:    "offline idle above offline max",
				req:     api.UpdateSettingsTokensRequest{TokenExpirationInSeconds: 300, RefreshTokenOfflineIdleTimeoutInSeconds: 86401, RefreshTokenOfflineMaxLifetimeInSeconds: 86400},
				code:    "handler.client_tokens.offline_idle_timeout_above_max_lifetime",
				message: "The offline idle timeout can't be longer than the offline maximum lifetime.",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				body, err := json.Marshal(tc.req)
				require.NoError(t, err)
				rr := serveTokensPut(database, auditLogger, string(body))

				require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
				var refusal api.ErrorResponse
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &refusal))
				assert.Equal(t, tc.code, refusal.ErrorCode)
				assert.Equal(t, tc.message, refusal.ErrorDescription)
			})
		}
	})
}
