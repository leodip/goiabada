package apihandlers

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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

// PUT /api/v1/admin/clients/{id}/tokens compares a client's own offline idle timeout (above 0)
// against the offline maximum lifetime the client ends up with: its own when above 0, or the
// global setting otherwise (#911 decisions 1 and 2). An inherited idle timeout (0) is never
// refused, and a submitted 0 is stored and returned as 0.

// serveClientTokens sends req to PUT /api/v1/admin/clients/58/tokens with settings and
// Accept-Language (empty for English). When expectWrite is true, it registers the transaction and
// response loads and returns the client record written to UpdateClient (nil if none was written).
func serveClientTokens(
	t *testing.T,
	req api.UpdateClientTokensRequest,
	settings *record.Settings,
	acceptLanguage string,
	expectWrite bool,
) (*httptest.ResponseRecorder, *record.Client) {
	t.Helper()

	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	stored := &record.Client{
		ID:                                      targetClientID,
		ClientIdentifier:                        "tokens-client",
		TokenExpirationInSeconds:                300,
		RefreshTokenOfflineIdleTimeoutInSeconds: 1800,
		RefreshTokenOfflineMaxLifetimeInSeconds: 7200,
		IncludeOpenIDConnectClaimsInAccessToken: "default",
		IncludeOpenIDConnectClaimsInIDToken:     "default",
	}
	database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).Return(stored, nil).Once()

	var written *record.Client
	if expectWrite {
		datamocks.ExpectRunInTransaction(database, clientUpdateTx)
		expectAdministratorsLock(database, clientUpdateTx)
		database.On("AcquireClientRow", mock.Anything, clientUpdateTx, targetClientID).Return(nil).Once()
		database.On("GetClientByID", mock.Anything, clientUpdateTx, targetClientID).
			Return(&record.Client{ID: targetClientID, ClientIdentifier: "tokens-client"}, nil).Once()
		database.On("UpdateClient", mock.Anything, clientUpdateTx, mock.Anything).
			Run(func(args mock.Arguments) {
				cp := *args.Get(2).(*record.Client)
				written = &cp
			}).Return(nil).Once()
		auditLogger.On("Log", mock.Anything, audit.EventUpdatedClientTokens, mock.Anything).Once()
		stubClientResponseLoads(database)
	}

	body, err := json.Marshal(req)
	require.NoError(t, err)
	r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/tokens", string(body), "authserver:manage")
	if settings != nil {
		r = r.WithContext(reqctx.WithSettings(r.Context(), settings))
	}
	r = inRequestLanguage(r, acceptLanguage)

	rr := httptest.NewRecorder()
	HandleClientTokensPut(database, auditLogger).ServeHTTP(rr, r)
	if !expectWrite {
		database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "UpdateClient", mock.Anything, mock.Anything, mock.Anything)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	}
	return rr, written
}

func TestClientTokensPut_OfflineLifetimesAccepted(t *testing.T) {
	// Default-like global settings: 30-day idle timeout, 1-year maximum lifetime.
	globalSettings := func(globalIdle, globalMax int) *record.Settings {
		return &record.Settings{
			RefreshTokenOfflineIdleTimeoutInSeconds: globalIdle,
			RefreshTokenOfflineMaxLifetimeInSeconds: globalMax,
		}
	}

	cases := []struct {
		name        string
		idle        int
		maxLife     int
		globalIdle  int
		globalMax   int
		wantIdle    int
		wantMaxLife int
	}{
		{
			name:        "client idle timeout under inherited global maximum",
			idle:        604800, // 7 days
			maxLife:     0,
			globalIdle:  2592000,  // 30 days
			globalMax:   31536000, // 1 year
			wantIdle:    604800,
			wantMaxLife: 0,
		},
		{
			name:        "client idle timeout equal to inherited global maximum",
			idle:        31536000,
			maxLife:     0,
			globalIdle:  2592000,
			globalMax:   31536000,
			wantIdle:    31536000,
			wantMaxLife: 0,
		},
		{
			name:        "client idle timeout at upper bound when global maximum is at upper bound",
			idle:        160000000,
			maxLife:     0,
			globalIdle:  2592000,
			globalMax:   160000000,
			wantIdle:    160000000,
			wantMaxLife: 0,
		},
		{
			name:        "inherited idle timeout with client maximum shorter than global idle timeout",
			idle:        0,
			maxLife:     3600,
			globalIdle:  2592000,
			globalMax:   31536000,
			wantIdle:    0,
			wantMaxLife: 3600,
		},
		{
			name:        "inherited idle timeout with client maximum longer than global idle timeout",
			idle:        0,
			maxLife:     5184000,
			globalIdle:  2592000,
			globalMax:   31536000,
			wantIdle:    0,
			wantMaxLife: 5184000,
		},
		{
			name:        "both offline lifetimes inherited",
			idle:        0,
			maxLife:     0,
			globalIdle:  2592000,
			globalMax:   31536000,
			wantIdle:    0,
			wantMaxLife: 0,
		},
		{
			name:        "client idle timeout equal to client maximum",
			idle:        7200,
			maxLife:     7200,
			globalIdle:  2592000,
			globalMax:   31536000,
			wantIdle:    7200,
			wantMaxLife: 7200,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rr, written := serveClientTokens(t, api.UpdateClientTokensRequest{
				TokenExpirationInSeconds:                0,
				RefreshTokenOfflineIdleTimeoutInSeconds: tc.idle,
				RefreshTokenOfflineMaxLifetimeInSeconds: tc.maxLife,
				IncludeOpenIDConnectClaimsInAccessToken: "default",
				IncludeOpenIDConnectClaimsInIDToken:     "default",
			}, globalSettings(tc.globalIdle, tc.globalMax), "", true)

			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())

			var resp api.UpdateClientResponse
			require.NoError(t, json.NewDecoder(bytes.NewReader(rr.Body.Bytes())).Decode(&resp))
			assert.Equal(t, tc.wantIdle, resp.Client.RefreshTokenOfflineIdleTimeoutInSeconds)
			assert.Equal(t, tc.wantMaxLife, resp.Client.RefreshTokenOfflineMaxLifetimeInSeconds)

			require.NotNil(t, written, "UpdateClient must be called on an accepted save")
			assert.Equal(t, tc.wantIdle, written.RefreshTokenOfflineIdleTimeoutInSeconds)
			assert.Equal(t, tc.wantMaxLife, written.RefreshTokenOfflineMaxLifetimeInSeconds)
		})
	}
}

func TestClientTokensPut_OfflineLifetimesRefused(t *testing.T) {
	globalSettings := &record.Settings{
		RefreshTokenOfflineIdleTimeoutInSeconds: 2592000,
		RefreshTokenOfflineMaxLifetimeInSeconds: 31536000,
	}

	cases := []struct {
		name            string
		idle            int
		maxLife         int
		acceptLanguage  string
		wantCode        string
		wantDescription string
	}{
		{
			name:            "client idle timeout above inherited global maximum in English",
			idle:            31536001,
			maxLife:         0,
			acceptLanguage:  "",
			wantCode:        "handler.client_tokens.offline_idle_timeout_above_global_max_lifetime",
			wantDescription: "The offline idle timeout can't be longer than the global offline maximum lifetime of 31536000 seconds, which this client uses.",
		},
		{
			name:            "client idle timeout above inherited global maximum in Portuguese",
			idle:            31536001,
			maxLife:         0,
			acceptLanguage:  "pt-BR",
			wantCode:        "handler.client_tokens.offline_idle_timeout_above_global_max_lifetime",
			wantDescription: "O tempo ocioso offline não pode ser maior que a duração máxima offline global de 31536000 segundos, usada por este cliente.",
		},
		{
			name:            "client idle timeout above client maximum keeps its own refusal",
			idle:            7200,
			maxLife:         3600,
			acceptLanguage:  "",
			wantCode:        "handler.client_tokens.offline_idle_timeout_above_max_lifetime",
			wantDescription: "The offline idle timeout can't be longer than the offline maximum lifetime.",
		},
		{
			name:            "range check runs before global maximum comparison",
			idle:            160000001,
			maxLife:         0,
			acceptLanguage:  "",
			wantCode:        "handler.client_tokens.offline_idle_timeout_out_of_range",
			wantDescription: "Offline idle timeout must be between 0 and 160000000 seconds.",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rr, written := serveClientTokens(t, api.UpdateClientTokensRequest{
				TokenExpirationInSeconds:                300,
				RefreshTokenOfflineIdleTimeoutInSeconds: tc.idle,
				RefreshTokenOfflineMaxLifetimeInSeconds: tc.maxLife,
				IncludeOpenIDConnectClaimsInAccessToken: "default",
				IncludeOpenIDConnectClaimsInIDToken:     "default",
			}, globalSettings, tc.acceptLanguage, false)

			require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
			assert.Nil(t, written, "a refused save must not write to the database")

			// Error envelope keeps its existing members only (no extra field for max).
			var raw map[string]any
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &raw))
			assert.Equal(t, tc.wantCode, raw["error_code"])
			assert.Equal(t, tc.wantDescription, raw["error_description"])
			for key := range raw {
				assert.Contains(t, []string{"error_code", "error_description", "error_field"}, key,
					"unexpected member %q in error response", key)
			}
		})
	}
}

// All three client token duration overrides share the 0..160,000,000-second bounds from core/api
// (#1204 decision 2).
func TestClientTokensPut_AllFieldBounds(t *testing.T) {
	globalSettings := &record.Settings{
		RefreshTokenOfflineIdleTimeoutInSeconds: 2592000,
		RefreshTokenOfflineMaxLifetimeInSeconds: 31536000,
	}

	t.Run("accepted at ceiling for all three fields", func(t *testing.T) {
		rr, written := serveClientTokens(t, api.UpdateClientTokensRequest{
			TokenExpirationInSeconds:                160000000,
			RefreshTokenOfflineIdleTimeoutInSeconds: 160000000,
			RefreshTokenOfflineMaxLifetimeInSeconds: 160000000,
			IncludeOpenIDConnectClaimsInAccessToken: "default",
			IncludeOpenIDConnectClaimsInIDToken:     "default",
		}, globalSettings, "", true)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		require.NotNil(t, written)
		assert.Equal(t, 160000000, written.TokenExpirationInSeconds)
		assert.Equal(t, 160000000, written.RefreshTokenOfflineIdleTimeoutInSeconds)
		assert.Equal(t, 160000000, written.RefreshTokenOfflineMaxLifetimeInSeconds)
	})

	for _, tc := range []struct {
		name            string
		tokenExp        int
		idle            int
		maxLife         int
		wantCode        string
		wantDescription string
	}{
		{
			name:            "token expiration negative",
			tokenExp:        -1,
			wantCode:        "handler.client_tokens.token_expiration_out_of_range",
			wantDescription: "Token lifetime must be between 0 and 160000000 seconds.",
		},
		{
			name:            "token expiration above ceiling",
			tokenExp:        160000001,
			wantCode:        "handler.client_tokens.token_expiration_out_of_range",
			wantDescription: "Token lifetime must be between 0 and 160000000 seconds.",
		},
		{
			name:            "offline idle negative",
			idle:            -1,
			wantCode:        "handler.client_tokens.offline_idle_timeout_out_of_range",
			wantDescription: "Offline idle timeout must be between 0 and 160000000 seconds.",
		},
		{
			name:            "offline max negative",
			maxLife:         -1,
			wantCode:        "handler.client_tokens.offline_max_lifetime_out_of_range",
			wantDescription: "Offline maximum lifetime must be between 0 and 160000000 seconds.",
		},
		{
			name:            "offline max above ceiling",
			maxLife:         160000001,
			wantCode:        "handler.client_tokens.offline_max_lifetime_out_of_range",
			wantDescription: "Offline maximum lifetime must be between 0 and 160000000 seconds.",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rr, written := serveClientTokens(t, api.UpdateClientTokensRequest{
				TokenExpirationInSeconds:                tc.tokenExp,
				RefreshTokenOfflineIdleTimeoutInSeconds: tc.idle,
				RefreshTokenOfflineMaxLifetimeInSeconds: tc.maxLife,
				IncludeOpenIDConnectClaimsInAccessToken: "default",
				IncludeOpenIDConnectClaimsInIDToken:     "default",
			}, globalSettings, "", false)

			require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
			assert.Nil(t, written)
			var refusal api.ErrorResponse
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &refusal))
			assert.Equal(t, tc.wantCode, refusal.ErrorCode)
			assert.Equal(t, tc.wantDescription, refusal.ErrorDescription)
		})
	}
}
