package server

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/parkedrequest"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/hashutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// TestLogoutPostParking_PreservesPublicBasePathPrefix verifies #948 decision 1 across public
// base URL shapes (a prefixed path, a bare origin ending in /, and a prefixed path ending in /):
// a valid hinted POST to /auth/logout must answer 303 See Other to the single-slash public
// logout URL carrying only request_handle, and following that redirect through the mounted
// router must consume the parked row and complete the sign-out rather than 404.
func TestLogoutPostParking_PreservesPublicBasePathPrefix(t *testing.T) {
	testCases := []struct {
		name           string
		publicBaseURL  string
		stripPrefix    string
		wantPath       string
		checkDiscovery bool
	}{
		{
			name:           "prefixed base URL",
			publicBaseURL:  "https://auth.example.com/goiabada",
			stripPrefix:    "/goiabada",
			wantPath:       "/goiabada/auth/logout",
			checkDiscovery: true,
		},
		{
			name:          "bare origin with trailing slash",
			publicBaseURL: "https://auth.example.com/",
			stripPrefix:   "",
			wantPath:      "/auth/logout",
		},
		{
			name:          "prefixed base URL with trailing slash",
			publicBaseURL: "https://auth.example.com/goiabada/",
			stripPrefix:   "/goiabada",
			wantPath:      "/goiabada/auth/logout",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			env := newLogoutRouteEnv(t, tc.publicBaseURL, false)
			env.database.On("GetClientPageBrand", mock.Anything, mock.Anything, routesTestClientID).Return(nil, nil).Maybe()

			publicEndpoint, err := url.Parse("https://auth.example.com" + tc.wantPath)
			require.NoError(t, err)

			if tc.checkDiscovery {
				// Read end_session_endpoint from discovery so the expectation is tied to what the
				// server advertises for this BaseURL.
				discoRR := env.serve(httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil))
				require.Equal(t, http.StatusOK, discoRR.Code)
				var disco struct {
					EndSessionEndpoint string `json:"end_session_endpoint"`
				}
				require.NoError(t, json.Unmarshal(discoRR.Body.Bytes(), &disco))
				require.Equal(t, publicEndpoint.String(), disco.EndSessionEndpoint)
			}

			// A reverse proxy strips any public path prefix before forwarding to the auth server's
			// /auth/logout route, while the browser resolves the 303 Location against the public POST URL.
			rr := env.serve(logoutCrossSitePost("id_token_hint="+url.QueryEscape(env.validIDToken), "203.0.113.10:4000"))
			require.Equal(t, http.StatusSeeOther, rr.Code)
			assert.Equal(t, "no-store", rr.Header().Get("Cache-Control"))
			assert.Equal(t, int64(1), env.parked.Load())

			rawLocation := rr.Header().Get("Location")
			require.NotEmpty(t, rawLocation)
			resolved, err := publicEndpoint.Parse(rawLocation)
			require.NoError(t, err)
			assert.Equal(t, publicEndpoint.Scheme, resolved.Scheme)
			assert.Equal(t, publicEndpoint.Host, resolved.Host)
			assert.Equal(t, tc.wantPath, resolved.Path,
				"303 Location %q resolved against %q produced the wrong logout path", rawLocation, publicEndpoint.String())
			require.Len(t, resolved.Query(), 1, "the 303 carries only request_handle: %q", rawLocation)
			handle := resolved.Query().Get(parkedrequest.HandleParameter)
			assert.True(t, parkedrequest.IsWellFormedHandle(handle), "handle must be well-formed: %q", handle)
			assert.NotContains(t, rawLocation, env.validIDToken, "the hint must never appear in Location")

			// Follow the redirected Location back through the mounted router (after stripping the
			// configured public prefix, as a reverse proxy does) to verify the GET reaches
			// HandleLogoutGet and consumes the parked row instead of returning 404.
			stored := env.lastParked.Load()
			require.NotNil(t, stored)
			tx := &sql.Tx{}
			datamocks.ExpectRunInTransaction(env.database, tx)
			env.database.On("GetParkedRequestByEndpointAndHandleHash",
				mock.Anything, tx, string(parkedrequest.EndpointLogout), hashutil.HashString(handle), mock.Anything).
				Return(&record.ParkedRequest{
					ID:          1,
					Endpoint:    stored.Endpoint,
					HandleHash:  stored.HandleHash,
					RequestForm: stored.RequestForm,
					ExpiresAt:   stored.ExpiresAt,
				}, nil).Once()
			env.database.On("ClaimParkedRequest", mock.Anything, tx, int64(1)).Return(true, nil).Once()

			internalPath := strings.TrimPrefix(resolved.Path, tc.stripPrefix)
			getRR := env.serve(logoutGet(internalPath+"?"+resolved.RawQuery, "203.0.113.10:4000"))
			assert.Equal(t, http.StatusOK, getRR.Code,
				"following 303 Location %q (internal path %q) must reach the logout GET handler", rawLocation, internalPath)
			env.database.AssertExpectations(t)
		})
	}
}
