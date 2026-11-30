package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/parkedrequest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestLogoutPostParking_PreservesPublicBasePathPrefix verifies #948 decision 1 when the auth
// server is mounted under a public base path (such as /goiabada): a valid hinted POST to
// /auth/logout must answer 303 See Other to the advertised end_session_endpoint under that prefix,
// carrying only the single request_handle parameter.
func TestLogoutPostParking_PreservesPublicBasePathPrefix(t *testing.T) {
	const publicBaseURL = "https://auth.example.com/goiabada"

	env := newLogoutRouteEnv(t, publicBaseURL, false)

	// Read end_session_endpoint from discovery so the expectation is tied to what the server
	// advertises for this BaseURL.
	discoRR := env.serve(httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil))
	require.Equal(t, http.StatusOK, discoRR.Code)
	var disco struct {
		EndSessionEndpoint string `json:"end_session_endpoint"`
	}
	require.NoError(t, json.Unmarshal(discoRR.Body.Bytes(), &disco))
	require.Equal(t, publicBaseURL+"/auth/logout", disco.EndSessionEndpoint)

	advertisedURL, err := url.Parse(disco.EndSessionEndpoint)
	require.NoError(t, err)

	// A reverse proxy strips /goiabada before forwarding to the auth server's /auth/logout route,
	// while the browser resolves the 303 Location against the public POST URL.
	rr := env.serve(logoutCrossSitePost("id_token_hint="+url.QueryEscape(env.validIDToken), "203.0.113.10:4000"))
	require.Equal(t, http.StatusSeeOther, rr.Code)
	assert.Equal(t, "no-store", rr.Header().Get("Cache-Control"))
	assert.Equal(t, int64(1), env.parked.Load())

	rawLocation := rr.Header().Get("Location")
	require.NotEmpty(t, rawLocation)
	resolved, err := advertisedURL.Parse(rawLocation)
	require.NoError(t, err)
	assert.Equal(t, advertisedURL.Scheme, resolved.Scheme)
	assert.Equal(t, advertisedURL.Host, resolved.Host)
	assert.Equal(t, advertisedURL.Path, resolved.Path,
		"303 Location %q resolved against %q dropped the public path prefix", rawLocation, disco.EndSessionEndpoint)
	require.Len(t, resolved.Query(), 1, "the 303 carries only request_handle: %q", rawLocation)
	handle := resolved.Query().Get(parkedrequest.HandleParameter)
	assert.True(t, parkedrequest.IsWellFormedHandle(handle), "handle must be well-formed: %q", handle)
	assert.NotContains(t, rawLocation, env.validIDToken, "the hint must never appear in Location")
}
