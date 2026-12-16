package server

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A sign-in that has ended under a page whose scripts still send requests, through the real route
// table and middleware chain: the session keeps its cookie and row but holds no tokens, as a refused
// refresh leaves it. Each route a page script sends to answers the script's request with the
// session-ended JSON, which the script follows to the session-ended route, and seals no sign-in;
// the same request as a navigation is still sent to sign in. A route mounted outside the chain, or a
// marker the middleware no longer reads, fails here.
func TestInitRoutes_AScriptsRequestAfterTheSignInEndedIsToldSo(t *testing.T) {
	s, cookies := newSignedInConsole(t, "openid authserver:manage authserver:manage-account", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/admin/lookups/resources/7/permissions" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error_code":"invalid_token"}`))
			return
		}
		t.Errorf("a request with no tokens reached the admin API: %s", r.URL.Path)
		w.WriteHeader(http.StatusInternalServerError)
	})
	sameOrigin := map[string]string{"Sec-Fetch-Site": "same-origin"}
	script := map[string]string{"Sec-Fetch-Site": "same-origin", "X-Requested-With": "XMLHttpRequest"}
	refused := serveWithCookies(s, http.MethodGet, "/admin/get-permissions?resourceId=7", cookies, script)
	require.Equal(t, http.StatusForbidden, refused.Code)
	require.Contains(t, refused.Body.String(), `"error":"session_ended"`)
	require.False(t, storedTokens(t, s, cookies), "the refusal cleared the tokens before the script navigated")

	for _, route := range []struct{ method, path string }{
		{http.MethodPost, "/admin/settings/branding/assets/logo"},
		{http.MethodPost, "/admin/settings/branding/assets/favicon"},
		{http.MethodPost, "/admin/settings/branding/assets/background"},
		{http.MethodPost, "/admin/settings/branding/assets/font"},
		{http.MethodPost, "/admin/settings/branding/palette-check"},
		{http.MethodPost, "/admin/clients/7/logo"},
		{http.MethodDelete, "/admin/clients/7/logo"},
		{http.MethodPost, "/admin/users/7/picture"},
		{http.MethodDelete, "/admin/users/7/picture"},
		{http.MethodPost, "/account/picture"},
		{http.MethodDelete, "/account/picture"},
		{http.MethodPost, "/admin/users/7/sessions"},
		{http.MethodGet, "/admin/settings/new-user-defaults"},
		{http.MethodGet, "/account/email-cancel-pending"},
	} {
		t.Run(route.method+" "+route.path, func(t *testing.T) {
			rec := serveWithCookies(s, route.method, route.path, cookies, script)

			assert.Equal(t, http.StatusForbidden, rec.Code)
			assert.Equal(t, "application/json", rec.Header().Get("Content-Type"))
			assert.JSONEq(t, `{"error":"session_ended","error_description":"Your sign-in has ended. Sign in again."}`, rec.Body.String())
			assert.Empty(t, rec.Result().Cookies(), "no sign-in is sealed")
			assert.Empty(t, rec.Result().Header.Values("Allow"), "guard refusal must not leak Allow")
		})
	}

	navigation := serveWithCookies(s, http.MethodGet, "/admin/settings/branding", cookies, sameOrigin)
	assert.Equal(t, http.StatusFound, navigation.Code)
	assert.Contains(t, navigation.Header().Get("Location"), "/auth/authorize?", "a navigation is sent to sign in")
}

// The same, after the session's row has gone, as when it expired while the page stayed open: the
// browser still brings its cookie, which opens, but no row stands behind it. The script is told its
// sign-in ended, the session-ended route carries the notice home in the query, since a row it saved
// would be one an anonymous client could mint (#620), and the home page says why. The row is gone
// here because the console serving the requests has the same keys as the one that signed the
// browser in, and a store of its own.
func TestInitRoutes_AScriptsRequestAfterTheSessionsRowWentIsToldSoAndTheHomePageSaysWhy(t *testing.T) {
	refuse := func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("a request with no session reached the admin API: %s", r.URL.Path)
		w.WriteHeader(http.StatusInternalServerError)
	}
	_, cookies := newSignedInConsole(t, "openid authserver:manage", refuse)
	s, _ := newSignedInConsole(t, "openid authserver:manage", refuse)
	sameOrigin := map[string]string{"Sec-Fetch-Site": "same-origin"}

	upload := serveWithCookies(s, http.MethodPost, "/admin/settings/branding/assets/logo", cookies,
		map[string]string{"Sec-Fetch-Site": "same-origin", "X-Requested-With": "XMLHttpRequest"})
	assert.Equal(t, http.StatusForbidden, upload.Code)
	assert.Contains(t, upload.Body.String(), `"error":"session_ended"`)

	ended := serveWithCookies(s, http.MethodGet, "/auth/session-ended", cookies, sameOrigin)
	require.Equal(t, http.StatusFound, ended.Code)
	assert.Equal(t, "/?session-ended", ended.Header().Get("Location"))
	assert.Empty(t, ended.Result().Cookies(), "nothing is written: no row, no cookie")

	home := serveWithCookies(s, http.MethodGet, "/?session-ended", cookies, sameOrigin)
	assert.Equal(t, http.StatusOK, home.Code)
	assert.Contains(t, home.Body.String(), "Your sign-in has ended. Sign in again.")
}
