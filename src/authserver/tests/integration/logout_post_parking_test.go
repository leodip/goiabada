package integration

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PuerkitoBio/goquery"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/idtokenhint"
	"github.com/leodip/goiabada/authserver/internal/parkedrequest"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/hashutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// parkedLogoutHandle asserts that resp is a 303 See Other to
// <AuthServer.BaseURL>/auth/logout?request_handle=<handle> with Cache-Control: no-store and
// returns the parsed handle and full follow-up URL.
func parkedLogoutHandle(t *testing.T, resp *http.Response) (handle string, followURL string) {
	t.Helper()
	require.Equal(t, http.StatusSeeOther, resp.StatusCode)
	assert.Equal(t, "no-store", resp.Header.Get("Cache-Control"))

	rawLoc := resp.Header.Get("Location")
	loc, err := url.Parse(rawLoc)
	require.NoError(t, err)
	assert.Equal(t, appConfig.AuthServer.BaseURL+"/auth/logout", loc.Scheme+"://"+loc.Host+loc.Path)
	require.Len(t, loc.Query(), 1, "the 303 carries only the handle, never the hint: %q", rawLoc)
	handle = loc.Query().Get(parkedrequest.HandleParameter)
	require.True(t, parkedrequest.IsWellFormedHandle(handle), "handle must be well-formed: %q", handle)

	return handle, loc.String()
}

// assertNoSessionCookieDeleted asserts that resp carries no Set-Cookie deleting the auth server's
// browser session cookie.
func assertNoSessionCookieDeleted(t *testing.T, resp *http.Response) {
	t.Helper()
	name := browserSessionCookieName()
	for _, cookie := range resp.Cookies() {
		if cookie.Name != name {
			continue
		}
		assert.GreaterOrEqual(t, cookie.MaxAge, 0, "the answer must not delete the session cookie")
		assert.NotEmpty(t, cookie.Value, "the answer must not clear the session cookie value")
	}
}

// assertLogoutConsentQuestionPage asserts that resp is the "Do you want to sign out?" page and
// returns the hidden inputs of its form so callers can verify what survived (or that nothing did).
func assertLogoutConsentQuestionPage(t *testing.T, resp *http.Response, wantHeading string) url.Values {
	t.Helper()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	doc, err := goquery.NewDocumentFromReader(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, wantHeading, strings.TrimSpace(doc.Find("h1").First().Text()))

	formSel := doc.Find("form")
	require.Equal(t, 1, formSel.Length(), "the consent page renders one confirmation form")
	assert.Equal(t, "/auth/logout", formSel.AttrOr("action", ""))
	assert.True(t, strings.EqualFold("post", formSel.AttrOr("method", "")))

	hidden := url.Values{}
	formSel.Find(`input[type="hidden"]`).Each(func(_ int, el *goquery.Selection) {
		hidden.Add(el.AttrOr("name", ""), el.AttrOr("value", ""))
	})
	return hidden
}

// TestLogout_CrossOriginPost_AnotherSessionsHint_AsksVisitorAndKeepsSession reproduces #948 against
// the mounted route: an attacker's page posts the attacker's own valid ID token cross-site without
// the visitor's SameSite=Lax cookie, and the visitor's browser follows the 303 GET with its cookie.
//
// The visitor must be asked "Do you want to sign out?", must NOT be redirected, must keep their
// session cookie and session row, and the attacker's session must stay untouched too.
func TestLogout_CrossOriginPost_AnotherSessionsHint_AsksVisitorAndKeepsSession(t *testing.T) {
	visitor := createOfflineGrant(t)
	visitorCookieBefore := requireSessionCookie(t, visitor.httpClient)

	attacker := createOfflineGrant(t)
	attackerIDToken, _ := sessionBoundGrantOnSameSession(t, attacker)

	// Cross-site POST arrives without the visitor's SameSite=Lax cookie.
	cookieless := createHTTPClient(t)
	postResp := crossOriginLogoutPost(t, cookieless, url.Values{
		"id_token_hint":            {attackerIDToken},
		"client_id":                {attacker.client.ClientIdentifier},
		"post_logout_redirect_uri": {attacker.signOutRedirectURI},
		"state":                    {"attacker-state"},
		"ui_locales":               {"pt-BR"},
	})
	_, handleURL := parkedLogoutHandle(t, postResp)
	_ = postResp.Body.Close()
	assert.Empty(t, postResp.Header.Values("Set-Cookie"),
		"a cross-site POST carrying no cookie must not write Set-Cookie")

	// Neither session has been ended by the POST.
	visitorSession, err := database.GetUserSessionBySessionIdentifier(context.Background(), nil, visitor.sessionIdentifier)
	require.NoError(t, err)
	require.NotNil(t, visitorSession)
	attackerSession, err := database.GetUserSessionBySessionIdentifier(context.Background(), nil, attacker.sessionIdentifier)
	require.NoError(t, err)
	require.NotNil(t, attackerSession)

	// The visitor's browser follows the 303 GET, sending its own SameSite=Lax session cookie.
	getResp, err := visitor.httpClient.Get(handleURL)
	require.NoError(t, err)
	defer func() { _ = getResp.Body.Close() }()

	assert.Empty(t, getResp.Header.Get("Location"), "the visitor must be asked, not redirected")
	assertNoSessionCookieDeleted(t, getResp)
	// The parked ui_locales was restored before choosing the page's language.
	hidden := assertLogoutConsentQuestionPage(t, getResp, "Sair")
	assert.False(t, hidden.Has("id_token_hint"), "the rejected hint must not be carried in the consent form")
	assert.False(t, hidden.Has("client_id"), "client_id must be dropped when the hint is rejected")
	assert.Equal(t, attacker.signOutRedirectURI, hidden.Get("post_logout_redirect_uri"))
	assert.Equal(t, "attacker-state", hidden.Get("state"))
	assert.Equal(t, "pt-BR", hidden.Get("ui_locales"))

	// The visitor's cookie and session row both survived intact.
	visitorCookieAfter := requireSessionCookie(t, visitor.httpClient)
	assert.Equal(t, visitorCookieBefore.Name, visitorCookieAfter.Name)
	assert.Equal(t, decodeSessionIdentifier(t, visitorCookieBefore),
		decodeSessionIdentifier(t, visitorCookieAfter),
		"the visitor's browser session must still name the same session")

	visitorSessionAfter, err := database.GetUserSessionBySessionIdentifier(context.Background(), nil, visitor.sessionIdentifier)
	require.NoError(t, err)
	assert.NotNil(t, visitorSessionAfter, "the visitor's session row must survive")

	attackerSessionAfter, err := database.GetUserSessionBySessionIdentifier(context.Background(), nil, attacker.sessionIdentifier)
	require.NoError(t, err)
	assert.NotNil(t, attackerSessionAfter, "the attacker's hint was rejected on the GET, so nothing ended")
}

// TestLogout_PostParking_QueryBeatsBody_EmptyState_AndEncryptedHint verifies #948 decision 2 end to
// end against the mounted route: a non-empty query value beats the body for every parameter, an
// empty query value falls back to a non-empty body value, an empty state stays distinct from an
// absent state across the parking hop, and an encrypted hint stays encrypted in the table.
func TestLogout_PostParking_QueryBeatsBody_EmptyState_AndEncryptedHint(t *testing.T) {
	t.Run("non-empty query beats body", func(t *testing.T) {
		grant := createOfflineGrant(t)
		idToken, _ := sessionBoundGrantOnSameSession(t, grant)
		queryState := "state-from-query"

		query := url.Values{
			"id_token_hint":            {idToken},
			"client_id":                {grant.client.ClientIdentifier},
			"post_logout_redirect_uri": {grant.signOutRedirectURI},
			"state":                    {queryState},
		}
		body := url.Values{
			"id_token_hint":            {"not.a.valid.token"},
			"client_id":                {"wrong-client-in-body"},
			"post_logout_redirect_uri": {"https://unregistered.example/out"},
			"state":                    {"state-from-body"},
		}

		req, err := http.NewRequest(http.MethodPost,
			appConfig.AuthServer.BaseURL+"/auth/logout?"+query.Encode(),
			strings.NewReader(body.Encode()))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", "https://relying-party.example")

		postResp, err := createHTTPClient(t).Do(req)
		require.NoError(t, err)
		_, handleURL := parkedLogoutHandle(t, postResp)
		_ = postResp.Body.Close()

		getResp, err := grant.httpClient.Get(handleURL)
		require.NoError(t, err)
		defer func() { _ = getResp.Body.Close() }()

		require.Equal(t, http.StatusFound, getResp.StatusCode)
		loc, err := url.Parse(getResp.Header.Get("Location"))
		require.NoError(t, err)
		assert.Equal(t, grant.signOutRedirectURI, loc.Scheme+"://"+loc.Host+loc.Path)
		assert.Equal(t, queryState, loc.Query().Get("state"))
	})

	t.Run("empty query state falls back to non-empty body state", func(t *testing.T) {
		grant := createOfflineGrant(t)
		idToken, _ := sessionBoundGrantOnSameSession(t, grant)
		bodyState := "state-from-body-fallback"

		query := url.Values{
			"state": {""},
		}
		body := url.Values{
			"id_token_hint":            {idToken},
			"client_id":                {grant.client.ClientIdentifier},
			"post_logout_redirect_uri": {grant.signOutRedirectURI},
			"state":                    {bodyState},
		}

		req, err := http.NewRequest(http.MethodPost,
			appConfig.AuthServer.BaseURL+"/auth/logout?"+query.Encode(),
			strings.NewReader(body.Encode()))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", "https://relying-party.example")

		postResp, err := createHTTPClient(t).Do(req)
		require.NoError(t, err)
		handle, handleURL := parkedLogoutHandle(t, postResp)
		_ = postResp.Body.Close()

		// Inspect the parked row before the GET consumes it: the empty query state must have
		// fallen back to the non-empty body state.
		row, err := database.GetParkedRequestByEndpointAndHandleHash(
			context.Background(), nil, string(parkedrequest.EndpointLogout), hashutil.HashString(handle), time.Now().UTC())
		require.NoError(t, err)
		require.NotNil(t, row)
		parkedForm, err := url.ParseQuery(row.RequestForm)
		require.NoError(t, err)
		assert.Equal(t, bodyState, parkedForm.Get("state"))

		getResp, err := grant.httpClient.Get(handleURL)
		require.NoError(t, err)
		defer func() { _ = getResp.Body.Close() }()

		require.Equal(t, http.StatusFound, getResp.StatusCode)
		loc, err := url.Parse(getResp.Header.Get("Location"))
		require.NoError(t, err)
		assert.Equal(t, grant.signOutRedirectURI, loc.Scheme+"://"+loc.Host+loc.Path)
		assert.Equal(t, bodyState, loc.Query().Get("state"))
	})

	t.Run("empty state stays apart from absent state", func(t *testing.T) {
		for _, tc := range []struct {
			name         string
			sendState    bool
			wantRawQuery string
		}{
			{"empty state", true, "state="},
			{"absent state", false, ""},
		} {
			t.Run(tc.name, func(t *testing.T) {
				grant := createOfflineGrant(t)
				idToken, _ := sessionBoundGrantOnSameSession(t, grant)

				form := url.Values{
					"id_token_hint":            {idToken},
					"post_logout_redirect_uri": {grant.signOutRedirectURI},
				}
				if tc.sendState {
					form.Set("state", "")
				}

				postResp := crossOriginLogoutPost(t, createHTTPClient(t), form)
				_, handleURL := parkedLogoutHandle(t, postResp)
				_ = postResp.Body.Close()

				getResp, err := grant.httpClient.Get(handleURL)
				require.NoError(t, err)
				defer func() { _ = getResp.Body.Close() }()

				require.Equal(t, http.StatusFound, getResp.StatusCode)
				loc, err := url.Parse(getResp.Header.Get("Location"))
				require.NoError(t, err)
				assert.Equal(t, tc.wantRawQuery, loc.RawQuery)
			})
		}
	})

	t.Run("encrypted hint stays encrypted in parked_requests and decrypts on GET", func(t *testing.T) {
		grant := createOfflineGrant(t)
		idToken, _ := sessionBoundGrantOnSameSession(t, grant)

		jwe, err := idtokenhint.Encrypt(idToken, grant.clientSecret)
		require.NoError(t, err)
		require.Equal(t, 4, strings.Count(jwe, "."))

		postResp := crossOriginLogoutPost(t, createHTTPClient(t), url.Values{
			"id_token_hint":            {jwe},
			"client_id":                {grant.client.ClientIdentifier},
			"post_logout_redirect_uri": {grant.signOutRedirectURI},
			"state":                    {"enc-state"},
		})
		handle, handleURL := parkedLogoutHandle(t, postResp)
		_ = postResp.Body.Close()

		// Inspect the row in parked_requests before the GET consumes it: the hint must still be the
		// encrypted JWE, not the decrypted signed JWT.
		row, err := database.GetParkedRequestByEndpointAndHandleHash(
			context.Background(), nil, string(parkedrequest.EndpointLogout), hashutil.HashString(handle), time.Now().UTC())
		require.NoError(t, err)
		require.NotNil(t, row)
		parkedForm, err := url.ParseQuery(row.RequestForm)
		require.NoError(t, err)
		assert.Equal(t, jwe, parkedForm.Get("id_token_hint"))
		assert.NotContains(t, row.RequestForm, idToken)
		assert.Equal(t, grant.client.ClientIdentifier, parkedForm.Get("client_id"))

		getResp, err := grant.httpClient.Get(handleURL)
		require.NoError(t, err)
		defer func() { _ = getResp.Body.Close() }()

		require.Equal(t, http.StatusFound, getResp.StatusCode)
		loc, err := url.Parse(getResp.Header.Get("Location"))
		require.NoError(t, err)
		assert.Equal(t, grant.signOutRedirectURI, loc.Scheme+"://"+loc.Host+loc.Path)
		assert.Equal(t, "enc-state", loc.Query().Get("state"))

		gone, err := database.GetUserSessionBySessionIdentifier(context.Background(), nil, grant.sessionIdentifier)
		require.NoError(t, err)
		assert.Nil(t, gone)
	})
}

// TestLogout_ParkedHandle_UnusableShapes_AskWithoutReturn covers single-use, expired, mixed,
// cross-endpoint, and concurrent consumption of logout handles against the mounted route.
func TestLogout_ParkedHandle_UnusableShapes_AskWithoutReturn(t *testing.T) {
	t.Run("handle used twice asks with no return the second time", func(t *testing.T) {
		grant := createOfflineGrant(t)
		idToken, _ := sessionBoundGrantOnSameSession(t, grant)

		postResp := crossOriginLogoutPost(t, createHTTPClient(t), url.Values{
			"id_token_hint":            {idToken},
			"post_logout_redirect_uri": {grant.signOutRedirectURI},
			"state":                    {"once"},
		})
		_, handleURL := parkedLogoutHandle(t, postResp)
		_ = postResp.Body.Close()

		first, err := grant.httpClient.Get(handleURL)
		require.NoError(t, err)
		_ = first.Body.Close()
		require.Equal(t, http.StatusFound, first.StatusCode)

		second, err := createHTTPClient(t).Get(handleURL)
		require.NoError(t, err)
		defer func() { _ = second.Body.Close() }()
		hidden := assertLogoutConsentQuestionPage(t, second, "Sign out")
		assert.Empty(t, hidden, "an already-used handle carries no return parameters")
	})

	t.Run("expired handle asks with no return", func(t *testing.T) {
		expiredHandle := fake.LetterN(42) + "A"
		require.NoError(t, database.CreateParkedRequest(context.Background(), nil, &record.ParkedRequest{
			Endpoint:    string(parkedrequest.EndpointLogout),
			HandleHash:  hashutil.HashString(expiredHandle),
			RequestForm: "id_token_hint=a.b.c",
			ExpiresAt:   time.Now().UTC().Add(-time.Second),
		}))

		resp, err := createHTTPClient(t).Get(appConfig.AuthServer.BaseURL + "/auth/logout?request_handle=" + expiredHandle)
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()

		hidden := assertLogoutConsentQuestionPage(t, resp, "Sign out")
		assert.Empty(t, hidden)
	})

	t.Run("handle beside another sign-out parameter asks with no return and is not consumed", func(t *testing.T) {
		grant := createOfflineGrant(t)
		idToken, _ := sessionBoundGrantOnSameSession(t, grant)

		postResp := crossOriginLogoutPost(t, createHTTPClient(t), url.Values{
			"id_token_hint":            {idToken},
			"post_logout_redirect_uri": {grant.signOutRedirectURI},
			"state":                    {"clean"},
		})
		_, handleURL := parkedLogoutHandle(t, postResp)
		_ = postResp.Body.Close()

		mixed, err := grant.httpClient.Get(handleURL + "&state=injected&client_id=" + url.QueryEscape(grant.client.ClientIdentifier) +
			"&post_logout_redirect_uri=" + url.QueryEscape(grant.signOutRedirectURI))
		require.NoError(t, err)
		hidden := assertLogoutConsentQuestionPage(t, mixed, "Sign out")
		_ = mixed.Body.Close()
		assert.Empty(t, hidden, "mixed parameters must not survive into the consent form")

		// The clean handle was not consumed by the mixed request, so it still runs the sign-out.
		clean, err := grant.httpClient.Get(handleURL)
		require.NoError(t, err)
		defer func() { _ = clean.Body.Close() }()
		require.Equal(t, http.StatusFound, clean.StatusCode)
		loc, err := url.Parse(clean.Header.Get("Location"))
		require.NoError(t, err)
		assert.Equal(t, "clean", loc.Query().Get("state"))
	})

	t.Run("handle issued by authorize is refused at logout and stays usable at authorize", func(t *testing.T) {
		client, redirectURI := createTestClientAndRedirectURI(t)
		authPost := crossSitePost(t, authorizePostForm(client, redirectURI.URI, ""))
		authHandleURL := parkedAuthorizeLocation(t, authPost)
		_ = authPost.Body.Close()

		parsedAuth, err := url.Parse(authHandleURL)
		require.NoError(t, err)
		authHandle := parsedAuth.Query().Get(parkedrequest.HandleParameter)
		require.NotEmpty(t, authHandle)

		// Present the authorize handle to /auth/logout -> consent question page with no return.
		logoutResp, err := createHTTPClient(t).Get(appConfig.AuthServer.BaseURL + "/auth/logout?request_handle=" + url.QueryEscape(authHandle))
		require.NoError(t, err)
		hidden := assertLogoutConsentQuestionPage(t, logoutResp, "Sign out")
		_ = logoutResp.Body.Close()
		assert.Empty(t, hidden)

		// The authorize handle must still be intact and usable at /auth/authorize.
		authGet := loadPage(t, createHTTPClient(t), authHandleURL)
		defer func() { _ = authGet.Body.Close() }()
		assertRedirect(t, authGet, "/auth/level1")
	})

	t.Run("concurrent GETs for one handle have exactly one winner", func(t *testing.T) {
		grant := createOfflineGrant(t)
		idToken, _ := sessionBoundGrantOnSameSession(t, grant)

		postResp := crossOriginLogoutPost(t, createHTTPClient(t), url.Values{
			"id_token_hint":            {idToken},
			"post_logout_redirect_uri": {grant.signOutRedirectURI},
		})
		_, handleURL := parkedLogoutHandle(t, postResp)
		_ = postResp.Body.Close()

		const followers = 6
		statuses := make([]int, followers)
		var wg sync.WaitGroup
		for i := 0; i < followers; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				r, err := createHTTPClient(t).Get(handleURL)
				if err != nil {
					return
				}
				_ = r.Body.Close()
				statuses[idx] = r.StatusCode
			}(i)
		}
		wg.Wait()

		winners, asked := 0, 0
		for _, status := range statuses {
			switch status {
			case http.StatusFound:
				winners++
			case http.StatusOK:
				asked++
			}
		}
		assert.Equal(t, 1, winners, "exactly one GET claims the parked logout: %v", statuses)
		assert.Equal(t, followers-1, asked, "every other follower gets the question page: %v", statuses)
	})
}

// TestLogout_HintedPost_WithBrowserCookie_LeavesSessionAlone verifies #948 decision 7 for the POST
// against the mounted route: even when the POST arrives with a browser session cookie (e.g. a
// same-origin POST or an aged session refreshed by pageChain), the POST leaves the browser's
// session intact and deletes no cookie.
func TestLogout_HintedPost_WithBrowserCookie_LeavesSessionAlone(t *testing.T) {
	visitor := createOfflineGrant(t)
	cookieBefore := requireSessionCookie(t, visitor.httpClient)
	idBefore := decodeSessionIdentifier(t, cookieBefore)

	attacker := createOfflineGrant(t)
	attackerIDToken, _ := sessionBoundGrantOnSameSession(t, attacker)

	// Send the POST from the visitor's own client (carrying their cookie) with another session's
	// valid ID token: the POST ignores the browser's session, parks the hint, and does not delete
	// or replace the visitor's session.
	postResp := crossOriginLogoutPost(t, visitor.httpClient, url.Values{
		"id_token_hint": {attackerIDToken},
	})
	_, handleURL := parkedLogoutHandle(t, postResp)
	_ = postResp.Body.Close()

	assertNoSessionCookieDeleted(t, postResp)
	cookieAfterPost := requireSessionCookie(t, visitor.httpClient)
	assert.Equal(t, idBefore, decodeSessionIdentifier(t, cookieAfterPost))

	visitorSession, err := database.GetUserSessionBySessionIdentifier(context.Background(), nil, visitor.sessionIdentifier)
	require.NoError(t, err)
	assert.NotNil(t, visitorSession)

	// Following the handle with the visitor's client rejects the mismatched hint and asks.
	getResp, err := visitor.httpClient.Get(handleURL)
	require.NoError(t, err)
	defer func() { _ = getResp.Body.Close() }()
	assertNoSessionCookieDeleted(t, getResp)
	assertLogoutConsentQuestionPage(t, getResp, "Sign out")
}
