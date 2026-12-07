package integration

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type selfRegisteredSignIn struct {
	httpClient         *http.Client
	idToken            string
	sessionIdentifier  string
	signOutRedirectURI string
}

type selfRegisteredLogoutClient struct {
	clientID           string
	clientSecret       string
	redirectURI        string
	signOutRedirectURI string
}

// registerSelfRegisteredLogoutClient registers one confidential client via dynamic client
// registration with a sign-out redirect URI, shared across fresh-user sign-ins in the test.
func registerSelfRegisteredLogoutClient(t *testing.T) selfRegisteredLogoutClient {
	t.Helper()
	enableDCR(t)

	redirectURI := "https://dcr-return-" + fake.LetterN(8) + ".example.com/callback"
	signOutURI := "https://dcr-return-" + fake.LetterN(8) + ".example.com/signed-out"

	resp := makeDCRRequest(t, oidc.DynamicClientRegistrationRequest{
		ClientName:              "DCR Return Test",
		RedirectURIs:            []string{redirectURI},
		PostLogoutRedirectURIs:  []string{signOutURI},
		TokenEndpointAuthMethod: "client_secret_post",
	})
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusCreated, resp.StatusCode)

	var registered oidc.DynamicClientRegistrationResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&registered))
	require.NotEmpty(t, registered.ClientID)
	require.NotEmpty(t, registered.ClientSecret)

	client, err := database.GetClientByClientIdentifier(context.Background(), nil, registered.ClientID)
	require.NoError(t, err)
	require.NotNil(t, client)
	require.True(t, client.CreatedViaDCR)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })

	return selfRegisteredLogoutClient{
		clientID:           registered.ClientID,
		clientSecret:       registered.ClientSecret,
		redirectURI:        redirectURI,
		signOutRedirectURI: signOutURI,
	}
}

// signInSelfRegisteredClient signs a fresh user in through the self-registered client (approving
// consent), exchanges the code, and returns the signed-in browser client, ID token, and session
// identifier.
func signInSelfRegisteredClient(t *testing.T, registered selfRegisteredLogoutClient) selfRegisteredSignIn {
	t.Helper()

	user, password := createCeremonyUser(t)
	httpClient := createHTTPClient(t)

	codeVerifier := fake.LetterN(64)
	state := fake.LetterN(8)
	authorizeURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + registered.clientID +
		"&redirect_uri=" + url.QueryEscape(registered.redirectURI) +
		"&response_type=code" +
		"&code_challenge_method=S256" +
		"&code_challenge=" + oauth.GeneratePKCECodeChallenge(codeVerifier) +
		"&scope=" + url.QueryEscape("openid profile") +
		"&state=" + state +
		"&nonce=" + fake.LetterN(8)

	page, err := httpClient.Get(authorizeURL)
	require.NoError(t, err)
	defer func(r *http.Response) { _ = r.Body.Close() }(page)

	location := assertRedirect(t, page, "/auth/level1")
	page = loadPage(t, httpClient, location)
	defer func(r *http.Response) { _ = r.Body.Close() }(page)

	location = assertRedirect(t, page, "/auth/pwd")
	page = loadPage(t, httpClient, location)
	defer func(r *http.Response) { _ = r.Body.Close() }(page)

	page = authenticateWithPassword(t, httpClient, location, page, user.Email, password)
	defer func(r *http.Response) { _ = r.Body.Close() }(page)

	location = assertRedirect(t, page, "/auth/level1completed")
	page = loadPage(t, httpClient, location)
	defer func(r *http.Response) { _ = r.Body.Close() }(page)

	location = assertRedirect(t, page, "/auth/level2")
	page = loadPage(t, httpClient, location)
	defer func(r *http.Response) { _ = r.Body.Close() }(page)

	location = assertRedirect(t, page, "/auth/completed")
	page = loadPage(t, httpClient, location)
	defer func(r *http.Response) { _ = r.Body.Close() }(page)

	location = assertRedirect(t, page, "/auth/consent")
	page = loadPage(t, httpClient, location)
	defer func(r *http.Response) { _ = r.Body.Close() }(page)

	page = postConsent(t, httpClient, location, page, []int{0, 1})
	defer func(r *http.Response) { _ = r.Body.Close() }(page)

	location = assertRedirect(t, page, "/auth/issue")
	page = loadPage(t, httpClient, location)
	defer func() { _ = page.Body.Close() }()

	require.True(t, strings.HasPrefix(page.Header.Get("Location"), registered.redirectURI+"?"))
	codeVal, stateVal := getCodeAndStateFromURL(t, page)
	require.Equal(t, state, stateVal)

	tokens := postToTokenEndpoint(t, httpClient, appConfig.AuthServer.BaseURL+"/auth/token/", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {registered.clientID},
		"client_secret": {registered.clientSecret},
		"code":          {codeVal},
		"redirect_uri":  {registered.redirectURI},
		"code_verifier": {codeVerifier},
	})
	require.Nil(t, tokens["error"], "token exchange failed: %v", tokens["error_description"])
	idToken, _ := tokens["id_token"].(string)
	require.NotEmpty(t, idToken)

	sessions, err := database.GetUserSessionsByUserID(context.Background(), nil, user.ID)
	require.NoError(t, err)
	require.Len(t, sessions, 1)

	return selfRegisteredSignIn{
		httpClient:         httpClient,
		idToken:            idToken,
		sessionIdentifier:  sessions[0].SessionIdentifier,
		signOutRedirectURI: registered.signOutRedirectURI,
	}
}

// TestLogout_SelfRegisteredClient_ReturnNeedsBrowserSignedInToHintedSession verifies #948 decision 4
// against the mounted route:
//   - a self-registered client does not receive a post-logout redirect when the browser is not
//     signed in to the hinted session (no cookie or timed-out session), ending the client's part
//     on the server and staying on the "Signed out" page;
//   - the "We couldn't take you back" note appears only when a return was asked for;
//   - when the browser IS signed in to the live hinted session, the self-registered client DOES
//     receive the redirect (on GET and through cross-site POST -> GET);
//   - an administrator's client is not subject to the rule and still redirects without a browser
//     session.
//
// Takes >1 s on SQL Server because it runs eight full sign-in ceremonies (seven through a
// self-registered client, which always requires consent, plus one administrator-created client).
func TestLogout_SelfRegisteredClient_ReturnNeedsBrowserSignedInToHintedSession(t *testing.T) {
	registered := registerSelfRegisteredLogoutClient(t)

	t.Run("self-registered client from a browser with no session stays on Signed out with the note", func(t *testing.T) {
		for _, viaPost := range []bool{false, true} {
			name := "GET"
			if viaPost {
				name = "cross-origin POST followed by GET"
			}
			t.Run(name, func(t *testing.T) {
				dcr := signInSelfRegisteredClient(t, registered)
				cookieless := createHTTPClient(t)

				form := url.Values{
					"id_token_hint":            {dcr.idToken},
					"post_logout_redirect_uri": {dcr.signOutRedirectURI},
					"state":                    {"dcr-no-session"},
				}

				var resp *http.Response
				var err error
				if viaPost {
					postResp := crossOriginLogoutPost(t, cookieless, form)
					_, handleURL := parkedLogoutHandle(t, postResp)
					_ = postResp.Body.Close()
					resp, err = cookieless.Get(handleURL)
					require.NoError(t, err)
				} else {
					resp, err = cookieless.Get(appConfig.AuthServer.BaseURL + "/auth/logout?" + form.Encode())
					require.NoError(t, err)
				}
				defer func() { _ = resp.Body.Close() }()

				require.Equal(t, http.StatusOK, resp.StatusCode)
				assert.Empty(t, resp.Header.Get("Location"))
				assertSignedOutPage(t, resp, signedOutEnglish, true)

				sessionAfter, err := database.GetUserSessionBySessionIdentifier(context.Background(), nil, dcr.sessionIdentifier)
				require.NoError(t, err)
				assert.Nil(t, sessionAfter, "the self-registered client's part must still end on the server")
			})
		}
	})

	t.Run("self-registered client from a browser with no session omits the note when no return was asked for", func(t *testing.T) {
		dcr := signInSelfRegisteredClient(t, registered)
		cookieless := createHTTPClient(t)

		resp, err := cookieless.Get(appConfig.AuthServer.BaseURL + "/auth/logout?id_token_hint=" + url.QueryEscape(dcr.idToken))
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()

		require.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Empty(t, resp.Header.Get("Location"))
		assertSignedOutPage(t, resp, signedOutEnglish, false)

		sessionAfter, err := database.GetUserSessionBySessionIdentifier(context.Background(), nil, dcr.sessionIdentifier)
		require.NoError(t, err)
		assert.Nil(t, sessionAfter)
	})

	t.Run("self-registered client with a timed-out browser session stays on Signed out and keeps the browser session", func(t *testing.T) {
		holdOffCleanupSweep(t)

		settings, err := database.GetSettingsByID(context.Background(), nil, 1)
		require.NoError(t, err)
		require.NotNil(t, settings)

		idleTimeout := time.Duration(settings.UserSessionIdleTimeoutInSeconds) * time.Second
		maxLifetime := time.Duration(settings.UserSessionMaxLifetimeInSeconds) * time.Second

		for _, tc := range []struct {
			name     string
			backdate func(s *record.UserSession)
		}{
			{
				name: "past idle timeout",
				backdate: func(s *record.UserSession) {
					past := time.Now().UTC().Add(-(idleTimeout + 5*time.Minute))
					s.Started = past
					s.LastAccessed = past
				},
			},
			{
				name: "past max lifetime",
				backdate: func(s *record.UserSession) {
					now := time.Now().UTC()
					s.Started = now.Add(-(maxLifetime + 5*time.Minute))
					s.LastAccessed = now.Add(-1 * time.Minute)
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dcr := signInSelfRegisteredClient(t, registered)

				sess, err := database.GetUserSessionBySessionIdentifier(context.Background(), nil, dcr.sessionIdentifier)
				require.NoError(t, err)
				require.NotNil(t, sess)
				tc.backdate(sess)
				require.NoError(t, database.UpdateUserSession(context.Background(), nil, sess))

				cookieBefore := requireSessionCookie(t, dcr.httpClient)
				browserSessionIDBefore := decodeSessionIdentifier(t, cookieBefore)

				form := url.Values{
					"id_token_hint":            {dcr.idToken},
					"post_logout_redirect_uri": {dcr.signOutRedirectURI},
					"state":                    {"dcr-timed-out"},
				}
				resp, err := dcr.httpClient.Get(appConfig.AuthServer.BaseURL + "/auth/logout?" + form.Encode())
				require.NoError(t, err)
				defer func() { _ = resp.Body.Close() }()

				require.Equal(t, http.StatusOK, resp.StatusCode)
				assert.Empty(t, resp.Header.Get("Location"))
				assertSignedOutPage(t, resp, signedOutEnglish, true)
				assertResponseCookiesKeepSameBrowserSession(t, resp, browserSessionIDBefore)

				sessionAfter, err := database.GetUserSessionBySessionIdentifier(context.Background(), nil, dcr.sessionIdentifier)
				require.NoError(t, err)
				assert.Nil(t, sessionAfter)
			})
		}
	})

	t.Run("self-registered client returns when the browser is signed in to the live hinted session", func(t *testing.T) {
		for _, viaPost := range []bool{false, true} {
			name := "GET"
			if viaPost {
				name = "cross-origin POST followed by GET"
			}
			t.Run(name, func(t *testing.T) {
				dcr := signInSelfRegisteredClient(t, registered)

				form := url.Values{
					"id_token_hint":            {dcr.idToken},
					"post_logout_redirect_uri": {dcr.signOutRedirectURI},
					"state":                    {"dcr-signed-in"},
				}

				var resp *http.Response
				var err error
				if viaPost {
					// Cross-site POST arrives without the SameSite=Lax cookie; the signed-in browser follows the 303 GET with its cookie.
					postResp := crossOriginLogoutPost(t, createHTTPClient(t), form)
					_, handleURL := parkedLogoutHandle(t, postResp)
					_ = postResp.Body.Close()
					resp, err = dcr.httpClient.Get(handleURL)
					require.NoError(t, err)
				} else {
					resp, err = dcr.httpClient.Get(appConfig.AuthServer.BaseURL + "/auth/logout?" + form.Encode())
					require.NoError(t, err)
				}
				defer func() { _ = resp.Body.Close() }()

				require.Equal(t, http.StatusFound, resp.StatusCode)
				loc, err := url.Parse(resp.Header.Get("Location"))
				require.NoError(t, err)
				assert.Equal(t, dcr.signOutRedirectURI, loc.Scheme+"://"+loc.Host+loc.Path)
				assert.Equal(t, "dcr-signed-in", loc.Query().Get("state"))

				sessionAfter, err := database.GetUserSessionBySessionIdentifier(context.Background(), nil, dcr.sessionIdentifier)
				require.NoError(t, err)
				assert.Nil(t, sessionAfter)
			})
		}
	})

	t.Run("administrator's client still returns when the browser has no session", func(t *testing.T) {
		grant := createLogoutHintSession(t)
		require.False(t, grant.client.CreatedViaDCR)

		cookieless := createHTTPClient(t)
		form := url.Values{
			"id_token_hint":            {grant.idToken},
			"post_logout_redirect_uri": {grant.signOutRedirectURI},
			"state":                    {"admin-no-session"},
		}

		resp, err := cookieless.Get(appConfig.AuthServer.BaseURL + "/auth/logout?" + form.Encode())
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()

		require.Equal(t, http.StatusFound, resp.StatusCode)
		loc, err := url.Parse(resp.Header.Get("Location"))
		require.NoError(t, err)
		assert.Equal(t, grant.signOutRedirectURI, loc.Scheme+"://"+loc.Host+loc.Path)
		assert.Equal(t, "admin-no-session", loc.Query().Get("state"))

		sessionAfter, err := database.GetUserSessionBySessionIdentifier(context.Background(), nil, grant.sessionIdentifier)
		require.NoError(t, err)
		assert.Nil(t, sessionAfter)
	})
}
