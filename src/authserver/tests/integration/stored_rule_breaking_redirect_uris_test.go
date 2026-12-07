package integration

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Stored rows that break each of the new registration rules (userinfo, invalid_syntax,
// reserved_query_parameter, and trailing U+00A0) keep working end to end: sign-in redirects to
// the expected Location, the code exchanges at /auth/token with the same redirect_uri, and a
// stored reserved query parameter is still removed in query mode (#712 decisions 6, 15 and 16).
func TestStoredRuleBreakingRedirectURIs_CompleteSignInAndTokenExchange(t *testing.T) {
	cases := []struct {
		name         string
		storedURI    string
		wantLocation func(code, state, iss string) string
	}{
		{
			name:      "userinfo in https URI",
			storedURI: "https://alice:s3cr3t@app.example.com/callback",
			wantLocation: func(code, state, iss string) string {
				return fmt.Sprintf("https://alice:s3cr3t@app.example.com/callback?code=%s&state=%s%s", code, state, iss)
			},
		},
		{
			name:      "RFC 3986 invalid syntax (brackets in path)",
			storedURI: "https://app.example.com/cb[bad]",
			wantLocation: func(code, state, iss string) string {
				return fmt.Sprintf("https://app.example.com/cb[bad]?code=%s&state=%s%s", code, state, iss)
			},
		},
		{
			name:      "reserved query parameter removed in query mode",
			storedURI: "https://app.example.com/callback?state=fixed&lang=en",
			wantLocation: func(code, state, iss string) string {
				return fmt.Sprintf("https://app.example.com/callback?lang=en&code=%s&state=%s%s", code, state, iss)
			},
		},
		{
			name:      "trailing Unicode space U+00A0",
			storedURI: "https://app.example.com/cb\u00a0",
			wantLocation: func(code, state, iss string) string {
				// http.Redirect percent-encodes non-ASCII bytes in the Location header.
				return fmt.Sprintf("https://app.example.com/cb%%C2%%A0?code=%s&state=%s%s", code, state, iss)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clientSecret := fake.LetterN(32)
			encSecret, err := dataCipher.Encrypt(clientSecret)
			require.NoError(t, err)

			client := &record.Client{
				ClientIdentifier:         "stored-rule-client-" + fake.LetterN(8),
				Enabled:                  true,
				IsPublic:                 false,
				ClientSecretEncrypted:    encSecret,
				AuthorizationCodeEnabled: true,
				ConsentRequired:          false,
				DefaultACRLevel:          record.ACRLevel1,
			}
			require.NoError(t, database.CreateClient(context.Background(), nil, client))
			t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })

			require.NoError(t, database.CreateRedirectURI(context.Background(), nil, &record.RedirectURI{
				ClientID: client.ID,
				URI:      tc.storedURI,
			}))

			password := fake.Password(8)
			passwordHash := hashTestPassword(t, password)
			user := &record.User{
				Subject:      fake.UUID(),
				Enabled:      true,
				Email:        fake.Email(),
				PasswordHash: passwordHash,
			}
			require.NoError(t, database.CreateUser(context.Background(), nil, user))
			t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, user.ID) })

			codeVerifier := fake.LetterN(48)
			state := "req-state-" + fake.LetterN(6)
			destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier +
				"&redirect_uri=" + url.QueryEscape(tc.storedURI) +
				"&response_type=code" +
				"&code_challenge_method=S256" +
				"&code_challenge=" + oauth.GeneratePKCECodeChallenge(codeVerifier) +
				"&scope=" + url.QueryEscape("openid profile email") +
				"&state=" + url.QueryEscape(state) +
				"&nonce=" + fake.LetterN(8)

			httpClient := createHTTPClient(t)

			resp, err := httpClient.Get(destURL)
			require.NoError(t, err)
			defer func(r *http.Response) { _ = r.Body.Close() }(resp)

			redirectLocation := assertRedirect(t, resp, "/auth/level1")
			resp = loadPage(t, httpClient, redirectLocation)
			defer func(r *http.Response) { _ = r.Body.Close() }(resp)

			redirectLocation = assertRedirect(t, resp, "/auth/pwd")
			resp = loadPage(t, httpClient, redirectLocation)
			defer func(r *http.Response) { _ = r.Body.Close() }(resp)

			resp = authenticateWithPassword(t, httpClient, redirectLocation, resp, user.Email, password)
			defer func(r *http.Response) { _ = r.Body.Close() }(resp)

			redirectLocation = assertRedirect(t, resp, "/auth/level1completed")
			resp = loadPage(t, httpClient, redirectLocation)
			defer func(r *http.Response) { _ = r.Body.Close() }(resp)

			redirectLocation = assertRedirect(t, resp, "/auth/completed")
			resp = loadPage(t, httpClient, redirectLocation)
			defer func(r *http.Response) { _ = r.Body.Close() }(resp)

			redirectLocation = assertRedirect(t, resp, "/auth/issue")
			resp = loadPage(t, httpClient, redirectLocation)
			defer func() { _ = resp.Body.Close() }()

			require.Equal(t, http.StatusFound, resp.StatusCode)
			location := resp.Header.Get("Location")

			issued, err := url.Parse(location)
			require.NoError(t, err)
			code := issued.Query().Get("code")
			require.Len(t, code, 128)
			assert.Equal(t, tc.wantLocation(code, state, issParam(t)), location)

			tokenData := postToTokenEndpoint(t, httpClient, appConfig.AuthServer.BaseURL+"/auth/token/", url.Values{
				"grant_type":    {"authorization_code"},
				"client_id":     {client.ClientIdentifier},
				"client_secret": {clientSecret},
				"code":          {code},
				"redirect_uri":  {tc.storedURI},
				"code_verifier": {codeVerifier},
			})
			assert.NotEmpty(t, tokenData["access_token"], "token exchange must succeed for stored rule-breaking redirect URI")
			assert.NotEmpty(t, tokenData["id_token"])
		})
	}
}

// Stored sign-out redirect URIs that break the new rules (RFC 3986 syntax or userinfo) are still
// honoured at /auth/logout and receive the browser redirect (#712 decisions 2, 6 and 16).
func TestStoredRuleBreakingPostLogoutRedirectURIs_CompleteSignOut(t *testing.T) {
	cases := []struct {
		name      string
		storedURI string
	}{
		{
			name:      "RFC 3986 invalid syntax (brackets in path)",
			storedURI: "https://app.example.com/bye[bad]-" + fake.LetterN(8),
		},
		{
			name:      "userinfo in https URI",
			storedURI: "https://alice:s3cr3t@app.example.com/bye-" + fake.LetterN(8),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			grant := createOfflineGrant(t)
			storeSignOutRedirectURI(t, grant.client.ID, tc.storedURI)
			idToken, _ := sessionBoundGrantOnSameSession(t, grant)

			resp, err := grant.httpClient.Get(appConfig.AuthServer.BaseURL + "/auth/logout?id_token_hint=" + url.QueryEscape(idToken) +
				"&post_logout_redirect_uri=" + url.QueryEscape(tc.storedURI) + "&state=bye-state")
			require.NoError(t, err)
			defer func() { _ = resp.Body.Close() }()

			require.Equal(t, http.StatusFound, resp.StatusCode)
			assert.Equal(t, tc.storedURI+"?state=bye-state", resp.Header.Get("Location"))
			assertSessionGone(t, grant.sessionIdentifier)
		})
	}
}

// Stored HTTP(S) URIs whose authority carries a port and no hostname (RFC 9110 sections 4.2.1-4.2.2)
// fail the existing host requirement at sign-out (sign-in and list-save refusals are held at the
// unit tier and by TestAuthorize_ValidateClientAndRedirectURI_RedirectURIIsNotAbsolute).
func TestStoredPortOnlyHTTPURIs_RefusedAtSignInSignOutAndSaveUntilRemoved(t *testing.T) {
	const portOnlyURI = "https://:443/return"

	t.Run("sign-out refuses a stored port-only post_logout_redirect_uri", func(t *testing.T) {
		grant := createOfflineGrant(t)
		storeSignOutRedirectURI(t, grant.client.ID, portOnlyURI)
		idToken, _ := sessionBoundGrantOnSameSession(t, grant)

		resp, err := grant.httpClient.Get(appConfig.AuthServer.BaseURL + "/auth/logout?id_token_hint=" + url.QueryEscape(idToken) +
			"&post_logout_redirect_uri=" + url.QueryEscape(portOnlyURI) + "&state=bye-state")
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()

		assert.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Empty(t, resp.Header.Get("Location"), "sign-out must not redirect to a port-only URI")
		assertSessionGone(t, grant.sessionIdentifier)
	})
}
