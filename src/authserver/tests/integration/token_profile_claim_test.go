package integration

import (
	"encoding/json"
	"net/http"
	"net/url"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// profile off the real wire: the URL of the user's profile page, OIDC Core 1.0 section 5.1, which
// is the auth server's /account/profile when AccountHubEnabled is true, and omitted completely when
// AccountHubEnabled is false (#1277). The ID token, the access token and /userinfo each reflect
// the live setting.
func TestToken_Profile_IsTheAuthServersProfilePage(t *testing.T) {
	want := appConfig.AuthServer.BaseURL + "/account/profile"
	require.NotEqual(t, appConfig.AuthServer.BaseURL, appConfig.AdminConsole.BaseURL,
		"the two base URLs must differ, or a profile built on the admin console's would pass")

	for _, hubEnabled := range []bool{true, false} {
		name := "hub on"
		if !hubEnabled {
			name = "hub off"
		}
		t.Run(name, func(t *testing.T) {
			changeSettings(t, func(settings *record.Settings) {
				settings.IncludeOpenIDConnectClaimsInIDToken = true
				settings.IncludeOpenIDConnectClaimsInAccessToken = true
				settings.AccountHubEnabled = hubEnabled
			})

			clientSecret := fake.LetterN(32)
			httpClient, code := createAuthCodeWithUserProfile(t, clientSecret, "openid profile")

			data := postToTokenEndpoint(t, httpClient, appConfig.AuthServer.BaseURL+"/auth/token/",
				url.Values{
					"grant_type":    {"authorization_code"},
					"client_id":     {code.Client.ClientIdentifier},
					"code":          {code.Code},
					"redirect_uri":  {code.RedirectURI},
					"code_verifier": {testCodeVerifier},
					"client_secret": {clientSecret},
				})

			idToken, ok := data["id_token"].(string)
			require.True(t, ok, "the grant carries openid, so an id_token is issued")
			idClaims := decodeJWTPayload(t, idToken)

			accessToken, ok := data["access_token"].(string)
			require.True(t, ok)
			accessClaims := decodeJWTPayload(t, accessToken)

			req, err := http.NewRequest("GET", appConfig.AuthServer.BaseURL+"/userinfo", nil)
			require.NoError(t, err)
			req.Header.Set("Authorization", "Bearer "+accessToken)
			userinfoResp, err := httpClient.Do(req)
			require.NoError(t, err)
			defer func() { _ = userinfoResp.Body.Close() }()
			require.Equal(t, http.StatusOK, userinfoResp.StatusCode)

			var userinfo map[string]interface{}
			require.NoError(t, json.NewDecoder(userinfoResp.Body).Decode(&userinfo))

			for label, claims := range map[string]map[string]interface{}{
				"id_token":     idClaims,
				"access_token": accessClaims,
				"userinfo":     userinfo,
			} {
				if hubEnabled {
					assert.Equal(t, want, claims["profile"], label)
				} else {
					_, present := claims["profile"]
					assert.False(t, present, "%s must omit profile when AccountHubEnabled is false", label)
				}
			}
		})
	}
}
