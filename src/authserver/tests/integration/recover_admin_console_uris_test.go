package integration

import (
	"context"
	"net/http"
	"net/url"
	"testing"

	"github.com/PuerkitoBio/goquery"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/recovery"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type integrationNoopAuditLogger struct{}

func (integrationNoopAuditLogger) Log(context.Context, string, map[string]interface{}) {}

// TestAuthorize_AdminConsoleRedirectURIRegisteredByRecovery proves at the authorization endpoint
// that `recover --register-admin-console-uris` stores a callback address sign-in accepts (#738):
// a sign-in request for admin-console-client on an unregistered https host is refused with
// "Invalid redirect_uri parameter" before the recovery action, and reaches the sign-in page after
// it. An https host is used deliberately because on loopback a sign-in accepts another port.
func TestAuthorize_AdminConsoleRedirectURIRegisteredByRecovery(t *testing.T) {
	const consoleBaseURL = "https://console-recover.example.test"
	const callbackURI = "https://console-recover.example.test/auth/callback"

	ctx := context.Background()
	console, err := database.GetClientByClientIdentifier(ctx, nil, builtin.AdminConsoleClientIdentifier)
	require.NoError(t, err)
	require.NotNil(t, console)

	require.NoError(t, database.ClientLoadRedirectURIs(ctx, nil, console))
	require.NoError(t, database.ClientLoadPostLogoutRedirectURIs(ctx, nil, console))
	require.NoError(t, database.ClientLoadAccountReturnURIs(ctx, nil, console))

	origRedirectIDs := make(map[int64]struct{}, len(console.RedirectURIs))
	for _, ru := range console.RedirectURIs {
		origRedirectIDs[ru.ID] = struct{}{}
	}
	origPostLogoutIDs := make(map[int64]struct{}, len(console.PostLogoutRedirectURIs))
	for _, pl := range console.PostLogoutRedirectURIs {
		origPostLogoutIDs[pl.ID] = struct{}{}
	}
	origAccountReturnIDs := make(map[int64]struct{}, len(console.AccountReturnURIs))
	for _, ar := range console.AccountReturnURIs {
		origAccountReturnIDs[ar.ID] = struct{}{}
	}

	t.Cleanup(func() {
		cleanupCtx := context.Background()
		c, loadErr := database.GetClientByClientIdentifier(cleanupCtx, nil, builtin.AdminConsoleClientIdentifier)
		require.NoError(t, loadErr)
		require.NotNil(t, c)
		require.NoError(t, database.ClientLoadRedirectURIs(cleanupCtx, nil, c))
		for _, ru := range c.RedirectURIs {
			if _, existed := origRedirectIDs[ru.ID]; !existed {
				require.NoError(t, database.DeleteRedirectURI(cleanupCtx, nil, ru.ID))
			}
		}
		require.NoError(t, database.ClientLoadPostLogoutRedirectURIs(cleanupCtx, nil, c))
		for _, pl := range c.PostLogoutRedirectURIs {
			if _, existed := origPostLogoutIDs[pl.ID]; !existed {
				require.NoError(t, database.DeletePostLogoutRedirectURI(cleanupCtx, nil, pl.ID))
			}
		}
		require.NoError(t, database.ClientLoadAccountReturnURIs(cleanupCtx, nil, c))
		for _, ar := range c.AccountReturnURIs {
			if _, existed := origAccountReturnIDs[ar.ID]; !existed {
				require.NoError(t, database.DeleteAccountReturnURI(cleanupCtx, nil, ar.ID))
			}
		}
	})

	authorizeURL := appConfig.AuthServer.BaseURL + "/auth/authorize/" +
		"?client_id=" + url.QueryEscape(builtin.AdminConsoleClientIdentifier) +
		"&redirect_uri=" + url.QueryEscape(callbackURI) +
		"&response_type=code" +
		"&code_challenge_method=S256" +
		"&code_challenge=" + oauth.GeneratePKCECodeChallenge(testCodeVerifier) +
		"&scope=openid" +
		"&state=" + fake.LetterN(8) +
		"&nonce=" + fake.LetterN(8)

	// Before recovery: the unregistered https callback is refused on the error page.
	beforeClient := createHTTPClient(t)
	beforeResp, err := beforeClient.Get(authorizeURL)
	require.NoError(t, err)
	defer func() { _ = beforeResp.Body.Close() }()

	assert.Equal(t, http.StatusOK, beforeResp.StatusCode)
	assert.Empty(t, beforeResp.Header.Get("Location"))
	beforeDoc, err := goquery.NewDocumentFromReader(beforeResp.Body)
	require.NoError(t, err)
	assert.Equal(t,
		"Invalid redirect_uri parameter. The application does not have this redirect URI registered.",
		beforeDoc.Find("p#errorMsg").Text(),
	)

	// Run the recovery action for the new https console URL.
	outcome, err := recovery.Run(ctx, database, integrationNoopAuditLogger{}, recovery.Request{
		RegisterAdminConsoleURIs: true,
		AdminConsoleBaseURL:      consoleBaseURL,
	})
	require.NoError(t, err)
	assert.True(t, outcome.AdminConsoleURIs.RedirectURIAdded)
	assert.True(t, outcome.AdminConsoleURIs.PostLogoutRedirectURIAdded)
	assert.True(t, outcome.AdminConsoleURIs.AccountReturnURIAdded)

	// After recovery: the same sign-in request proceeds to the sign-in page.
	afterClient := createHTTPClient(t)
	afterResp, err := afterClient.Get(authorizeURL)
	require.NoError(t, err)
	defer func() { _ = afterResp.Body.Close() }()

	redirectLocation := assertRedirect(t, afterResp, "/auth/level1")
	level1Resp := loadPage(t, afterClient, redirectLocation)
	defer func() { _ = level1Resp.Body.Close() }()

	redirectLocation = assertRedirect(t, level1Resp, "/auth/pwd")
	pwdResp := loadPage(t, afterClient, redirectLocation)
	defer func() { _ = pwdResp.Body.Close() }()

	assert.Equal(t, http.StatusOK, pwdResp.StatusCode)
	pwdDoc, err := goquery.NewDocumentFromReader(pwdResp.Body)
	require.NoError(t, err)
	assert.Equal(t, 1, pwdDoc.Find("input[name='email']").Length(), "sign-in page renders the email input")
	assert.Equal(t, 1, pwdDoc.Find("input[name='password']").Length(), "sign-in page renders the password input")
}
