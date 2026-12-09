package integration

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/PuerkitoBio/goquery"
	"github.com/leodip/goiabada/authserver/internal/clientsecretrotation"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func requestClientCredentialsTokenRaw(t *testing.T, clientIdentifier, clientSecret, scope string) (int, map[string]interface{}) {
	t.Helper()
	form := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {clientIdentifier},
		"client_secret": {clientSecret},
		"scope":         {scope},
	}
	resp, err := createHTTPClient(t).PostForm(appConfig.AuthServer.BaseURL+"/auth/token/", form)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	var out map[string]interface{}
	_ = json.Unmarshal(body, &out)
	return resp.StatusCode, out
}

func mintAdminConsoleAuthCode(t *testing.T, email, password, scope string) (string, string) {
	t.Helper()
	browser := createHTTPClient(t)
	callback := appConfig.AdminConsole.BaseURL + "/auth/callback"
	verifier := fake.LetterN(64)
	state := fake.LetterN(16)

	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize?" + url.Values{
		"client_id":             {builtin.AdminConsoleClientIdentifier},
		"redirect_uri":          {callback},
		"response_mode":         {"form_post"},
		"response_type":         {"code"},
		"code_challenge_method": {"S256"},
		"code_challenge":        {oauth.GeneratePKCECodeChallenge(verifier)},
		"state":                 {state},
		"nonce":                 {fake.LetterN(16)},
		"scope":                 {scope},
	}.Encode()

	resp, err := browser.Get(destURL)
	require.NoError(t, err)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)
	location := assertRedirect(t, resp, "/auth/level1")
	resp = loadPage(t, browser, location)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)
	location = assertRedirect(t, resp, "/auth/pwd")
	resp = loadPage(t, browser, location)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)
	resp = authenticateWithPassword(t, browser, location, resp, email, password)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)
	location = assertRedirect(t, resp, "/auth/level1completed")
	resp = loadPage(t, browser, location)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)
	location = assertRedirect(t, resp, "/auth/level2")
	resp = loadPage(t, browser, location)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)
	location = assertRedirect(t, resp, "/auth/completed")
	resp = loadPage(t, browser, location)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)
	location = assertRedirect(t, resp, "/auth/issue")
	resp = loadPage(t, browser, location)
	defer func() { _ = resp.Body.Close() }()

	require.Equal(t, http.StatusOK, resp.StatusCode)
	doc, err := goquery.NewDocumentFromReader(resp.Body)
	require.NoError(t, err)
	codeVal, ok := doc.Find(`input[name="code"]`).Attr("value")
	require.True(t, ok, "expected authorization code in form_post page")
	return codeVal, verifier
}

func redeemAdminConsoleAuthCode(t *testing.T, clientSecret, code, verifier string) (int, map[string]interface{}) {
	t.Helper()
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {builtin.AdminConsoleClientIdentifier},
		"client_secret": {clientSecret},
		"code":          {code},
		"redirect_uri":  {appConfig.AdminConsole.BaseURL + "/auth/callback"},
		"code_verifier": {verifier},
	}
	resp, err := createHTTPClient(t).PostForm(appConfig.AuthServer.BaseURL+"/auth/token/", form)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	var out map[string]interface{}
	_ = json.Unmarshal(body, &out)
	return resp.StatusCode, out
}

func TestAdminConsoleSecretRotation_EndToEnd(t *testing.T) {
	ctx := context.Background()

	adminClient, err := database.GetClientByClientIdentifier(ctx, nil, builtin.AdminConsoleClientIdentifier)
	require.NoError(t, err)
	require.NotNil(t, adminClient)
	originalEncrypted := append([]byte(nil), adminClient.ClientSecretEncrypted...)
	originalSecret, err := dataCipher.Decrypt(originalEncrypted)
	require.NoError(t, err)

	t.Cleanup(func() {
		_ = database.DeleteAdminConsoleSecretRotationByClientID(ctx, nil, adminClient.ID)
		c, reloadErr := database.GetClientByID(ctx, nil, adminClient.ID)
		if reloadErr == nil && c != nil {
			c.ClientSecretEncrypted = originalEncrypted
			_ = database.UpdateClient(ctx, nil, c)
		}
	})

	adminToken, adminAPIClient := createAdminClientWithToken(t)
	t.Cleanup(func() { _ = database.DeleteClient(ctx, nil, adminAPIClient.ID) })

	// 1. Direct secret replacement via Admin API is blocked for admin-console-client, while ordinary clients still work.
	t.Run("ordinary API secret edit is blocked for admin-console-client and allowed for other clients", func(t *testing.T) {
		putURL := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(adminClient.ID, 10) + "/authentication"
		resp := makeAPIRequest(t, http.MethodPut, putURL, adminToken, api.UpdateClientAuthenticationRequest{
			IsPublic:     false,
			ClientSecret: strings.Repeat("Z", 64),
		})
		defer func() { _ = resp.Body.Close() }()
		assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
		var errResp api.ErrorResponse
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&errResp))
		assert.Equal(t, "handler.client_authentication.admin_console_secret_rotation_required", errResp.ErrorCode)

		// Ordinary confidential client still accepts PUT /authentication secret replacement.
		ordinary := &record.Client{
			ClientIdentifier:         "ordinary-secret-rot-" + fake.LetterN(8),
			Enabled:                  true,
			IsPublic:                 false,
			AuthorizationCodeEnabled: true,
			ClientCredentialsEnabled: true,
		}
		sealed, encErr := dataCipher.Encrypt(strings.Repeat("o", 64))
		require.NoError(t, encErr)
		ordinary.ClientSecretEncrypted = sealed
		require.NoError(t, database.CreateClient(ctx, nil, ordinary))
		t.Cleanup(func() { _ = database.DeleteClient(ctx, nil, ordinary.ID) })

		ordURL := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(ordinary.ID, 10) + "/authentication"
		ordResp := makeAPIRequest(t, http.MethodPut, ordURL, adminToken, api.UpdateClientAuthenticationRequest{
			IsPublic:     false,
			ClientSecret: strings.Repeat("n", 64),
		})
		defer func() { _ = ordResp.Body.Close() }()
		assert.Equal(t, http.StatusOK, ordResp.StatusCode)
	})

	// Create an administrator user and a non-admin user for fresh sign-in verification tests.
	adminUser, adminPass := newSignInAdministrator(t)
	assignPermissionToUser(t, adminUser.ID, authServerPermissionID(t, builtin.ManageAccountPermissionIdentifier))
	regularPass := fake.Password(10)
	regularUser := &record.User{Subject: fake.UUID(), Enabled: true, Email: fake.Email(), PasswordHash: hashTestPassword(t, regularPass)}
	require.NoError(t, database.CreateUser(ctx, nil, regularUser))
	t.Cleanup(func() { _ = database.DeleteUser(ctx, nil, regularUser.ID) })
	assignPermissionToUser(t, regularUser.ID, authServerPermissionID(t, builtin.ManageAccountPermissionIdentifier))

	stagedSecret := strings.Repeat("1", 32) + strings.Repeat("2", 32)
	otherSecret := strings.Repeat("3", 32) + strings.Repeat("4", 32)
	browserSessionsScope := builtin.AuthServerResourceIdentifier + ":" + builtin.BrowserSessionsPermissionIdentifier

	// 2. Stage stagedSecret: both old and new secrets work during transition, and GET /clients/{id} shows pending rotation.
	_, err = clientsecretrotation.Prepare(ctx, database, nil, dataCipher, stagedSecret)
	require.NoError(t, err)

	// Resuming with the same secret succeeds; a second simultaneous rotation with a different secret is rejected.
	resumed, err := clientsecretrotation.Prepare(ctx, database, nil, dataCipher, stagedSecret)
	require.NoError(t, err)
	assert.True(t, resumed.AlreadyPending)

	_, err = clientsecretrotation.Prepare(ctx, database, nil, dataCipher, otherSecret)
	var refusal *clientsecretrotation.RefusedError
	require.ErrorAs(t, err, &refusal)

	// GET /api/v1/admin/clients/{id} reports pending rotation with no secrets.
	getClientURL := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(adminClient.ID, 10)
	getResp := makeAPIRequest(t, http.MethodGet, getClientURL, adminToken, nil)
	rawBody, err := io.ReadAll(getResp.Body)
	_ = getResp.Body.Close()
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, getResp.StatusCode)
	assert.NotContains(t, string(rawBody), originalSecret)
	assert.NotContains(t, string(rawBody), stagedSecret)
	var clientDetail api.GetClientResponse
	require.NoError(t, json.Unmarshal(rawBody, &clientDetail))
	require.NotNil(t, clientDetail.Client.SecretRotation)
	assert.True(t, clientDetail.Client.SecretRotation.Pending)
	assert.False(t, clientDetail.Client.SecretRotation.ReadyToComplete)

	// Old secret still works during transition.
	status, _ := requestClientCredentialsTokenRaw(t, builtin.AdminConsoleClientIdentifier, originalSecret, browserSessionsScope)
	assert.Equal(t, http.StatusOK, status)

	// New secret also works during transition, but client_credentials and non-admin /account sign-in are insufficient for Complete.
	status, _ = requestClientCredentialsTokenRaw(t, builtin.AdminConsoleClientIdentifier, stagedSecret, browserSessionsScope)
	assert.Equal(t, http.StatusOK, status)

	nonAdminCode, nonAdminVerifier := mintAdminConsoleAuthCode(t, regularUser.Email, regularPass, "openid email authserver:manage-account")
	status, _ = redeemAdminConsoleAuthCode(t, stagedSecret, nonAdminCode, nonAdminVerifier)
	assert.Equal(t, http.StatusOK, status)

	_, err = clientsecretrotation.Complete(ctx, database, nil, dataCipher)
	require.ErrorAs(t, err, &refusal, "client_credentials and non-admin sign-in must not satisfy fresh admin sign-in proof")

	// Fresh admin sign-in with staged secret proves the new secret.
	adminCode, adminVerifier := mintAdminConsoleAuthCode(t, adminUser.Email, adminPass, "authserver:manage authserver:manage-account email openid profile")
	status, tokenBody := redeemAdminConsoleAuthCode(t, stagedSecret, adminCode, adminVerifier)
	require.Equal(t, http.StatusOK, status, "body: %v", tokenBody)
	require.NotEmpty(t, tokenBody["access_token"])

	// If an un-restarted instance still uses the old secret afterwards, Complete is blocked!
	status, _ = requestClientCredentialsTokenRaw(t, builtin.AdminConsoleClientIdentifier, originalSecret, browserSessionsScope)
	assert.Equal(t, http.StatusOK, status)
	_, err = clientsecretrotation.Complete(ctx, database, nil, dataCipher)
	require.ErrorAs(t, err, &refusal, "subsequent old-secret usage must block completion")

	// Once every instance is on stagedSecret and a fresh admin sign-in succeeds, Complete retires originalSecret.
	adminCode2, adminVerifier2 := mintAdminConsoleAuthCode(t, adminUser.Email, adminPass, "authserver:manage authserver:manage-account email openid profile")
	status, _ = redeemAdminConsoleAuthCode(t, stagedSecret, adminCode2, adminVerifier2)
	require.Equal(t, http.StatusOK, status)

	_, err = clientsecretrotation.Complete(ctx, database, nil, dataCipher)
	require.NoError(t, err)

	// After completion: new secret works, old secret is rejected (401 invalid_client), and SecretRotation is omitted.
	status, _ = requestClientCredentialsTokenRaw(t, builtin.AdminConsoleClientIdentifier, stagedSecret, browserSessionsScope)
	assert.Equal(t, http.StatusOK, status)
	status, errBody := requestClientCredentialsTokenRaw(t, builtin.AdminConsoleClientIdentifier, originalSecret, browserSessionsScope)
	assert.Equal(t, http.StatusUnauthorized, status)
	assert.Equal(t, "invalid_client", errBody["error"])

	getResp2 := makeAPIRequest(t, http.MethodGet, getClientURL, adminToken, nil)
	var clientDetail2 api.GetClientResponse
	require.NoError(t, json.NewDecoder(getResp2.Body).Decode(&clientDetail2))
	_ = getResp2.Body.Close()
	assert.Nil(t, clientDetail2.Client.SecretRotation)

	// 3. Cancellation after partial switch: stage a fresh candidate secret, authenticate with it -> cancel blocked -> fresh admin sign-in with stagedSecret -> cancel succeeds!
	cancelCandidateSecret := fake.LetterN(64)
	_, err = clientsecretrotation.Prepare(ctx, database, nil, dataCipher, cancelCandidateSecret)
	require.NoError(t, err)
	status, _ = requestClientCredentialsTokenRaw(t, builtin.AdminConsoleClientIdentifier, cancelCandidateSecret, browserSessionsScope)
	assert.Equal(t, http.StatusOK, status)

	_, err = clientsecretrotation.Cancel(ctx, database, nil)
	require.ErrorAs(t, err, &refusal, "cancel must refuse after an instance used the staged secret")

	adminCode3, adminVerifier3 := mintAdminConsoleAuthCode(t, adminUser.Email, adminPass, "authserver:manage authserver:manage-account email openid profile")
	status, _ = redeemAdminConsoleAuthCode(t, stagedSecret, adminCode3, adminVerifier3)
	require.Equal(t, http.StatusOK, status)

	_, err = clientsecretrotation.Cancel(ctx, database, nil)
	require.NoError(t, err)

	// Cancelled staged secret is now rejected while stagedSecret remains active.
	status, errBody = requestClientCredentialsTokenRaw(t, builtin.AdminConsoleClientIdentifier, cancelCandidateSecret, browserSessionsScope)
	assert.Equal(t, http.StatusUnauthorized, status)
	assert.Equal(t, "invalid_client", errBody["error"])
	status, _ = requestClientCredentialsTokenRaw(t, builtin.AdminConsoleClientIdentifier, stagedSecret, browserSessionsScope)
	assert.Equal(t, http.StatusOK, status)
}
