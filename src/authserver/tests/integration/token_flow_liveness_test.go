package integration

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Access tokens across all four flows (client credentials, implicit, authorization code and
// password) stay live at the auth server's own endpoints and active at introspection only while
// the flow that issued them is on for their client (#968 decisions 1 to 6).
//
// Each wire test proves the held token works (200) and introspects active before an independent
// administrator turns the flow off through the Admin API's flows save, general settings save, or
// confidential-to-public save; proves the token is then refused 401 invalid_token ("The access
// token is invalid.") with no audit entry and introspects exactly {"active": false}; and proves
// turning the flow back on makes it work again unless revoked at /auth/revoke meanwhile.

func flowBoolPtr(v bool) *bool { return &v }

func saveClientOAuth2Flows(t *testing.T, adminToken string, clientID int64, req api.UpdateClientOAuth2FlowsRequest) {
	t.Helper()
	endpoint := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(clientID, 10) + "/oauth2-flows"
	resp := makeAPIRequest(t, http.MethodPut, endpoint, adminToken, req)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode)
}

func saveGeneralSettingsImplicitFlow(t *testing.T, adminToken string, implicitEnabled bool) {
	t.Helper()
	endpoint := appConfig.AuthServer.BaseURL + "/api/v1/admin/settings/general"
	getResp := makeAPIRequest(t, http.MethodGet, endpoint, adminToken, nil)
	defer func() { _ = getResp.Body.Close() }()
	require.Equal(t, http.StatusOK, getResp.StatusCode)

	var current api.SettingsGeneralResponse
	require.NoError(t, json.NewDecoder(getResp.Body).Decode(&current))

	accountDeletion := current.AccountDeletionEnabled
	putReq := api.UpdateSettingsGeneralRequest{
		AppName:                 current.AppName,
		Issuer:                  current.Issuer,
		SelfRegistrationEnabled: current.SelfRegistrationEnabled,
		SelfRegistrationRequiresEmailVerification: current.SelfRegistrationRequiresEmailVerification,
		DynamicClientRegistrationEnabled:          current.DynamicClientRegistrationEnabled,
		PasswordPolicy:                            current.PasswordPolicy,
		PKCERequired:                              current.PKCERequired,
		ImplicitFlowEnabled:                       implicitEnabled,
		ResourceOwnerPasswordCredentialsEnabled:   current.ResourceOwnerPasswordCredentialsEnabled,
		AccountDeletionEnabled:                    &accountDeletion,
	}
	putResp := makeAPIRequest(t, http.MethodPut, endpoint, adminToken, putReq)
	defer func() { _ = putResp.Body.Close() }()
	require.Equal(t, http.StatusOK, putResp.StatusCode)
}

func saveGeneralSettingsPasswordFlow(t *testing.T, adminToken string, ropcEnabled bool) {
	t.Helper()
	endpoint := appConfig.AuthServer.BaseURL + "/api/v1/admin/settings/general"
	getResp := makeAPIRequest(t, http.MethodGet, endpoint, adminToken, nil)
	defer func() { _ = getResp.Body.Close() }()
	require.Equal(t, http.StatusOK, getResp.StatusCode)

	var current api.SettingsGeneralResponse
	require.NoError(t, json.NewDecoder(getResp.Body).Decode(&current))

	accountDeletion := current.AccountDeletionEnabled
	putReq := api.UpdateSettingsGeneralRequest{
		AppName:                 current.AppName,
		Issuer:                  current.Issuer,
		SelfRegistrationEnabled: current.SelfRegistrationEnabled,
		SelfRegistrationRequiresEmailVerification: current.SelfRegistrationRequiresEmailVerification,
		DynamicClientRegistrationEnabled:          current.DynamicClientRegistrationEnabled,
		PasswordPolicy:                            current.PasswordPolicy,
		PKCERequired:                              current.PKCERequired,
		ImplicitFlowEnabled:                       current.ImplicitFlowEnabled,
		ResourceOwnerPasswordCredentialsEnabled:   ropcEnabled,
		AccountDeletionEnabled:                    &accountDeletion,
	}
	putResp := makeAPIRequest(t, http.MethodPut, endpoint, adminToken, putReq)
	defer func() { _ = putResp.Body.Close() }()
	require.Equal(t, http.StatusOK, putResp.StatusCode)
}

func issuePasswordGrantTokens(t *testing.T, clientIdentifier, clientSecret, email, password, scope string) (string, string) {
	t.Helper()
	data := postToTokenEndpoint(t, createHTTPClient(t), appConfig.AuthServer.BaseURL+"/auth/token/", url.Values{
		"grant_type":    {"password"},
		"client_id":     {clientIdentifier},
		"client_secret": {clientSecret},
		"username":      {email},
		"password":      {password},
		"scope":         {scope},
	})
	accessToken, _ := data["access_token"].(string)
	refreshToken, _ := data["refresh_token"].(string)
	require.NotEmpty(t, accessToken)
	require.NotEmpty(t, refreshToken)
	payload := decodeJWTPayload(t, accessToken)
	require.Contains(t, payload, "auth_time")
	require.Contains(t, payload, "grant_id")
	require.NotContains(t, payload, "sid")
	return accessToken, refreshToken
}

func postRefreshTokenRequest(t *testing.T, clientIdentifier, clientSecret, refreshToken string) (int, map[string]interface{}) {
	t.Helper()
	resp, err := createHTTPClient(t).PostForm(appConfig.AuthServer.BaseURL+"/auth/token/", url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {clientIdentifier},
		"client_secret": {clientSecret},
		"refresh_token": {refreshToken},
	})
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	var data map[string]interface{}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&data))
	return resp.StatusCode, data
}

func issueImplicitAccessToken(t *testing.T, client *record.Client, redirectURI string, scope string) (string, *record.User) {
	t.Helper()
	user, password := createTestUserForImplicit(t)
	t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, user.ID) })

	requestState := fake.LetterN(16)
	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + url.QueryEscape(client.ClientIdentifier) +
		"&redirect_uri=" + url.QueryEscape(redirectURI) +
		"&response_type=token" +
		"&scope=" + url.QueryEscape(scope) +
		"&state=" + requestState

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

	tokens := getTokensFromFragment(t, resp)
	accessToken := tokens["access_token"]
	require.NotEmpty(t, accessToken)
	payload := decodeJWTPayload(t, accessToken)
	require.Contains(t, payload, "auth_time", "implicit token is a user's token")
	require.NotContains(t, payload, "grant_id", "implicit token belongs to no grant")
	return accessToken, user
}

func TestFlowLiveness_ClientCredentialsOffAndOn(t *testing.T) {
	requireDatabaseAuditLogs(t)
	adminToken, adminClient := createAdminClientWithToken(t)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, adminClient.ID) })
	introspector := authserverAPI(t)

	adminReadID := authServerPermissionID(t, builtin.AdminReadPermissionIdentifier)
	clientToken, client, _ := issueClientCredentialsToken(t, adminToken,
		builtin.AuthServerResourceIdentifier+":"+builtin.AdminReadPermissionIdentifier, []int64{adminReadID})
	payload := decodeJWTPayload(t, clientToken)
	require.NotContains(t, payload, "auth_time")
	require.NotContains(t, payload, "grant_id")

	clientsURL := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients"
	// A route that admin-read does not reach (requires manage-users or manage), to observe the
	// guard order of decision 5: 403 while flow is on, 401 while flow is off.
	forbiddenRouteURL := appConfig.AuthServer.BaseURL + "/api/v1/admin/users/create"

	// Control: admitted at the list of clients, active at introspection, and 403 on a route whose
	// scope the token lacks.
	assertAPIAdmitsToken(t, "/api/v1/admin/clients", clientToken)
	assertActive(t, introspector.introspect(t, clientToken))
	resp := makeAPIRequest(t, http.MethodPost, forbiddenRouteURL, clientToken, map[string]any{})
	_ = resp.Body.Close()
	require.Equal(t, http.StatusForbidden, resp.StatusCode, "while flow is on, missing route scope answers 403")

	// Independent administrator turns client credentials off via the Admin API's flows save.
	saveClientOAuth2Flows(t, adminToken, client.ID, api.UpdateClientOAuth2FlowsRequest{
		AuthorizationCodeEnabled: client.AuthorizationCodeEnabled,
		ClientCredentialsEnabled: false,
	})

	// Refused 401 invalid_token with no audit entry, inactive at introspection, and the
	// insufficient-scope route now answers 401 because liveness runs ahead of per-route scope.
	refusedReq, err := http.NewRequest(http.MethodGet, clientsURL, nil)
	require.NoError(t, err)
	refusedReq.Header.Set("Authorization", "Bearer "+clientToken)
	refusedRequestID := "flow-cc-" + fake.LetterN(16)
	refusedReq.Header.Set("X-Request-Id", refusedRequestID)
	refusedResp, err := createHTTPClient(t).Do(refusedReq)
	require.NoError(t, err)
	require.Equal(t, http.StatusUnauthorized, refusedResp.StatusCode)
	assert.Contains(t, refusedResp.Header.Get("WWW-Authenticate"), `error="invalid_token"`)
	assert.Contains(t, refusedResp.Header.Get("WWW-Authenticate"), `error_description="The access token is invalid."`)
	var errResp api.ErrorResponse
	require.NoError(t, json.NewDecoder(refusedResp.Body).Decode(&errResp))
	_ = refusedResp.Body.Close()
	assert.Equal(t, api.ErrorResponse{
		ErrorCode:        "INVALID_TOKEN",
		ErrorDescription: "The access token is invalid.",
	}, errResp)
	assert.Zero(t, requireAuditLogs(t, adminToken, "requestId="+url.QueryEscape(refusedRequestID)).Total,
		"a bearer refusal for a disabled flow writes no audit entry")

	assertAdminAPIRefusesInvalidToken(t, http.MethodPost, forbiddenRouteURL, clientToken, map[string]any{})
	assertInactive(t, introspector.introspect(t, clientToken))

	// Turning client credentials back on before expiry makes the token live again.
	saveClientOAuth2Flows(t, adminToken, client.ID, api.UpdateClientOAuth2FlowsRequest{
		AuthorizationCodeEnabled: client.AuthorizationCodeEnabled,
		ClientCredentialsEnabled: true,
	})
	assertAPIAdmitsToken(t, "/api/v1/admin/clients", clientToken)
	assertActive(t, introspector.introspect(t, clientToken))
	resp = makeAPIRequest(t, http.MethodPost, forbiddenRouteURL, clientToken, map[string]any{})
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusForbidden, resp.StatusCode, "once flow is back on, missing route scope answers 403 again")
}

func TestFlowLiveness_ClientMadePublicEndsClientCredentialsToken(t *testing.T) {
	adminToken, adminClient := createAdminClientWithToken(t)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, adminClient.ID) })
	introspector := authserverAPI(t)

	adminReadID := authServerPermissionID(t, builtin.AdminReadPermissionIdentifier)
	clientToken, client, _ := issueClientCredentialsToken(t, adminToken,
		builtin.AuthServerResourceIdentifier+":"+builtin.AdminReadPermissionIdentifier, []int64{adminReadID})

	// Control: works and introspects active while confidential.
	assertAPIAdmitsToken(t, "/api/v1/admin/clients", clientToken)
	assertActive(t, introspector.introspect(t, clientToken))

	// Switching the confidential client to public turns client credentials off in the same save.
	flipToPublic(t, adminToken, client.ID)

	refreshed, err := database.GetClientByID(context.Background(), nil, client.ID)
	require.NoError(t, err)
	require.True(t, refreshed.Enabled, "client stays enabled")
	require.True(t, refreshed.IsPublic)
	require.False(t, refreshed.ClientCredentialsEnabled)

	assertAPIRefusesToken(t, "/api/v1/admin/clients", clientToken)
	assertInactive(t, introspector.introspect(t, clientToken))
}

func TestFlowLiveness_AdminConsoleClientHasNoExemption(t *testing.T) {
	adminToken, adminClient := createAdminClientWithToken(t)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, adminClient.ID) })
	introspector := authserverAPI(t)

	consoleClient, err := database.GetClientByClientIdentifier(context.Background(), nil, builtin.AdminConsoleClientIdentifier)
	require.NoError(t, err)
	require.NotNil(t, consoleClient)
	origAuthCode := consoleClient.AuthorizationCodeEnabled
	origClientCreds := consoleClient.ClientCredentialsEnabled
	origPKCE := consoleClient.PKCERequired
	origImplicit := consoleClient.ImplicitGrantEnabled
	origROPC := consoleClient.ResourceOwnerPasswordCredentialsEnabled
	t.Cleanup(func() {
		saveClientOAuth2Flows(t, adminToken, consoleClient.ID, api.UpdateClientOAuth2FlowsRequest{
			AuthorizationCodeEnabled:                origAuthCode,
			ClientCredentialsEnabled:                origClientCreds,
			PKCERequired:                            origPKCE,
			ImplicitGrantEnabled:                    origImplicit,
			ResourceOwnerPasswordCredentialsEnabled: origROPC,
		})
	})

	consoleSecret, err := dataCipher.Decrypt(consoleClient.ClientSecretEncrypted)
	require.NoError(t, err)
	data := postToTokenEndpoint(t, createHTTPClient(t), appConfig.AuthServer.BaseURL+"/auth/token/", url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {consoleClient.ClientIdentifier},
		"client_secret": {consoleSecret},
		"scope":         {builtin.AuthServerResourceIdentifier + ":" + builtin.BrowserSessionsPermissionIdentifier},
	})
	consoleToken := data["access_token"].(string)
	require.NotEmpty(t, consoleToken)

	// Control: admitted at the session store and active at introspection.
	assertSessionsAdmitToken(t, consoleToken)
	assertActive(t, introspector.introspect(t, consoleToken))

	// Turn off client credentials on the admin console's own client via the Admin API.
	saveClientOAuth2Flows(t, adminToken, consoleClient.ID, api.UpdateClientOAuth2FlowsRequest{
		AuthorizationCodeEnabled:                origAuthCode,
		ClientCredentialsEnabled:                false,
		PKCERequired:                            origPKCE,
		ImplicitGrantEnabled:                    origImplicit,
		ResourceOwnerPasswordCredentialsEnabled: origROPC,
	})

	assertSessionsRefuseToken(t, consoleToken)
	assertInactive(t, introspector.introspect(t, consoleToken))

	// Turn it back on: token works again.
	saveClientOAuth2Flows(t, adminToken, consoleClient.ID, api.UpdateClientOAuth2FlowsRequest{
		AuthorizationCodeEnabled:                origAuthCode,
		ClientCredentialsEnabled:                true,
		PKCERequired:                            origPKCE,
		ImplicitGrantEnabled:                    origImplicit,
		ResourceOwnerPasswordCredentialsEnabled: origROPC,
	})
	assertSessionsAdmitToken(t, consoleToken)
	assertActive(t, introspector.introspect(t, consoleToken))
}

func TestFlowLiveness_ImplicitFlowClientAndGlobalSwitch(t *testing.T) {
	restoreSettings(t)
	adminToken, adminClient := createAdminClientWithToken(t)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, adminClient.ID) })
	introspector := authserverAPI(t)

	// Turn global implicit flow on via the Admin API's general settings save.
	saveGeneralSettingsImplicitFlow(t, adminToken, true)

	// Client A follows global (nil), Client B is explicitly Enabled (true), Client C starts
	// Enabled so it can mint a token and is then switched to Disabled (false).
	clientFollow, redirectFollow := createImplicitFlowClient(t, nil)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, clientFollow.ID) })

	clientEnabled, redirectEnabled := createImplicitFlowClient(t, flowBoolPtr(true))
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, clientEnabled.ID) })

	clientDisabled, redirectDisabled := createImplicitFlowClient(t, flowBoolPtr(true))
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, clientDisabled.ID) })

	tokenFollow, userFollow := issueImplicitAccessToken(t, clientFollow, redirectFollow.URI, "openid")
	tokenEnabled, userEnabled := issueImplicitAccessToken(t, clientEnabled, redirectEnabled.URI, "openid")
	tokenDisabled, userDisabled := issueImplicitAccessToken(t, clientDisabled, redirectDisabled.URI, "openid")

	// Control: all three tokens work at /userinfo and introspect active.
	assertUserinfoAdmits(t, tokenFollow, userFollow.Subject)
	assertActive(t, introspector.introspect(t, tokenFollow))
	assertUserinfoAdmits(t, tokenEnabled, userEnabled.Subject)
	assertActive(t, introspector.introspect(t, tokenEnabled))
	assertUserinfoAdmits(t, tokenDisabled, userDisabled.Subject)
	assertActive(t, introspector.introspect(t, tokenDisabled))

	// Set Client C to Disabled while global switch stays ON: refused and inactive immediately.
	saveClientOAuth2Flows(t, adminToken, clientDisabled.ID, api.UpdateClientOAuth2FlowsRequest{
		ImplicitGrantEnabled: flowBoolPtr(false),
	})
	assertUserinfoRefusesTheToken(t, tokenDisabled)
	assertInactive(t, introspector.introspect(t, tokenDisabled))

	// Turn global implicit flow OFF via the Admin API's general settings save:
	// - Following client's token is refused and inactive.
	// - Explicitly Enabled client's token stays live and active.
	// - Explicitly Disabled client's token remains refused and inactive.
	saveGeneralSettingsImplicitFlow(t, adminToken, false)
	assertUserinfoRefusesTheToken(t, tokenFollow)
	assertInactive(t, introspector.introspect(t, tokenFollow))
	assertUserinfoAdmits(t, tokenEnabled, userEnabled.Subject)
	assertActive(t, introspector.introspect(t, tokenEnabled))
	assertUserinfoRefusesTheToken(t, tokenDisabled)
	assertInactive(t, introspector.introspect(t, tokenDisabled))

	// Turn global implicit flow back ON:
	// - Following client's token works and is active again.
	// - Explicitly Enabled client's token still works.
	// - Explicitly Disabled client's token is still refused and inactive.
	saveGeneralSettingsImplicitFlow(t, adminToken, true)
	assertUserinfoAdmits(t, tokenFollow, userFollow.Subject)
	assertActive(t, introspector.introspect(t, tokenFollow))
	assertUserinfoAdmits(t, tokenEnabled, userEnabled.Subject)
	assertActive(t, introspector.introspect(t, tokenEnabled))
	assertUserinfoRefusesTheToken(t, tokenDisabled)
	assertInactive(t, introspector.introspect(t, tokenDisabled))

	// Turn Client C back to Enabled: its token works and is active again.
	saveClientOAuth2Flows(t, adminToken, clientDisabled.ID, api.UpdateClientOAuth2FlowsRequest{
		ImplicitGrantEnabled: flowBoolPtr(true),
	})
	assertUserinfoAdmits(t, tokenDisabled, userDisabled.Subject)
	assertActive(t, introspector.introspect(t, tokenDisabled))
}

func TestFlowLiveness_EachFlowJudgedByItsOwnSwitch(t *testing.T) {
	adminToken, adminClient := createAdminClientWithToken(t)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, adminClient.ID) })
	introspector := authserverAPI(t)

	adminReadID := authServerPermissionID(t, builtin.AdminReadPermissionIdentifier)
	clientSecret := fake.Password(32)
	enc, err := dataCipher.Encrypt(clientSecret)
	require.NoError(t, err)
	client := &record.Client{
		ClientIdentifier:         "flow-multi-" + strings.ToLower(fake.LetterN(8)),
		Enabled:                  true,
		IsPublic:                 false,
		ClientSecretEncrypted:    enc,
		AuthorizationCodeEnabled: true,
		ClientCredentialsEnabled: true,
		ImplicitGrantEnabled:     flowBoolPtr(true),
		ConsentRequired:          false,
		DefaultACRLevel:          record.ACRLevel1,
	}
	require.NoError(t, database.CreateClient(context.Background(), nil, client))
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })
	redirectURI := &record.RedirectURI{ClientID: client.ID, URI: "https://example.com/multi-callback"}
	require.NoError(t, database.CreateRedirectURI(context.Background(), nil, redirectURI))
	saveClientPermissions(t, adminToken, client.ID, []int64{adminReadID}, []int64{})

	ccData := postToTokenEndpoint(t, createHTTPClient(t), appConfig.AuthServer.BaseURL+"/auth/token/", url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {client.ClientIdentifier},
		"client_secret": {clientSecret},
		"scope":         {builtin.AuthServerResourceIdentifier + ":" + builtin.AdminReadPermissionIdentifier},
	})
	ccToken := ccData["access_token"].(string)
	implicitToken, implicitUser := issueImplicitAccessToken(t, client, redirectURI.URI, "openid")

	// Control: both tokens work and are active.
	assertAPIAdmitsToken(t, "/api/v1/admin/clients", ccToken)
	assertActive(t, introspector.introspect(t, ccToken))
	assertUserinfoAdmits(t, implicitToken, implicitUser.Subject)
	assertActive(t, introspector.introspect(t, implicitToken))

	// Turning authorization code off leaves both client credentials and implicit tokens live.
	saveClientOAuth2Flows(t, adminToken, client.ID, api.UpdateClientOAuth2FlowsRequest{
		AuthorizationCodeEnabled: false,
		ClientCredentialsEnabled: true,
		ImplicitGrantEnabled:     flowBoolPtr(true),
	})
	assertAPIAdmitsToken(t, "/api/v1/admin/clients", ccToken)
	assertActive(t, introspector.introspect(t, ccToken))
	assertUserinfoAdmits(t, implicitToken, implicitUser.Subject)
	assertActive(t, introspector.introspect(t, implicitToken))

	// Turning client credentials off refuses ccToken while implicitToken stays live.
	saveClientOAuth2Flows(t, adminToken, client.ID, api.UpdateClientOAuth2FlowsRequest{
		AuthorizationCodeEnabled: false,
		ClientCredentialsEnabled: false,
		ImplicitGrantEnabled:     flowBoolPtr(true),
	})
	assertAPIRefusesToken(t, "/api/v1/admin/clients", ccToken)
	assertInactive(t, introspector.introspect(t, ccToken))
	assertUserinfoAdmits(t, implicitToken, implicitUser.Subject)
	assertActive(t, introspector.introspect(t, implicitToken))

	// Turning client credentials back on and implicit off flips which one is live.
	saveClientOAuth2Flows(t, adminToken, client.ID, api.UpdateClientOAuth2FlowsRequest{
		AuthorizationCodeEnabled: false,
		ClientCredentialsEnabled: true,
		ImplicitGrantEnabled:     flowBoolPtr(false),
	})
	assertAPIAdmitsToken(t, "/api/v1/admin/clients", ccToken)
	assertActive(t, introspector.introspect(t, ccToken))
	assertUserinfoRefusesTheToken(t, implicitToken)
	assertInactive(t, introspector.introspect(t, implicitToken))
}

func TestFlowLiveness_RevocationDuringRefusalStaysFinal(t *testing.T) {
	adminToken, adminClient := createAdminClientWithToken(t)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, adminClient.ID) })
	introspector := authserverAPI(t)

	otherClient, otherSecret := createClientWithSecret(t, func(*record.Client) {})
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, otherClient.ID) })

	t.Run("client credentials token revoked while flow is off and permission is lost stays dead", func(t *testing.T) {
		adminReadID := authServerPermissionID(t, builtin.AdminReadPermissionIdentifier)
		clientToken, client, clientSecret := issueClientCredentialsToken(t, adminToken,
			builtin.AuthServerResourceIdentifier+":"+builtin.AdminReadPermissionIdentifier, []int64{adminReadID})

		assertAPIAdmitsToken(t, "/api/v1/admin/clients", clientToken)
		assertActive(t, introspector.introspect(t, clientToken))

		// Remove the administrative permission first (while client credentials is still on), then
		// turn client credentials off so both #968 and #944 apply together.
		saveClientPermissions(t, adminToken, client.ID, []int64{}, []int64{adminReadID})
		saveClientOAuth2Flows(t, adminToken, client.ID, api.UpdateClientOAuth2FlowsRequest{
			ClientCredentialsEnabled: false,
		})
		assertAPIRefusesToken(t, "/api/v1/admin/clients", clientToken)
		assertInactive(t, introspector.introspect(t, clientToken))

		// Another client trying to revoke during the refusal still meets 400 invalid_grant.
		otherAnswer := postRevoke(t, revokeRequest{form: url.Values{
			"token":         {clientToken},
			"client_id":     {otherClient.ClientIdentifier},
			"client_secret": {otherSecret},
		}})
		assertRevokeError(t, otherAnswer, http.StatusBadRequest, "invalid_grant", "The token was issued to another client.")

		// Own client revokes it during the refusal: its jti is stored.
		revokeAs(t, client.ClientIdentifier, clientSecret, clientToken)

		// Turning the flow back on and restoring the permission leaves the token refused and inactive.
		saveClientOAuth2Flows(t, adminToken, client.ID, api.UpdateClientOAuth2FlowsRequest{
			ClientCredentialsEnabled: true,
		})
		saveClientPermissions(t, adminToken, client.ID, []int64{adminReadID}, []int64{})
		assertAPIRefusesToken(t, "/api/v1/admin/clients", clientToken)
		assertInactive(t, introspector.introspect(t, clientToken))
	})

	t.Run("implicit-flow token revoked while implicit flow is off stays dead", func(t *testing.T) {
		clientSecret := fake.Password(32)
		enc, err := dataCipher.Encrypt(clientSecret)
		require.NoError(t, err)
		client := &record.Client{
			ClientIdentifier:      "flow-imp-rev-" + strings.ToLower(fake.LetterN(8)),
			Enabled:               true,
			IsPublic:              false,
			ClientSecretEncrypted: enc,
			ImplicitGrantEnabled:  flowBoolPtr(true),
			ConsentRequired:       false,
			DefaultACRLevel:       record.ACRLevel1,
		}
		require.NoError(t, database.CreateClient(context.Background(), nil, client))
		t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })
		redirectURI := &record.RedirectURI{ClientID: client.ID, URI: "https://example.com/imp-rev"}
		require.NoError(t, database.CreateRedirectURI(context.Background(), nil, redirectURI))

		implicitToken, user := issueImplicitAccessToken(t, client, redirectURI.URI, "openid")
		assertUserinfoAdmits(t, implicitToken, user.Subject)
		assertActive(t, introspector.introspect(t, implicitToken))

		// Turn implicit flow off via Admin API.
		saveClientOAuth2Flows(t, adminToken, client.ID, api.UpdateClientOAuth2FlowsRequest{
			ImplicitGrantEnabled: flowBoolPtr(false),
		})
		assertUserinfoRefusesTheToken(t, implicitToken)
		assertInactive(t, introspector.introspect(t, implicitToken))

		// Another client meets 400 invalid_grant.
		otherAnswer := postRevoke(t, revokeRequest{form: url.Values{
			"token":         {implicitToken},
			"client_id":     {otherClient.ClientIdentifier},
			"client_secret": {otherSecret},
		}})
		assertRevokeError(t, otherAnswer, http.StatusBadRequest, "invalid_grant", "The token was issued to another client.")

		// Own client revokes it during the refusal.
		revokeAs(t, client.ClientIdentifier, clientSecret, implicitToken)

		// Turning implicit flow back on leaves it refused and inactive.
		saveClientOAuth2Flows(t, adminToken, client.ID, api.UpdateClientOAuth2FlowsRequest{
			ImplicitGrantEnabled: flowBoolPtr(true),
		})
		assertUserinfoRefusesTheToken(t, implicitToken)
		assertInactive(t, introspector.introspect(t, implicitToken))
	})

	t.Run("disabled client's token presented by another enabled client answers 200 and revokes nothing", func(t *testing.T) {
		adminReadID := authServerPermissionID(t, builtin.AdminReadPermissionIdentifier)
		clientToken, client, _ := issueClientCredentialsToken(t, adminToken,
			builtin.AuthServerResourceIdentifier+":"+builtin.AdminReadPermissionIdentifier, []int64{adminReadID})
		assertAPIAdmitsToken(t, "/api/v1/admin/clients", clientToken)
		assertActive(t, introspector.introspect(t, clientToken))

		// Disable the client and also turn its client credentials flow off: ClientDisabled runs
		// ahead of FlowDisabled, so the token is not revocable.
		saveClientOAuth2Flows(t, adminToken, client.ID, api.UpdateClientOAuth2FlowsRequest{
			ClientCredentialsEnabled: false,
		})
		setClientEnabled(t, client.ID, false)

		// Another, enabled client presents the token at /auth/revoke: 200 empty body, nothing revoked.
		answer := postRevoke(t, revokeRequest{form: url.Values{
			"token":         {clientToken},
			"client_id":     {otherClient.ClientIdentifier},
			"client_secret": {otherSecret},
		}})
		require.Equal(t, http.StatusOK, answer.status, answer.body)
		assert.Empty(t, answer.body)

		// Re-enabling the client and turning the flow back on proves nothing was revoked.
		setClientEnabled(t, client.ID, true)
		saveClientOAuth2Flows(t, adminToken, client.ID, api.UpdateClientOAuth2FlowsRequest{
			ClientCredentialsEnabled: true,
		})
		assertAPIAdmitsToken(t, "/api/v1/admin/clients", clientToken)
		assertActive(t, introspector.introspect(t, clientToken))
	})

	t.Run("authorization code token revoked while flow is off and allowance is withdrawn stays dead", func(t *testing.T) {
		clientSecret := fake.Password(32)
		httpClient, code := createAuthCode(t, clientSecret, "openid", authCodeOptions{administrativeScopesAllowed: true})
		t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, code.ClientID) })
		t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, code.UserID) })
		tokens := redeemCode(t, httpClient, code, clientSecret)
		accessToken := tokens["access_token"].(string)
		refreshToken := tokens["refresh_token"].(string)

		assertUserinfoAdmits(t, accessToken, code.User.Subject)
		assertActive(t, introspector.introspect(t, accessToken))
		assertActive(t, introspectAs(t, code.Client.ClientIdentifier, clientSecret, refreshToken))

		// Turn authorization code off via Admin API.
		saveClientOAuth2Flows(t, adminToken, code.ClientID, api.UpdateClientOAuth2FlowsRequest{
			AuthorizationCodeEnabled: false,
		})
		assertUserinfoRefusesTheToken(t, accessToken)
		assertInactive(t, introspector.introspect(t, accessToken))

		// Another client meets 400 invalid_grant.
		otherAnswer := postRevoke(t, revokeRequest{form: url.Values{
			"token":         {accessToken},
			"client_id":     {otherClient.ClientIdentifier},
			"client_secret": {otherSecret},
		}})
		assertRevokeError(t, otherAnswer, http.StatusBadRequest, "invalid_grant", "The token was issued to another client.")

		// Own client revokes it during the refusal: the grant is ended.
		revokeAs(t, code.Client.ClientIdentifier, clientSecret, accessToken)

		// Turning authorization code back on leaves both the access token and refresh token dead.
		saveClientOAuth2Flows(t, adminToken, code.ClientID, api.UpdateClientOAuth2FlowsRequest{
			AuthorizationCodeEnabled: true,
		})
		assertUserinfoRefusesTheToken(t, accessToken)
		assertInactive(t, introspector.introspect(t, accessToken))
		assertInactive(t, introspectAs(t, code.Client.ClientIdentifier, clientSecret, refreshToken))
	})

	t.Run("password-grant token revoked while password flow is off stays dead", func(t *testing.T) {
		client, clientSecret := createClientWithSecret(t, func(c *record.Client) {
			c.ResourceOwnerPasswordCredentialsEnabled = flowBoolPtr(true)
		})
		t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })
		user, password := createTestUserForImplicit(t)
		t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, user.ID) })

		accessToken, refreshToken := issuePasswordGrantTokens(t, client.ClientIdentifier, clientSecret, user.Email, password, "openid")
		assertUserinfoAdmits(t, accessToken, user.Subject)
		assertActive(t, introspector.introspect(t, accessToken))
		assertActive(t, introspectAs(t, client.ClientIdentifier, clientSecret, refreshToken))

		// Turn password flow off via Admin API.
		saveClientOAuth2Flows(t, adminToken, client.ID, api.UpdateClientOAuth2FlowsRequest{
			ResourceOwnerPasswordCredentialsEnabled: flowBoolPtr(false),
		})
		assertUserinfoRefusesTheToken(t, accessToken)
		assertInactive(t, introspector.introspect(t, accessToken))

		// Another client meets 400 invalid_grant.
		otherAnswer := postRevoke(t, revokeRequest{form: url.Values{
			"token":         {accessToken},
			"client_id":     {otherClient.ClientIdentifier},
			"client_secret": {otherSecret},
		}})
		assertRevokeError(t, otherAnswer, http.StatusBadRequest, "invalid_grant", "The token was issued to another client.")

		// Own client revokes it during the refusal: the grant is ended.
		revokeAs(t, client.ClientIdentifier, clientSecret, accessToken)

		// Turning password flow back on leaves both the access token and refresh token dead.
		saveClientOAuth2Flows(t, adminToken, client.ID, api.UpdateClientOAuth2FlowsRequest{
			ResourceOwnerPasswordCredentialsEnabled: flowBoolPtr(true),
		})
		assertUserinfoRefusesTheToken(t, accessToken)
		assertInactive(t, introspector.introspect(t, accessToken))
		assertInactive(t, introspectAs(t, client.ClientIdentifier, clientSecret, refreshToken))
	})

	t.Run("already revoked grant while flow is off answers 200 to another client", func(t *testing.T) {
		client, clientSecret := createClientWithSecret(t, func(c *record.Client) {
			c.ResourceOwnerPasswordCredentialsEnabled = flowBoolPtr(true)
		})
		t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })
		user, password := createTestUserForImplicit(t)
		t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, user.ID) })

		accessToken, _ := issuePasswordGrantTokens(t, client.ClientIdentifier, clientSecret, user.Email, password, "openid")
		assertUserinfoAdmits(t, accessToken, user.Subject)

		// Revoke the grant first, then also turn the flow off: GrantRevoked runs ahead of
		// FlowDisabled, so another client's revoke call answers 200 empty body, not 400.
		revokeAs(t, client.ClientIdentifier, clientSecret, accessToken)
		saveClientOAuth2Flows(t, adminToken, client.ID, api.UpdateClientOAuth2FlowsRequest{
			ResourceOwnerPasswordCredentialsEnabled: flowBoolPtr(false),
		})
		otherAnswer := postRevoke(t, revokeRequest{form: url.Values{
			"token":         {accessToken},
			"client_id":     {otherClient.ClientIdentifier},
			"client_secret": {otherSecret},
		}})
		require.Equal(t, http.StatusOK, otherAnswer.status, otherAnswer.body)
		assert.Empty(t, otherAnswer.body)
	})
}

func TestFlowLiveness_AuthorizationCodeOffAndOnWithRefreshInStep(t *testing.T) {
	requireDatabaseAuditLogs(t)
	adminToken, adminClient := createAdminClientWithToken(t)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, adminClient.ID) })
	introspector := authserverAPI(t)

	clientSecret := fake.Password(32)
	httpClient, code := createAuthCode(t, clientSecret, "openid")
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, code.ClientID) })
	t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, code.UserID) })

	initial := redeemCode(t, httpClient, code, clientSecret)
	initialAccess := initial["access_token"].(string)
	initialRefresh := initial["refresh_token"].(string)

	// Refresh once to also cover a refreshed access token of the same grant.
	status, rotated := refreshAuthCodeGrant(t, httpClient, code, clientSecret, initialRefresh, "")
	require.Equal(t, http.StatusOK, status, "%v", rotated)
	refreshedAccess := rotated["access_token"].(string)
	rotatedRefresh := rotated["refresh_token"].(string)

	// Control: initial access token, refreshed access token, and refresh token all work and are active.
	assertUserinfoAdmits(t, initialAccess, code.User.Subject)
	assertActive(t, introspector.introspect(t, initialAccess))
	assertUserinfoAdmits(t, refreshedAccess, code.User.Subject)
	assertActive(t, introspector.introspect(t, refreshedAccess))
	assertActive(t, introspectAs(t, code.Client.ClientIdentifier, clientSecret, rotatedRefresh))

	// Independent administrator turns authorization code off via Admin API.
	saveClientOAuth2Flows(t, adminToken, code.ClientID, api.UpdateClientOAuth2FlowsRequest{
		AuthorizationCodeEnabled: false,
	})

	// Refused 401 invalid_token with no audit entry, inactive at introspection, and the refresh
	// token stops in step (unspent).
	refusedReq, err := http.NewRequest(http.MethodGet, appConfig.AuthServer.BaseURL+"/userinfo", nil)
	require.NoError(t, err)
	refusedReq.Header.Set("Authorization", "Bearer "+refreshedAccess)
	refusedRequestID := "flow-ac-" + fake.LetterN(16)
	refusedReq.Header.Set("X-Request-Id", refusedRequestID)
	refusedResp, err := createHTTPClient(t).Do(refusedReq)
	require.NoError(t, err)
	require.Equal(t, http.StatusUnauthorized, refusedResp.StatusCode)
	assert.Contains(t, refusedResp.Header.Get("WWW-Authenticate"), `error="invalid_token"`)
	assert.Contains(t, refusedResp.Header.Get("WWW-Authenticate"), `error_description="The access token is invalid."`)
	_ = refusedResp.Body.Close()
	assert.Zero(t, requireAuditLogs(t, adminToken, "requestId="+url.QueryEscape(refusedRequestID)).Total,
		"a bearer refusal for a disabled flow writes no audit entry")

	assertUserinfoRefusesTheToken(t, initialAccess)
	assertInactive(t, introspector.introspect(t, initialAccess))
	assertUserinfoRefusesTheToken(t, refreshedAccess)
	assertInactive(t, introspector.introspect(t, refreshedAccess))
	assertInactive(t, introspectAs(t, code.Client.ClientIdentifier, clientSecret, rotatedRefresh))
	refreshStatus, refreshBody := postRefreshTokenRequest(t, code.Client.ClientIdentifier, clientSecret, rotatedRefresh)
	assert.Equal(t, http.StatusBadRequest, refreshStatus)
	assert.Equal(t, "unauthorized_client", refreshBody["error"])

	// Turning authorization code back on before expiry restores access tokens and refresh token together.
	saveClientOAuth2Flows(t, adminToken, code.ClientID, api.UpdateClientOAuth2FlowsRequest{
		AuthorizationCodeEnabled: true,
	})
	assertUserinfoAdmits(t, initialAccess, code.User.Subject)
	assertActive(t, introspector.introspect(t, initialAccess))
	assertUserinfoAdmits(t, refreshedAccess, code.User.Subject)
	assertActive(t, introspector.introspect(t, refreshedAccess))
	assertActive(t, introspectAs(t, code.Client.ClientIdentifier, clientSecret, rotatedRefresh))
	refreshStatus, refreshBody = postRefreshTokenRequest(t, code.Client.ClientIdentifier, clientSecret, rotatedRefresh)
	require.Equal(t, http.StatusOK, refreshStatus, "%v", refreshBody)
	assertUserinfoAdmits(t, refreshBody["access_token"].(string), code.User.Subject)
}

func TestFlowLiveness_OfflineAuthCodeAndPasswordOnSameClientJudgedByOwnFlow(t *testing.T) {
	adminToken, adminClient := createAdminClientWithToken(t)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, adminClient.ID) })
	introspector := authserverAPI(t)

	// Mint an offline authorization code grant (no sid, has grant_id).
	grant := createOfflineGrant(t)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, grant.client.ID) })
	t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, grant.user.ID) })
	offlineAccess := grant.accessToken
	offlinePayload := decodeJWTPayload(t, offlineAccess)
	require.Contains(t, offlinePayload, "grant_id")
	require.NotContains(t, offlinePayload, "sid", "offline auth code token has no sid, matching a password token's claim shape")

	// Enable password grant on the SAME client and mint a password-grant token for the same user.
	saveClientOAuth2Flows(t, adminToken, grant.client.ID, api.UpdateClientOAuth2FlowsRequest{
		AuthorizationCodeEnabled:                true,
		ResourceOwnerPasswordCredentialsEnabled: flowBoolPtr(true),
	})
	passwordAccess, _ := issuePasswordGrantTokens(t, grant.client.ClientIdentifier, grant.clientSecret, grant.user.Email, grant.password, "openid")

	// Control: both tokens work and are active.
	assertUserinfoAdmits(t, offlineAccess, grant.user.Subject)
	assertActive(t, introspector.introspect(t, offlineAccess))
	assertUserinfoAdmits(t, passwordAccess, grant.user.Subject)
	assertActive(t, introspector.introspect(t, passwordAccess))

	// Turning authorization code off refuses ONLY the offline auth code token.
	saveClientOAuth2Flows(t, adminToken, grant.client.ID, api.UpdateClientOAuth2FlowsRequest{
		AuthorizationCodeEnabled:                false,
		ResourceOwnerPasswordCredentialsEnabled: flowBoolPtr(true),
	})
	assertUserinfoRefusesTheToken(t, offlineAccess)
	assertInactive(t, introspector.introspect(t, offlineAccess))
	assertUserinfoAdmits(t, passwordAccess, grant.user.Subject)
	assertActive(t, introspector.introspect(t, passwordAccess))

	// Flipping the two switches reverses which token is live.
	saveClientOAuth2Flows(t, adminToken, grant.client.ID, api.UpdateClientOAuth2FlowsRequest{
		AuthorizationCodeEnabled:                true,
		ResourceOwnerPasswordCredentialsEnabled: flowBoolPtr(false),
	})
	assertUserinfoAdmits(t, offlineAccess, grant.user.Subject)
	assertActive(t, introspector.introspect(t, offlineAccess))
	assertUserinfoRefusesTheToken(t, passwordAccess)
	assertInactive(t, introspector.introspect(t, passwordAccess))
}

func TestFlowLiveness_PasswordFlowClientAndGlobalSwitchWithRefreshInStep(t *testing.T) {
	restoreSettings(t)
	adminToken, adminClient := createAdminClientWithToken(t)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, adminClient.ID) })
	introspector := authserverAPI(t)

	// Turn global password flow ON via the Admin API's general settings save.
	saveGeneralSettingsPasswordFlow(t, adminToken, true)

	user, password := createTestUserForImplicit(t)
	t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, user.ID) })

	// Client A follows global (nil), Client B is explicitly Enabled (true), Client C starts
	// Enabled so it can mint a token and is then switched to Disabled (false).
	clientFollow, secretFollow := createClientWithSecret(t, func(c *record.Client) {
		c.ResourceOwnerPasswordCredentialsEnabled = nil
	})
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, clientFollow.ID) })

	clientEnabled, secretEnabled := createClientWithSecret(t, func(c *record.Client) {
		c.ResourceOwnerPasswordCredentialsEnabled = flowBoolPtr(true)
	})
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, clientEnabled.ID) })

	clientDisabled, secretDisabled := createClientWithSecret(t, func(c *record.Client) {
		c.ResourceOwnerPasswordCredentialsEnabled = flowBoolPtr(true)
	})
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, clientDisabled.ID) })

	followAccess, followRefresh := issuePasswordGrantTokens(t, clientFollow.ClientIdentifier, secretFollow, user.Email, password, "openid")
	refreshStatus, followRotated := postRefreshTokenRequest(t, clientFollow.ClientIdentifier, secretFollow, followRefresh)
	require.Equal(t, http.StatusOK, refreshStatus, "%v", followRotated)
	followRefreshedAccess := followRotated["access_token"].(string)
	followRotatedRefresh := followRotated["refresh_token"].(string)

	enabledAccess, enabledRefresh := issuePasswordGrantTokens(t, clientEnabled.ClientIdentifier, secretEnabled, user.Email, password, "openid")
	disabledAccess, disabledRefresh := issuePasswordGrantTokens(t, clientDisabled.ClientIdentifier, secretDisabled, user.Email, password, "openid")

	// Control: all access tokens (initial and refreshed) and refresh tokens work and are active.
	assertUserinfoAdmits(t, followAccess, user.Subject)
	assertActive(t, introspector.introspect(t, followAccess))
	assertUserinfoAdmits(t, followRefreshedAccess, user.Subject)
	assertActive(t, introspector.introspect(t, followRefreshedAccess))
	assertActive(t, introspectAs(t, clientFollow.ClientIdentifier, secretFollow, followRotatedRefresh))
	assertUserinfoAdmits(t, enabledAccess, user.Subject)
	assertActive(t, introspector.introspect(t, enabledAccess))
	assertActive(t, introspectAs(t, clientEnabled.ClientIdentifier, secretEnabled, enabledRefresh))
	assertUserinfoAdmits(t, disabledAccess, user.Subject)
	assertActive(t, introspector.introspect(t, disabledAccess))
	assertActive(t, introspectAs(t, clientDisabled.ClientIdentifier, secretDisabled, disabledRefresh))

	// Set Client C to Disabled while global switch stays ON: access and refresh stop together.
	saveClientOAuth2Flows(t, adminToken, clientDisabled.ID, api.UpdateClientOAuth2FlowsRequest{
		ResourceOwnerPasswordCredentialsEnabled: flowBoolPtr(false),
	})
	assertUserinfoRefusesTheToken(t, disabledAccess)
	assertInactive(t, introspector.introspect(t, disabledAccess))
	assertInactive(t, introspectAs(t, clientDisabled.ClientIdentifier, secretDisabled, disabledRefresh))

	// Turn global password flow OFF via Admin API:
	// - Following client's initial & refreshed access tokens and refresh token stop together.
	// - Explicitly Enabled client's tokens stay live and active.
	// - Explicitly Disabled client's tokens remain refused and inactive.
	saveGeneralSettingsPasswordFlow(t, adminToken, false)
	assertUserinfoRefusesTheToken(t, followAccess)
	assertInactive(t, introspector.introspect(t, followAccess))
	assertUserinfoRefusesTheToken(t, followRefreshedAccess)
	assertInactive(t, introspector.introspect(t, followRefreshedAccess))
	assertInactive(t, introspectAs(t, clientFollow.ClientIdentifier, secretFollow, followRotatedRefresh))
	refreshStatus, refreshBody := postRefreshTokenRequest(t, clientFollow.ClientIdentifier, secretFollow, followRotatedRefresh)
	assert.Equal(t, http.StatusBadRequest, refreshStatus)
	assert.Equal(t, "unauthorized_client", refreshBody["error"])

	assertUserinfoAdmits(t, enabledAccess, user.Subject)
	assertActive(t, introspector.introspect(t, enabledAccess))
	assertActive(t, introspectAs(t, clientEnabled.ClientIdentifier, secretEnabled, enabledRefresh))
	assertUserinfoRefusesTheToken(t, disabledAccess)
	assertInactive(t, introspector.introspect(t, disabledAccess))

	// Turn global password flow back ON:
	// - Following client's access tokens and refresh token resume together (refresh succeeds!).
	// - Explicitly Enabled client's tokens still work.
	// - Explicitly Disabled client's tokens stay refused.
	saveGeneralSettingsPasswordFlow(t, adminToken, true)
	assertUserinfoAdmits(t, followAccess, user.Subject)
	assertActive(t, introspector.introspect(t, followAccess))
	assertUserinfoAdmits(t, followRefreshedAccess, user.Subject)
	assertActive(t, introspector.introspect(t, followRefreshedAccess))
	assertActive(t, introspectAs(t, clientFollow.ClientIdentifier, secretFollow, followRotatedRefresh))
	refreshStatus, refreshBody = postRefreshTokenRequest(t, clientFollow.ClientIdentifier, secretFollow, followRotatedRefresh)
	require.Equal(t, http.StatusOK, refreshStatus, "%v", refreshBody)
	assertUserinfoAdmits(t, refreshBody["access_token"].(string), user.Subject)

	assertUserinfoAdmits(t, enabledAccess, user.Subject)
	assertActive(t, introspector.introspect(t, enabledAccess))
	assertUserinfoRefusesTheToken(t, disabledAccess)
	assertInactive(t, introspector.introspect(t, disabledAccess))

	// Set Client C back to Enabled: its access token and refresh token resume together.
	saveClientOAuth2Flows(t, adminToken, clientDisabled.ID, api.UpdateClientOAuth2FlowsRequest{
		ResourceOwnerPasswordCredentialsEnabled: flowBoolPtr(true),
	})
	assertUserinfoAdmits(t, disabledAccess, user.Subject)
	assertActive(t, introspector.introspect(t, disabledAccess))
	assertActive(t, introspectAs(t, clientDisabled.ClientIdentifier, secretDisabled, disabledRefresh))
}

func TestFlowLiveness_AdminConsoleAuthorizationCodeHasNoExemption(t *testing.T) {
	adminToken, adminClient := createAdminClientWithToken(t)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, adminClient.ID) })
	introspector := authserverAPI(t)

	consoleClient, err := database.GetClientByClientIdentifier(context.Background(), nil, builtin.AdminConsoleClientIdentifier)
	require.NoError(t, err)
	require.NotNil(t, consoleClient)
	require.NoError(t, database.ClientLoadRedirectURIs(context.Background(), nil, consoleClient))
	require.NotEmpty(t, consoleClient.RedirectURIs)
	redirectURI := consoleClient.RedirectURIs[0].URI

	origAuthCode := consoleClient.AuthorizationCodeEnabled
	origClientCreds := consoleClient.ClientCredentialsEnabled
	origPKCE := consoleClient.PKCERequired
	origImplicit := consoleClient.ImplicitGrantEnabled
	origROPC := consoleClient.ResourceOwnerPasswordCredentialsEnabled
	t.Cleanup(func() {
		saveClientOAuth2Flows(t, adminToken, consoleClient.ID, api.UpdateClientOAuth2FlowsRequest{
			AuthorizationCodeEnabled:                origAuthCode,
			ClientCredentialsEnabled:                origClientCreds,
			PKCERequired:                            origPKCE,
			ImplicitGrantEnabled:                    origImplicit,
			ResourceOwnerPasswordCredentialsEnabled: origROPC,
		})
	})

	user, password := createTestUserForImplicit(t)
	t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, user.ID) })
	consoleSecret, err := dataCipher.Decrypt(consoleClient.ClientSecretEncrypted)
	require.NoError(t, err)

	codeVerifier := fake.LetterN(64)
	codeChallenge := oauth.GeneratePKCECodeChallenge(codeVerifier)
	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + url.QueryEscape(consoleClient.ClientIdentifier) +
		"&redirect_uri=" + url.QueryEscape(redirectURI) +
		"&response_type=code" +
		"&code_challenge=" + url.QueryEscape(codeChallenge) +
		"&code_challenge_method=S256" +
		"&scope=" + url.QueryEscape("openid") +
		"&state=" + fake.LetterN(16)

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

	redirectLocation = assertRedirect(t, resp, "/auth/level2")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/completed")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)

	redirectLocation = assertRedirect(t, resp, "/auth/issue")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func() { _ = resp.Body.Close() }()

	codeParam, _ := getCodeAndStateFromURL(t, resp)
	require.NotEmpty(t, codeParam)
	tokenData := postToTokenEndpoint(t, httpClient, appConfig.AuthServer.BaseURL+"/auth/token/", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {consoleClient.ClientIdentifier},
		"client_secret": {consoleSecret},
		"code":          {codeParam},
		"redirect_uri":  {redirectURI},
		"code_verifier": {codeVerifier},
	})
	consoleUserToken := tokenData["access_token"].(string)
	require.NotEmpty(t, consoleUserToken)

	// Control: works at /userinfo and is active at introspection.
	assertUserinfoAdmits(t, consoleUserToken, user.Subject)
	assertActive(t, introspector.introspect(t, consoleUserToken))

	// Turning authorization code off on admin-console-client refuses its token immediately.
	saveClientOAuth2Flows(t, adminToken, consoleClient.ID, api.UpdateClientOAuth2FlowsRequest{
		AuthorizationCodeEnabled:                false,
		ClientCredentialsEnabled:                origClientCreds,
		PKCERequired:                            origPKCE,
		ImplicitGrantEnabled:                    origImplicit,
		ResourceOwnerPasswordCredentialsEnabled: origROPC,
	})
	assertUserinfoRefusesTheToken(t, consoleUserToken)
	assertInactive(t, introspector.introspect(t, consoleUserToken))

	// Turning it back on restores the token.
	saveClientOAuth2Flows(t, adminToken, consoleClient.ID, api.UpdateClientOAuth2FlowsRequest{
		AuthorizationCodeEnabled:                true,
		ClientCredentialsEnabled:                origClientCreds,
		PKCERequired:                            origPKCE,
		ImplicitGrantEnabled:                    origImplicit,
		ResourceOwnerPasswordCredentialsEnabled: origROPC,
	})
	assertUserinfoAdmits(t, consoleUserToken, user.Subject)
	assertActive(t, introspector.introspect(t, consoleUserToken))
}
