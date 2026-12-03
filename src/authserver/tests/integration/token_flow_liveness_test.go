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
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Access tokens without a grant (client credentials and implicit flow) stay live at the auth
// server's own endpoints and active at introspection only while the flow that issued them is on
// for their client (#968 decisions 1 to 6).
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
}
