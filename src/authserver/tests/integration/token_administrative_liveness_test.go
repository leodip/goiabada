package integration

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/passwordhash"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An administrative access token stops being live the moment its holder loses any administrative
// permission the token carries: for a user's token, directly, from a group, by leaving a group or
// by deleting the group, or when its client is no longer allowed to request administrative scopes;
// for a client's own token (client credentials), when the client loses the permission (#944
// decisions 1 to 5 and 10).
//
// Each test drives the removal through the Admin API's own saves with an independent administrator's
// token, proves the held token worked and introspected active before the removal, and proves it is
// refused 401 invalid_token ("The access token is invalid.") and introspected {"active": false}
// afterwards while the independent administrator keeps working.

// assertAdminAPIRefusesInvalidToken asserts the Admin or Account API refuses token with 401, the
// invalid_token WWW-Authenticate challenge, INVALID_TOKEN and "The access token is invalid.".
func assertAdminAPIRefusesInvalidToken(t *testing.T, method, endpoint, token string, body any) {
	t.Helper()
	resp := makeAPIRequest(t, method, endpoint, token, body)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	assert.Contains(t, resp.Header.Get("WWW-Authenticate"), `error="invalid_token"`)
	assert.Contains(t, resp.Header.Get("WWW-Authenticate"), `error_description="The access token is invalid."`)
	var errResp api.ErrorResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&errResp))
	assert.Equal(t, api.ErrorResponse{
		ErrorCode:        "INVALID_TOKEN",
		ErrorDescription: "The access token is invalid.",
	}, errResp)
}

func saveUserPermissions(t *testing.T, adminToken string, userID int64, wanted, expected []int64) {
	t.Helper()
	if wanted == nil {
		wanted = []int64{}
	}
	if expected == nil {
		expected = []int64{}
	}
	resp, _ := putPermissions(t, adminToken, "/api/v1/admin/users/"+strconv.FormatInt(userID, 10)+"/permissions", wanted, expected)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode)
}

func saveGroupPermissions(t *testing.T, adminToken string, groupID int64, wanted, expected []int64) {
	t.Helper()
	if wanted == nil {
		wanted = []int64{}
	}
	if expected == nil {
		expected = []int64{}
	}
	resp, _ := putPermissions(t, adminToken, "/api/v1/admin/groups/"+strconv.FormatInt(groupID, 10)+"/permissions", wanted, expected)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode)
}

func saveClientPermissions(t *testing.T, adminToken string, clientID int64, wanted, expected []int64) {
	t.Helper()
	if wanted == nil {
		wanted = []int64{}
	}
	if expected == nil {
		expected = []int64{}
	}
	resp, _ := putPermissions(t, adminToken, "/api/v1/admin/clients/"+strconv.FormatInt(clientID, 10)+"/permissions", wanted, expected)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode)
}

// issueClientCredentialsToken creates a confidential client with client credentials enabled
// (AdministrativeScopesAllowed left false), grants permissionIDs through the Admin API, and
// requests a client_credentials token for scope.
func issueClientCredentialsToken(t *testing.T, adminToken string, scope string, permissionIDs []int64) (string, *record.Client, string) {
	t.Helper()
	clientSecret := fake.Password(32)
	clientSecretEncrypted, err := dataCipher.Encrypt(clientSecret)
	require.NoError(t, err)

	client := &record.Client{
		ClientIdentifier:         "admin-cc-" + fake.LetterN(8),
		Enabled:                  true,
		ClientCredentialsEnabled: true,
		IsPublic:                 false,
		ClientSecretEncrypted:    clientSecretEncrypted,
	}
	require.NoError(t, database.CreateClient(context.Background(), nil, client))
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })

	saveClientPermissions(t, adminToken, client.ID, permissionIDs, []int64{})

	formData := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {client.ClientIdentifier},
		"client_secret": {clientSecret},
		"scope":         {scope},
	}
	data := postToTokenEndpoint(t, createHTTPClient(t), appConfig.AuthServer.BaseURL+"/auth/token/", formData)
	accessToken, ok := data["access_token"].(string)
	require.True(t, ok)
	require.NotEmpty(t, accessToken)
	return accessToken, client, clientSecret
}

func saveUserGroups(t *testing.T, adminToken string, userID int64, wanted, expected []int64) {
	t.Helper()
	if wanted == nil {
		wanted = []int64{}
	}
	if expected == nil {
		expected = []int64{}
	}
	resp := makeAPIRequest(t, http.MethodPut,
		appConfig.AuthServer.BaseURL+"/api/v1/admin/users/"+strconv.FormatInt(userID, 10)+"/groups",
		adminToken, api.UpdateUserGroupsRequest{GroupIDs: wanted, ExpectedGroupIDs: expected})
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode)
}

func withoutID(ids []int64, drop int64) []int64 {
	out := make([]int64, 0, len(ids))
	for _, id := range ids {
		if id != drop {
			out = append(out, id)
		}
	}
	return out
}

// issueUserTokenThroughGroup mints a user access token (with a grant) for a user who holds scope
// through a newly created group rather than directly. Returns the access token, the user, the
// group, the issuing client and its secret.
func issueUserTokenThroughGroup(t *testing.T, adminToken string, scope string, permissionIDs []int64) (
	string, *record.User, *record.Group, *record.Client, string) {
	t.Helper()
	ctx := context.Background()

	group := &record.Group{GroupIdentifier: "admin-grp-" + fake.LetterN(8), Description: "Test admin group"}
	require.NoError(t, database.CreateGroup(ctx, nil, group))
	t.Cleanup(func() { _ = database.DeleteGroup(context.Background(), nil, group.ID) })
	saveGroupPermissions(t, adminToken, group.ID, permissionIDs, []int64{})

	password := fake.Password(12)
	hashed, err := passwordhash.Hash(password)
	require.NoError(t, err)
	user := &record.User{
		Subject:      fake.UUID(),
		Enabled:      true,
		Email:        fake.Email(),
		GivenName:    fake.FirstName(),
		PasswordHash: hashed,
	}
	require.NoError(t, database.CreateUser(ctx, nil, user))
	t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, user.ID) })
	saveUserGroups(t, adminToken, user.ID, []int64{group.ID}, []int64{})

	clientSecret := fake.LetterN(32)
	httpClient, code := createAuthCode(t, clientSecret, scope, authCodeOptions{
		user:                        user,
		userPassword:                password,
		administrativeScopesAllowed: true,
	})
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, code.ClientID) })
	tokens := redeemCode(t, httpClient, code, clientSecret)
	accessToken, ok := tokens["access_token"].(string)
	require.True(t, ok)
	require.NotEmpty(t, accessToken)
	return accessToken, user, group, &code.Client, clientSecret
}

func TestAdminTokenLiveness_DirectPermissionRemovedAndRestored(t *testing.T) {
	requireDatabaseAuditLogs(t)
	adminToken, adminClient := createAdminClientWithToken(t)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, adminClient.ID) })
	introspector := authserverAPI(t)

	scope := "openid authserver:manage-account authserver:manage"
	data, code, _, _ := userTokenResponseWithScope(t, scope, nil)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, code.ClientID) })
	userToken := data["access_token"].(string)
	user := &code.User
	manageID := authServerPermissionID(t, builtin.ManagePermissionIdentifier)
	userPermsPath := "/api/v1/admin/users/" + strconv.FormatInt(user.ID, 10) + "/permissions"
	userPermsURL := appConfig.AuthServer.BaseURL + userPermsPath

	// Control: works on Admin API, Account API, /userinfo, and introspects active.
	resp := makeAPIRequest(t, http.MethodGet, userPermsURL, userToken, nil)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	resp = makeAPIRequest(t, http.MethodGet, appConfig.AuthServer.BaseURL+"/api/v1/account/profile", userToken, nil)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assertUserinfoAdmits(t, userToken, user.Subject)
	assertActive(t, introspector.introspect(t, userToken))

	// Remove authserver:manage via Admin API using the independent administrator.
	heldBefore := getUserPermissionIDs(t, adminToken, user.ID)
	withoutManage := withoutID(heldBefore, manageID)
	saveUserPermissions(t, adminToken, user.ID, withoutManage, heldBefore)

	// Demoted user's old token is refused everywhere (including trying to grant manage back,
	// with no audit entry written for the refusal) and introspects inactive, while the independent
	// administrator keeps working.
	assertAdminAPIRefusesInvalidToken(t, http.MethodGet, userPermsURL, userToken, nil)
	refusedResp, refusedRequestID := putPermissions(t, userToken, userPermsPath,
		append(append([]int64{}, withoutManage...), manageID), withoutManage)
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
		"a bearer refusal for lost administrative authority writes no audit entry")

	assertAdminAPIRefusesInvalidToken(t, http.MethodGet, appConfig.AuthServer.BaseURL+"/api/v1/account/profile", userToken, nil)
	assertUserinfoRefusesTheToken(t, userToken)
	assertInactive(t, introspector.introspect(t, userToken))
	assert.NotContains(t, getUserPermissionIDs(t, adminToken, user.ID), manageID, "demoted user did not grant manage back")

	// Restoring authserver:manage before the token expires makes the token live again.
	saveUserPermissions(t, adminToken, user.ID, heldBefore, withoutManage)
	resp = makeAPIRequest(t, http.MethodGet, userPermsURL, userToken, nil)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assertActive(t, introspector.introspect(t, userToken))
}

func TestAdminTokenLiveness_LostViaGroupRoutes(t *testing.T) {
	adminToken, adminClient := createAdminClientWithToken(t)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, adminClient.ID) })
	introspector := authserverAPI(t)
	manageID := authServerPermissionID(t, builtin.ManagePermissionIdentifier)

	cases := []struct {
		name   string
		remove func(t *testing.T, user *record.User, group *record.Group)
	}{
		{
			name: "permission removed from group",
			remove: func(t *testing.T, _ *record.User, group *record.Group) {
				saveGroupPermissions(t, adminToken, group.ID, []int64{}, []int64{manageID})
			},
		},
		{
			name: "user removed from group via user groups save",
			remove: func(t *testing.T, user *record.User, group *record.Group) {
				saveUserGroups(t, adminToken, user.ID, []int64{}, []int64{group.ID})
			},
		},
		{
			name: "user removed from group via group member delete",
			remove: func(t *testing.T, user *record.User, group *record.Group) {
				resp := makeAPIRequest(t, http.MethodDelete,
					appConfig.AuthServer.BaseURL+"/api/v1/admin/groups/"+strconv.FormatInt(group.ID, 10)+"/members/"+strconv.FormatInt(user.ID, 10),
					adminToken, nil)
				_ = resp.Body.Close()
				require.Equal(t, http.StatusOK, resp.StatusCode)
			},
		},
		{
			name: "group deleted",
			remove: func(t *testing.T, _ *record.User, group *record.Group) {
				resp := makeAPIRequest(t, http.MethodDelete,
					appConfig.AuthServer.BaseURL+"/api/v1/admin/groups/"+strconv.FormatInt(group.ID, 10),
					adminToken, nil)
				_ = resp.Body.Close()
				require.Equal(t, http.StatusOK, resp.StatusCode)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			userToken, user, group, _, _ := issueUserTokenThroughGroup(t, adminToken, "openid authserver:manage", []int64{manageID})
			endpoint := appConfig.AuthServer.BaseURL + "/api/v1/admin/users/" + strconv.FormatInt(user.ID, 10) + "/permissions"

			resp := makeAPIRequest(t, http.MethodGet, endpoint, userToken, nil)
			_ = resp.Body.Close()
			require.Equal(t, http.StatusOK, resp.StatusCode)
			assertActive(t, introspector.introspect(t, userToken))

			tc.remove(t, user, group)

			assertAdminAPIRefusesInvalidToken(t, http.MethodGet, endpoint, userToken, nil)
			assertInactive(t, introspector.introspect(t, userToken))
		})
	}
}

func TestAdminTokenLiveness_HeldDirectlyAndThroughGroup(t *testing.T) {
	adminToken, adminClient := createAdminClientWithToken(t)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, adminClient.ID) })
	introspector := authserverAPI(t)
	manageID := authServerPermissionID(t, builtin.ManagePermissionIdentifier)

	userToken, user, group, _, _ := issueUserTokenThroughGroup(t, adminToken, "openid authserver:manage", []int64{manageID})
	// Also grant manage directly so the user holds it two ways.
	directBefore := getUserPermissionIDs(t, adminToken, user.ID)
	withDirectManage := append(append([]int64{}, directBefore...), manageID)
	saveUserPermissions(t, adminToken, user.ID, withDirectManage, directBefore)

	endpoint := appConfig.AuthServer.BaseURL + "/api/v1/admin/users/" + strconv.FormatInt(user.ID, 10) + "/permissions"
	resp := makeAPIRequest(t, http.MethodGet, endpoint, userToken, nil)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assertActive(t, introspector.introspect(t, userToken))

	// Removing the direct permission leaves the group route intact, so the token stays live.
	saveUserPermissions(t, adminToken, user.ID, directBefore, withDirectManage)
	resp = makeAPIRequest(t, http.MethodGet, endpoint, userToken, nil)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assertActive(t, introspector.introspect(t, userToken))

	// Removing the group route too now ends the token.
	saveGroupPermissions(t, adminToken, group.ID, []int64{}, []int64{manageID})
	assertAdminAPIRefusesInvalidToken(t, http.MethodGet, endpoint, userToken, nil)
	assertInactive(t, introspector.introspect(t, userToken))
}

func TestAdminTokenLiveness_TwoAdministrativeScopesOneLost(t *testing.T) {
	adminToken, adminClient := createAdminClientWithToken(t)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, adminClient.ID) })
	introspector := authserverAPI(t)

	manageUsersID := authServerPermissionID(t, builtin.ManageUsersPermissionIdentifier)
	manageClientsID := authServerPermissionID(t, builtin.ManageClientsPermissionIdentifier)
	userToken, user, group, _, _ := issueUserTokenThroughGroup(t, adminToken,
		"openid authserver:manage-users authserver:manage-clients", []int64{manageUsersID, manageClientsID})

	// Control: works on a manage-users route and introspects active.
	usersEndpoint := appConfig.AuthServer.BaseURL + "/api/v1/admin/users/" + strconv.FormatInt(user.ID, 10) + "/permissions"
	resp := makeAPIRequest(t, http.MethodGet, usersEndpoint, userToken, nil)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assertActive(t, introspector.introspect(t, userToken))

	// Lose manage-clients while keeping manage-users: the whole token stops being live.
	saveGroupPermissions(t, adminToken, group.ID, []int64{manageUsersID}, []int64{manageUsersID, manageClientsID})
	assertAdminAPIRefusesInvalidToken(t, http.MethodGet, usersEndpoint, userToken, nil)
	assertInactive(t, introspector.introspect(t, userToken))
}

func TestAdminTokenLiveness_NonAdministrativeTokenEndsWhenPermissionsRemoved(t *testing.T) {
	adminToken, adminClient := createAdminClientWithToken(t)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, adminClient.ID) })
	authIntrospector := authserverAPI(t)

	customResource := createResource(t)
	t.Cleanup(func() { _ = database.DeleteResource(context.Background(), nil, customResource.ID) })
	customPerm := createPermission(t, customResource.ID)
	customIntrospector := createIntrospectingAPI(t, customResource.ResourceIdentifier)
	manageAccountID := authServerPermissionID(t, builtin.ManageAccountPermissionIdentifier)
	scope := "openid authserver:manage-account " + customResource.ResourceIdentifier + ":" + customPerm.PermissionIdentifier

	data, code, _, _ := userTokenResponseWithScope(t, scope, nil)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, code.ClientID) })
	userToken := data["access_token"].(string)
	user := &code.User
	profileURL := appConfig.AuthServer.BaseURL + "/api/v1/account/profile"

	resp := makeAPIRequest(t, http.MethodGet, profileURL, userToken, nil)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assertUserinfoAdmits(t, userToken, user.Subject)
	assertActive(t, authIntrospector.introspect(t, userToken))
	assertActive(t, customIntrospector.introspect(t, userToken))

	// Removing manage-account and the custom permission ends the token everywhere (#969).
	heldBefore := getUserPermissionIDs(t, adminToken, user.ID)
	withoutBoth := withoutID(withoutID(heldBefore, manageAccountID), customPerm.ID)
	saveUserPermissions(t, adminToken, user.ID, withoutBoth, heldBefore)

	assertAdminAPIRefusesInvalidToken(t, http.MethodGet, profileURL, userToken, nil)
	assertUserinfoRefusesTheToken(t, userToken)
	assertInactive(t, authIntrospector.introspect(t, userToken))
	assertInactive(t, customIntrospector.introspect(t, userToken))
}

func TestAdminTokenLiveness_ClientAllowanceSwitch(t *testing.T) {
	adminToken, adminClient := createAdminClientWithToken(t)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, adminClient.ID) })
	introspector := authserverAPI(t)

	data, code, _, _ := userTokenResponseWithScope(t, "openid authserver:manage", nil)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, code.ClientID) })
	userToken := data["access_token"].(string)
	endpoint := appConfig.AuthServer.BaseURL + "/api/v1/admin/users/" + strconv.FormatInt(code.UserID, 10) + "/permissions"

	// Control: works and introspects active while client is allowed.
	resp := makeAPIRequest(t, http.MethodGet, endpoint, userToken, nil)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assertActive(t, introspector.introspect(t, userToken))

	// Turn off the client's administrative scopes allowance via the Admin API.
	allowedFalse := false
	resp, _ = putAdministrativeScopes(t, adminToken, code.ClientID, api.UpdateClientAdministrativeScopesRequest{Allowed: &allowedFalse})
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)

	// Token is refused and inactive though the user still holds authserver:manage.
	assertAdminAPIRefusesInvalidToken(t, http.MethodGet, endpoint, userToken, nil)
	assertInactive(t, introspector.introspect(t, userToken))
	assert.Contains(t, getUserPermissionIDs(t, adminToken, code.UserID), authServerPermissionID(t, builtin.ManagePermissionIdentifier))

	// Turning the switch back on before expiry makes the token live again.
	allowedTrue := true
	resp, _ = putAdministrativeScopes(t, adminToken, code.ClientID, api.UpdateClientAdministrativeScopesRequest{Allowed: &allowedTrue})
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)

	resp = makeAPIRequest(t, http.MethodGet, endpoint, userToken, nil)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assertActive(t, introspector.introspect(t, userToken))

	// A client credentials token is not judged by the allowance switch: adminClient has
	// AdministrativeScopesAllowed == false and its own token still works.
	require.False(t, adminClient.AdministrativeScopesAllowed)
	resp = makeAPIRequest(t, http.MethodGet, endpoint, adminToken, nil)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
}

func TestAdminTokenLiveness_RevocationDuringRefusalStaysFinal(t *testing.T) {
	adminToken, adminClient := createAdminClientWithToken(t)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, adminClient.ID) })
	introspector := authserverAPI(t)
	manageID := authServerPermissionID(t, builtin.ManagePermissionIdentifier)

	data, code, _, clientSecret := userTokenResponseWithScope(t, "openid authserver:manage", nil)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, code.ClientID) })
	userToken := data["access_token"].(string)
	require.Contains(t, decodeJWTPayload(t, userToken), "grant_id")
	endpoint := appConfig.AuthServer.BaseURL + "/api/v1/admin/users/" + strconv.FormatInt(code.UserID, 10) + "/permissions"

	// Another client, for the ownership refusal check.
	otherSecret := fake.LetterN(32)
	_, otherCode := createAuthCode(t, otherSecret, "openid")
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, otherCode.ClientID) })

	// Control: live before removal.
	resp := makeAPIRequest(t, http.MethodGet, endpoint, userToken, nil)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assertActive(t, introspector.introspect(t, userToken))

	// Remove authserver:manage via Admin API.
	heldBefore := getUserPermissionIDs(t, adminToken, code.UserID)
	withoutManage := withoutID(heldBefore, manageID)
	saveUserPermissions(t, adminToken, code.UserID, withoutManage, heldBefore)
	assertAdminAPIRefusesInvalidToken(t, http.MethodGet, endpoint, userToken, nil)
	assertInactive(t, introspector.introspect(t, userToken))

	// Another client trying to revoke during the refusal still meets 400 invalid_grant.
	otherAnswer := postRevoke(t, revokeRequest{form: url.Values{
		"token":         {userToken},
		"client_id":     {otherCode.Client.ClientIdentifier},
		"client_secret": {otherSecret},
	}})
	assertRevokeError(t, otherAnswer, http.StatusBadRequest, "invalid_grant", "The token was issued to another client.")

	// The token's own client revokes it during the refusal: the grant is ended.
	revokeAs(t, code.Client.ClientIdentifier, clientSecret, userToken)

	// Restoring authserver:manage afterwards leaves the token refused and inactive.
	saveUserPermissions(t, adminToken, code.UserID, heldBefore, withoutManage)
	assertAdminAPIRefusesInvalidToken(t, http.MethodGet, endpoint, userToken, nil)
	assertInactive(t, introspector.introspect(t, userToken))
}

func TestAdminTokenLiveness_ClientPermissionRemovedAndRestored(t *testing.T) {
	requireDatabaseAuditLogs(t)
	adminToken, adminClient := createAdminClientWithToken(t)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, adminClient.ID) })
	introspector := authserverAPI(t)

	manageID := authServerPermissionID(t, builtin.ManagePermissionIdentifier)
	clientToken, client, _ := issueClientCredentialsToken(t, adminToken,
		builtin.AuthServerResourceIdentifier+":"+builtin.ManagePermissionIdentifier, []int64{manageID})
	require.False(t, client.AdministrativeScopesAllowed, "client credentials token is not judged by the allowance switch")

	clientPermsPath := "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10) + "/permissions"
	clientPermsURL := appConfig.AuthServer.BaseURL + clientPermsPath

	// Control: works at the Admin API and introspects active.
	resp := makeAPIRequest(t, http.MethodGet, clientPermsURL, clientToken, nil)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assertActive(t, introspector.introspect(t, clientToken))

	// Independent administrator removes authserver:manage through the Admin API's save.
	heldBefore := getClientPermissionIDs(t, adminToken, client.ID)
	withoutManage := withoutID(heldBefore, manageID)
	saveClientPermissions(t, adminToken, client.ID, withoutManage, heldBefore)

	// Client's old token is refused on reads and writes (with no audit entry for the refusal) and
	// introspects inactive, while the independent administrator keeps working.
	assertAdminAPIRefusesInvalidToken(t, http.MethodGet, clientPermsURL, clientToken, nil)
	refusedResp, refusedRequestID := putPermissions(t, clientToken, clientPermsPath,
		append(append([]int64{}, withoutManage...), manageID), withoutManage)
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
		"a bearer refusal for lost client administrative permission writes no audit entry")

	assertInactive(t, introspector.introspect(t, clientToken))
	assert.NotContains(t, getClientPermissionIDs(t, adminToken, client.ID), manageID, "demoted client did not grant manage back")

	// Restoring authserver:manage before expiry makes the client's token live again.
	saveClientPermissions(t, adminToken, client.ID, heldBefore, withoutManage)
	resp = makeAPIRequest(t, http.MethodGet, clientPermsURL, clientToken, nil)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assertActive(t, introspector.introspect(t, clientToken))
}

func TestAdminTokenLiveness_ClientBrowserSessionsRemovedAndRestored(t *testing.T) {
	adminToken, adminClient := createAdminClientWithToken(t)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, adminClient.ID) })
	introspector := authserverAPI(t)

	browserSessionsID := authServerPermissionID(t, builtin.BrowserSessionsPermissionIdentifier)
	clientToken, client, _ := issueClientCredentialsToken(t, adminToken,
		builtin.AuthServerResourceIdentifier+":"+builtin.BrowserSessionsPermissionIdentifier, []int64{browserSessionsID})

	// Control: admitted at the console's session store and active at introspection.
	assertSessionsAdmitToken(t, clientToken)
	assertActive(t, introspector.introspect(t, clientToken))

	// Remove browser-sessions through the Admin API's save.
	saveClientPermissions(t, adminToken, client.ID, []int64{}, []int64{browserSessionsID})
	assertSessionsRefuseToken(t, clientToken)
	assertInactive(t, introspector.introspect(t, clientToken))

	// Restoring browser-sessions makes the token live again.
	saveClientPermissions(t, adminToken, client.ID, []int64{browserSessionsID}, []int64{})
	assertSessionsAdmitToken(t, clientToken)
	assertActive(t, introspector.introspect(t, clientToken))
}

func TestAdminTokenLiveness_ClientTwoAdministrativeScopesOneLost(t *testing.T) {
	adminToken, adminClient := createAdminClientWithToken(t)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, adminClient.ID) })
	introspector := authserverAPI(t)

	manageUsersID := authServerPermissionID(t, builtin.ManageUsersPermissionIdentifier)
	manageClientsID := authServerPermissionID(t, builtin.ManageClientsPermissionIdentifier)
	scope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManageUsersPermissionIdentifier + " " +
		builtin.AuthServerResourceIdentifier + ":" + builtin.ManageClientsPermissionIdentifier
	clientToken, client, _ := issueClientCredentialsToken(t, adminToken, scope, []int64{manageUsersID, manageClientsID})

	usersEndpoint := appConfig.AuthServer.BaseURL + "/api/v1/admin/users/search"
	resp := makeAPIRequest(t, http.MethodGet, usersEndpoint, clientToken, nil)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assertActive(t, introspector.introspect(t, clientToken))

	// Lose manage-clients while keeping manage-users: the whole token stops being live.
	saveClientPermissions(t, adminToken, client.ID, []int64{manageUsersID}, []int64{manageUsersID, manageClientsID})
	assertAdminAPIRefusesInvalidToken(t, http.MethodGet, usersEndpoint, clientToken, nil)
	assertInactive(t, introspector.introspect(t, clientToken))
}

func TestAdminTokenLiveness_ClientPermissionsEndTokenWhenRemoved(t *testing.T) {
	adminToken, adminClient := createAdminClientWithToken(t)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, adminClient.ID) })
	authIntrospector := authserverAPI(t)

	customResource := createResource(t)
	t.Cleanup(func() { _ = database.DeleteResource(context.Background(), nil, customResource.ID) })
	customPerm := createPermission(t, customResource.ID)
	customScope := customResource.ResourceIdentifier + ":" + customPerm.PermissionIdentifier
	customIntrospector := createIntrospectingAPI(t, customResource.ResourceIdentifier)

	t.Run("non-administrative client token ends when its permission is removed", func(t *testing.T) {
		clientToken, client, _ := issueClientCredentialsToken(t, adminToken, customScope, []int64{customPerm.ID})
		assertActive(t, customIntrospector.introspect(t, clientToken))

		saveClientPermissions(t, adminToken, client.ID, []int64{}, []int64{customPerm.ID})
		assertInactive(t, customIntrospector.introspect(t, clientToken))
	})

	t.Run("administrative client token ends when a custom permission it carries is removed", func(t *testing.T) {
		manageUsersID := authServerPermissionID(t, builtin.ManageUsersPermissionIdentifier)
		scope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManageUsersPermissionIdentifier + " " + customScope
		clientToken, client, _ := issueClientCredentialsToken(t, adminToken, scope, []int64{manageUsersID, customPerm.ID})

		usersEndpoint := appConfig.AuthServer.BaseURL + "/api/v1/admin/users/search"
		resp := makeAPIRequest(t, http.MethodGet, usersEndpoint, clientToken, nil)
		_ = resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode)
		assertActive(t, authIntrospector.introspect(t, clientToken))
		assertActive(t, customIntrospector.introspect(t, clientToken))

		// Remove the custom permission while keeping authserver:manage-users: the whole token ends.
		saveClientPermissions(t, adminToken, client.ID, []int64{manageUsersID}, []int64{manageUsersID, customPerm.ID})
		assertAdminAPIRefusesInvalidToken(t, http.MethodGet, usersEndpoint, clientToken, nil)
		assertInactive(t, authIntrospector.introspect(t, clientToken))
		assertInactive(t, customIntrospector.introspect(t, clientToken))
	})
}

func TestAdminTokenLiveness_ClientRevocationDuringRefusalStaysFinal(t *testing.T) {
	adminToken, adminClient := createAdminClientWithToken(t)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, adminClient.ID) })
	introspector := authserverAPI(t)

	manageID := authServerPermissionID(t, builtin.ManagePermissionIdentifier)
	clientToken, client, clientSecret := issueClientCredentialsToken(t, adminToken,
		builtin.AuthServerResourceIdentifier+":"+builtin.ManagePermissionIdentifier, []int64{manageID})
	payload := decodeJWTPayload(t, clientToken)
	require.NotContains(t, payload, "grant_id", "client credentials token has no grant")
	require.NotEmpty(t, payload["jti"])
	endpoint := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10) + "/permissions"

	// Another client, for the ownership refusal check.
	otherClient, otherSecret := createClientWithSecret(t, func(*record.Client) {})
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, otherClient.ID) })

	// Control: live before removal.
	resp := makeAPIRequest(t, http.MethodGet, endpoint, clientToken, nil)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assertActive(t, introspector.introspect(t, clientToken))

	// Remove authserver:manage via Admin API.
	saveClientPermissions(t, adminToken, client.ID, []int64{}, []int64{manageID})
	assertAdminAPIRefusesInvalidToken(t, http.MethodGet, endpoint, clientToken, nil)
	assertInactive(t, introspector.introspect(t, clientToken))

	// Another client trying to revoke during the refusal still meets 400 invalid_grant.
	otherAnswer := postRevoke(t, revokeRequest{form: url.Values{
		"token":         {clientToken},
		"client_id":     {otherClient.ClientIdentifier},
		"client_secret": {otherSecret},
	}})
	assertRevokeError(t, otherAnswer, http.StatusBadRequest, "invalid_grant", "The token was issued to another client.")

	// The token's own client revokes it during the refusal: its jti is stored.
	revokeAs(t, client.ClientIdentifier, clientSecret, clientToken)

	// Restoring authserver:manage afterwards leaves the token refused and inactive.
	saveClientPermissions(t, adminToken, client.ID, []int64{manageID}, []int64{})
	assertAdminAPIRefusesInvalidToken(t, http.MethodGet, endpoint, clientToken, nil)
	assertInactive(t, introspector.introspect(t, clientToken))
}
