package integration

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A user's access token stops being live the moment the user lacks any resource:permission scope
// the token carries: custom resource permissions, authserver:manage-account, operator-added
// authserver permissions, or administrative scopes (#969 decisions 1 to 4 and 6).
//
// Each test removes the permission through the Admin API with an independent administrator's
// token, proves the held token worked and introspected active before the removal, and proves it
// is refused 401 invalid_token ("The access token is invalid.") and introspected {"active": false}
// afterwards.

func TestUserTokenPermissionLiveness_CustomPermissionRemovedAndRestored(t *testing.T) {
	adminToken, adminClient := createAdminClientWithToken(t)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, adminClient.ID) })

	customResource := createResource(t)
	t.Cleanup(func() { _ = database.DeleteResource(context.Background(), nil, customResource.ID) })
	customPerm := createPermission(t, customResource.ID)
	scope := "openid " + customResource.ResourceIdentifier + ":" + customPerm.PermissionIdentifier
	introspector := createIntrospectingAPI(t, customResource.ResourceIdentifier)

	data, code, _, _ := userTokenResponseWithScope(t, scope, nil)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, code.ClientID) })
	userToken := data["access_token"].(string)
	user := &code.User

	// Control: works at /userinfo and introspects active.
	assertUserinfoAdmits(t, userToken, user.Subject)
	assertActive(t, introspector.introspect(t, userToken))

	// Remove the custom permission via the Admin API.
	heldBefore := getUserPermissionIDs(t, adminToken, user.ID)
	withoutCustom := withoutID(heldBefore, customPerm.ID)
	saveUserPermissions(t, adminToken, user.ID, withoutCustom, heldBefore)

	assertUserinfoRefusesTheToken(t, userToken)
	assertInactive(t, introspector.introspect(t, userToken))

	// Granting the permission back before expiry makes the token live again.
	saveUserPermissions(t, adminToken, user.ID, heldBefore, withoutCustom)
	assertUserinfoAdmits(t, userToken, user.Subject)
	assertActive(t, introspector.introspect(t, userToken))
}

func TestUserTokenPermissionLiveness_LostViaGroupRoutes(t *testing.T) {
	adminToken, adminClient := createAdminClientWithToken(t)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, adminClient.ID) })

	customResource := createResource(t)
	t.Cleanup(func() { _ = database.DeleteResource(context.Background(), nil, customResource.ID) })
	customPerm := createPermission(t, customResource.ID)
	scope := "openid " + customResource.ResourceIdentifier + ":" + customPerm.PermissionIdentifier
	introspector := createIntrospectingAPI(t, customResource.ResourceIdentifier)

	cases := []struct {
		name   string
		remove func(t *testing.T, user *record.User, group *record.Group)
	}{
		{
			name: "permission removed from group",
			remove: func(t *testing.T, _ *record.User, group *record.Group) {
				saveGroupPermissions(t, adminToken, group.ID, []int64{}, []int64{customPerm.ID})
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
			userToken, user, group, _, _ := issueUserTokenThroughGroup(t, adminToken, scope, []int64{customPerm.ID})

			assertUserinfoAdmits(t, userToken, user.Subject)
			assertActive(t, introspector.introspect(t, userToken))

			tc.remove(t, user, group)

			assertUserinfoRefusesTheToken(t, userToken)
			assertInactive(t, introspector.introspect(t, userToken))
		})
	}
}

func TestUserTokenPermissionLiveness_HeldDirectlyAndThroughGroup(t *testing.T) {
	adminToken, adminClient := createAdminClientWithToken(t)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, adminClient.ID) })

	customResource := createResource(t)
	t.Cleanup(func() { _ = database.DeleteResource(context.Background(), nil, customResource.ID) })
	customPerm := createPermission(t, customResource.ID)
	scope := "openid " + customResource.ResourceIdentifier + ":" + customPerm.PermissionIdentifier
	introspector := createIntrospectingAPI(t, customResource.ResourceIdentifier)

	userToken, user, group, _, _ := issueUserTokenThroughGroup(t, adminToken, scope, []int64{customPerm.ID})
	// Also grant directly so the user holds the permission two ways.
	directBefore := getUserPermissionIDs(t, adminToken, user.ID)
	withDirect := append(append([]int64{}, directBefore...), customPerm.ID)
	saveUserPermissions(t, adminToken, user.ID, withDirect, directBefore)

	assertUserinfoAdmits(t, userToken, user.Subject)
	assertActive(t, introspector.introspect(t, userToken))

	// Removing the direct permission leaves the group grant intact, so the token stays live.
	saveUserPermissions(t, adminToken, user.ID, directBefore, withDirect)
	assertUserinfoAdmits(t, userToken, user.Subject)
	assertActive(t, introspector.introspect(t, userToken))

	// Removing the group permission too now ends the token.
	saveGroupPermissions(t, adminToken, group.ID, []int64{}, []int64{customPerm.ID})
	assertUserinfoRefusesTheToken(t, userToken)
	assertInactive(t, introspector.introspect(t, userToken))
}

func TestUserTokenPermissionLiveness_TwoResourcesOnePermissionLost(t *testing.T) {
	adminToken, adminClient := createAdminClientWithToken(t)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, adminClient.ID) })

	resourceA := createResource(t)
	t.Cleanup(func() { _ = database.DeleteResource(context.Background(), nil, resourceA.ID) })
	permA := createPermission(t, resourceA.ID)

	resourceB := createResource(t)
	t.Cleanup(func() { _ = database.DeleteResource(context.Background(), nil, resourceB.ID) })
	permB := createPermission(t, resourceB.ID)

	introspectorA := createIntrospectingAPI(t, resourceA.ResourceIdentifier)
	introspectorB := createIntrospectingAPI(t, resourceB.ResourceIdentifier)

	scope := "openid " + resourceA.ResourceIdentifier + ":" + permA.PermissionIdentifier + " " +
		resourceB.ResourceIdentifier + ":" + permB.PermissionIdentifier
	data, code, _, _ := userTokenResponseWithScope(t, scope, nil)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, code.ClientID) })
	userToken := data["access_token"].(string)
	user := &code.User

	assertUserinfoAdmits(t, userToken, user.Subject)
	assertActive(t, introspectorA.introspect(t, userToken))
	assertActive(t, introspectorB.introspect(t, userToken))

	// Remove permB while keeping permA: the whole token ends for both resources' introspectors.
	heldBefore := getUserPermissionIDs(t, adminToken, user.ID)
	withoutB := withoutID(heldBefore, permB.ID)
	saveUserPermissions(t, adminToken, user.ID, withoutB, heldBefore)

	assertUserinfoRefusesTheToken(t, userToken)
	assertInactive(t, introspectorA.introspect(t, userToken))
	assertInactive(t, introspectorB.introspect(t, userToken))
}

func TestUserTokenPermissionLiveness_ManageAccountRemovedAndRestored(t *testing.T) {
	requireDatabaseAuditLogs(t)
	adminToken, adminClient := createAdminClientWithToken(t)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, adminClient.ID) })
	introspector := authserverAPI(t)

	manageAccountID := authServerPermissionID(t, builtin.ManageAccountPermissionIdentifier)
	data, code, _, _ := userTokenResponseWithScope(t, "openid authserver:manage-account", nil)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, code.ClientID) })
	userToken := data["access_token"].(string)
	user := &code.User
	profileURL := appConfig.AuthServer.BaseURL + "/api/v1/account/profile"

	// Control: Account API, /userinfo, and introspection all admit the token.
	resp := makeAPIRequest(t, http.MethodGet, profileURL, userToken, nil)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assertUserinfoAdmits(t, userToken, user.Subject)
	assertActive(t, introspector.introspect(t, userToken))

	// Remove authserver:manage-account via the Admin API.
	heldBefore := getUserPermissionIDs(t, adminToken, user.ID)
	withoutManageAccount := withoutID(heldBefore, manageAccountID)
	saveUserPermissions(t, adminToken, user.ID, withoutManageAccount, heldBefore)

	// Refused at Account API (with no audit entry), refused at /userinfo, inactive at introspection.
	refusedRequestID := "perm-refusal-" + fake.LetterN(16)
	refusedReq, err := http.NewRequest(http.MethodGet, profileURL, nil)
	require.NoError(t, err)
	refusedReq.Header.Set("Authorization", "Bearer "+userToken)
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
		"a bearer refusal for lost manage-account writes no audit entry")

	assertUserinfoRefusesTheToken(t, userToken)
	assertInactive(t, introspector.introspect(t, userToken))

	// Restoring authserver:manage-account before expiry makes the token work again.
	saveUserPermissions(t, adminToken, user.ID, heldBefore, withoutManageAccount)
	resp = makeAPIRequest(t, http.MethodGet, profileURL, userToken, nil)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assertUserinfoAdmits(t, userToken, user.Subject)
	assertActive(t, introspector.introspect(t, userToken))
}

func TestUserTokenPermissionLiveness_OperatorAddedAuthServerPermissionRemoved(t *testing.T) {
	adminToken, adminClient := createAdminClientWithToken(t)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, adminClient.ID) })
	introspector := authserverAPI(t)

	authServerRes, err := database.GetResourceByResourceIdentifier(context.Background(), nil, builtin.AuthServerResourceIdentifier)
	require.NoError(t, err)
	require.NotNil(t, authServerRes)

	customPerm := createTestPermission(t, authServerRes.ID, "custom-"+fake.LetterN(8), "Operator-added authserver permission")
	t.Cleanup(func() { _ = database.DeletePermission(context.Background(), nil, customPerm.ID) })

	scope := "openid " + builtin.AuthServerResourceIdentifier + ":" + customPerm.PermissionIdentifier
	data, code, _, _ := userTokenResponseWithScope(t, scope, nil)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, code.ClientID) })
	userToken := data["access_token"].(string)
	user := &code.User

	assertUserinfoAdmits(t, userToken, user.Subject)
	assertActive(t, introspector.introspect(t, userToken))

	heldBefore := getUserPermissionIDs(t, adminToken, user.ID)
	withoutCustom := withoutID(heldBefore, customPerm.ID)
	saveUserPermissions(t, adminToken, user.ID, withoutCustom, heldBefore)

	assertUserinfoRefusesTheToken(t, userToken)
	assertInactive(t, introspector.introspect(t, userToken))
}

func TestUserTokenPermissionLiveness_PermissionDeletedFromResource(t *testing.T) {
	adminToken, adminClient := createAdminClientWithToken(t)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, adminClient.ID) })

	customResource := createResource(t)
	t.Cleanup(func() { _ = database.DeleteResource(context.Background(), nil, customResource.ID) })
	keepPerm := createTestPermission(t, customResource.ID, "keep", "Keep permission")
	dropPerm := createTestPermission(t, customResource.ID, "drop", "Drop permission")
	introspector := createIntrospectingAPI(t, customResource.ResourceIdentifier)

	scope := "openid " + customResource.ResourceIdentifier + ":" + dropPerm.PermissionIdentifier
	data, code, _, _ := userTokenResponseWithScope(t, scope, nil)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, code.ClientID) })
	userToken := data["access_token"].(string)
	user := &code.User

	assertUserinfoAdmits(t, userToken, user.Subject)
	assertActive(t, introspector.introspect(t, userToken))

	// Delete dropPerm from the resource via the Admin API.
	updateReq := api.UpdateResourcePermissionsRequest{
		Permissions: []api.ResourcePermissionUpsert{
			{ID: keepPerm.ID, PermissionIdentifier: keepPerm.PermissionIdentifier, Description: keepPerm.Description},
		},
		ExpectedPermissions: storedPermissionEntries(t, customResource.ID),
	}
	resp := makeAPIRequest(t, http.MethodPut,
		appConfig.AuthServer.BaseURL+"/api/v1/admin/resources/"+strconv.FormatInt(customResource.ID, 10)+"/permissions",
		adminToken, updateReq)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)

	assertUserinfoRefusesTheToken(t, userToken)
	assertInactive(t, introspector.introspect(t, userToken))
}

func TestUserTokenPermissionLiveness_NarrowerRefreshAfterLoss(t *testing.T) {
	adminToken, adminClient := createAdminClientWithToken(t)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, adminClient.ID) })

	customResource := createResource(t)
	t.Cleanup(func() { _ = database.DeleteResource(context.Background(), nil, customResource.ID) })
	permKeep := createTestPermission(t, customResource.ID, "read", "Read")
	permLose := createTestPermission(t, customResource.ID, "write", "Write")
	introspector := createIntrospectingAPI(t, customResource.ResourceIdentifier)

	keepScope := "openid " + customResource.ResourceIdentifier + ":" + permKeep.PermissionIdentifier
	fullScope := keepScope + " " + customResource.ResourceIdentifier + ":" + permLose.PermissionIdentifier
	data, code, httpClient, clientSecret := userTokenResponseWithScope(t, fullScope, nil)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, code.ClientID) })
	oldAccessToken := data["access_token"].(string)
	refreshTokenStr := data["refresh_token"].(string)
	require.NotEmpty(t, refreshTokenStr)
	user := &code.User

	// Control: old access token works and introspects active.
	assertUserinfoAdmits(t, oldAccessToken, user.Subject)
	assertActive(t, introspector.introspect(t, oldAccessToken))

	// Remove permLose via Admin API.
	heldBefore := getUserPermissionIDs(t, adminToken, user.ID)
	withoutLose := withoutID(heldBefore, permLose.ID)
	saveUserPermissions(t, adminToken, user.ID, withoutLose, heldBefore)

	assertUserinfoRefusesTheToken(t, oldAccessToken)
	assertInactive(t, introspector.introspect(t, oldAccessToken))

	// Refreshing without narrowing is refused invalid_grant without spending the refresh token.
	tokenEndpoint := appConfig.AuthServer.BaseURL + "/auth/token/"
	refusedRefresh := postToTokenEndpoint(t, httpClient, tokenEndpoint, url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {code.Client.ClientIdentifier},
		"client_secret": {clientSecret},
		"refresh_token": {refreshTokenStr},
	})
	assert.Equal(t, "invalid_grant", refusedRefresh["error"])

	// Refreshing with the narrower scope the user still holds succeeds and returns a working token.
	narrowRefresh := postToTokenEndpoint(t, httpClient, tokenEndpoint, url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {code.Client.ClientIdentifier},
		"client_secret": {clientSecret},
		"refresh_token": {refreshTokenStr},
		"scope":         {keepScope},
	})
	newAccessToken, ok := narrowRefresh["access_token"].(string)
	require.True(t, ok, "narrower refresh should return a new access token: %v", narrowRefresh)
	require.NotEmpty(t, newAccessToken)

	assertUserinfoAdmits(t, newAccessToken, user.Subject)
	assertActive(t, introspector.introspect(t, newAccessToken))

	// The older access token issued before the loss stays refused and inactive.
	assertUserinfoRefusesTheToken(t, oldAccessToken)
	assertInactive(t, introspector.introspect(t, oldAccessToken))
}

func TestUserTokenPermissionLiveness_OIDCOnlyAndUnrelatedPermissionUnaffected(t *testing.T) {
	adminToken, adminClient := createAdminClientWithToken(t)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, adminClient.ID) })
	authIntrospector := authserverAPI(t)

	t.Run("OIDC-only token stays live after user loses permissions", func(t *testing.T) {
		data, code, _, _ := userTokenResponseWithScope(t, "openid profile", nil)
		t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, code.ClientID) })
		userToken := data["access_token"].(string)
		user := &code.User

		assertUserinfoAdmits(t, userToken, user.Subject)
		assertActive(t, authIntrospector.introspect(t, userToken))

		heldBefore := getUserPermissionIDs(t, adminToken, user.ID)
		saveUserPermissions(t, adminToken, user.ID, []int64{}, heldBefore)

		assertUserinfoAdmits(t, userToken, user.Subject)
		assertActive(t, authIntrospector.introspect(t, userToken))
	})

	t.Run("losing a permission the token does not carry leaves the token live", func(t *testing.T) {
		customResource := createResource(t)
		t.Cleanup(func() { _ = database.DeleteResource(context.Background(), nil, customResource.ID) })
		carriedPerm := createTestPermission(t, customResource.ID, "read", "Read")
		extraPerm := createTestPermission(t, customResource.ID, "write", "Write")
		introspector := createIntrospectingAPI(t, customResource.ResourceIdentifier)

		scope := "openid " + customResource.ResourceIdentifier + ":" + carriedPerm.PermissionIdentifier
		data, code, _, _ := userTokenResponseWithScope(t, scope, nil)
		t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, code.ClientID) })
		userToken := data["access_token"].(string)
		user := &code.User

		// Grant the extra permission and then remove it.
		heldBefore := getUserPermissionIDs(t, adminToken, user.ID)
		withExtra := append(append([]int64{}, heldBefore...), extraPerm.ID)
		saveUserPermissions(t, adminToken, user.ID, withExtra, heldBefore)
		saveUserPermissions(t, adminToken, user.ID, heldBefore, withExtra)

		assertUserinfoAdmits(t, userToken, user.Subject)
		assertActive(t, introspector.introspect(t, userToken))
	})
}

func TestUserTokenPermissionLiveness_RevocationDuringNonAdminPermissionRefusalStaysFinal(t *testing.T) {
	adminToken, adminClient := createAdminClientWithToken(t)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, adminClient.ID) })

	customResource := createResource(t)
	t.Cleanup(func() { _ = database.DeleteResource(context.Background(), nil, customResource.ID) })
	customPerm := createPermission(t, customResource.ID)
	introspector := createIntrospectingAPI(t, customResource.ResourceIdentifier)

	scope := "openid " + customResource.ResourceIdentifier + ":" + customPerm.PermissionIdentifier
	data, code, _, clientSecret := userTokenResponseWithScope(t, scope, nil)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, code.ClientID) })
	userToken := data["access_token"].(string)
	require.Contains(t, decodeJWTPayload(t, userToken), "grant_id")
	user := &code.User

	// Another client, for the ownership refusal check.
	otherSecret := fake.LetterN(32)
	_, otherCode := createAuthCode(t, otherSecret, "openid")
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, otherCode.ClientID) })

	// Control: live before removal.
	assertUserinfoAdmits(t, userToken, user.Subject)
	assertActive(t, introspector.introspect(t, userToken))

	// Remove the custom permission via Admin API.
	heldBefore := getUserPermissionIDs(t, adminToken, user.ID)
	withoutCustom := withoutID(heldBefore, customPerm.ID)
	saveUserPermissions(t, adminToken, user.ID, withoutCustom, heldBefore)
	assertUserinfoRefusesTheToken(t, userToken)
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

	// Granting the permission back afterwards leaves the token refused and inactive.
	saveUserPermissions(t, adminToken, user.ID, heldBefore, withoutCustom)
	assertUserinfoRefusesTheToken(t, userToken)
	assertInactive(t, introspector.introspect(t, userToken))
}
