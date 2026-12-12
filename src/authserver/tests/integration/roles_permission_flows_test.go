package integration

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// createTestRoleWithPermissions creates an enabled, all-clients-visible role holding permIDs and
// registers cleanup.
func createTestRoleWithPermissions(t *testing.T, permIDs ...int64) *record.Role {
	t.Helper()
	ctx := context.Background()
	role := &record.Role{
		RoleIdentifier:       "role-" + fake.LetterN(8),
		Description:          "Integration test role",
		IncludeInIDToken:     true,
		IncludeInAccessToken: true,
		VisibleToAllClients:  true,
	}
	require.NoError(t, database.CreateRole(ctx, nil, role))
	t.Cleanup(func() { _ = database.DeleteRole(context.Background(), nil, role.ID) })

	for _, permID := range permIDs {
		require.NoError(t, database.CreateRolePermission(ctx, nil, &record.RolePermission{
			RoleID:       role.ID,
			PermissionID: permID,
		}))
	}
	return role
}

func fetchUserinfoClaims(t *testing.T, accessToken string) map[string]interface{} {
	t.Helper()
	resp := userinfoGet(t, accessToken)
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode, "GET /userinfo: %s", string(body))
	var claims map[string]interface{}
	require.NoError(t, json.Unmarshal(body, &claims))
	return claims
}

func toStringSlice(t *testing.T, raw interface{}) []string {
	t.Helper()
	arr, ok := raw.([]interface{})
	require.True(t, ok, "expected JSON array, got %T (%v)", raw, raw)
	out := make([]string, len(arr))
	for i, v := range arr {
		s, ok := v.(string)
		require.True(t, ok, "expected string element at %d, got %T", i, v)
		out[i] = s
	}
	return out
}

func signInForClient(t *testing.T, client *record.Client, redirectURI string, user *record.User, password string, scope string, approveConsent bool) (*http.Client, *record.Code) {
	t.Helper()
	httpClient := createHTTPClient(t)
	requestCodeChallenge := oauth.GeneratePKCECodeChallenge(testCodeVerifier)
	requestState := fake.LetterN(8)
	requestNonce := fake.LetterN(8)

	destURL := appConfig.AuthServer.BaseURL + "/auth/authorize/?client_id=" + client.ClientIdentifier +
		"&redirect_uri=" + url.QueryEscape(redirectURI) +
		"&response_type=code" +
		"&code_challenge_method=S256" +
		"&code_challenge=" + requestCodeChallenge +
		"&scope=" + url.QueryEscape(scope) +
		"&state=" + requestState +
		"&nonce=" + requestNonce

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

	if approveConsent {
		redirectLocation = assertRedirect(t, resp, "/auth/consent")
		resp = loadPage(t, httpClient, redirectLocation)
		defer func(r *http.Response) { _ = r.Body.Close() }(resp)

		n := len(strings.Fields(scope))
		indices := make([]int, n)
		for i := range indices {
			indices[i] = i
		}
		resp = postConsent(t, httpClient, redirectLocation, resp, indices)
		defer func(r *http.Response) { _ = r.Body.Close() }(resp)
	}

	redirectLocation = assertRedirect(t, resp, "/auth/issue")
	resp = loadPage(t, httpClient, redirectLocation)
	defer func() { _ = resp.Body.Close() }()

	codeVal, stateVal := getCodeAndStateFromURL(t, resp)
	assert.Equal(t, requestState, stateVal)

	code := loadCodeFromDatabase(t, codeVal)
	code.Code = codeVal
	return httpClient, code
}

func createTestUserWithPassword(t *testing.T) (*record.User, string) {
	t.Helper()
	password := fake.Password(12)
	user := &record.User{
		Subject:      fake.UUID(),
		Enabled:      true,
		Email:        fake.Email(),
		GivenName:    fake.FirstName(),
		PasswordHash: hashTestPassword(t, password),
	}
	require.NoError(t, database.CreateUser(context.Background(), nil, user))
	t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, user.ID) })
	return user, password
}

// TestRolePermissions_SignInAndRefresh verifies that permissions granted through a user's direct
// role and through a group's role are carried across sign-in (scope requested at authorization),
// refresh without scope (keeping the stored scope), and refresh with a narrower subset (#1116
// decisions 6 and 7).
func TestRolePermissions_SignInAndRefresh(t *testing.T) {
	ctx := context.Background()

	res := createResource(t)
	t.Cleanup(func() { _ = database.DeleteResource(context.Background(), nil, res.ID) })
	permRead := createTestPermission(t, res.ID, "read", "Read")
	permWrite := createTestPermission(t, res.ID, "write", "Write")
	permAdmin := createTestPermission(t, res.ID, "admin", "Admin")

	readScope := res.ResourceIdentifier + ":" + permRead.PermissionIdentifier
	writeScope := res.ResourceIdentifier + ":" + permWrite.PermissionIdentifier
	adminScope := res.ResourceIdentifier + ":" + permAdmin.PermissionIdentifier

	directRole := createTestRoleWithPermissions(t, permRead.ID)
	groupRole := createTestRoleWithPermissions(t, permWrite.ID)

	group := &record.Group{GroupIdentifier: "grp-" + fake.LetterN(8), Description: "Role group"}
	require.NoError(t, database.CreateGroup(ctx, nil, group))
	t.Cleanup(func() { _ = database.DeleteGroup(context.Background(), nil, group.ID) })
	require.NoError(t, database.CreateGroupRole(ctx, nil, &record.GroupRole{
		GroupID: group.ID,
		RoleID:  groupRole.ID,
	}))

	user, password := createTestUserWithPassword(t)
	require.NoError(t, database.CreateUserRole(ctx, nil, &record.UserRole{
		UserID: user.ID,
		RoleID: directRole.ID,
	}))
	require.NoError(t, database.CreateUserGroup(ctx, nil, &record.UserGroup{
		UserID:  user.ID,
		GroupID: group.ID,
	}))

	// Request both role-granted scopes alongside an unheld scope: held ones stay, unheld is dropped.
	clientSecret := fake.LetterN(32)
	requestedScope := "openid " + readScope + " " + writeScope + " " + adminScope
	httpClient, code := createAuthCode(t, clientSecret, requestedScope, authCodeOptions{
		user:         user,
		userPassword: password,
	})
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, code.ClientID) })

	tokens := redeemCode(t, httpClient, code, clientSecret)
	accessToken, ok := tokens["access_token"].(string)
	require.True(t, ok, "code exchange should return an access token: %v", tokens)
	refreshToken, ok := tokens["refresh_token"].(string)
	require.True(t, ok, "code exchange should return a refresh token: %v", tokens)

	wantFullScope := "openid " + readScope + " " + writeScope
	assert.Equal(t, wantFullScope, tokens["scope"])
	assert.Equal(t, wantFullScope, decodeJWTPayload(t, accessToken)["scope"])

	tokenEndpoint := appConfig.AuthServer.BaseURL + "/auth/token/"

	// Refresh with scope omitted keeps the full stored scope.
	refreshedFull := postToTokenEndpoint(t, httpClient, tokenEndpoint, url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {code.Client.ClientIdentifier},
		"client_secret": {clientSecret},
		"refresh_token": {refreshToken},
	})
	refreshedAccessToken, ok := refreshedFull["access_token"].(string)
	require.True(t, ok, "refresh without scope should succeed: %v", refreshedFull)
	nextRefreshToken, ok := refreshedFull["refresh_token"].(string)
	require.True(t, ok, "refresh without scope should rotate the refresh token: %v", refreshedFull)
	assert.Equal(t, wantFullScope, refreshedFull["scope"])
	assert.Equal(t, wantFullScope, decodeJWTPayload(t, refreshedAccessToken)["scope"])

	// Refresh with a narrower subset carries only that subset.
	subsetScope := "openid " + readScope
	refreshedSubset := postToTokenEndpoint(t, httpClient, tokenEndpoint, url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {code.Client.ClientIdentifier},
		"client_secret": {clientSecret},
		"refresh_token": {nextRefreshToken},
		"scope":         {subsetScope},
	})
	subsetAccessToken, ok := refreshedSubset["access_token"].(string)
	require.True(t, ok, "refresh with subset scope should succeed: %v", refreshedSubset)
	assert.Equal(t, subsetScope, refreshedSubset["scope"])
	assert.Equal(t, subsetScope, decodeJWTPayload(t, subsetAccessToken)["scope"])

	t.Run("Blog and Payroll client-filtered roles, control without roles, and post-consent changes", func(t *testing.T) {
		payrollRes := createResource(t)
		t.Cleanup(func() { _ = database.DeleteResource(context.Background(), nil, payrollRes.ID) })
		approvePerm := createTestPermission(t, payrollRes.ID, "approve", "Approve payroll")
		approveScope := payrollRes.ResourceIdentifier + ":" + approvePerm.PermissionIdentifier

		blogRole := createTestRoleWithPermissions(t)
		payrollRole := createTestRoleWithPermissions(t, approvePerm.ID)
		laterRole := createTestRoleWithPermissions(t)

		ana, anaPassword := createTestUserWithPassword(t)
		require.NoError(t, database.CreateUserRole(ctx, nil, &record.UserRole{UserID: ana.ID, RoleID: blogRole.ID}))
		require.NoError(t, database.CreateUserRole(ctx, nil, &record.UserRole{UserID: ana.ID, RoleID: payrollRole.ID}))

		createApp := func(prefix string, consentRequired bool) (*record.Client, string, string) {
			secret := fake.Password(32)
			enc, err := dataCipher.Encrypt(secret)
			require.NoError(t, err)
			c := &record.Client{
				ClientIdentifier:         prefix + "-" + fake.LetterN(8),
				Enabled:                  true,
				AuthorizationCodeEnabled: true,
				ConsentRequired:          consentRequired,
				DefaultACRLevel:          record.ACRLevel2Optional,
				ClientSecretEncrypted:    enc,
			}
			require.NoError(t, database.CreateClient(ctx, nil, c))
			t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, c.ID) })
			ru := &record.RedirectURI{ClientID: c.ID, URI: fake.URL()}
			require.NoError(t, database.CreateRedirectURI(ctx, nil, ru))
			return c, ru.URI, secret
		}

		blogClient, blogRedirect, blogSecret := createApp("blog", true)
		payrollClient, payrollRedirect, payrollSecret := createApp("payroll", false)

		wantBoth := []string{blogRole.RoleIdentifier, payrollRole.RoleIdentifier}
		slices.Sort(wantBoth)

		// Control: openid without roles gets no roles claim.
		ctrlHTTP, ctrlCode := signInForClient(t, payrollClient, payrollRedirect, ana, anaPassword, "openid", false)
		ctrlTokens := redeemCode(t, ctrlHTTP, ctrlCode, payrollSecret)
		assert.NotContains(t, decodeJWTPayload(t, ctrlTokens["access_token"].(string)), "roles")
		assert.NotContains(t, decodeJWTPayload(t, ctrlTokens["id_token"].(string)), "roles")
		assert.NotContains(t, fetchUserinfoClaims(t, ctrlTokens["access_token"].(string)), "roles")

		// Both roles open to all clients: Blog (with consent) and Payroll both see both names.
		reqScope := "openid roles " + approveScope
		blogHTTP, blogCode := signInForClient(t, blogClient, blogRedirect, ana, anaPassword, reqScope, true)
		blogTokens := redeemCode(t, blogHTTP, blogCode, blogSecret)
		assert.Equal(t, wantBoth, toStringSlice(t, decodeJWTPayload(t, blogTokens["access_token"].(string))["roles"]))
		assert.Equal(t, wantBoth, toStringSlice(t, decodeJWTPayload(t, blogTokens["id_token"].(string))["roles"]))
		assert.Equal(t, wantBoth, toStringSlice(t, fetchUserinfoClaims(t, blogTokens["access_token"].(string))["roles"]))

		payrollHTTP, payrollCode := signInForClient(t, payrollClient, payrollRedirect, ana, anaPassword, reqScope, false)
		payrollTokens := redeemCode(t, payrollHTTP, payrollCode, payrollSecret)
		assert.Equal(t, wantBoth, toStringSlice(t, decodeJWTPayload(t, payrollTokens["access_token"].(string))["roles"]))
		assert.Equal(t, wantBoth, toStringSlice(t, decodeJWTPayload(t, payrollTokens["id_token"].(string))["roles"]))
		assert.Equal(t, wantBoth, toStringSlice(t, fetchUserinfoClaims(t, payrollTokens["access_token"].(string))["roles"]))

		// Restrict payrollRole to Payroll alone; also assign laterRole to Ana after consent.
		payrollRole.VisibleToAllClients = false
		require.NoError(t, database.UpdateRole(ctx, nil, payrollRole))
		require.NoError(t, database.CreateRoleVisibleClient(ctx, nil, &record.RoleVisibleClient{
			RoleID:   payrollRole.ID,
			ClientID: payrollClient.ID,
		}))
		require.NoError(t, database.CreateUserRole(ctx, nil, &record.UserRole{UserID: ana.ID, RoleID: laterRole.ID}))

		wantBlogNow := []string{blogRole.RoleIdentifier, laterRole.RoleIdentifier}
		slices.Sort(wantBlogNow)
		wantPayrollNow := []string{blogRole.RoleIdentifier, payrollRole.RoleIdentifier, laterRole.RoleIdentifier}
		slices.Sort(wantPayrollNow)

		// UserInfo sees the post-consent visibility and assignment changes live, without another approval.
		assert.Equal(t, wantBlogNow, toStringSlice(t, fetchUserinfoClaims(t, blogTokens["access_token"].(string))["roles"]))
		assert.Equal(t, wantPayrollNow, toStringSlice(t, fetchUserinfoClaims(t, payrollTokens["access_token"].(string))["roles"]))

		// Refresh for Blog succeeds without re-consent, keeps approveScope, drops payrollRole name, includes laterRole.
		blogRefStatus, blogRef := refreshAuthCodeGrant(t, blogHTTP, blogCode, blogSecret, blogTokens["refresh_token"].(string), "")
		require.Equal(t, http.StatusOK, blogRefStatus, "blog refresh: %v", blogRef)
		assert.Equal(t, reqScope, blogRef["scope"])
		assert.Equal(t, wantBlogNow, toStringSlice(t, decodeJWTPayload(t, blogRef["access_token"].(string))["roles"]))
		assert.Equal(t, wantBlogNow, toStringSlice(t, decodeJWTPayload(t, blogRef["id_token"].(string))["roles"]))
		assert.NotContains(t, decodeJWTPayload(t, blogRef["refresh_token"].(string)), "roles")

		// Refresh for Payroll sees all three names.
		payrollRefStatus, payrollRef := refreshAuthCodeGrant(t, payrollHTTP, payrollCode, payrollSecret, payrollTokens["refresh_token"].(string), "")
		require.Equal(t, http.StatusOK, payrollRefStatus, "payroll refresh: %v", payrollRef)
		assert.Equal(t, wantPayrollNow, toStringSlice(t, decodeJWTPayload(t, payrollRef["access_token"].(string))["roles"]))
		assert.Equal(t, wantPayrollNow, toStringSlice(t, decodeJWTPayload(t, payrollRef["id_token"].(string))["roles"]))
	})
}

// TestRolePermissions_ClientCredentials verifies that client credentials tokens carry permissions
// held through a role both when named and when scope is omitted (combined with direct grants and
// deduplicated), while keeping every existing refusal (#1116 decision 8).
func TestRolePermissions_ClientCredentials(t *testing.T) {
	ctx := context.Background()
	tokenEndpoint := appConfig.AuthServer.BaseURL + "/auth/token/"

	res := createResource(t)
	t.Cleanup(func() { _ = database.DeleteResource(context.Background(), nil, res.ID) })
	permRead := createTestPermission(t, res.ID, "read", "Read")
	permWrite := createTestPermission(t, res.ID, "write", "Write")
	permDirect := createTestPermission(t, res.ID, "direct", "Direct")

	readScope := res.ResourceIdentifier + ":" + permRead.PermissionIdentifier
	writeScope := res.ResourceIdentifier + ":" + permWrite.PermissionIdentifier
	directScope := res.ResourceIdentifier + ":" + permDirect.PermissionIdentifier

	// Role holds read and write; client also holds direct and read directly (to check dedup).
	role := createTestRoleWithPermissions(t, permRead.ID, permWrite.ID)

	clientSecret := fake.Password(32)
	clientSecretEncrypted, err := dataCipher.Encrypt(clientSecret)
	require.NoError(t, err)
	client := &record.Client{
		ClientIdentifier:         "cc-role-" + fake.LetterN(8),
		Enabled:                  true,
		ClientCredentialsEnabled: true,
		IsPublic:                 false,
		ClientSecretEncrypted:    clientSecretEncrypted,
	}
	require.NoError(t, database.CreateClient(ctx, nil, client))
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })

	require.NoError(t, database.CreateClientRole(ctx, nil, &record.ClientRole{
		ClientID: client.ID,
		RoleID:   role.ID,
	}))
	require.NoError(t, database.CreateClientPermission(ctx, nil, &record.ClientPermission{
		ClientID:     client.ID,
		PermissionID: permDirect.ID,
	}))
	require.NoError(t, database.CreateClientPermission(ctx, nil, &record.ClientPermission{
		ClientID:     client.ID,
		PermissionID: permRead.ID,
	}))

	httpClient := createHTTPClient(t)

	t.Run("named scope held through a role", func(t *testing.T) {
		data := postToTokenEndpoint(t, httpClient, tokenEndpoint, url.Values{
			"grant_type":    {"client_credentials"},
			"client_id":     {client.ClientIdentifier},
			"client_secret": {clientSecret},
			"scope":         {writeScope},
		})
		accessToken, ok := data["access_token"].(string)
		require.True(t, ok, "named role scope should issue a token: %v", data)
		assert.Equal(t, writeScope, data["scope"])
		payload := decodeJWTPayload(t, accessToken)
		assert.Equal(t, writeScope, payload["scope"])
		assert.NotContains(t, payload, "roles", "client credentials access token never lists roles")
	})

	t.Run("omitted scope defaults to every direct and role scope once", func(t *testing.T) {
		data := postToTokenEndpoint(t, httpClient, tokenEndpoint, url.Values{
			"grant_type":    {"client_credentials"},
			"client_id":     {client.ClientIdentifier},
			"client_secret": {clientSecret},
		})
		accessToken, ok := data["access_token"].(string)
		require.True(t, ok, "default scope should issue a token: %v", data)

		gotRespScopes := strings.Fields(data["scope"].(string))
		payload := decodeJWTPayload(t, accessToken)
		gotTokenScopes := strings.Fields(payload["scope"].(string))
		wantScopes := []string{readScope, writeScope, directScope}
		assert.ElementsMatch(t, wantScopes, gotRespScopes)
		assert.ElementsMatch(t, wantScopes, gotTokenScopes)
		assert.NotContains(t, payload, "roles", "client credentials default token never lists roles")
	})

	t.Run("explicit roles scope alone or mixed is refused with 400 invalid_scope", func(t *testing.T) {
		for _, requested := range []string{"roles", writeScope + " roles"} {
			status, body, err := concurrentTokenPost(httpClient, tokenEndpoint, url.Values{
				"grant_type":    {"client_credentials"},
				"client_id":     {client.ClientIdentifier},
				"client_secret": {clientSecret},
				"scope":         {requested},
			})
			require.NoError(t, err)
			assert.Equal(t, http.StatusBadRequest, status, "scope=%q body=%v", requested, body)
			assert.Equal(t, "invalid_scope", body["error"], "scope=%q", requested)
			assert.Nil(t, body["access_token"])
		}
	})
}

// TestRolePermissions_UserTokenLiveness verifies that revoking a role (or removing a permission
// from a role, or taking a role from a user's group) makes an issued user access token fail
// liveness at /userinfo and introspection, restoring it makes it live again, and holding the same
// permission through a second role keeps the token working (#1116 decision 9).
func TestRolePermissions_UserTokenLiveness(t *testing.T) {
	ctx := context.Background()

	t.Run("direct role removed and restored", func(t *testing.T) {
		res := createResource(t)
		t.Cleanup(func() { _ = database.DeleteResource(context.Background(), nil, res.ID) })
		perm := createTestPermission(t, res.ID, "read", "Read")
		scope := "openid " + res.ResourceIdentifier + ":" + perm.PermissionIdentifier
		introspector := createIntrospectingAPI(t, res.ResourceIdentifier)

		role := createTestRoleWithPermissions(t, perm.ID)
		user, password := createTestUserWithPassword(t)
		userRole := &record.UserRole{UserID: user.ID, RoleID: role.ID}
		require.NoError(t, database.CreateUserRole(ctx, nil, userRole))

		clientSecret := fake.LetterN(32)
		httpClient, code := createAuthCode(t, clientSecret, scope, authCodeOptions{
			user:         user,
			userPassword: password,
		})
		t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, code.ClientID) })
		tokens := redeemCode(t, httpClient, code, clientSecret)
		userToken := tokens["access_token"].(string)

		// Control: admitted at /userinfo and active at introspection.
		assertUserinfoAdmits(t, userToken, user.Subject)
		assertActive(t, introspector.introspect(t, userToken))

		// Take the role away: refused at /userinfo and inactive at introspection.
		require.NoError(t, database.DeleteUserRole(ctx, nil, userRole.ID))
		assertUserinfoRefusesTheToken(t, userToken)
		assertInactive(t, introspector.introspect(t, userToken))

		// Restoring the role before expiry makes the token live again.
		restored := &record.UserRole{UserID: user.ID, RoleID: role.ID}
		require.NoError(t, database.CreateUserRole(ctx, nil, restored))
		assertUserinfoAdmits(t, userToken, user.Subject)
		assertActive(t, introspector.introspect(t, userToken))
	})

	t.Run("permission removed from role", func(t *testing.T) {
		res := createResource(t)
		t.Cleanup(func() { _ = database.DeleteResource(context.Background(), nil, res.ID) })
		perm := createTestPermission(t, res.ID, "read", "Read")
		scope := "openid " + res.ResourceIdentifier + ":" + perm.PermissionIdentifier
		introspector := createIntrospectingAPI(t, res.ResourceIdentifier)

		role := &record.Role{RoleIdentifier: "role-" + fake.LetterN(8), Description: "Test role"}
		require.NoError(t, database.CreateRole(ctx, nil, role))
		t.Cleanup(func() { _ = database.DeleteRole(context.Background(), nil, role.ID) })
		rp := &record.RolePermission{RoleID: role.ID, PermissionID: perm.ID}
		require.NoError(t, database.CreateRolePermission(ctx, nil, rp))

		user, password := createTestUserWithPassword(t)
		require.NoError(t, database.CreateUserRole(ctx, nil, &record.UserRole{UserID: user.ID, RoleID: role.ID}))

		clientSecret := fake.LetterN(32)
		httpClient, code := createAuthCode(t, clientSecret, scope, authCodeOptions{
			user:         user,
			userPassword: password,
		})
		t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, code.ClientID) })
		tokens := redeemCode(t, httpClient, code, clientSecret)
		userToken := tokens["access_token"].(string)

		assertUserinfoAdmits(t, userToken, user.Subject)
		assertActive(t, introspector.introspect(t, userToken))

		require.NoError(t, database.DeleteRolePermission(ctx, nil, rp.ID))
		assertUserinfoRefusesTheToken(t, userToken)
		assertInactive(t, introspector.introspect(t, userToken))
	})

	t.Run("group role removed", func(t *testing.T) {
		res := createResource(t)
		t.Cleanup(func() { _ = database.DeleteResource(context.Background(), nil, res.ID) })
		perm := createTestPermission(t, res.ID, "read", "Read")
		scope := "openid " + res.ResourceIdentifier + ":" + perm.PermissionIdentifier
		introspector := createIntrospectingAPI(t, res.ResourceIdentifier)

		role := createTestRoleWithPermissions(t, perm.ID)
		group := &record.Group{GroupIdentifier: "grp-" + fake.LetterN(8), Description: "Role group"}
		require.NoError(t, database.CreateGroup(ctx, nil, group))
		t.Cleanup(func() { _ = database.DeleteGroup(context.Background(), nil, group.ID) })
		groupRole := &record.GroupRole{GroupID: group.ID, RoleID: role.ID}
		require.NoError(t, database.CreateGroupRole(ctx, nil, groupRole))

		user, password := createTestUserWithPassword(t)
		require.NoError(t, database.CreateUserGroup(ctx, nil, &record.UserGroup{UserID: user.ID, GroupID: group.ID}))

		clientSecret := fake.LetterN(32)
		httpClient, code := createAuthCode(t, clientSecret, scope, authCodeOptions{
			user:         user,
			userPassword: password,
		})
		t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, code.ClientID) })
		tokens := redeemCode(t, httpClient, code, clientSecret)
		userToken := tokens["access_token"].(string)

		assertUserinfoAdmits(t, userToken, user.Subject)
		assertActive(t, introspector.introspect(t, userToken))

		require.NoError(t, database.DeleteGroupRole(ctx, nil, groupRole.ID))
		assertUserinfoRefusesTheToken(t, userToken)
		assertInactive(t, introspector.introspect(t, userToken))
	})

	t.Run("second role keeps the token working", func(t *testing.T) {
		res := createResource(t)
		t.Cleanup(func() { _ = database.DeleteResource(context.Background(), nil, res.ID) })
		perm := createTestPermission(t, res.ID, "read", "Read")
		scope := "openid " + res.ResourceIdentifier + ":" + perm.PermissionIdentifier
		introspector := createIntrospectingAPI(t, res.ResourceIdentifier)

		roleA := createTestRoleWithPermissions(t, perm.ID)
		roleB := createTestRoleWithPermissions(t, perm.ID)
		user, password := createTestUserWithPassword(t)
		urA := &record.UserRole{UserID: user.ID, RoleID: roleA.ID}
		urB := &record.UserRole{UserID: user.ID, RoleID: roleB.ID}
		require.NoError(t, database.CreateUserRole(ctx, nil, urA))
		require.NoError(t, database.CreateUserRole(ctx, nil, urB))

		clientSecret := fake.LetterN(32)
		httpClient, code := createAuthCode(t, clientSecret, scope, authCodeOptions{
			user:         user,
			userPassword: password,
		})
		t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, code.ClientID) })
		tokens := redeemCode(t, httpClient, code, clientSecret)
		userToken := tokens["access_token"].(string)

		assertUserinfoAdmits(t, userToken, user.Subject)
		assertActive(t, introspector.introspect(t, userToken))

		// Taking role A away leaves role B holding the permission, so the token stays live.
		require.NoError(t, database.DeleteUserRole(ctx, nil, urA.ID))
		assertUserinfoAdmits(t, userToken, user.Subject)
		assertActive(t, introspector.introspect(t, userToken))

		// Taking role B away too ends the token.
		require.NoError(t, database.DeleteUserRole(ctx, nil, urB.ID))
		assertUserinfoRefusesTheToken(t, userToken)
		assertInactive(t, introspector.introspect(t, userToken))
	})

	t.Run("removing a role after openid roles keeps old token live, drops it from userinfo and refresh", func(t *testing.T) {
		role := createTestRoleWithPermissions(t)
		user, password := createTestUserWithPassword(t)
		ur := &record.UserRole{UserID: user.ID, RoleID: role.ID}
		require.NoError(t, database.CreateUserRole(ctx, nil, ur))

		clientSecret := fake.LetterN(32)
		httpClient, code := createAuthCode(t, clientSecret, "openid roles", authCodeOptions{
			user:         user,
			userPassword: password,
		})
		t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, code.ClientID) })
		tokens := redeemCode(t, httpClient, code, clientSecret)
		oldAccess := tokens["access_token"].(string)
		refreshToken := tokens["refresh_token"].(string)

		assert.Equal(t, []string{role.RoleIdentifier}, toStringSlice(t, decodeJWTPayload(t, oldAccess)["roles"]))
		assert.Equal(t, []string{role.RoleIdentifier}, toStringSlice(t, fetchUserinfoClaims(t, oldAccess)["roles"]))

		// Remove the role: old token stays live (no permission scope lost), snapshot stays in JWT,
		// UserInfo drops the name, and refreshed tokens omit the empty roles claim.
		require.NoError(t, database.DeleteUserRole(ctx, nil, ur.ID))
		assert.Equal(t, []string{role.RoleIdentifier}, toStringSlice(t, decodeJWTPayload(t, oldAccess)["roles"]))
		uiClaims := fetchUserinfoClaims(t, oldAccess)
		assert.Equal(t, user.Subject, uiClaims["sub"])
		assert.NotContains(t, uiClaims, "roles")

		status, refreshed := refreshAuthCodeGrant(t, httpClient, code, clientSecret, refreshToken, "")
		require.Equal(t, http.StatusOK, status, "refresh: %v", refreshed)
		assert.NotContains(t, decodeJWTPayload(t, refreshed["access_token"].(string)), "roles")
		assert.NotContains(t, decodeJWTPayload(t, refreshed["id_token"].(string)), "roles")
	})

	t.Run("losing last permission route refuses userinfo and full refresh, allows narrower refresh with surviving role", func(t *testing.T) {
		res := createResource(t)
		t.Cleanup(func() { _ = database.DeleteResource(context.Background(), nil, res.ID) })
		refundPerm := createTestPermission(t, res.ID, "refund", "Refund orders")
		refundScope := res.ResourceIdentifier + ":" + refundPerm.PermissionIdentifier

		refundRole := createTestRoleWithPermissions(t, refundPerm.ID)
		survivingRole := createTestRoleWithPermissions(t)
		user, password := createTestUserWithPassword(t)
		urRefund := &record.UserRole{UserID: user.ID, RoleID: refundRole.ID}
		require.NoError(t, database.CreateUserRole(ctx, nil, urRefund))
		require.NoError(t, database.CreateUserRole(ctx, nil, &record.UserRole{UserID: user.ID, RoleID: survivingRole.ID}))

		fullScope := "openid roles " + refundScope
		clientSecret := fake.LetterN(32)
		httpClient, code := createAuthCode(t, clientSecret, fullScope, authCodeOptions{
			user:         user,
			userPassword: password,
		})
		t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, code.ClientID) })
		tokens := redeemCode(t, httpClient, code, clientSecret)
		accessToken := tokens["access_token"].(string)
		refreshToken := tokens["refresh_token"].(string)

		wantBoth := []string{refundRole.RoleIdentifier, survivingRole.RoleIdentifier}
		slices.Sort(wantBoth)
		assert.Equal(t, wantBoth, toStringSlice(t, fetchUserinfoClaims(t, accessToken)["roles"]))

		// Remove the role providing the only route to refundScope while keeping survivingRole.
		require.NoError(t, database.DeleteUserRole(ctx, nil, urRefund.ID))

		// UserInfo refuses the access token with 401 invalid_token.
		assertUserinfoRefuses(t, accessToken, http.StatusUnauthorized, "invalid_token")

		// Full/unscoped refresh refuses with 400 invalid_grant without spending the refresh token.
		status, errBody := refreshAuthCodeGrant(t, httpClient, code, clientSecret, refreshToken, "")
		assert.Equal(t, http.StatusBadRequest, status, "unscoped refresh: %v", errBody)
		assert.Equal(t, "invalid_grant", errBody["error"])

		// Narrower retry with the SAME refresh token succeeds with survivingRole and keeps original scope on rotated refresh token.
		narrowStatus, narrowResp := refreshAuthCodeGrant(t, httpClient, code, clientSecret, refreshToken, "openid roles")
		require.Equal(t, http.StatusOK, narrowStatus, "narrowed refresh: %v", narrowResp)
		assert.Equal(t, "openid roles", narrowResp["scope"])
		assert.Equal(t, []string{survivingRole.RoleIdentifier}, toStringSlice(t, decodeJWTPayload(t, narrowResp["access_token"].(string))["roles"]))
		assert.Equal(t, []string{survivingRole.RoleIdentifier}, toStringSlice(t, decodeJWTPayload(t, narrowResp["id_token"].(string))["roles"]))
		assert.Equal(t, []string{survivingRole.RoleIdentifier}, toStringSlice(t, fetchUserinfoClaims(t, narrowResp["access_token"].(string))["roles"]))
		assert.Equal(t, fullScope, decodeJWTPayload(t, narrowResp["refresh_token"].(string))["scope"],
			"rotated refresh token preserves the original grant scope")
	})

	t.Run("role removed between approval and code redemption updates names and checks lost permission on first use", func(t *testing.T) {
		res := createResource(t)
		t.Cleanup(func() { _ = database.DeleteResource(context.Background(), nil, res.ID) })
		refundPerm := createTestPermission(t, res.ID, "refund", "Refund orders")
		refundScope := res.ResourceIdentifier + ":" + refundPerm.PermissionIdentifier

		refundRole := createTestRoleWithPermissions(t, refundPerm.ID)
		keptRole := createTestRoleWithPermissions(t)
		user, password := createTestUserWithPassword(t)
		urRefund := &record.UserRole{UserID: user.ID, RoleID: refundRole.ID}
		require.NoError(t, database.CreateUserRole(ctx, nil, urRefund))
		require.NoError(t, database.CreateUserRole(ctx, nil, &record.UserRole{UserID: user.ID, RoleID: keptRole.ID}))

		approvedScope := "openid roles " + refundScope
		clientSecret := fake.LetterN(32)
		httpClient, code := createAuthCode(t, clientSecret, approvedScope, authCodeOptions{
			user:         user,
			userPassword: password,
		})
		t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, code.ClientID) })

		// Remove refundRole AFTER approval (code issued) and BEFORE code redemption.
		require.NoError(t, database.DeleteUserRole(ctx, nil, urRefund.ID))

		tokens := redeemCode(t, httpClient, code, clientSecret)
		accessToken, ok := tokens["access_token"].(string)
		require.True(t, ok, "code redemption should succeed: %v", tokens)
		assert.Equal(t, approvedScope, tokens["scope"], "code's approved scope stays intact at redemption")
		assert.Equal(t, []string{keptRole.RoleIdentifier}, toStringSlice(t, decodeJWTPayload(t, accessToken)["roles"]),
			"access token reflects current roles at redemption")
		assert.Equal(t, []string{keptRole.RoleIdentifier}, toStringSlice(t, decodeJWTPayload(t, tokens["id_token"].(string))["roles"]),
			"ID token reflects current roles at redemption")

		// First use of the access token carrying the lost permission is refused at /userinfo.
		assertUserinfoRefuses(t, accessToken, http.StatusUnauthorized, "invalid_token")
	})
}

// TestRolePermissions_ClientTokenLiveness verifies liveness for a client credentials access token
// backed by a role: removing the role or removing the permission from the role turns introspection
// inactive, restoring it makes it active again, and a second role keeps it active (#1116 decision 9).
func TestRolePermissions_ClientTokenLiveness(t *testing.T) {
	ctx := context.Background()
	tokenEndpoint := appConfig.AuthServer.BaseURL + "/auth/token/"

	issueTokenForRole := func(t *testing.T, scope string, roles ...*record.Role) (string, *record.Client, []*record.ClientRole) {
		t.Helper()
		secret := fake.Password(32)
		encrypted, err := dataCipher.Encrypt(secret)
		require.NoError(t, err)
		client := &record.Client{
			ClientIdentifier:         "cc-live-" + fake.LetterN(8),
			Enabled:                  true,
			ClientCredentialsEnabled: true,
			IsPublic:                 false,
			ClientSecretEncrypted:    encrypted,
		}
		require.NoError(t, database.CreateClient(ctx, nil, client))
		t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })

		assignments := make([]*record.ClientRole, 0, len(roles))
		for _, role := range roles {
			cr := &record.ClientRole{ClientID: client.ID, RoleID: role.ID}
			require.NoError(t, database.CreateClientRole(ctx, nil, cr))
			assignments = append(assignments, cr)
		}

		data := postToTokenEndpoint(t, createHTTPClient(t), tokenEndpoint, url.Values{
			"grant_type":    {"client_credentials"},
			"client_id":     {client.ClientIdentifier},
			"client_secret": {secret},
			"scope":         {scope},
		})
		token, ok := data["access_token"].(string)
		require.True(t, ok, "client credentials token should be issued: %v", data)
		return token, client, assignments
	}

	t.Run("role removed, restored, and permission removed from role", func(t *testing.T) {
		res := createResource(t)
		t.Cleanup(func() { _ = database.DeleteResource(context.Background(), nil, res.ID) })
		perm := createTestPermission(t, res.ID, "read", "Read")
		scope := res.ResourceIdentifier + ":" + perm.PermissionIdentifier
		introspector := createIntrospectingAPI(t, res.ResourceIdentifier)

		role := &record.Role{RoleIdentifier: "role-" + fake.LetterN(8), Description: "Client role"}
		require.NoError(t, database.CreateRole(ctx, nil, role))
		t.Cleanup(func() { _ = database.DeleteRole(context.Background(), nil, role.ID) })
		rp := &record.RolePermission{RoleID: role.ID, PermissionID: perm.ID}
		require.NoError(t, database.CreateRolePermission(ctx, nil, rp))

		clientToken, client, assignments := issueTokenForRole(t, scope, role)
		assertActive(t, introspector.introspect(t, clientToken))

		// Take the role away.
		require.NoError(t, database.DeleteClientRole(ctx, nil, assignments[0].ID))
		assertInactive(t, introspector.introspect(t, clientToken))

		// Restore the role.
		require.NoError(t, database.CreateClientRole(ctx, nil, &record.ClientRole{ClientID: client.ID, RoleID: role.ID}))
		assertActive(t, introspector.introspect(t, clientToken))

		// Remove the permission from the role.
		require.NoError(t, database.DeleteRolePermission(ctx, nil, rp.ID))
		assertInactive(t, introspector.introspect(t, clientToken))
	})

	t.Run("second role keeps the token working", func(t *testing.T) {
		res := createResource(t)
		t.Cleanup(func() { _ = database.DeleteResource(context.Background(), nil, res.ID) })
		perm := createTestPermission(t, res.ID, "read", "Read")
		scope := res.ResourceIdentifier + ":" + perm.PermissionIdentifier
		introspector := createIntrospectingAPI(t, res.ResourceIdentifier)

		roleA := createTestRoleWithPermissions(t, perm.ID)
		roleB := createTestRoleWithPermissions(t, perm.ID)
		clientToken, _, assignments := issueTokenForRole(t, scope, roleA, roleB)

		assertActive(t, introspector.introspect(t, clientToken))

		// Removing role A leaves role B holding the permission.
		require.NoError(t, database.DeleteClientRole(ctx, nil, assignments[0].ID))
		assertActive(t, introspector.introspect(t, clientToken))

		// Removing role B ends the token.
		require.NoError(t, database.DeleteClientRole(ctx, nil, assignments[1].ID))
		assertInactive(t, introspector.introspect(t, clientToken))
	})
}
