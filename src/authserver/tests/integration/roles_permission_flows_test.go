package integration

import (
	"context"
	"net/url"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// createTestRoleWithPermissions creates a role holding permIDs and registers cleanup.
func createTestRoleWithPermissions(t *testing.T, permIDs ...int64) *record.Role {
	t.Helper()
	ctx := context.Background()
	role := &record.Role{
		RoleIdentifier: "role-" + fake.LetterN(8),
		Description:    "Integration test role",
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
	permUnheld := createTestPermission(t, res.ID, "unheld", "Unheld")

	readScope := res.ResourceIdentifier + ":" + permRead.PermissionIdentifier
	writeScope := res.ResourceIdentifier + ":" + permWrite.PermissionIdentifier
	directScope := res.ResourceIdentifier + ":" + permDirect.PermissionIdentifier
	unheldScope := res.ResourceIdentifier + ":" + permUnheld.PermissionIdentifier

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
		assert.Equal(t, writeScope, decodeJWTPayload(t, accessToken)["scope"])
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
		gotTokenScopes := strings.Fields(decodeJWTPayload(t, accessToken)["scope"].(string))
		wantScopes := []string{readScope, writeScope, directScope}
		assert.ElementsMatch(t, wantScopes, gotRespScopes)
		assert.ElementsMatch(t, wantScopes, gotTokenScopes)
	})

	t.Run("existing refusals are kept", func(t *testing.T) {
		// Unheld scope is refused invalid_scope.
		unheldResp := postToTokenEndpoint(t, httpClient, tokenEndpoint, url.Values{
			"grant_type":    {"client_credentials"},
			"client_id":     {client.ClientIdentifier},
			"client_secret": {clientSecret},
			"scope":         {unheldScope},
		})
		assert.Equal(t, "invalid_scope", unheldResp["error"])
		assert.Contains(t, unheldResp["error_description"], "is not granted to the client")

		// OIDC scope is refused invalid_scope.
		oidcResp := postToTokenEndpoint(t, httpClient, tokenEndpoint, url.Values{
			"grant_type":    {"client_credentials"},
			"client_id":     {client.ClientIdentifier},
			"client_secret": {clientSecret},
			"scope":         {"openid"},
		})
		assert.Equal(t, "invalid_scope", oidcResp["error"])

		// Flow switched off is refused unauthorized_client even when the client holds a role.
		flowOffSecret := fake.Password(32)
		flowOffEncrypted, err := dataCipher.Encrypt(flowOffSecret)
		require.NoError(t, err)
		flowOffClient := &record.Client{
			ClientIdentifier:         "cc-off-" + fake.LetterN(8),
			Enabled:                  true,
			ClientCredentialsEnabled: false,
			IsPublic:                 false,
			ClientSecretEncrypted:    flowOffEncrypted,
		}
		require.NoError(t, database.CreateClient(ctx, nil, flowOffClient))
		t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, flowOffClient.ID) })
		require.NoError(t, database.CreateClientRole(ctx, nil, &record.ClientRole{
			ClientID: flowOffClient.ID,
			RoleID:   role.ID,
		}))
		flowOffResp := postToTokenEndpoint(t, httpClient, tokenEndpoint, url.Values{
			"grant_type":    {"client_credentials"},
			"client_id":     {flowOffClient.ClientIdentifier},
			"client_secret": {flowOffSecret},
			"scope":         {writeScope},
		})
		assert.Equal(t, "unauthorized_client", flowOffResp["error"])

		// Public client is refused unauthorized_client even when it holds a role.
		publicClient := &record.Client{
			ClientIdentifier:         "cc-pub-" + fake.LetterN(8),
			Enabled:                  true,
			ClientCredentialsEnabled: true,
			IsPublic:                 true,
		}
		require.NoError(t, database.CreateClient(ctx, nil, publicClient))
		t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, publicClient.ID) })
		require.NoError(t, database.CreateClientRole(ctx, nil, &record.ClientRole{
			ClientID: publicClient.ID,
			RoleID:   role.ID,
		}))
		publicResp := postToTokenEndpoint(t, httpClient, tokenEndpoint, url.Values{
			"grant_type": {"client_credentials"},
			"client_id":  {publicClient.ClientIdentifier},
			"scope":      {writeScope},
		})
		assert.Equal(t, "unauthorized_client", publicResp["error"])

		// Empty default (no direct grants, no roles) is refused invalid_scope.
		bareSecret := fake.Password(32)
		bareEncrypted, err := dataCipher.Encrypt(bareSecret)
		require.NoError(t, err)
		bareClient := &record.Client{
			ClientIdentifier:         "cc-bare-" + fake.LetterN(8),
			Enabled:                  true,
			ClientCredentialsEnabled: true,
			IsPublic:                 false,
			ClientSecretEncrypted:    bareEncrypted,
		}
		require.NoError(t, database.CreateClient(ctx, nil, bareClient))
		t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, bareClient.ID) })
		bareResp := postToTokenEndpoint(t, httpClient, tokenEndpoint, url.Values{
			"grant_type":    {"client_credentials"},
			"client_id":     {bareClient.ClientIdentifier},
			"client_secret": {bareSecret},
		})
		assert.Equal(t, "invalid_scope", bareResp["error"])
		assert.Contains(t, bareResp["error_description"], "The client holds no permissions")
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
