package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// createClientWithGranularScope creates a client with a specific granular permission scope
// and returns an access token for that client
func createClientWithGranularScope(t *testing.T, permissionIdentifier string) (string, *record.Client) {
	accessToken, client, _ := createClientWithGranularScopeAndSecret(t, permissionIdentifier)
	return accessToken, client
}

// createClientWithGranularScopeAndSecret is createClientWithGranularScope, with the client's
// secret too, for a test that authenticates as the client again.
func createClientWithGranularScopeAndSecret(t *testing.T, permissionIdentifier string) (string, *record.Client, string) {
	clientSecret := fake.Password(32)
	clientSecretEncrypted, err := dataCipher.Encrypt(clientSecret)
	require.NoError(t, err)

	client := &record.Client{
		ClientIdentifier:         "granular-test-client-" + fake.LetterN(8),
		Enabled:                  true,
		ClientCredentialsEnabled: true,
		IsPublic:                 false,
		ClientSecretEncrypted:    clientSecretEncrypted,
	}
	err = database.CreateClient(context.Background(), nil, client)
	require.NoError(t, err)

	// Get authserver resource
	authServerResource, err := database.GetResourceByResourceIdentifier(context.Background(), nil, builtin.AuthServerResourceIdentifier)
	require.NoError(t, err)

	// Find the specified permission
	permissions, err := database.GetPermissionsByResourceID(context.Background(), nil, authServerResource.ID)
	require.NoError(t, err)

	var targetPermission *record.Permission
	for idx, permission := range permissions {
		if permission.PermissionIdentifier == permissionIdentifier {
			targetPermission = &permissions[idx]
			break
		}
	}
	assert.NotNil(t, targetPermission, "Should find permission: %s", permissionIdentifier)

	// Assign permission to client
	err = database.CreateClientPermission(context.Background(), nil, &record.ClientPermission{
		ClientID:     client.ID,
		PermissionID: targetPermission.ID,
	})
	require.NoError(t, err)

	// Get access token using client credentials flow
	httpClient := createHTTPClient(t)
	destURL := appConfig.AuthServer.BaseURL + "/auth/token/"

	formData := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {client.ClientIdentifier},
		"client_secret": {clientSecret},
		"scope":         {builtin.AuthServerResourceIdentifier + ":" + permissionIdentifier},
	}

	data := postToTokenEndpoint(t, httpClient, destURL, formData)
	accessToken, ok := data["access_token"].(string)
	assert.True(t, ok, "access_token should be a string")
	assert.NotEmpty(t, accessToken, "access_token should not be empty")

	return accessToken, client, clientSecret
}

// TestGranularScopes_AdminReadCanOnlyReadUserEndpoints verifies that admin-read scope
// can access GET endpoints but not PUT/POST/DELETE endpoints for users
func TestGranularScopes_AdminReadCanOnlyReadUserEndpoints(t *testing.T) {
	// Create client with admin-read scope only
	accessToken, client := createClientWithGranularScope(t, builtin.AdminReadPermissionIdentifier)
	defer func() {
		_ = database.DeleteClient(context.Background(), nil, client.ID)
	}()

	// Create a test user for the tests
	testUser := &record.User{
		Subject:   fake.UUID(),
		Enabled:   true,
		Email:     fake.Email(),
		GivenName: "TestUser",
	}
	err := database.CreateUser(context.Background(), nil, testUser)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteUser(context.Background(), nil, testUser.ID)
	}()

	baseURL := appConfig.AuthServer.BaseURL

	// Test: Should be able to read user search
	resp := makeAPIRequest(t, "GET", baseURL+"/api/v1/admin/users/search", accessToken, nil)
	assert.Equal(t, http.StatusOK, resp.StatusCode, "admin-read should access user search")
	_ = resp.Body.Close()

	// Test: Should be able to read user details
	resp = makeAPIRequest(t, "GET", fmt.Sprintf("%s/api/v1/admin/users/%d", baseURL, testUser.ID), accessToken, nil)
	assert.Equal(t, http.StatusOK, resp.StatusCode, "admin-read should access user details")
	_ = resp.Body.Close()

	// Test: Should NOT be able to update user profile (PUT)
	resp = makeAPIRequest(t, "PUT", fmt.Sprintf("%s/api/v1/admin/users/%d/profile", baseURL, testUser.ID), accessToken, map[string]string{
		"givenName": "Updated",
	})
	assert.Equal(t, http.StatusForbidden, resp.StatusCode, "admin-read should NOT update user profile")
	_ = resp.Body.Close()

	// Test: Should NOT be able to create user (POST)
	resp = makeAPIRequest(t, "POST", baseURL+"/api/v1/admin/users/create", accessToken, map[string]string{
		"email": fake.Email(),
	})
	assert.Equal(t, http.StatusForbidden, resp.StatusCode, "admin-read should NOT create user")
	_ = resp.Body.Close()

	// Test: Should NOT be able to delete user (DELETE)
	resp = makeAPIRequest(t, "DELETE", fmt.Sprintf("%s/api/v1/admin/users/%d", baseURL, testUser.ID), accessToken, nil)
	assert.Equal(t, http.StatusForbidden, resp.StatusCode, "admin-read should NOT delete user")
	_ = resp.Body.Close()
}

// TestGranularScopes_AdminReadCanOnlyReadClientEndpoints verifies that admin-read scope
// can access GET endpoints but not PUT/POST/DELETE endpoints for clients
func TestGranularScopes_AdminReadCanOnlyReadClientEndpoints(t *testing.T) {
	// Create client with admin-read scope only
	accessToken, client := createClientWithGranularScope(t, builtin.AdminReadPermissionIdentifier)
	defer func() {
		_ = database.DeleteClient(context.Background(), nil, client.ID)
	}()

	// Create a test client for the tests
	testClient := &record.Client{
		ClientIdentifier: "test-client-" + fake.LetterN(8),
		Enabled:          true,
	}
	err := database.CreateClient(context.Background(), nil, testClient)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteClient(context.Background(), nil, testClient.ID)
	}()

	baseURL := appConfig.AuthServer.BaseURL

	// Test: Should be able to read clients list
	resp := makeAPIRequest(t, "GET", baseURL+"/api/v1/admin/clients", accessToken, nil)
	assert.Equal(t, http.StatusOK, resp.StatusCode, "admin-read should access clients list")
	_ = resp.Body.Close()

	// Test: Should be able to read client details
	resp = makeAPIRequest(t, "GET", fmt.Sprintf("%s/api/v1/admin/clients/%d", baseURL, testClient.ID), accessToken, nil)
	assert.Equal(t, http.StatusOK, resp.StatusCode, "admin-read should access client details")
	_ = resp.Body.Close()

	// Test: Should NOT be able to update client (PUT)
	resp = makeAPIRequest(t, "PUT", fmt.Sprintf("%s/api/v1/admin/clients/%d", baseURL, testClient.ID), accessToken, map[string]string{
		"description": "Updated",
	})
	assert.Equal(t, http.StatusForbidden, resp.StatusCode, "admin-read should NOT update client")
	_ = resp.Body.Close()

	// Test: Should NOT be able to create client (POST)
	resp = makeAPIRequest(t, "POST", baseURL+"/api/v1/admin/clients", accessToken, map[string]string{
		"clientIdentifier": "new-client-" + fake.LetterN(8),
	})
	assert.Equal(t, http.StatusForbidden, resp.StatusCode, "admin-read should NOT create client")
	_ = resp.Body.Close()

	// Test: Should NOT be able to delete client (DELETE)
	resp = makeAPIRequest(t, "DELETE", fmt.Sprintf("%s/api/v1/admin/clients/%d", baseURL, testClient.ID), accessToken, nil)
	assert.Equal(t, http.StatusForbidden, resp.StatusCode, "admin-read should NOT delete client")
	_ = resp.Body.Close()
}

// TestGranularScopes_AdminReadCanOnlyReadSettingsEndpoints verifies that admin-read scope
// can access GET endpoints but not PUT/POST/DELETE endpoints for settings
func TestGranularScopes_AdminReadCanOnlyReadSettingsEndpoints(t *testing.T) {
	restoreSettings(t)

	// Create client with admin-read scope only
	accessToken, client := createClientWithGranularScope(t, builtin.AdminReadPermissionIdentifier)
	defer func() {
		_ = database.DeleteClient(context.Background(), nil, client.ID)
	}()

	baseURL := appConfig.AuthServer.BaseURL

	// Test: Should be able to read general settings
	resp := makeAPIRequest(t, "GET", baseURL+"/api/v1/admin/settings/general", accessToken, nil)
	assert.Equal(t, http.StatusOK, resp.StatusCode, "admin-read should access general settings")
	_ = resp.Body.Close()

	// Test: Should be able to read email settings
	resp = makeAPIRequest(t, "GET", baseURL+"/api/v1/admin/settings/email", accessToken, nil)
	assert.Equal(t, http.StatusOK, resp.StatusCode, "admin-read should access email settings")
	_ = resp.Body.Close()

	// Test: Should be able to read resources
	resp = makeAPIRequest(t, "GET", baseURL+"/api/v1/admin/resources", accessToken, nil)
	assert.Equal(t, http.StatusOK, resp.StatusCode, "admin-read should access resources")
	_ = resp.Body.Close()

	// Test: Should NOT be able to update general settings (PUT)
	resp = makeAPIRequest(t, "PUT", baseURL+"/api/v1/admin/settings/general", accessToken, map[string]string{
		"appName": "Updated",
	})
	assert.Equal(t, http.StatusForbidden, resp.StatusCode, "admin-read should NOT update general settings")
	_ = resp.Body.Close()

	// Test: Should NOT be able to create resource (POST)
	resp = makeAPIRequest(t, "POST", baseURL+"/api/v1/admin/resources", accessToken, map[string]string{
		"resourceIdentifier": "new-resource-" + fake.LetterN(8),
	})
	assert.Equal(t, http.StatusForbidden, resp.StatusCode, "admin-read should NOT create resource")
	_ = resp.Body.Close()
}

// TestGranularScopes_ManageUsersCanAccessUserEndpointsOnly verifies that manage-users scope
// can access user endpoints but cannot access client or settings endpoints
func TestGranularScopes_ManageUsersCanAccessUserEndpointsOnly(t *testing.T) {
	// Create client with manage-users scope only
	accessToken, client := createClientWithGranularScope(t, builtin.ManageUsersPermissionIdentifier)
	defer func() {
		_ = database.DeleteClient(context.Background(), nil, client.ID)
	}()

	// Create a test user for the tests
	testUser := &record.User{
		Subject:   fake.UUID(),
		Enabled:   true,
		Email:     fake.Email(),
		GivenName: "TestUser",
	}
	err := database.CreateUser(context.Background(), nil, testUser)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteUser(context.Background(), nil, testUser.ID)
	}()

	// Create a test client
	testClient := &record.Client{
		ClientIdentifier: "test-client-" + fake.LetterN(8),
		Enabled:          true,
	}
	err = database.CreateClient(context.Background(), nil, testClient)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteClient(context.Background(), nil, testClient.ID)
	}()

	baseURL := appConfig.AuthServer.BaseURL

	// Test: Should be able to read users (GET)
	resp := makeAPIRequest(t, "GET", baseURL+"/api/v1/admin/users/search", accessToken, nil)
	assert.Equal(t, http.StatusOK, resp.StatusCode, "manage-users should access user search")
	_ = resp.Body.Close()

	// Test: Should be able to update user profile (PUT)
	resp = makeAPIRequest(t, "PUT", fmt.Sprintf("%s/api/v1/admin/users/%d/profile", baseURL, testUser.ID), accessToken, map[string]interface{}{
		"username":            "",
		"givenName":           "UpdatedName",
		"middleName":          "",
		"familyName":          "",
		"nickname":            "",
		"website":             "",
		"gender":              "",
		"dateOfBirth":         "",
		"zoneInfoCountryName": "",
		"zoneInfo":            "",
		"locale":              "",
	})
	assert.Equal(t, http.StatusOK, resp.StatusCode, "manage-users should update user profile")
	_ = resp.Body.Close()

	// Test: Should NOT be able to read clients (no clients scope)
	resp = makeAPIRequest(t, "GET", baseURL+"/api/v1/admin/clients", accessToken, nil)
	assert.Equal(t, http.StatusForbidden, resp.StatusCode, "manage-users should NOT access clients list")
	_ = resp.Body.Close()

	// Test: Should NOT be able to read settings
	resp = makeAPIRequest(t, "GET", baseURL+"/api/v1/admin/settings/general", accessToken, nil)
	assert.Equal(t, http.StatusForbidden, resp.StatusCode, "manage-users should NOT access settings")
	_ = resp.Body.Close()
}

// TestGranularScopes_ManageClientsCanAccessClientEndpointsOnly verifies that manage-clients scope
// can access client endpoints but cannot access user or settings endpoints
func TestGranularScopes_ManageClientsCanAccessClientEndpointsOnly(t *testing.T) {
	// Create client with manage-clients scope only
	accessToken, client := createClientWithGranularScope(t, builtin.ManageClientsPermissionIdentifier)
	defer func() {
		_ = database.DeleteClient(context.Background(), nil, client.ID)
	}()

	// Create a test user
	testUser := &record.User{
		Subject:   fake.UUID(),
		Enabled:   true,
		Email:     fake.Email(),
		GivenName: "TestUser",
	}
	err := database.CreateUser(context.Background(), nil, testUser)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteUser(context.Background(), nil, testUser.ID)
	}()

	// Create a test client
	testClient := &record.Client{
		ClientIdentifier: "test-client-" + fake.LetterN(8),
		Enabled:          true,
	}
	err = database.CreateClient(context.Background(), nil, testClient)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteClient(context.Background(), nil, testClient.ID)
	}()

	baseURL := appConfig.AuthServer.BaseURL

	// Test: Should be able to read clients (GET)
	resp := makeAPIRequest(t, "GET", baseURL+"/api/v1/admin/clients", accessToken, nil)
	assert.Equal(t, http.StatusOK, resp.StatusCode, "manage-clients should access clients list")
	_ = resp.Body.Close()

	// Test: Should be able to update client (PUT)
	resp = makeAPIRequest(t, "PUT", fmt.Sprintf("%s/api/v1/admin/clients/%d", baseURL, testClient.ID), accessToken, map[string]interface{}{
		"clientIdentifier":  testClient.ClientIdentifier,
		"description":       "Updated description",
		"displayName":       testClient.DisplayName,
		"websiteUrl":        testClient.WebsiteURL,
		"privacyPolicyUrl":  testClient.PrivacyPolicyURL,
		"termsOfServiceUrl": testClient.TermsOfServiceURL,
		"showLogo":          testClient.ShowLogo,
		"showDisplayName":   testClient.ShowDisplayName,
		"showDescription":   testClient.ShowDescription,
		"showWebsiteUrl":    testClient.ShowWebsiteURL,
		"enabled":           testClient.Enabled,
		"consentRequired":   testClient.ConsentRequired,
		"expectedSettings":  expectedSettingsFromClient(testClient),
	})
	assert.Equal(t, http.StatusOK, resp.StatusCode, "manage-clients should update client")
	_ = resp.Body.Close()

	// Test: Should NOT be able to read users (no users scope)
	resp = makeAPIRequest(t, "GET", baseURL+"/api/v1/admin/users/search", accessToken, nil)
	assert.Equal(t, http.StatusForbidden, resp.StatusCode, "manage-clients should NOT access users search")
	_ = resp.Body.Close()

	// Test: Should NOT be able to read settings
	resp = makeAPIRequest(t, "GET", baseURL+"/api/v1/admin/settings/general", accessToken, nil)
	assert.Equal(t, http.StatusForbidden, resp.StatusCode, "manage-clients should NOT access settings")
	_ = resp.Body.Close()
}

// TestGranularScopes_ManageSettingsCanAccessSettingsEndpointsOnly verifies that manage-settings scope
// can access settings endpoints but cannot access user or client endpoints
func TestGranularScopes_ManageSettingsCanAccessSettingsEndpointsOnly(t *testing.T) {
	// Create client with manage-settings scope only
	accessToken, client := createClientWithGranularScope(t, builtin.ManageSettingsPermissionIdentifier)
	defer func() {
		_ = database.DeleteClient(context.Background(), nil, client.ID)
	}()

	// Create a test user
	testUser := &record.User{
		Subject:   fake.UUID(),
		Enabled:   true,
		Email:     fake.Email(),
		GivenName: "TestUser",
	}
	err := database.CreateUser(context.Background(), nil, testUser)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteUser(context.Background(), nil, testUser.ID)
	}()

	baseURL := appConfig.AuthServer.BaseURL

	// Test: Should be able to read settings (GET)
	resp := makeAPIRequest(t, "GET", baseURL+"/api/v1/admin/settings/general", accessToken, nil)
	assert.Equal(t, http.StatusOK, resp.StatusCode, "manage-settings should access general settings")
	_ = resp.Body.Close()

	// Test: Should be able to read resources (part of settings domain)
	resp = makeAPIRequest(t, "GET", baseURL+"/api/v1/admin/resources", accessToken, nil)
	assert.Equal(t, http.StatusOK, resp.StatusCode, "manage-settings should access resources")
	_ = resp.Body.Close()

	// Test: Should NOT be able to read users (no users scope)
	resp = makeAPIRequest(t, "GET", baseURL+"/api/v1/admin/users/search", accessToken, nil)
	assert.Equal(t, http.StatusForbidden, resp.StatusCode, "manage-settings should NOT access users search")
	_ = resp.Body.Close()

	// Test: Should NOT be able to read clients (no clients scope)
	resp = makeAPIRequest(t, "GET", baseURL+"/api/v1/admin/clients", accessToken, nil)
	assert.Equal(t, http.StatusForbidden, resp.StatusCode, "manage-settings should NOT access clients list")
	_ = resp.Body.Close()
}

// TestGranularScopes_ManageCanAccessAllEndpoints verifies that manage scope (full admin)
// can access all endpoints (backwards compatibility)
func TestGranularScopes_ManageCanAccessAllEndpoints(t *testing.T) {
	// Create client with manage scope (full access)
	accessToken, client := createAdminClientWithToken(t)
	defer func() {
		_ = database.DeleteClient(context.Background(), nil, client.ID)
	}()

	// Create a test user
	testUser := &record.User{
		Subject:   fake.UUID(),
		Enabled:   true,
		Email:     fake.Email(),
		GivenName: "TestUser",
	}
	err := database.CreateUser(context.Background(), nil, testUser)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteUser(context.Background(), nil, testUser.ID)
	}()

	// Create a test client
	testClient := &record.Client{
		ClientIdentifier: "test-client-" + fake.LetterN(8),
		Enabled:          true,
	}
	err = database.CreateClient(context.Background(), nil, testClient)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteClient(context.Background(), nil, testClient.ID)
	}()

	baseURL := appConfig.AuthServer.BaseURL

	// Test: Should be able to access users
	resp := makeAPIRequest(t, "GET", baseURL+"/api/v1/admin/users/search", accessToken, nil)
	assert.Equal(t, http.StatusOK, resp.StatusCode, "manage should access user search")
	_ = resp.Body.Close()

	// Test: Should be able to update user profile
	resp = makeAPIRequest(t, "PUT", fmt.Sprintf("%s/api/v1/admin/users/%d/profile", baseURL, testUser.ID), accessToken, map[string]interface{}{
		"username":            "",
		"givenName":           "UpdatedName",
		"middleName":          "",
		"familyName":          "",
		"nickname":            "",
		"website":             "",
		"gender":              "",
		"dateOfBirth":         "",
		"zoneInfoCountryName": "",
		"zoneInfo":            "",
		"locale":              "",
	})
	assert.Equal(t, http.StatusOK, resp.StatusCode, "manage should update user profile")
	_ = resp.Body.Close()

	// Test: Should be able to access clients
	resp = makeAPIRequest(t, "GET", baseURL+"/api/v1/admin/clients", accessToken, nil)
	assert.Equal(t, http.StatusOK, resp.StatusCode, "manage should access clients list")
	_ = resp.Body.Close()

	// Test: Should be able to update client
	resp = makeAPIRequest(t, "PUT", fmt.Sprintf("%s/api/v1/admin/clients/%d", baseURL, testClient.ID), accessToken, map[string]interface{}{
		"clientIdentifier":  testClient.ClientIdentifier,
		"description":       "Updated description",
		"displayName":       testClient.DisplayName,
		"websiteUrl":        testClient.WebsiteURL,
		"privacyPolicyUrl":  testClient.PrivacyPolicyURL,
		"termsOfServiceUrl": testClient.TermsOfServiceURL,
		"showLogo":          testClient.ShowLogo,
		"showDisplayName":   testClient.ShowDisplayName,
		"showDescription":   testClient.ShowDescription,
		"showWebsiteUrl":    testClient.ShowWebsiteURL,
		"enabled":           testClient.Enabled,
		"consentRequired":   testClient.ConsentRequired,
		"expectedSettings":  expectedSettingsFromClient(testClient),
	})
	assert.Equal(t, http.StatusOK, resp.StatusCode, "manage should update client")
	_ = resp.Body.Close()

	// Test: Should be able to access settings
	resp = makeAPIRequest(t, "GET", baseURL+"/api/v1/admin/settings/general", accessToken, nil)
	assert.Equal(t, http.StatusOK, resp.StatusCode, "manage should access general settings")
	_ = resp.Body.Close()

	// Test: Should be able to access resources
	resp = makeAPIRequest(t, "GET", baseURL+"/api/v1/admin/resources", accessToken, nil)
	assert.Equal(t, http.StatusOK, resp.StatusCode, "manage should access resources")
	_ = resp.Body.Close()
}

// TestGranularScopes_PhoneCountriesAccessibleByAnyAdminScope verifies that
// reference data (phone-countries) is accessible by every administrative scope, and that each
// one is answered the same list: a manage-users integration may set a user's phone, so it must
// be able to read the ids it sends (#563).
func TestGranularScopes_PhoneCountriesAccessibleByAnyAdminScope(t *testing.T) {
	baseURL := appConfig.AuthServer.BaseURL

	testCases := []struct {
		name         string
		permissionID string
	}{
		{"admin-read", builtin.AdminReadPermissionIdentifier},
		{"manage-users", builtin.ManageUsersPermissionIdentifier},
		{"manage-clients", builtin.ManageClientsPermissionIdentifier},
		{"manage-settings", builtin.ManageSettingsPermissionIdentifier},
		{"manage", builtin.ManagePermissionIdentifier},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			accessToken, client := createClientWithGranularScope(t, tc.permissionID)
			defer func() {
				_ = database.DeleteClient(context.Background(), nil, client.ID)
			}()

			resp := makeAPIRequest(t, "GET", baseURL+"/api/v1/admin/phone-countries", accessToken, nil)
			defer func() { _ = resp.Body.Close() }()

			require.Equal(t, http.StatusOK, resp.StatusCode, "%s should read phone-countries", tc.name)

			var response api.GetPhoneCountriesResponse
			require.NoError(t, json.NewDecoder(resp.Body).Decode(&response))
			var portugal *api.PhoneCountryResponse
			for i := range response.PhoneCountries {
				if response.PhoneCountries[i].UniqueID == "PRT_0" {
					portugal = &response.PhoneCountries[i]
				}
			}
			require.NotNil(t, portugal, "PRT_0 present for %s", tc.name)
			assert.Equal(t, "+351", portugal.CallingCode)
			assert.Equal(t, "PT", portugal.Alpha2)
		})
	}
}

// TestGranularScopes_GroupsRequireUsersScope verifies that group endpoints
// require users scope (as groups are related to user management)
func TestGranularScopes_GroupsRequireUsersScope(t *testing.T) {
	// Create a test group
	testGroup := createTestGroup(t)
	defer func() {
		_ = database.DeleteGroup(context.Background(), nil, testGroup.ID)
	}()

	baseURL := appConfig.AuthServer.BaseURL

	testCases := []struct {
		name               string
		permissionID       string
		expectedReadStatus int
	}{
		{"admin-read", builtin.AdminReadPermissionIdentifier, http.StatusOK},
		{"manage-users", builtin.ManageUsersPermissionIdentifier, http.StatusOK},
		{"manage-clients", builtin.ManageClientsPermissionIdentifier, http.StatusForbidden},
		{"manage-settings", builtin.ManageSettingsPermissionIdentifier, http.StatusForbidden},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			accessToken, client := createClientWithGranularScope(t, tc.permissionID)
			defer func() {
				_ = database.DeleteClient(context.Background(), nil, client.ID)
			}()

			// Test reading groups
			resp := makeAPIRequest(t, "GET", baseURL+"/api/v1/admin/groups", accessToken, nil)
			defer func() { _ = resp.Body.Close() }()

			assert.Equal(t, tc.expectedReadStatus, resp.StatusCode, "%s should have status %d for groups GET", tc.name, tc.expectedReadStatus)
		})
	}
}

// TestGranularScopes_ResourcesRequireSettingsScope verifies that resource endpoints
// require settings scope
func TestGranularScopes_ResourcesRequireSettingsScope(t *testing.T) {
	baseURL := appConfig.AuthServer.BaseURL

	testCases := []struct {
		name               string
		permissionID       string
		expectedReadStatus int
	}{
		{"admin-read", builtin.AdminReadPermissionIdentifier, http.StatusOK},
		{"manage-users", builtin.ManageUsersPermissionIdentifier, http.StatusForbidden},
		{"manage-clients", builtin.ManageClientsPermissionIdentifier, http.StatusForbidden},
		{"manage-settings", builtin.ManageSettingsPermissionIdentifier, http.StatusOK},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			accessToken, client := createClientWithGranularScope(t, tc.permissionID)
			defer func() {
				_ = database.DeleteClient(context.Background(), nil, client.ID)
			}()

			// Test reading resources
			resp := makeAPIRequest(t, "GET", baseURL+"/api/v1/admin/resources", accessToken, nil)
			defer func() { _ = resp.Body.Close() }()

			assert.Equal(t, tc.expectedReadStatus, resp.StatusCode, "%s should have status %d for resources GET", tc.name, tc.expectedReadStatus)
		})
	}
}

// TestGranularScopes_UserPermissionsRequireUsersScope verifies that user permission endpoints
// require users scope
func TestGranularScopes_UserPermissionsRequireUsersScope(t *testing.T) {
	// Create a test user
	testUser := &record.User{
		Subject:   fake.UUID(),
		Enabled:   true,
		Email:     fake.Email(),
		GivenName: "TestUser",
	}
	err := database.CreateUser(context.Background(), nil, testUser)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteUser(context.Background(), nil, testUser.ID)
	}()

	baseURL := appConfig.AuthServer.BaseURL

	testCases := []struct {
		name               string
		permissionID       string
		expectedReadStatus int
	}{
		{"admin-read", builtin.AdminReadPermissionIdentifier, http.StatusOK},
		{"manage-users", builtin.ManageUsersPermissionIdentifier, http.StatusOK},
		{"manage-clients", builtin.ManageClientsPermissionIdentifier, http.StatusForbidden},
		{"manage-settings", builtin.ManageSettingsPermissionIdentifier, http.StatusForbidden},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			accessToken, client := createClientWithGranularScope(t, tc.permissionID)
			defer func() {
				_ = database.DeleteClient(context.Background(), nil, client.ID)
			}()

			// Test reading user permissions
			resp := makeAPIRequest(t, "GET", fmt.Sprintf("%s/api/v1/admin/users/%d/permissions", baseURL, testUser.ID), accessToken, nil)
			defer func() { _ = resp.Body.Close() }()

			assert.Equal(t, tc.expectedReadStatus, resp.StatusCode, "%s should have status %d for user permissions GET", tc.name, tc.expectedReadStatus)
		})
	}
}

// TestGranularScopes_ClientPermissionsRequireClientsScope verifies that client permission endpoints
// require clients scope
func TestGranularScopes_ClientPermissionsRequireClientsScope(t *testing.T) {
	// Create a test client
	testClient := &record.Client{
		ClientIdentifier: "test-client-" + fake.LetterN(8),
		Enabled:          true,
	}
	err := database.CreateClient(context.Background(), nil, testClient)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteClient(context.Background(), nil, testClient.ID)
	}()

	baseURL := appConfig.AuthServer.BaseURL

	testCases := []struct {
		name               string
		permissionID       string
		expectedReadStatus int
	}{
		{"admin-read", builtin.AdminReadPermissionIdentifier, http.StatusOK},
		{"manage-users", builtin.ManageUsersPermissionIdentifier, http.StatusForbidden},
		{"manage-clients", builtin.ManageClientsPermissionIdentifier, http.StatusOK},
		{"manage-settings", builtin.ManageSettingsPermissionIdentifier, http.StatusForbidden},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			accessToken, client := createClientWithGranularScope(t, tc.permissionID)
			defer func() {
				_ = database.DeleteClient(context.Background(), nil, client.ID)
			}()

			// Test reading client permissions
			resp := makeAPIRequest(t, "GET", fmt.Sprintf("%s/api/v1/admin/clients/%d/permissions", baseURL, testClient.ID), accessToken, nil)
			defer func() { _ = resp.Body.Close() }()

			assert.Equal(t, tc.expectedReadStatus, resp.StatusCode, "%s should have status %d for client permissions GET", tc.name, tc.expectedReadStatus)
		})
	}
}

// TestGranularScopes_WriteOperationsRequireSpecificScopes tests that write operations
// (POST, PUT, DELETE) require the specific domain scope, not just admin-read
func TestGranularScopes_WriteOperationsRequireSpecificScopes(t *testing.T) {
	baseURL := appConfig.AuthServer.BaseURL

	// Create admin-read client (read-only)
	readOnlyToken, readOnlyClient := createClientWithGranularScope(t, builtin.AdminReadPermissionIdentifier)
	defer func() {
		_ = database.DeleteClient(context.Background(), nil, readOnlyClient.ID)
	}()

	// Create manage-users client (full user access)
	usersToken, usersClient := createClientWithGranularScope(t, builtin.ManageUsersPermissionIdentifier)
	defer func() {
		_ = database.DeleteClient(context.Background(), nil, usersClient.ID)
	}()

	// Test user creation
	t.Run("user creation requires manage-users scope", func(t *testing.T) {
		newUserPayload := map[string]interface{}{
			"email":    fake.Email(),
			"password": fake.Password(12),
		}

		// admin-read should fail
		resp := makeAPIRequest(t, "POST", baseURL+"/api/v1/admin/users/create", readOnlyToken, newUserPayload)
		assert.Equal(t, http.StatusForbidden, resp.StatusCode, "admin-read should not create users")
		_ = resp.Body.Close()

		// manage-users should succeed
		resp = makeAPIRequest(t, "POST", baseURL+"/api/v1/admin/users/create", usersToken, newUserPayload)
		// Check if it's OK or a validation error (not forbidden)
		assert.NotEqual(t, http.StatusForbidden, resp.StatusCode, "manage-users should be authorized to create users")

		// If created successfully, clean up
		if resp.StatusCode == http.StatusCreated {
			var result map[string]interface{}
			_ = json.NewDecoder(resp.Body).Decode(&result)
			if userID, ok := result["id"].(float64); ok {
				_ = database.DeleteUser(context.Background(), nil, int64(userID))
			}
		}
		_ = resp.Body.Close()
	})

	// Test group creation
	t.Run("group creation requires manage-users scope", func(t *testing.T) {
		newGroupPayload := map[string]interface{}{
			"groupIdentifier": "test-group-" + fake.LetterN(8),
			"description":     "Test group",
		}

		// admin-read should fail
		resp := makeAPIRequest(t, "POST", baseURL+"/api/v1/admin/groups", readOnlyToken, newGroupPayload)
		assert.Equal(t, http.StatusForbidden, resp.StatusCode, "admin-read should not create groups")
		_ = resp.Body.Close()

		// manage-users should succeed
		resp = makeAPIRequest(t, "POST", baseURL+"/api/v1/admin/groups", usersToken, newGroupPayload)
		assert.NotEqual(t, http.StatusForbidden, resp.StatusCode, "manage-users should be authorized to create groups")

		// If created successfully, clean up
		if resp.StatusCode == http.StatusCreated {
			var result map[string]interface{}
			_ = json.NewDecoder(resp.Body).Decode(&result)
			if groupID, ok := result["id"].(float64); ok {
				_ = database.DeleteGroup(context.Background(), nil, int64(groupID))
			}
		}
		_ = resp.Body.Close()
	})
}
