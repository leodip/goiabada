package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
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

// Test GET /api/v1/admin/clients/{id}/permissions success
func TestAPIClientPermissions_Get_Success(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	// Create client
	client := &record.Client{ClientIdentifier: "api-perm-get-" + fake.LetterN(6), Enabled: true, IsPublic: true}
	err := database.CreateClient(context.Background(), nil, client)
	require.NoError(t, err)
	defer func() { _ = database.DeleteClient(context.Background(), nil, client.ID) }()

	// Create resource + permission and assign to client
	resource := createResource(t)
	perm := createPermission(t, resource.ID)
	err = database.CreateClientPermission(context.Background(), nil, &record.ClientPermission{ClientID: client.ID, PermissionID: perm.ID})
	require.NoError(t, err)

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10) + "/permissions"
	resp := makeAPIRequest(t, "GET", url, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	var apiResp api.GetClientPermissionsResponse
	err = json.NewDecoder(resp.Body).Decode(&apiResp)
	require.NoError(t, err)
	assert.Equal(t, client.ID, apiResp.Client.ID)
	assert.GreaterOrEqual(t, len(apiResp.Permissions), 1)

	// Ensure the expected permission is present
	found := false
	for _, p := range apiResp.Permissions {
		if p.ID == perm.ID && p.Resource.ID == resource.ID {
			found = true
			break
		}
	}
	assert.True(t, found, "expected assigned permission in response")
}

// Test GET error cases: invalid id and not found
func TestAPIClientPermissions_Get_Errors(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	// Invalid format id
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/abc/permissions"
	resp := makeAPIRequest(t, "GET", url, accessToken, nil)
	defer func(r *http.Response) { _ = r.Body.Close() }(resp)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	var errResp api.ErrorResponse
	_ = json.NewDecoder(resp.Body).Decode(&errResp)
	assert.Equal(t, "Invalid client ID format", errResp.ErrorDescription)

	// Not found
	url = appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/9999999/permissions"
	resp = makeAPIRequest(t, "GET", url, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
	errResp = api.ErrorResponse{}
	_ = json.NewDecoder(resp.Body).Decode(&errResp)
	assert.Equal(t, "Client not found", errResp.ErrorDescription)
}

// Test PUT /api/v1/admin/clients/{id}/permissions add and remove
func TestAPIClientPermissions_Put_AddRemove(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	// Create confidential client with client-credentials enabled
	secret := fake.Password(32)
	enc, err := dataCipher.Encrypt(secret)
	require.NoError(t, err)

	client := &record.Client{
		ClientIdentifier:         "api-perm-put-" + strings.ToLower(fake.LetterN(6)),
		Enabled:                  true,
		ClientCredentialsEnabled: true,
		IsPublic:                 false,
		ClientSecretEncrypted:    enc,
	}
	err = database.CreateClient(context.Background(), nil, client)
	require.NoError(t, err)
	defer func() { _ = database.DeleteClient(context.Background(), nil, client.ID) }()

	// Create two permissions
	res := createResource(t)
	p1 := createPermission(t, res.ID)
	p2 := createPermission(t, res.ID)

	// First assign p1 (with a duplicate in request to test de-dup)
	putURL := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10) + "/permissions"
	reqBody := api.UpdateClientPermissionsRequest{PermissionIDs: []int64{p1.ID, p1.ID}, ExpectedPermissionIDs: getClientPermissionIDs(t, accessToken, client.ID)}
	resp := makeAPIRequest(t, "PUT", putURL, accessToken, &reqBody)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	var success api.SuccessResponse
	err = json.NewDecoder(resp.Body).Decode(&success)
	require.NoError(t, err)
	assert.True(t, success.Success)

	// Verify only p1 is assigned
	cps, err := database.GetClientPermissionsByClientID(context.Background(), nil, client.ID)
	require.NoError(t, err)
	assert.Len(t, cps, 1)
	assert.Equal(t, p1.ID, cps[0].PermissionID)

	// Now replace with p2 (should remove p1 and add p2)
	reqBody = api.UpdateClientPermissionsRequest{PermissionIDs: []int64{p2.ID}, ExpectedPermissionIDs: getClientPermissionIDs(t, accessToken, client.ID)}
	resp2 := makeAPIRequest(t, "PUT", putURL, accessToken, &reqBody)
	defer func() { _ = resp2.Body.Close() }()
	assert.Equal(t, http.StatusOK, resp2.StatusCode)

	cps, err = database.GetClientPermissionsByClientID(context.Background(), nil, client.ID)
	require.NoError(t, err)
	assert.Len(t, cps, 1)
	assert.Equal(t, p2.ID, cps[0].PermissionID)
}

// Test PUT idempotence when sending the same set of permissions
func TestAPIClientPermissions_Put_Idempotent(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	// Create confidential client with client-credentials enabled
	secret := fake.Password(32)
	enc, err := dataCipher.Encrypt(secret)
	require.NoError(t, err)

	client := &record.Client{ClientIdentifier: "api-perm-put-same-" + strings.ToLower(fake.LetterN(6)), Enabled: true, ClientCredentialsEnabled: true, IsPublic: false, ClientSecretEncrypted: enc}
	err = database.CreateClient(context.Background(), nil, client)
	require.NoError(t, err)
	defer func() { _ = database.DeleteClient(context.Background(), nil, client.ID) }()

	// Create one permission and assign via PUT
	res := createResource(t)
	p := createPermission(t, res.ID)

	putURL := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10) + "/permissions"
	reqBody := api.UpdateClientPermissionsRequest{PermissionIDs: []int64{p.ID}, ExpectedPermissionIDs: getClientPermissionIDs(t, accessToken, client.ID)}
	resp := makeAPIRequest(t, "PUT", putURL, accessToken, &reqBody)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	// Verify assignment
	cps, err := database.GetClientPermissionsByClientID(context.Background(), nil, client.ID)
	require.NoError(t, err)
	assert.Len(t, cps, 1)
	assert.Equal(t, p.ID, cps[0].PermissionID)

	// Call PUT again with the same set (no changes expected), carrying the set as read again
	reqBody.ExpectedPermissionIDs = getClientPermissionIDs(t, accessToken, client.ID)
	resp2 := makeAPIRequest(t, "PUT", putURL, accessToken, &reqBody)
	defer func() { _ = resp2.Body.Close() }()
	assert.Equal(t, http.StatusOK, resp2.StatusCode)

	// Verify still exactly one assignment, unchanged
	cps, err = database.GetClientPermissionsByClientID(context.Background(), nil, client.ID)
	require.NoError(t, err)
	assert.Len(t, cps, 1)
	assert.Equal(t, p.ID, cps[0].PermissionID)
}

// Test GET and PUT unauthorized (no access token)
func TestAPIClientPermissions_Unauthorized(t *testing.T) {
	// Create a target client
	client := &record.Client{ClientIdentifier: "api-perm-unauth-" + fake.LetterN(6), Enabled: true, ClientCredentialsEnabled: true, IsPublic: true}
	err := database.CreateClient(context.Background(), nil, client)
	require.NoError(t, err)
	defer func() { _ = database.DeleteClient(context.Background(), nil, client.ID) }()

	// GET without token
	getURL := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10) + "/permissions"
	httpClient := createHTTPClient(t)
	req, _ := http.NewRequest("GET", getURL, nil)
	resp, err := httpClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	buf := new(bytes.Buffer)
	_, _ = buf.ReadFrom(resp.Body)
	assert.Contains(t, buf.String(), "Access token required.")

	// PUT without token
	putURL := getURL
	reqBody := api.UpdateClientPermissionsRequest{PermissionIDs: []int64{}, ExpectedPermissionIDs: []int64{}}
	bodyBytes, err := json.Marshal(&reqBody)
	require.NoError(t, err)
	req, _ = http.NewRequest("PUT", putURL, bytes.NewBuffer(bodyBytes))
	resp2, err := httpClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp2.Body.Close() }()
	assert.Equal(t, http.StatusUnauthorized, resp2.StatusCode)
	buf2 := new(bytes.Buffer)
	_, _ = buf2.ReadFrom(resp2.Body)
	assert.Contains(t, buf2.String(), "Access token required.")
}

// Test PUT with the client credentials flow off: turning the flow off removes nothing, and
// permissions can be added and removed on a confidential client with the flow off as well as
// added on a public client.
func TestAPIClientPermissions_Put_WithClientCredentialsOff(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)
	res := createResource(t)
	p1 := createPermission(t, res.ID)
	p2 := createPermission(t, res.ID)

	t.Run("confidential client with flow turned off", func(t *testing.T) {
		client := createClientForPermissionsSave(t)
		permsURL := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10) + "/permissions"
		flowsURL := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10) + "/oauth2-flows"

		// Grant p1 while the client credentials flow is on.
		grantResp := makeAPIRequest(t, "PUT", permsURL, accessToken, api.UpdateClientPermissionsRequest{
			PermissionIDs:         []int64{p1.ID},
			ExpectedPermissionIDs: getClientPermissionIDs(t, accessToken, client.ID),
		})
		defer func() { _ = grantResp.Body.Close() }()
		require.Equal(t, http.StatusOK, grantResp.StatusCode)

		// Turn the client credentials flow off through the flows save.
		flowsResp := makeAPIRequest(t, "PUT", flowsURL, accessToken, api.UpdateClientOAuth2FlowsRequest{
			ClientCredentialsEnabled: false,
		})
		defer func() { _ = flowsResp.Body.Close() }()
		require.Equal(t, http.StatusOK, flowsResp.StatusCode)
		var flowsBody api.UpdateClientResponse
		require.NoError(t, json.NewDecoder(flowsResp.Body).Decode(&flowsBody))
		require.False(t, flowsBody.Client.ClientCredentialsEnabled)

		// Turning the flow off removes nothing: reading back still returns p1.
		loadedAfterDisable := getClientPermissionIDs(t, accessToken, client.ID)
		assert.Equal(t, []int64{p1.ID}, loadedAfterDisable)

		// Add p2 while the flow is off.
		addResp := makeAPIRequest(t, "PUT", permsURL, accessToken, api.UpdateClientPermissionsRequest{
			PermissionIDs:         []int64{p1.ID, p2.ID},
			ExpectedPermissionIDs: loadedAfterDisable,
		})
		defer func() { _ = addResp.Body.Close() }()
		require.Equal(t, http.StatusOK, addResp.StatusCode)

		cps, err := database.GetClientPermissionsByClientID(context.Background(), nil, client.ID)
		require.NoError(t, err)
		storedAfterAdd := make([]int64, 0, len(cps))
		for _, cp := range cps {
			storedAfterAdd = append(storedAfterAdd, cp.PermissionID)
		}
		assert.ElementsMatch(t, []int64{p1.ID, p2.ID}, storedAfterAdd)

		// Remove p1 while the flow is off.
		loadedAfterAdd := getClientPermissionIDs(t, accessToken, client.ID)
		removeResp := makeAPIRequest(t, "PUT", permsURL, accessToken, api.UpdateClientPermissionsRequest{
			PermissionIDs:         []int64{p2.ID},
			ExpectedPermissionIDs: loadedAfterAdd,
		})
		defer func() { _ = removeResp.Body.Close() }()
		require.Equal(t, http.StatusOK, removeResp.StatusCode)

		cps, err = database.GetClientPermissionsByClientID(context.Background(), nil, client.ID)
		require.NoError(t, err)
		require.Len(t, cps, 1)
		assert.Equal(t, p2.ID, cps[0].PermissionID)
	})

	t.Run("public client", func(t *testing.T) {
		client := &record.Client{
			ClientIdentifier:         "api-perm-put-public-" + strings.ToLower(fake.LetterN(6)),
			Enabled:                  true,
			ClientCredentialsEnabled: false,
			IsPublic:                 true,
		}
		require.NoError(t, database.CreateClient(context.Background(), nil, client))
		t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })

		permsURL := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10) + "/permissions"
		addResp := makeAPIRequest(t, "PUT", permsURL, accessToken, api.UpdateClientPermissionsRequest{
			PermissionIDs:         []int64{p1.ID},
			ExpectedPermissionIDs: getClientPermissionIDs(t, accessToken, client.ID),
		})
		defer func() { _ = addResp.Body.Close() }()
		require.Equal(t, http.StatusOK, addResp.StatusCode)

		cps, err := database.GetClientPermissionsByClientID(context.Background(), nil, client.ID)
		require.NoError(t, err)
		require.Len(t, cps, 1)
		assert.Equal(t, p1.ID, cps[0].PermissionID)
	})
}

// Test PUT on system-level client: verifies that the handler allows modifying
// permissions on a system-level client (no system-level blocking).
// Saves original permissions, adds a test one, asserts 200, then restores everything.
func TestAPIClientPermissions_Put_SystemLevelAllowed(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	// Find the system-level admin-console-client via DB
	sysClient, err := database.GetClientByClientIdentifier(context.Background(), nil, builtin.AdminConsoleClientIdentifier)
	require.NoError(t, err)
	if sysClient == nil {
		t.Skip("system-level client not found")
	}

	// GET current permissions to save for restore
	getURL := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(sysClient.ID, 10) + "/permissions"
	respGet := makeAPIRequest(t, "GET", getURL, accessToken, nil)
	defer func() { _ = respGet.Body.Close() }()
	assert.Equal(t, http.StatusOK, respGet.StatusCode)

	var permsResp api.GetClientPermissionsResponse
	err = json.NewDecoder(respGet.Body).Decode(&permsResp)
	require.NoError(t, err)

	// Collect original permission IDs for restore; never nil, since the loaded list is sent as it
	// was read and [] is a real value there
	originalPermIDs := []int64{}
	for _, p := range permsResp.Permissions {
		originalPermIDs = append(originalPermIDs, p.ID)
	}

	// Create a new test resource + permission to add
	testResource := createResource(t)
	testPerm := createPermission(t, testResource.ID)

	// PUT: original permissions plus the new test permission
	modifiedPermIDs := append([]int64{}, originalPermIDs...)
	modifiedPermIDs = append(modifiedPermIDs, testPerm.ID)

	putURL := getURL
	reqBody := api.UpdateClientPermissionsRequest{PermissionIDs: modifiedPermIDs, ExpectedPermissionIDs: originalPermIDs}
	respPut := makeAPIRequest(t, "PUT", putURL, accessToken, &reqBody)
	defer func() { _ = respPut.Body.Close() }()

	// System-level client should NOT be blocked — expect 200
	assert.Equal(t, http.StatusOK, respPut.StatusCode)

	var putSuccess api.SuccessResponse
	_ = json.NewDecoder(respPut.Body).Decode(&putSuccess)
	assert.True(t, putSuccess.Success)

	// Verify the test permission was added
	cps, err := database.GetClientPermissionsByClientID(context.Background(), nil, sysClient.ID)
	require.NoError(t, err)
	foundTest := false
	for _, cp := range cps {
		if cp.PermissionID == testPerm.ID {
			foundTest = true
			break
		}
	}
	assert.True(t, foundTest, "test permission should be assigned to system-level client")

	// Restore original permissions
	restoreBody := api.UpdateClientPermissionsRequest{PermissionIDs: originalPermIDs, ExpectedPermissionIDs: getClientPermissionIDs(t, accessToken, sysClient.ID)}
	respRestore := makeAPIRequest(t, "PUT", putURL, accessToken, &restoreBody)
	defer func() { _ = respRestore.Body.Close() }()
	assert.Equal(t, http.StatusOK, respRestore.StatusCode)
}

// Test PUT validation: permission id not found
func TestAPIClientPermissions_Put_PermissionNotFound(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	// Create client with client-credentials enabled
	client := &record.Client{ClientIdentifier: "api-perm-put-noperm-" + fake.LetterN(6), Enabled: true, ClientCredentialsEnabled: true, IsPublic: true}
	err := database.CreateClient(context.Background(), nil, client)
	require.NoError(t, err)
	defer func() { _ = database.DeleteClient(context.Background(), nil, client.ID) }()

	putURL := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10) + "/permissions"
	reqBody := api.UpdateClientPermissionsRequest{PermissionIDs: []int64{99999999}, ExpectedPermissionIDs: getClientPermissionIDs(t, accessToken, client.ID)}
	resp := makeAPIRequest(t, "PUT", putURL, accessToken, &reqBody)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)

	var errResp api.ErrorResponse
	_ = json.NewDecoder(resp.Body).Decode(&errResp)
	assert.Contains(t, strings.ToLower(errResp.ErrorDescription), "permission not found")
}

// Test PUT insufficient scope (expect 403)
func TestAPIClientPermissions_Put_InsufficientScope(t *testing.T) {
	// A valid token whose only scope is one no route grants, so the route answers 403
	tok := createClientCredentialsTokenWithoutRouteScope(t)

	// Create target client to update
	target := &record.Client{ClientIdentifier: "api-perm-put-target-" + fake.LetterN(6), Enabled: true, ClientCredentialsEnabled: true, IsPublic: true}
	err := database.CreateClient(context.Background(), nil, target)
	require.NoError(t, err)
	defer func() { _ = database.DeleteClient(context.Background(), nil, target.ID) }()

	putURL := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(target.ID, 10) + "/permissions"
	reqBody := api.UpdateClientPermissionsRequest{PermissionIDs: []int64{}, ExpectedPermissionIDs: []int64{}}
	// Intentionally use insufficient scope token
	resp := makeAPIRequest(t, "PUT", putURL, tok, &reqBody)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	// Plain text error from middleware
	buf := new(bytes.Buffer)
	_, _ = buf.ReadFrom(resp.Body)
	assert.Contains(t, buf.String(), "Insufficient scope.")
}

// getClientPermissionIDs reads the client's grants through the API, as a caller does before a
// save, and returns their ids: the loaded set a save carries (#428).
func getClientPermissionIDs(t *testing.T, accessToken string, clientID int64) []int64 {
	t.Helper()
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(clientID, 10) + "/permissions"
	resp := makeAPIRequest(t, "GET", url, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var body api.GetClientPermissionsResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
	ids := []int64{}
	for _, p := range body.Permissions {
		ids = append(ids, p.ID)
	}
	return ids
}

// createClientForPermissionsSave creates a confidential client with the client credentials flow
// enabled and removes it afterwards.
func createClientForPermissionsSave(t *testing.T) *record.Client {
	t.Helper()
	enc, err := dataCipher.Encrypt(fake.Password(32))
	require.NoError(t, err)
	client := &record.Client{
		ClientIdentifier:         "api-perm-expected-" + strings.ToLower(fake.LetterN(6)),
		Enabled:                  true,
		ClientCredentialsEnabled: true,
		ClientSecretEncrypted:    enc,
	}
	require.NoError(t, database.CreateClient(context.Background(), nil, client))
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })
	return client
}

// The loaded set is required: absent or null answers 400 naming the field, and nothing is granted
// (#428).
func TestAPIClientPermissions_Put_TheLoadedListIsRequired(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)
	client := createClientForPermissionsSave(t)
	perm := createPermission(t, createResource(t).ID)
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10) + "/permissions"

	bodies := map[string]interface{}{
		"absent": map[string]interface{}{"permissionIDs": []int64{perm.ID}},
		"null":   map[string]interface{}{"permissionIDs": []int64{perm.ID}, "expectedPermissionIds": nil},
	}
	for name, body := range bodies {
		t.Run(name, func(t *testing.T) {
			resp := makeAPIRequest(t, "PUT", url, accessToken, body)
			defer func() { _ = resp.Body.Close() }()
			assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
			var got map[string]interface{}
			require.NoError(t, json.NewDecoder(resp.Body).Decode(&got))
			assert.Equal(t, "VALIDATION_ERROR", got["error_code"])
			assert.Contains(t, got["error_description"], "expectedPermissionIds is required")
			assert.Empty(t, getClientPermissionIDs(t, accessToken, client.ID))
		})
	}
}

// Two administrators load the same grants; the first revokes one, and the second, still holding
// the set as it was, saves. The second is refused 409 CONCURRENT_UPDATE and writes nothing, rather
// than re-granting what the first had just revoked (#428).
func TestAPIClientPermissions_Put_AnOutdatedLoadedListIsRefused(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)
	client := createClientForPermissionsSave(t)
	res := createResource(t)
	permA := createPermission(t, res.ID)
	permB := createPermission(t, res.ID)
	permC := createPermission(t, res.ID)
	for _, p := range []*record.Permission{permA, permB} {
		require.NoError(t, database.CreateClientPermission(context.Background(), nil, &record.ClientPermission{ClientID: client.ID, PermissionID: p.ID}))
	}
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/clients/" + strconv.FormatInt(client.ID, 10) + "/permissions"

	loadedByBoth := getClientPermissionIDs(t, accessToken, client.ID)

	first := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateClientPermissionsRequest{
		PermissionIDs: []int64{permB.ID}, ExpectedPermissionIDs: loadedByBoth})
	defer func() { _ = first.Body.Close() }()
	require.Equal(t, http.StatusOK, first.StatusCode)

	second := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateClientPermissionsRequest{
		PermissionIDs: []int64{permA.ID, permB.ID, permC.ID}, ExpectedPermissionIDs: loadedByBoth})
	defer func() { _ = second.Body.Close() }()
	assert.Equal(t, http.StatusConflict, second.StatusCode)
	var body map[string]interface{}
	require.NoError(t, json.NewDecoder(second.Body).Decode(&body))
	assert.Equal(t, "CONCURRENT_UPDATE", body["error_code"])

	assert.Equal(t, []int64{permB.ID}, getClientPermissionIDs(t, accessToken, client.ID), "the first save's result stands")
}
