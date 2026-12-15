package integration

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func expectedSettingsFromGroup(g *record.Group) *api.ExpectedGroupSettings {
	return &api.ExpectedGroupSettings{
		GroupIdentifier:      g.GroupIdentifier,
		Description:          g.Description,
		IncludeInIDToken:     g.IncludeInIDToken,
		IncludeInAccessToken: g.IncludeInAccessToken,
	}
}

// TestAPIGroupUpdatePut tests the PUT /api/v1/admin/groups/{id} endpoint
func TestAPIGroupUpdatePut_Success(t *testing.T) {
	// Setup: Create admin client and get access token
	accessToken, _ := createAdminClientWithToken(t)

	// Setup: Create test group
	testGroup := createTestGroup(t)
	defer func() {
		_ = database.DeleteGroup(context.Background(), nil, testGroup.ID)
	}()

	// Test: Update group
	updateReq := api.UpdateGroupRequest{
		GroupIdentifier:      "updated-group-" + fake.LetterN(6),
		Description:          "Updated group description",
		IncludeInIDToken:     false,
		IncludeInAccessToken: true,
		ExpectedSettings:     expectedSettingsFromGroup(testGroup),
	}

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/groups/" + strconv.FormatInt(testGroup.ID, 10)
	resp := makeAPIRequest(t, "PUT", url, accessToken, updateReq)
	defer func() { _ = resp.Body.Close() }()

	// Assert: Response should be successful
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))

	// Parse response
	var updateResponse api.UpdateGroupResponse
	err := json.NewDecoder(resp.Body).Decode(&updateResponse)
	require.NoError(t, err)

	// Assert: Response should reflect updates
	assert.Equal(t, testGroup.ID, updateResponse.Group.ID)
	assert.Equal(t, updateReq.GroupIdentifier, updateResponse.Group.GroupIdentifier)
	assert.Equal(t, updateReq.Description, updateResponse.Group.Description)
	assert.Equal(t, updateReq.IncludeInIDToken, updateResponse.Group.IncludeInIDToken)
	assert.Equal(t, updateReq.IncludeInAccessToken, updateResponse.Group.IncludeInAccessToken)
	assert.GreaterOrEqual(t, updateResponse.Group.MemberCount, 0, "MemberCount should be non-negative")

	// Verify changes were persisted to database
	updatedGroup, err := database.GetGroupByID(context.Background(), nil, testGroup.ID)
	require.NoError(t, err)
	assert.NotNil(t, updatedGroup)
	assert.Equal(t, updateReq.GroupIdentifier, updatedGroup.GroupIdentifier)
	assert.Equal(t, updateReq.Description, updatedGroup.Description)
	assert.Equal(t, updateReq.IncludeInIDToken, updatedGroup.IncludeInIDToken)
	assert.Equal(t, updateReq.IncludeInAccessToken, updatedGroup.IncludeInAccessToken)
}

func TestAPIGroupUpdatePut_ValidationErrors(t *testing.T) {
	// Setup: Create admin client and get access token
	accessToken, _ := createAdminClientWithToken(t)

	// Setup: Create test group
	testGroup := createTestGroup(t)
	defer func() {
		_ = database.DeleteGroup(context.Background(), nil, testGroup.ID)
	}()

	testCases := []struct {
		name           string
		request        api.UpdateGroupRequest
		expectedStatus int
	}{
		{
			"empty group identifier",
			api.UpdateGroupRequest{
				GroupIdentifier:  "",
				Description:      "Valid description",
				ExpectedSettings: expectedSettingsFromGroup(testGroup),
			},
			http.StatusBadRequest,
		},
		{
			"description too long",
			api.UpdateGroupRequest{
				GroupIdentifier:  "valid-identifier",
				Description:      strings.Repeat("a", 101), // 101 characters, exceeds 100 limit
				ExpectedSettings: expectedSettingsFromGroup(testGroup),
			},
			http.StatusBadRequest,
		},
		{
			"invalid identifier format",
			api.UpdateGroupRequest{
				GroupIdentifier:  "invalid identifier with spaces",
				Description:      "Valid description",
				ExpectedSettings: expectedSettingsFromGroup(testGroup),
			},
			http.StatusBadRequest,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			url := appConfig.AuthServer.BaseURL + "/api/v1/admin/groups/" + strconv.FormatInt(testGroup.ID, 10)
			resp := makeAPIRequest(t, "PUT", url, accessToken, tc.request)
			defer func() { _ = resp.Body.Close() }()

			assert.Equal(t, tc.expectedStatus, resp.StatusCode)
		})
	}
}

func TestAPIGroupUpdatePut_DuplicateIdentifier(t *testing.T) {
	// Setup: Create admin client and get access token
	accessToken, _ := createAdminClientWithToken(t)

	// Setup: Create two test groups
	testGroup1 := createTestGroup(t)
	defer func() {
		_ = database.DeleteGroup(context.Background(), nil, testGroup1.ID)
	}()

	testGroup2 := createTestGroup(t)
	defer func() {
		_ = database.DeleteGroup(context.Background(), nil, testGroup2.ID)
	}()

	// Test: Try to update group2 with group1's identifier
	updateReq := api.UpdateGroupRequest{
		GroupIdentifier:  testGroup1.GroupIdentifier,
		Description:      "Updated description",
		ExpectedSettings: expectedSettingsFromGroup(testGroup2),
	}

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/groups/" + strconv.FormatInt(testGroup2.ID, 10)
	resp := makeAPIRequest(t, "PUT", url, accessToken, updateReq)
	defer func() { _ = resp.Body.Close() }()

	// Assert: Should return validation error
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	var errResp api.ErrorResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&errResp))
	assert.Equal(t, "handler.group.identifier_in_use", errResp.ErrorCode)
}

func TestAPIGroupUpdatePut_SameIdentifier(t *testing.T) {
	// Setup: Create admin client and get access token
	accessToken, _ := createAdminClientWithToken(t)

	// Setup: Create test group
	testGroup := createTestGroup(t)
	defer func() {
		_ = database.DeleteGroup(context.Background(), nil, testGroup.ID)
	}()

	// Test: Update group with same identifier (should be allowed)
	updateReq := api.UpdateGroupRequest{
		GroupIdentifier:      testGroup.GroupIdentifier, // Same identifier
		Description:          "Updated description",
		IncludeInIDToken:     !testGroup.IncludeInIDToken,
		IncludeInAccessToken: !testGroup.IncludeInAccessToken,
		ExpectedSettings:     expectedSettingsFromGroup(testGroup),
	}

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/groups/" + strconv.FormatInt(testGroup.ID, 10)
	resp := makeAPIRequest(t, "PUT", url, accessToken, updateReq)
	defer func() { _ = resp.Body.Close() }()

	// Assert: Response should be successful
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	// Parse response
	var updateResponse api.UpdateGroupResponse
	err := json.NewDecoder(resp.Body).Decode(&updateResponse)
	require.NoError(t, err)

	// Assert: Should allow update with same identifier
	assert.Equal(t, updateReq.GroupIdentifier, updateResponse.Group.GroupIdentifier)
	assert.Equal(t, updateReq.Description, updateResponse.Group.Description)
}

func TestAPIGroupUpdatePut_NotFound(t *testing.T) {
	// Setup: Create admin client and get access token
	accessToken, _ := createAdminClientWithToken(t)

	// Test: Update non-existent group
	updateReq := api.UpdateGroupRequest{
		GroupIdentifier: "valid-identifier",
		Description:     "Valid description",
	}

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/groups/99999"
	resp := makeAPIRequest(t, "PUT", url, accessToken, updateReq)
	defer func() { _ = resp.Body.Close() }()

	// Assert: Should return 404
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
}

func TestAPIGroupUpdatePut_InvalidID(t *testing.T) {
	// Setup: Create admin client and get access token
	accessToken, _ := createAdminClientWithToken(t)

	updateReq := api.UpdateGroupRequest{
		GroupIdentifier: "valid-identifier",
		Description:     "Valid description",
	}

	testCases := []struct {
		name           string
		groupID        string
		expectedStatus int
	}{
		{"non-numeric ID", "abc", http.StatusBadRequest},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			url := appConfig.AuthServer.BaseURL + "/api/v1/admin/groups/" + tc.groupID
			resp := makeAPIRequest(t, "PUT", url, accessToken, updateReq)
			defer func() { _ = resp.Body.Close() }()

			assert.Equal(t, tc.expectedStatus, resp.StatusCode)
		})
	}
}

func TestAPIGroupUpdatePut_InvalidRequestBody(t *testing.T) {
	// Setup: Create admin client and get access token
	accessToken, _ := createAdminClientWithToken(t)

	// Setup: Create test group
	testGroup := createTestGroup(t)
	defer func() {
		_ = database.DeleteGroup(context.Background(), nil, testGroup.ID)
	}()

	// Test: Invalid JSON
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/groups/" + strconv.FormatInt(testGroup.ID, 10)
	req, err := http.NewRequest("PUT", url, nil) // No body
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Content-Type", "application/json")

	httpClient := createHTTPClient(t)
	resp, err := httpClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	// Assert: Should return 400 Bad Request
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

func TestAPIGroupUpdatePut_Unauthorized(t *testing.T) {
	// Setup: Create test group
	testGroup := createTestGroup(t)
	defer func() {
		_ = database.DeleteGroup(context.Background(), nil, testGroup.ID)
	}()

	// Test: Request without access token
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/groups/" + strconv.FormatInt(testGroup.ID, 10)
	req, err := http.NewRequest("PUT", url, nil)
	require.NoError(t, err)

	httpClient := createHTTPClient(t)
	resp, err := httpClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	// Assert: Should be unauthorized
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}

func TestAPIGroupUpdatePut_WhitespaceHandling(t *testing.T) {
	// Setup: Create admin client and get access token
	accessToken, _ := createAdminClientWithToken(t)

	// Setup: Create test group
	testGroup := createTestGroup(t)
	defer func() {
		_ = database.DeleteGroup(context.Background(), nil, testGroup.ID)
	}()

	// Test: Update with whitespace that should fail validation
	updateReq := api.UpdateGroupRequest{
		GroupIdentifier:      "  whitespace-identifier-" + fake.LetterN(4) + "  ",
		Description:          "  Whitespace description  ",
		IncludeInIDToken:     true,
		IncludeInAccessToken: false,
		ExpectedSettings:     expectedSettingsFromGroup(testGroup),
	}

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/groups/" + strconv.FormatInt(testGroup.ID, 10)
	resp := makeAPIRequest(t, "PUT", url, accessToken, updateReq)
	defer func() { _ = resp.Body.Close() }()

	// Assert: Should fail validation due to whitespace in identifier
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)

	// Test with properly trimmed identifier
	updateReq.GroupIdentifier = strings.TrimSpace(updateReq.GroupIdentifier)
	resp2 := makeAPIRequest(t, "PUT", url, accessToken, updateReq)
	defer func() { _ = resp2.Body.Close() }()

	// Assert: Should succeed with trimmed identifier
	assert.Equal(t, http.StatusOK, resp2.StatusCode)

	// Parse response
	var updateResponse api.UpdateGroupResponse
	err := json.NewDecoder(resp2.Body).Decode(&updateResponse)
	require.NoError(t, err)

	// Assert: Values should be trimmed in response
	assert.Equal(t, strings.TrimSpace(updateReq.GroupIdentifier), updateResponse.Group.GroupIdentifier)
	assert.Equal(t, "Whitespace description", updateResponse.Group.Description)
}

func TestAPIGroupUpdatePut_MemberCountInResponse(t *testing.T) {
	// Setup: Create admin client and get access token
	accessToken, _ := createAdminClientWithToken(t)

	// Setup: Create test group
	testGroup := createTestGroup(t)
	defer func() {
		_ = database.DeleteGroup(context.Background(), nil, testGroup.ID)
	}()

	// Setup: Create test user and add to group
	testUser := &record.User{
		Subject:       fake.UUID(),
		Enabled:       true,
		Email:         uniqueEmail("testuser@updatemembercount.test"),
		GivenName:     "Test",
		FamilyName:    "User",
		EmailVerified: true,
	}
	err := database.CreateUser(context.Background(), nil, testUser)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteUser(context.Background(), nil, testUser.ID)
	}()

	userGroup := &record.UserGroup{
		UserID:  testUser.ID,
		GroupID: testGroup.ID,
	}
	err = database.CreateUserGroup(context.Background(), nil, userGroup)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteUserGroup(context.Background(), nil, userGroup.ID)
	}()

	// Test: Update group (member count should be preserved in response)
	updateReq := api.UpdateGroupRequest{
		GroupIdentifier:      testGroup.GroupIdentifier + "-updated",
		Description:          "Updated description",
		IncludeInIDToken:     !testGroup.IncludeInIDToken,
		IncludeInAccessToken: !testGroup.IncludeInAccessToken,
		ExpectedSettings:     expectedSettingsFromGroup(testGroup),
	}

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/groups/" + strconv.FormatInt(testGroup.ID, 10)
	resp := makeAPIRequest(t, "PUT", url, accessToken, updateReq)
	defer func() { _ = resp.Body.Close() }()

	// Assert: Response should be successful
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	// Parse response
	var updateResponse api.UpdateGroupResponse
	err = json.NewDecoder(resp.Body).Decode(&updateResponse)
	require.NoError(t, err)

	// Assert: Response should include correct member count
	assert.Equal(t, 1, updateResponse.Group.MemberCount, "Update response should include current member count")

	// Assert: Updated fields should be correct
	assert.Equal(t, updateReq.GroupIdentifier, updateResponse.Group.GroupIdentifier)
	assert.Equal(t, updateReq.Description, updateResponse.Group.Description)
	assert.Equal(t, updateReq.IncludeInIDToken, updateResponse.Group.IncludeInIDToken)
	assert.Equal(t, updateReq.IncludeInAccessToken, updateResponse.Group.IncludeInAccessToken)
}

// TestAPIGroupUpdatePut_AngleBracketsRejected covers the update handler's own description check,
// which is a separate wiring point from the create handler's (#275).
func TestAPIGroupUpdatePut_AngleBracketsRejected(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	testGroup := createTestGroup(t)
	defer func() { _ = database.DeleteGroup(context.Background(), nil, testGroup.ID) }()

	updateReq := api.UpdateGroupRequest{
		GroupIdentifier:      testGroup.GroupIdentifier,
		Description:          "1 < 2 and 3 > 2",
		IncludeInIDToken:     true,
		IncludeInAccessToken: true,
		ExpectedSettings:     expectedSettingsFromGroup(testGroup),
	}

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/groups/" + strconv.FormatInt(testGroup.ID, 10)
	resp := makeAPIRequest(t, "PUT", url, accessToken, updateReq)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	var errResp api.ErrorResponse
	_ = json.NewDecoder(resp.Body).Decode(&errResp)
	assert.Equal(t, "validator.description.angle_brackets", errResp.ErrorCode)

	stored, err := database.GetGroupByID(context.Background(), nil, testGroup.ID)
	require.NoError(t, err)
	assert.Equal(t, testGroup.Description, stored.Description)
}

// TestAPIGroupUpdatePut_AmpersandsAndQuotesStoredVerbatim is the accepted twin.
func TestAPIGroupUpdatePut_AmpersandsAndQuotesStoredVerbatim(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	testGroup := createTestGroup(t)
	defer func() { _ = database.DeleteGroup(context.Background(), nil, testGroup.ID) }()

	updateReq := api.UpdateGroupRequest{
		GroupIdentifier:      testGroup.GroupIdentifier,
		Description:          `R&D "phase 2"`,
		IncludeInIDToken:     true,
		IncludeInAccessToken: true,
		ExpectedSettings:     expectedSettingsFromGroup(testGroup),
	}

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/groups/" + strconv.FormatInt(testGroup.ID, 10)
	resp := makeAPIRequest(t, "PUT", url, accessToken, updateReq)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusOK, resp.StatusCode)

	stored, err := database.GetGroupByID(context.Background(), nil, testGroup.ID)
	require.NoError(t, err)
	assert.Equal(t, `R&D "phase 2"`, stored.Description)
}

func TestAPIGroupUpdatePut_MissingExpectedSettingsAndConcurrentConflictFlow(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	testGroup := createTestGroup(t)
	testGroup.Description = "Sales\nSupport"
	testGroup.IncludeInIDToken = true
	testGroup.IncludeInAccessToken = false
	require.NoError(t, database.UpdateGroup(context.Background(), nil, testGroup))
	defer func() { _ = database.DeleteGroup(context.Background(), nil, testGroup.ID) }()

	groupURL := appConfig.AuthServer.BaseURL + "/api/v1/admin/groups/" + strconv.FormatInt(testGroup.ID, 10)

	// 1. Legacy caller omitting expectedSettings is refused 400 VALIDATION_ERROR naming /expectedSettings.
	legacyResp := makeAPIRequest(t, http.MethodPut, groupURL, accessToken, map[string]any{
		"groupIdentifier":      testGroup.GroupIdentifier,
		"description":          "Legacy overwrite",
		"includeInIdToken":     false,
		"includeInAccessToken": true,
	})
	defer func() { _ = legacyResp.Body.Close() }()
	require.Equal(t, http.StatusBadRequest, legacyResp.StatusCode)
	var legacyErr api.ErrorResponse
	require.NoError(t, json.NewDecoder(legacyResp.Body).Decode(&legacyErr))
	assert.Equal(t, "VALIDATION_ERROR", legacyErr.ErrorCode)
	assert.Equal(t, "/expectedSettings", legacyErr.ErrorField)

	// 2. Both editors read the same baseline via GET.
	readBaseline := func() api.ExpectedGroupSettings {
		getResp := makeAPIRequest(t, http.MethodGet, groupURL, accessToken, nil)
		defer func() { _ = getResp.Body.Close() }()
		require.Equal(t, http.StatusOK, getResp.StatusCode)
		var got api.GetGroupResponse
		require.NoError(t, json.NewDecoder(getResp.Body).Decode(&got))
		return api.ExpectedGroupSettings{
			GroupIdentifier:      got.Group.GroupIdentifier,
			Description:          got.Group.Description,
			IncludeInIDToken:     got.Group.IncludeInIDToken,
			IncludeInAccessToken: got.Group.IncludeInAccessToken,
		}
	}
	baseline := readBaseline()

	// 3. Editor A updates only the description line ending (LF -> CRLF).
	aResp := makeAPIRequest(t, http.MethodPut, groupURL, accessToken, api.UpdateGroupRequest{
		GroupIdentifier:      baseline.GroupIdentifier,
		Description:          "Sales\r\nSupport",
		IncludeInIDToken:     baseline.IncludeInIDToken,
		IncludeInAccessToken: baseline.IncludeInAccessToken,
		ExpectedSettings:     &baseline,
	})
	defer func() { _ = aResp.Body.Close() }()
	require.Equal(t, http.StatusOK, aResp.StatusCode)

	afterA, err := database.GetGroupByID(context.Background(), nil, testGroup.ID)
	require.NoError(t, err)
	assert.Equal(t, "Sales\r\nSupport", afterA.Description)

	// 4. Editor B submits against the old LF baseline (even editing a different field): 409 CONCURRENT_UPDATE.
	bStaleResp := makeAPIRequest(t, http.MethodPut, groupURL, accessToken, api.UpdateGroupRequest{
		GroupIdentifier:      baseline.GroupIdentifier,
		Description:          baseline.Description,
		IncludeInIDToken:     baseline.IncludeInIDToken,
		IncludeInAccessToken: true,
		ExpectedSettings:     &baseline,
	})
	defer func() { _ = bStaleResp.Body.Close() }()
	require.Equal(t, http.StatusConflict, bStaleResp.StatusCode)
	var staleErr api.ErrorResponse
	require.NoError(t, json.NewDecoder(bStaleResp.Body).Decode(&staleErr))
	assert.Equal(t, "CONCURRENT_UPDATE", staleErr.ErrorCode)
	assert.Contains(t, staleErr.ErrorDescription, "This group's settings changed")
	assert.NotContains(t, staleErr.ErrorDescription, "Sales")

	afterBStale, err := database.GetGroupByID(context.Background(), nil, testGroup.ID)
	require.NoError(t, err)
	assert.Equal(t, afterA.Description, afterBStale.Description)
	assert.Equal(t, afterA.IncludeInAccessToken, afterBStale.IncludeInAccessToken)
	assert.Equal(t, afterA.UpdatedAt, afterBStale.UpdatedAt)

	// 5. Editor B rereads, reviews, and reapplies the switch toggle keeping CRLF verbatim.
	freshBaseline := readBaseline()
	assert.Equal(t, "Sales\r\nSupport", freshBaseline.Description)
	bRetryResp := makeAPIRequest(t, http.MethodPut, groupURL, accessToken, api.UpdateGroupRequest{
		GroupIdentifier:      freshBaseline.GroupIdentifier,
		Description:          freshBaseline.Description,
		IncludeInIDToken:     freshBaseline.IncludeInIDToken,
		IncludeInAccessToken: true,
		ExpectedSettings:     &freshBaseline,
	})
	defer func() { _ = bRetryResp.Body.Close() }()
	require.Equal(t, http.StatusOK, bRetryResp.StatusCode)

	// 6. Editor A now holds a stale non-description baseline (includeInAccessToken=false): 409 CONCURRENT_UPDATE.
	aStaleResp := makeAPIRequest(t, http.MethodPut, groupURL, accessToken, api.UpdateGroupRequest{
		GroupIdentifier:      freshBaseline.GroupIdentifier + "-renamed",
		Description:          freshBaseline.Description,
		IncludeInIDToken:     freshBaseline.IncludeInIDToken,
		IncludeInAccessToken: freshBaseline.IncludeInAccessToken,
		ExpectedSettings:     &freshBaseline,
	})
	defer func() { _ = aStaleResp.Body.Close() }()
	require.Equal(t, http.StatusConflict, aStaleResp.StatusCode)

	// 7. Editor A rereads and applies the rename with the current baseline: 200 OK.
	finalBaseline := readBaseline()
	assert.True(t, finalBaseline.IncludeInAccessToken)
	aRetryResp := makeAPIRequest(t, http.MethodPut, groupURL, accessToken, api.UpdateGroupRequest{
		GroupIdentifier:      finalBaseline.GroupIdentifier + "-renamed",
		Description:          finalBaseline.Description,
		IncludeInIDToken:     finalBaseline.IncludeInIDToken,
		IncludeInAccessToken: finalBaseline.IncludeInAccessToken,
		ExpectedSettings:     &finalBaseline,
	})
	defer func() { _ = aRetryResp.Body.Close() }()
	require.Equal(t, http.StatusOK, aRetryResp.StatusCode)

	finalStored, err := database.GetGroupByID(context.Background(), nil, testGroup.ID)
	require.NoError(t, err)
	assert.Equal(t, finalBaseline.GroupIdentifier+"-renamed", finalStored.GroupIdentifier)
	assert.Equal(t, "Sales\r\nSupport", finalStored.Description)
	assert.True(t, finalStored.IncludeInAccessToken)
}
