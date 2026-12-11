package integration

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAPIGroupsGet tests the GET /api/v1/admin/groups endpoint
func TestAPIGroupsGet_Success(t *testing.T) {
	// Setup: Create admin client and get access token
	accessToken, _ := createAdminClientWithToken(t)

	// Setup: Create test groups
	testGroup1 := &record.Group{
		GroupIdentifier:      "test-group-1",
		Description:          "Test Group 1",
		IncludeInIDToken:     true,
		IncludeInAccessToken: false,
	}
	err := database.CreateGroup(context.Background(), nil, testGroup1)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteGroup(context.Background(), nil, testGroup1.ID)
	}()

	testGroup2 := &record.Group{
		GroupIdentifier:      "test-group-2",
		Description:          "Test Group 2",
		IncludeInIDToken:     false,
		IncludeInAccessToken: true,
	}
	err = database.CreateGroup(context.Background(), nil, testGroup2)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteGroup(context.Background(), nil, testGroup2.ID)
	}()

	// Test: Get all groups
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/groups"
	resp := makeAPIRequest(t, "GET", url, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()

	// Assert: Response should be successful
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))

	// Parse response
	var getResponse api.GetGroupsResponse
	err = json.NewDecoder(resp.Body).Decode(&getResponse)
	require.NoError(t, err)

	// Assert: Should include our test groups (may include others from database)
	assert.GreaterOrEqual(t, len(getResponse.Groups), 2)

	// Find our test groups in the response
	var foundGroup1, foundGroup2 *api.GroupListItemResponse
	for i := range getResponse.Groups {
		if getResponse.Groups[i].GroupIdentifier == "test-group-1" {
			foundGroup1 = &getResponse.Groups[i]
		}
		if getResponse.Groups[i].GroupIdentifier == "test-group-2" {
			foundGroup2 = &getResponse.Groups[i]
		}
	}

	// Assert: Both test groups should be found
	assert.NotNil(t, foundGroup1)
	assert.Equal(t, testGroup1.ID, foundGroup1.ID)
	assert.Equal(t, "Test Group 1", foundGroup1.Description)
	assert.True(t, foundGroup1.IncludeInIDToken)
	assert.False(t, foundGroup1.IncludeInAccessToken)
	assert.NotNil(t, foundGroup1.CreatedAt, "CreatedAt should be populated")
	assert.NotNil(t, foundGroup1.UpdatedAt, "UpdatedAt should be populated")
	assert.GreaterOrEqual(t, foundGroup1.MemberCount, 0, "MemberCount should be non-negative")

	assert.NotNil(t, foundGroup2)
	assert.Equal(t, testGroup2.ID, foundGroup2.ID)
	assert.Equal(t, "Test Group 2", foundGroup2.Description)
	assert.False(t, foundGroup2.IncludeInIDToken)
	assert.True(t, foundGroup2.IncludeInAccessToken)
	assert.NotNil(t, foundGroup2.CreatedAt, "CreatedAt should be populated")
	assert.NotNil(t, foundGroup2.UpdatedAt, "UpdatedAt should be populated")
	assert.GreaterOrEqual(t, foundGroup2.MemberCount, 0, "MemberCount should be non-negative")
}

func TestAPIGroupsGet_Unauthorized(t *testing.T) {
	// Test: Request without access token
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/groups"
	req, err := http.NewRequest("GET", url, nil)
	require.NoError(t, err)

	httpClient := createHTTPClient(t)
	resp, err := httpClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	// Assert: Should be unauthorized
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}

func TestAPIGroupsGet_EnhancedResponseStructure(t *testing.T) {
	// Setup: Create admin client and get access token
	accessToken, _ := createAdminClientWithToken(t)

	// Setup: Create test group with all enhanced fields
	testGroup := &record.Group{
		GroupIdentifier:      "enhanced-test-group",
		Description:          "Enhanced Test Group",
		IncludeInIDToken:     true,
		IncludeInAccessToken: true,
	}
	before := time.Now().UTC()
	err := database.CreateGroup(context.Background(), nil, testGroup)
	after := time.Now().UTC()
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteGroup(context.Background(), nil, testGroup.ID)
	}()

	// Test: Get all groups
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/groups"
	resp := makeAPIRequest(t, "GET", url, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()

	// Assert: Response should be successful
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))

	// Parse response
	var getResponse api.GetGroupsResponse
	err = json.NewDecoder(resp.Body).Decode(&getResponse)
	require.NoError(t, err)

	// Find our test group
	var foundGroup *api.GroupListItemResponse
	for i := range getResponse.Groups {
		if getResponse.Groups[i].GroupIdentifier == "enhanced-test-group" {
			foundGroup = &getResponse.Groups[i]
			break
		}
	}

	// Assert: Test group should be found
	assert.NotNil(t, foundGroup, "Enhanced test group should be found")

	// Assert: All enhanced fields should be present and properly typed
	assert.Positive(t, foundGroup.ID, "ID should be a positive integer")
	assert.Equal(t, "enhanced-test-group", foundGroup.GroupIdentifier)
	assert.Equal(t, "Enhanced Test Group", foundGroup.Description)
	assert.True(t, foundGroup.IncludeInIDToken, "IncludeInIDToken should be true")
	assert.True(t, foundGroup.IncludeInAccessToken, "IncludeInAccessToken should be true")

	// Assert: Timestamp fields should be present and valid
	require.NotNil(t, foundGroup.CreatedAt, "CreatedAt should not be nil")
	require.NotNil(t, foundGroup.UpdatedAt, "UpdatedAt should not be nil")
	assert.False(t, foundGroup.CreatedAt.IsZero(), "CreatedAt should not be zero time")
	assert.False(t, foundGroup.UpdatedAt.IsZero(), "UpdatedAt should not be zero time")

	assert.WithinRange(t, *foundGroup.CreatedAt, before.Add(-time.Minute), after.Add(time.Minute), "CreatedAt should be recent")
	assert.WithinRange(t, *foundGroup.UpdatedAt, before.Add(-time.Minute), after.Add(time.Minute), "UpdatedAt should be recent")

	// Assert: CreatedAt should be before or equal to UpdatedAt
	assert.True(t, foundGroup.CreatedAt.Before(*foundGroup.UpdatedAt) || foundGroup.CreatedAt.Equal(*foundGroup.UpdatedAt),
		"CreatedAt should be before or equal to UpdatedAt")
}

func TestAPIGroupsGet_MemberCountAccuracy(t *testing.T) {
	// Setup: Create admin client and get access token
	accessToken, _ := createAdminClientWithToken(t)

	// Setup: Create test group
	testGroup := createTestGroup(t)
	defer func() {
		_ = database.DeleteGroup(context.Background(), nil, testGroup.ID)
	}()

	// Setup: Create test users
	testUser1 := &record.User{
		Subject:       fake.UUID(),
		Enabled:       true,
		Email:         uniqueEmail("testuser1@membercount.test"),
		GivenName:     "Test",
		FamilyName:    "User1",
		EmailVerified: true,
	}
	err := database.CreateUser(context.Background(), nil, testUser1)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteUser(context.Background(), nil, testUser1.ID)
	}()

	testUser2 := &record.User{
		Subject:       fake.UUID(),
		Enabled:       true,
		Email:         uniqueEmail("testuser2@membercount.test"),
		GivenName:     "Test",
		FamilyName:    "User2",
		EmailVerified: true,
	}
	err = database.CreateUser(context.Background(), nil, testUser2)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteUser(context.Background(), nil, testUser2.ID)
	}()

	// Setup: Add users to group
	userGroup1 := &record.UserGroup{
		UserID:  testUser1.ID,
		GroupID: testGroup.ID,
	}
	err = database.CreateUserGroup(context.Background(), nil, userGroup1)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteUserGroup(context.Background(), nil, userGroup1.ID)
	}()

	userGroup2 := &record.UserGroup{
		UserID:  testUser2.ID,
		GroupID: testGroup.ID,
	}
	err = database.CreateUserGroup(context.Background(), nil, userGroup2)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteUserGroup(context.Background(), nil, userGroup2.ID)
	}()

	// Test: Get all groups
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/groups"
	resp := makeAPIRequest(t, "GET", url, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()

	// Assert: Response should be successful
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	// Parse response
	var getResponse api.GetGroupsResponse
	err = json.NewDecoder(resp.Body).Decode(&getResponse)
	require.NoError(t, err)

	// Find our test group
	var foundGroup *api.GroupListItemResponse
	for i := range getResponse.Groups {
		if getResponse.Groups[i].ID == testGroup.ID {
			foundGroup = &getResponse.Groups[i]
			break
		}
	}

	// Assert: Test group should be found with correct member count
	assert.NotNil(t, foundGroup, "Test group should be found")
	assert.Equal(t, 2, foundGroup.MemberCount, "Group should have 2 members")

	// Test: Remove one member and verify count decreases
	err = database.DeleteUserGroup(context.Background(), nil, userGroup2.ID)
	require.NoError(t, err)

	// Test: Get groups again to verify member count updated
	resp2 := makeAPIRequest(t, "GET", url, accessToken, nil)
	defer func() { _ = resp2.Body.Close() }()

	assert.Equal(t, http.StatusOK, resp2.StatusCode)

	var getResponse2 api.GetGroupsResponse
	err = json.NewDecoder(resp2.Body).Decode(&getResponse2)
	require.NoError(t, err)

	// Find our test group again
	var foundGroup2 *api.GroupListItemResponse
	for i := range getResponse2.Groups {
		if getResponse2.Groups[i].ID == testGroup.ID {
			foundGroup2 = &getResponse2.Groups[i]
			break
		}
	}

	// Assert: Test group should now have 1 member
	assert.NotNil(t, foundGroup2, "Test group should still be found")
	assert.Equal(t, 1, foundGroup2.MemberCount, "Group should now have 1 member")
}
