package integration

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAPIGroupMembersGet tests the GET /api/v1/admin/groups/{id}/members endpoint
func TestAPIGroupMembersGet_Success(t *testing.T) {
	// Setup: Create admin client and get access token
	accessToken, _ := createAdminClientWithToken(t)

	// Setup: Create test group
	testGroup := &record.Group{
		GroupIdentifier:      "test-group-members",
		Description:          "Test Group for Members",
		IncludeInIDToken:     true,
		IncludeInAccessToken: false,
	}
	err := database.CreateGroup(context.Background(), nil, testGroup)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteGroup(context.Background(), nil, testGroup.ID)
	}()

	// Setup: Create test users and add to group. The addresses are asserted
	// below, so each is drawn once and read from the fixture rather than
	// respelled as a literal.
	testUser1 := &record.User{
		Subject:       fake.UUID(),
		Enabled:       true,
		Email:         uniqueEmail("member1@group.test"),
		GivenName:     "Member",
		FamilyName:    "One",
		EmailVerified: true,
	}
	err = database.CreateUser(context.Background(), nil, testUser1)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteUser(context.Background(), nil, testUser1.ID)
	}()

	testUser2 := &record.User{
		Subject:       fake.UUID(),
		Enabled:       true,
		Email:         uniqueEmail("member2@group.test"),
		GivenName:     "Member",
		FamilyName:    "Two",
		EmailVerified: true,
	}
	err = database.CreateUser(context.Background(), nil, testUser2)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteUser(context.Background(), nil, testUser2.ID)
	}()

	// Add users to group
	userGroup1 := &record.UserGroup{UserID: testUser1.ID, GroupID: testGroup.ID}
	err = database.CreateUserGroup(context.Background(), nil, userGroup1)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteUserGroup(context.Background(), nil, userGroup1.ID)
	}()

	userGroup2 := &record.UserGroup{UserID: testUser2.ID, GroupID: testGroup.ID}
	err = database.CreateUserGroup(context.Background(), nil, userGroup2)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteUserGroup(context.Background(), nil, userGroup2.ID)
	}()

	// Test: Get group members
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/groups/" + strconv.FormatInt(testGroup.ID, 10) + "/members"
	resp := makeAPIRequest(t, "GET", url, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()

	// Assert: Response should be successful
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))

	// Parse response
	var membersResponse api.GetGroupMembersResponse
	err = json.NewDecoder(resp.Body).Decode(&membersResponse)
	require.NoError(t, err)

	// Assert: Should return both members
	assert.Equal(t, 2, membersResponse.Total)
	assert.Len(t, membersResponse.Members, 2)
	assert.Equal(t, 1, membersResponse.Page)
	assert.Equal(t, 10, membersResponse.Size)

	// Verify member details
	memberEmails := make(map[string]bool)
	for _, member := range membersResponse.Members {
		memberEmails[member.Email] = true
	}
	assert.True(t, memberEmails[testUser1.Email])
	assert.True(t, memberEmails[testUser2.Email])
}

func TestAPIGroupMembersGet_EmptyGroup(t *testing.T) {
	// Setup: Create admin client and get access token
	accessToken, _ := createAdminClientWithToken(t)

	// Setup: Create test group with no members
	testGroup := &record.Group{
		GroupIdentifier:      "empty-group",
		Description:          "Empty Test Group",
		IncludeInIDToken:     true,
		IncludeInAccessToken: false,
	}
	err := database.CreateGroup(context.Background(), nil, testGroup)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteGroup(context.Background(), nil, testGroup.ID)
	}()

	// Test: Get group members
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/groups/" + strconv.FormatInt(testGroup.ID, 10) + "/members"
	resp := makeAPIRequest(t, "GET", url, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()

	// Assert: Response should be successful
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	// Parse response
	var membersResponse api.GetGroupMembersResponse
	err = json.NewDecoder(resp.Body).Decode(&membersResponse)
	require.NoError(t, err)

	// Assert: Should return empty members
	assert.Equal(t, 0, membersResponse.Total)
	assert.Empty(t, membersResponse.Members)
}

func TestAPIGroupMembersGet_Pagination(t *testing.T) {
	// Setup: Create admin client and get access token
	accessToken, _ := createAdminClientWithToken(t)

	// Setup: Create test group
	testGroup := &record.Group{
		GroupIdentifier: "pagination-group",
		Description:     "Pagination Test Group",
	}
	err := database.CreateGroup(context.Background(), nil, testGroup)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteGroup(context.Background(), nil, testGroup.ID)
	}()

	// Setup: Create multiple users and add to group
	var testUsers []*record.User
	var userGroups []*record.UserGroup

	for i := 1; i <= 3; i++ {
		user := &record.User{
			Subject:    fake.UUID(),
			Enabled:    true,
			Email:      "paguser" + strconv.Itoa(i) + "@group.test",
			GivenName:  "Page",
			FamilyName: "User" + strconv.Itoa(i),
		}
		err = database.CreateUser(context.Background(), nil, user)
		require.NoError(t, err)
		testUsers = append(testUsers, user)

		userGroup := &record.UserGroup{UserID: user.ID, GroupID: testGroup.ID}
		err = database.CreateUserGroup(context.Background(), nil, userGroup)
		require.NoError(t, err)
		userGroups = append(userGroups, userGroup)
	}

	defer func() {
		for _, userGroup := range userGroups {
			_ = database.DeleteUserGroup(context.Background(), nil, userGroup.ID)
		}
		for _, user := range testUsers {
			_ = database.DeleteUser(context.Background(), nil, user.ID)
		}
	}()

	// Test: Get first page with size=2
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/groups/" + strconv.FormatInt(testGroup.ID, 10) + "/members?page=1&size=2"
	resp := makeAPIRequest(t, "GET", url, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusOK, resp.StatusCode)

	var membersResponse api.GetGroupMembersResponse
	err = json.NewDecoder(resp.Body).Decode(&membersResponse)
	require.NoError(t, err)

	// Assert: Should return pagination info
	assert.Equal(t, 3, membersResponse.Total)
	assert.LessOrEqual(t, len(membersResponse.Members), 2)
	assert.Equal(t, 1, membersResponse.Page)
	assert.Equal(t, 2, membersResponse.Size)

	// Adding client members to the same group must not alter /members rows, ordering, or totals,
	// while /client-members pages those clients independently in stable clientIdentifier order
	// without exposing secrets (#1120 decision 7).
	var testClients []*record.Client
	clientIDs := []string{"pag-svc-charlie", "pag-svc-alpha", "pag-svc-bravo"}
	for _, ident := range clientIDs {
		secretEnc, encErr := dataCipher.Encrypt("super-secret-" + ident)
		require.NoError(t, encErr)
		c := &record.Client{
			ClientIdentifier:         ident + "-" + fake.LetterN(6),
			Description:              "Service " + ident,
			Enabled:                  true,
			IsPublic:                 false,
			ClientCredentialsEnabled: true,
			ClientSecretEncrypted:    secretEnc,
		}
		require.NoError(t, database.CreateClient(context.Background(), nil, c))
		testClients = append(testClients, c)
		require.NoError(t, database.CreateClientGroup(context.Background(), nil, &record.ClientGroup{
			ClientID: c.ID,
			GroupID:  testGroup.ID,
		}))
	}
	defer func() {
		for _, c := range testClients {
			_ = database.DeleteClient(context.Background(), nil, c.ID)
		}
	}()

	// Re-check /members: users-only rows, order and total are unchanged by client memberships.
	respAfter := makeAPIRequest(t, "GET", url, accessToken, nil)
	defer func() { _ = respAfter.Body.Close() }()
	require.Equal(t, http.StatusOK, respAfter.StatusCode)
	var membersAfter api.GetGroupMembersResponse
	require.NoError(t, json.NewDecoder(respAfter.Body).Decode(&membersAfter))
	assert.Equal(t, 3, membersAfter.Total)
	assert.Equal(t, membersResponse.Members, membersAfter.Members)

	// Check /client-members pagination (page 1 of 2, size 2).
	cmURL1 := appConfig.AuthServer.BaseURL + "/api/v1/admin/groups/" + strconv.FormatInt(testGroup.ID, 10) + "/client-members?page=1&size=2"
	cmResp1 := makeAPIRequest(t, "GET", cmURL1, accessToken, nil)
	defer func() { _ = cmResp1.Body.Close() }()
	require.Equal(t, http.StatusOK, cmResp1.StatusCode)

	var cmPage1 struct {
		Members []map[string]any `json:"members"`
		Total   int              `json:"total"`
		Page    int              `json:"page"`
		Size    int              `json:"size"`
	}
	require.NoError(t, json.NewDecoder(cmResp1.Body).Decode(&cmPage1))
	assert.Equal(t, 3, cmPage1.Total)
	assert.Equal(t, 1, cmPage1.Page)
	assert.Equal(t, 2, cmPage1.Size)
	require.Len(t, cmPage1.Members, 2)
	assert.Equal(t, testClients[1].ClientIdentifier, cmPage1.Members[0]["clientIdentifier"])
	assert.Equal(t, testClients[2].ClientIdentifier, cmPage1.Members[1]["clientIdentifier"])
	for _, m := range cmPage1.Members {
		assert.NotContains(t, m, "clientSecret")
		assert.NotContains(t, m, "clientSecretEncrypted")
	}

	// Page 2 of /client-members returns the third client.
	cmURL2 := appConfig.AuthServer.BaseURL + "/api/v1/admin/groups/" + strconv.FormatInt(testGroup.ID, 10) + "/client-members?page=2&size=2"
	cmResp2 := makeAPIRequest(t, "GET", cmURL2, accessToken, nil)
	defer func() { _ = cmResp2.Body.Close() }()
	require.Equal(t, http.StatusOK, cmResp2.StatusCode)

	var cmPage2 struct {
		Members []map[string]any `json:"members"`
		Total   int              `json:"total"`
		Page    int              `json:"page"`
		Size    int              `json:"size"`
	}
	require.NoError(t, json.NewDecoder(cmResp2.Body).Decode(&cmPage2))
	assert.Equal(t, 3, cmPage2.Total)
	assert.Equal(t, 2, cmPage2.Page)
	assert.Equal(t, 2, cmPage2.Size)
	require.Len(t, cmPage2.Members, 1)
	assert.Equal(t, testClients[0].ClientIdentifier, cmPage2.Members[0]["clientIdentifier"])
	assert.NotContains(t, cmPage2.Members[0], "clientSecret")
}

func TestAPIGroupMembersGet_GroupNotFound(t *testing.T) {
	// Setup: Create admin client and get access token
	accessToken, _ := createAdminClientWithToken(t)

	// Test: Get members for non-existent group
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/groups/99999/members"
	resp := makeAPIRequest(t, "GET", url, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()

	// Assert: Should return 404
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
}

func TestAPIGroupMembersGet_InvalidGroupID(t *testing.T) {
	// Setup: Create admin client and get access token
	accessToken, _ := createAdminClientWithToken(t)

	testCases := []struct {
		name           string
		groupID        string
		expectedStatus int
	}{
		{"non-numeric ID", "abc", http.StatusBadRequest},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			url := appConfig.AuthServer.BaseURL + "/api/v1/admin/groups/" + tc.groupID + "/members"
			resp := makeAPIRequest(t, "GET", url, accessToken, nil)
			defer func() { _ = resp.Body.Close() }()

			assert.Equal(t, tc.expectedStatus, resp.StatusCode)
		})
	}
}

// TestAPIGroupMemberAdd tests the POST /api/v1/admin/groups/{id}/members endpoint
func TestAPIGroupMemberAdd_Success(t *testing.T) {
	// Setup: Create admin client and get access token
	accessToken, _ := createAdminClientWithToken(t)

	// Setup: Create test group
	testGroup := &record.Group{
		GroupIdentifier: "test-add-member",
		Description:     "Test Group for Adding Member",
	}
	err := database.CreateGroup(context.Background(), nil, testGroup)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteGroup(context.Background(), nil, testGroup.ID)
	}()

	// Setup: Create test user
	testUser := &record.User{
		Subject:    fake.UUID(),
		Enabled:    true,
		Email:      uniqueEmail("newmember@group.test"),
		GivenName:  "New",
		FamilyName: "Member",
	}
	err = database.CreateUser(context.Background(), nil, testUser)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteUser(context.Background(), nil, testUser.ID)
	}()

	// Test: Add user to group
	addRequest := api.AddGroupMemberRequest{
		UserID: testUser.ID,
	}
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/groups/" + strconv.FormatInt(testGroup.ID, 10) + "/members"
	resp := makeAPIRequest(t, "POST", url, accessToken, addRequest)
	defer func() { _ = resp.Body.Close() }()

	// Assert: Response should be successful
	assert.Equal(t, http.StatusCreated, resp.StatusCode)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))

	// Parse response
	var successResponse api.SuccessResponse
	err = json.NewDecoder(resp.Body).Decode(&successResponse)
	require.NoError(t, err)
	assert.True(t, successResponse.Success)

	// Verify user was added to group in database
	userGroup, err := database.GetUserGroupByUserIDAndGroupID(context.Background(), nil, testUser.ID, testGroup.ID)
	require.NoError(t, err)
	assert.NotNil(t, userGroup)
	assert.Equal(t, testUser.ID, userGroup.UserID)
	assert.Equal(t, testGroup.ID, userGroup.GroupID)

	// Cleanup
	_ = database.DeleteUserGroup(context.Background(), nil, userGroup.ID)
}

func TestAPIGroupMemberAdd_UserAlreadyInGroup(t *testing.T) {
	// Setup: Create admin client and get access token
	accessToken, _ := createAdminClientWithToken(t)

	// Setup: Create test group
	testGroup := &record.Group{
		GroupIdentifier: "duplicate-member-group",
		Description:     "Test Group for Duplicate Member",
	}
	err := database.CreateGroup(context.Background(), nil, testGroup)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteGroup(context.Background(), nil, testGroup.ID)
	}()

	// Setup: Create test user and add to group
	testUser := &record.User{
		Subject:    fake.UUID(),
		Enabled:    true,
		Email:      uniqueEmail("duplicate@group.test"),
		GivenName:  "Duplicate",
		FamilyName: "User",
	}
	err = database.CreateUser(context.Background(), nil, testUser)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteUser(context.Background(), nil, testUser.ID)
	}()

	userGroup := &record.UserGroup{UserID: testUser.ID, GroupID: testGroup.ID}
	err = database.CreateUserGroup(context.Background(), nil, userGroup)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteUserGroup(context.Background(), nil, userGroup.ID)
	}()

	// Test: Try to add user to group again
	addRequest := api.AddGroupMemberRequest{
		UserID: testUser.ID,
	}
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/groups/" + strconv.FormatInt(testGroup.ID, 10) + "/members"
	resp := makeAPIRequest(t, "POST", url, accessToken, addRequest)
	defer func() { _ = resp.Body.Close() }()

	// Assert: Should return validation error
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

func TestAPIGroupMemberAdd_UserNotFound(t *testing.T) {
	// Setup: Create admin client and get access token
	accessToken, _ := createAdminClientWithToken(t)

	// Setup: Create test group
	testGroup := &record.Group{
		GroupIdentifier: "test-user-not-found",
		Description:     "Test Group for User Not Found",
	}
	err := database.CreateGroup(context.Background(), nil, testGroup)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteGroup(context.Background(), nil, testGroup.ID)
	}()

	// Test: Try to add non-existent user to group
	addRequest := api.AddGroupMemberRequest{
		UserID: 99999,
	}
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/groups/" + strconv.FormatInt(testGroup.ID, 10) + "/members"
	resp := makeAPIRequest(t, "POST", url, accessToken, addRequest)
	defer func() { _ = resp.Body.Close() }()

	// Assert: Should return not found
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
}

func TestAPIGroupMemberAdd_GroupNotFound(t *testing.T) {
	// Setup: Create admin client and get access token
	accessToken, _ := createAdminClientWithToken(t)

	// Test: Try to add user to non-existent group
	addRequest := api.AddGroupMemberRequest{
		UserID: 1,
	}
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/groups/99999/members"
	resp := makeAPIRequest(t, "POST", url, accessToken, addRequest)
	defer func() { _ = resp.Body.Close() }()

	// Assert: Should return not found
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
}

func TestAPIGroupMemberAdd_InvalidRequestBody(t *testing.T) {
	// Setup: Create admin client and get access token
	accessToken, _ := createAdminClientWithToken(t)

	// Setup: Create test group
	testGroup := &record.Group{
		GroupIdentifier: "invalid-request-group",
		Description:     "Test Group for Invalid Request",
	}
	err := database.CreateGroup(context.Background(), nil, testGroup)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteGroup(context.Background(), nil, testGroup.ID)
	}()

	// Test: Send request with no body
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/groups/" + strconv.FormatInt(testGroup.ID, 10) + "/members"
	req, err := http.NewRequest("POST", url, nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Content-Type", "application/json")

	httpClient := createHTTPClient(t)
	resp, err := httpClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	// Assert: Should return bad request
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

// TestAPIGroupMemberRemove tests the DELETE /api/v1/admin/groups/{id}/members/{userId} endpoint
func TestAPIGroupMemberRemove_Success(t *testing.T) {
	// Setup: Create admin client and get access token
	accessToken, _ := createAdminClientWithToken(t)

	// Setup: Create test group
	testGroup := &record.Group{
		GroupIdentifier: "test-remove-member",
		Description:     "Test Group for Removing Member",
	}
	err := database.CreateGroup(context.Background(), nil, testGroup)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteGroup(context.Background(), nil, testGroup.ID)
	}()

	// Setup: Create test user and add to group
	testUser := &record.User{
		Subject:    fake.UUID(),
		Enabled:    true,
		Email:      uniqueEmail("removeme@group.test"),
		GivenName:  "Remove",
		FamilyName: "Me",
	}
	err = database.CreateUser(context.Background(), nil, testUser)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteUser(context.Background(), nil, testUser.ID)
	}()

	userGroup := &record.UserGroup{UserID: testUser.ID, GroupID: testGroup.ID}
	err = database.CreateUserGroup(context.Background(), nil, userGroup)
	require.NoError(t, err)

	// Test: Remove user from group
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/groups/" + strconv.FormatInt(testGroup.ID, 10) + "/members/" + strconv.FormatInt(testUser.ID, 10)
	resp := makeAPIRequest(t, "DELETE", url, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()

	// Assert: Response should be successful
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))

	// Parse response
	var successResponse api.SuccessResponse
	err = json.NewDecoder(resp.Body).Decode(&successResponse)
	require.NoError(t, err)
	assert.True(t, successResponse.Success)

	// Verify user was removed from group in database
	removedUserGroup, err := database.GetUserGroupByUserIDAndGroupID(context.Background(), nil, testUser.ID, testGroup.ID)
	require.NoError(t, err)
	assert.Nil(t, removedUserGroup)
}

func TestAPIGroupMemberRemove_UserNotInGroup(t *testing.T) {
	// Setup: Create admin client and get access token
	accessToken, _ := createAdminClientWithToken(t)

	// Setup: Create test group
	testGroup := &record.Group{
		GroupIdentifier: "test-not-in-group",
		Description:     "Test Group for User Not In Group",
	}
	err := database.CreateGroup(context.Background(), nil, testGroup)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteGroup(context.Background(), nil, testGroup.ID)
	}()

	// Setup: Create test user (not in group)
	testUser := &record.User{
		Subject:    fake.UUID(),
		Enabled:    true,
		Email:      uniqueEmail("notingroup@group.test"),
		GivenName:  "Not",
		FamilyName: "InGroup",
	}
	err = database.CreateUser(context.Background(), nil, testUser)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteUser(context.Background(), nil, testUser.ID)
	}()

	// Test: Try to remove user from group they're not in
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/groups/" + strconv.FormatInt(testGroup.ID, 10) + "/members/" + strconv.FormatInt(testUser.ID, 10)
	resp := makeAPIRequest(t, "DELETE", url, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()

	// Assert: Should return validation error
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

func TestAPIGroupMemberRemove_UserNotFound(t *testing.T) {
	// Setup: Create admin client and get access token
	accessToken, _ := createAdminClientWithToken(t)

	// Setup: Create test group
	testGroup := &record.Group{
		GroupIdentifier: "test-remove-user-not-found",
		Description:     "Test Group for Remove User Not Found",
	}
	err := database.CreateGroup(context.Background(), nil, testGroup)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteGroup(context.Background(), nil, testGroup.ID)
	}()

	// Test: Try to remove non-existent user from group
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/groups/" + strconv.FormatInt(testGroup.ID, 10) + "/members/99999"
	resp := makeAPIRequest(t, "DELETE", url, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()

	// Assert: Should return not found
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
}

func TestAPIGroupMemberRemove_GroupNotFound(t *testing.T) {
	// Setup: Create admin client and get access token
	accessToken, _ := createAdminClientWithToken(t)

	// Test: Try to remove user from non-existent group
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/groups/99999/members/1"
	resp := makeAPIRequest(t, "DELETE", url, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()

	// Assert: Should return not found
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
}

func TestAPIGroupMemberRemove_InvalidIDs(t *testing.T) {
	// Setup: Create admin client and get access token
	accessToken, _ := createAdminClientWithToken(t)

	testCases := []struct {
		name           string
		groupID        string
		userID         string
		expectedStatus int
	}{
		{"non-numeric group ID", "abc", "1", http.StatusBadRequest},
		{"non-numeric user ID", "1", "abc", http.StatusBadRequest},
		{"negative group ID", "-1", "1", http.StatusNotFound},
		{"negative user ID", "1", "-1", http.StatusNotFound},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			url := appConfig.AuthServer.BaseURL + "/api/v1/admin/groups/" + tc.groupID + "/members/" + tc.userID
			resp := makeAPIRequest(t, "DELETE", url, accessToken, nil)
			defer func() { _ = resp.Body.Close() }()

			assert.Equal(t, tc.expectedStatus, resp.StatusCode)
		})
	}
}

// Test authorization for all endpoints
func TestAPIGroupMembers_Unauthorized(t *testing.T) {
	// Setup: Create test group
	testGroup := &record.Group{
		GroupIdentifier: "unauthorized-test",
		Description:     "Test Group for Unauthorized",
	}
	err := database.CreateGroup(context.Background(), nil, testGroup)
	require.NoError(t, err)
	defer func() {
		_ = database.DeleteGroup(context.Background(), nil, testGroup.ID)
	}()

	testCases := []struct {
		name   string
		method string
		url    string
	}{
		{"GET members", "GET", "/api/v1/admin/groups/" + strconv.FormatInt(testGroup.ID, 10) + "/members"},
		{"POST add member", "POST", "/api/v1/admin/groups/" + strconv.FormatInt(testGroup.ID, 10) + "/members"},
		{"DELETE remove member", "DELETE", "/api/v1/admin/groups/" + strconv.FormatInt(testGroup.ID, 10) + "/members/1"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			url := appConfig.AuthServer.BaseURL + tc.url
			req, err := http.NewRequest(tc.method, url, nil)
			require.NoError(t, err)

			httpClient := createHTTPClient(t)
			resp, err := httpClient.Do(req)
			require.NoError(t, err)
			defer func() { _ = resp.Body.Close() }()

			// Assert: Should be unauthorized
			assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
		})
	}
}
