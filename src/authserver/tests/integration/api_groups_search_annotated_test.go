package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	neturl "net/url"
	"strconv"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Test GET /api/v1/admin/groups/search annotated with permission (success path)
func TestAPIGroupsSearch_Annotated_Success(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	// Create a resource and a permission to annotate by
	resource := createResource(t)
	perm := createPermission(t, resource.ID)

	// Create three groups; grant the permission to two of them
	g1 := createTestGroup(t)
	defer func() { _ = database.DeleteGroup(context.Background(), nil, g1.ID) }()
	g2 := createTestGroup(t)
	defer func() { _ = database.DeleteGroup(context.Background(), nil, g2.ID) }()
	g3 := createTestGroup(t)
	defer func() { _ = database.DeleteGroup(context.Background(), nil, g3.ID) }()

	// Assign permission to g1 and g3
	ctx := context.Background()
	err := database.CreateGroupPermission(ctx, nil, &record.GroupPermission{GroupID: g1.ID, PermissionID: perm.ID})
	require.NoError(t, err)
	err = database.CreateGroupPermission(ctx, nil, &record.GroupPermission{GroupID: g3.ID, PermissionID: perm.ID})
	require.NoError(t, err)

	// Give the three groups distinct user and client counts:
	// g1 (mixed): 2 users, 1 client; g2 (users-only): 1 user, 0 clients; g3 (clients-only): 0 users, 2 clients.
	u1 := &record.User{Subject: fake.UUID(), Enabled: true, Email: fake.Email(), GivenName: "SearchOne"}
	require.NoError(t, database.CreateUser(ctx, nil, u1))
	defer func() { _ = database.DeleteUser(ctx, nil, u1.ID) }()
	u2 := &record.User{Subject: fake.UUID(), Enabled: true, Email: fake.Email(), GivenName: "SearchTwo"}
	require.NoError(t, database.CreateUser(ctx, nil, u2))
	defer func() { _ = database.DeleteUser(ctx, nil, u2.ID) }()
	c1 := &record.Client{ClientIdentifier: "search-c1-" + fake.LetterN(8), Enabled: true}
	require.NoError(t, database.CreateClient(ctx, nil, c1))
	defer func() { _ = database.DeleteClient(ctx, nil, c1.ID) }()
	c2 := &record.Client{ClientIdentifier: "search-c2-" + fake.LetterN(8), Enabled: true}
	require.NoError(t, database.CreateClient(ctx, nil, c2))
	defer func() { _ = database.DeleteClient(ctx, nil, c2.ID) }()

	require.NoError(t, database.CreateUserGroup(ctx, nil, &record.UserGroup{UserID: u1.ID, GroupID: g1.ID}))
	require.NoError(t, database.CreateUserGroup(ctx, nil, &record.UserGroup{UserID: u2.ID, GroupID: g1.ID}))
	require.NoError(t, database.CreateClientGroup(ctx, nil, &record.ClientGroup{ClientID: c1.ID, GroupID: g1.ID}))
	require.NoError(t, database.CreateUserGroup(ctx, nil, &record.UserGroup{UserID: u1.ID, GroupID: g2.ID}))
	require.NoError(t, database.CreateClientGroup(ctx, nil, &record.ClientGroup{ClientID: c1.ID, GroupID: g3.ID}))
	require.NoError(t, database.CreateClientGroup(ctx, nil, &record.ClientGroup{ClientID: c2.ID, GroupID: g3.ID}))

	// Query page 1 with a large size to increase chance our groups are returned
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/groups/search?annotatePermissionId=" + strconv.FormatInt(perm.ID, 10) + "&page=1&size=200"
	resp := makeAPIRequest(t, "GET", url, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))

	var apiResp api.SearchGroupsWithPermissionAnnotationResponse
	err = json.NewDecoder(resp.Body).Decode(&apiResp)
	require.NoError(t, err)

	// Total should be at least the number of groups we created
	assert.GreaterOrEqual(t, apiResp.Total, 3)

	// Find our three groups by identifier and assert annotation and both member counts
	var seenG1, seenG2, seenG3 bool
	for _, gr := range apiResp.Groups {
		switch gr.GroupIdentifier {
		case g1.GroupIdentifier:
			seenG1 = true
			assert.True(t, gr.HasPermission, "g1 should be annotated with HasPermission=true")
			assert.Equal(t, 2, gr.MemberCount, "g1 should report 2 user members")
			assert.Equal(t, 1, gr.ClientMemberCount, "g1 should report 1 client member")
		case g2.GroupIdentifier:
			seenG2 = true
			assert.False(t, gr.HasPermission, "g2 should be annotated with HasPermission=false")
			assert.Equal(t, 1, gr.MemberCount, "g2 should report 1 user member")
			assert.Equal(t, 0, gr.ClientMemberCount, "g2 should report 0 client members")
		case g3.GroupIdentifier:
			seenG3 = true
			assert.True(t, gr.HasPermission, "g3 should be annotated with HasPermission=true")
			assert.Equal(t, 0, gr.MemberCount, "g3 should report 0 user members")
			assert.Equal(t, 2, gr.ClientMemberCount, "g3 should report 2 client members")
		}
	}
	// At least one of our groups should appear in the first page
	assert.True(t, seenG1 || seenG2 || seenG3, "Expected to see at least one created group in the page")
}

// Test missing annotatePermissionId parameter
func TestAPIGroupsSearch_MissingAnnotateParam(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/groups/search?page=1&size=10" // missing annotatePermissionId
	resp := makeAPIRequest(t, "GET", url, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	var errResp api.ErrorResponse
	_ = json.NewDecoder(resp.Body).Decode(&errResp)
	assert.Equal(t, "annotatePermissionId is required", errResp.ErrorDescription)
}

// Test invalid annotatePermissionId format
func TestAPIGroupsSearch_InvalidAnnotateParam(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/groups/search?annotatePermissionId=abc&page=1&size=10"
	resp := makeAPIRequest(t, "GET", url, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	var errResp api.ErrorResponse
	_ = json.NewDecoder(resp.Body).Decode(&errResp)
	assert.Equal(t, "Invalid annotatePermissionId", errResp.ErrorDescription)
}

// Test permission not found
func TestAPIGroupsSearch_PermissionNotFound(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	// Use a random large ID that should not exist
	missingID := int64(fake.Number(9_000_000, 9_999_999))
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/groups/search?annotatePermissionId=" + strconv.FormatInt(missingID, 10)
	resp := makeAPIRequest(t, "GET", url, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
	var errResp api.ErrorResponse
	_ = json.NewDecoder(resp.Body).Decode(&errResp)
	assert.Equal(t, "Permission not found", errResp.ErrorDescription)
}

// Test unauthorized access (no token)
func TestAPIGroupsSearch_Unauthorized(t *testing.T) {
	// Create a permission to reference
	resource := createResource(t)
	perm := createPermission(t, resource.ID)
	u := appConfig.AuthServer.BaseURL + "/api/v1/admin/groups/search?annotatePermissionId=" + neturl.QueryEscape(strconv.FormatInt(perm.ID, 10))

	httpClient := createHTTPClient(t)
	req, _ := http.NewRequest("GET", u, nil)
	resp, err := httpClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	buf := new(bytes.Buffer)
	_, _ = io.Copy(buf, resp.Body)
	assert.Contains(t, buf.String(), "Access token required.")
}
