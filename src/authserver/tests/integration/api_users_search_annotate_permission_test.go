package integration

import (
	"context"
	"encoding/json"
	"net/http"
	neturl "net/url"
	"strconv"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAPIUsersSearch_AnnotatePermission_Success(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	res := createResource(t)
	perm := createPermission(t, res.ID)

	// Create three users; grant permission to two
	randSuffix := fake.LetterN(6)
	u1 := &record.User{Subject: fake.UUID(), Enabled: true, Username: "annperm1-" + randSuffix, Email: "annperm1-" + randSuffix + "@test.com", GivenName: "A1", FamilyName: "T"}
	u2 := &record.User{Subject: fake.UUID(), Enabled: true, Username: "annperm2-" + randSuffix, Email: "annperm2-" + randSuffix + "@test.com", GivenName: "A2", FamilyName: "T"}
	u3 := &record.User{Subject: fake.UUID(), Enabled: true, Username: "annperm3-" + randSuffix, Email: "annperm3-" + randSuffix + "@test.com", GivenName: "A3", FamilyName: "T"}
	assert.NoError(t, database.CreateUser(context.Background(), nil, u1))
	assert.NoError(t, database.CreateUser(context.Background(), nil, u2))
	assert.NoError(t, database.CreateUser(context.Background(), nil, u3))
	defer func() {
		_ = database.DeleteUser(context.Background(), nil, u1.ID)
		_ = database.DeleteUser(context.Background(), nil, u2.ID)
		_ = database.DeleteUser(context.Background(), nil, u3.ID)
	}()

	assignPermissionToUser(t, u1.ID, perm.ID)
	assignPermissionToUser(t, u3.ID, perm.ID)

	// Use query parameter to filter to our test users (search matches on email, username, given_name, etc.)
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/users/search?query=annperm&annotatePermissionId=" + strconv.FormatInt(perm.ID, 10) + "&page=1&size=200"
	resp := makeAPIRequest(t, "GET", url, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))

	var apiResp api.SearchUsersWithPermissionAnnotationResponse
	err := json.NewDecoder(resp.Body).Decode(&apiResp)
	require.NoError(t, err)

	// Find our users and verify HasPermission
	var seen1, seen2, seen3 bool
	for _, u := range apiResp.Users {
		switch u.Email {
		case u1.Email:
			seen1 = true
			assert.True(t, u.HasPermission)
		case u2.Email:
			seen2 = true
			assert.False(t, u.HasPermission)
		case u3.Email:
			seen3 = true
			assert.True(t, u.HasPermission)
		}
	}
	assert.True(t, seen1 || seen2 || seen3, "Expected to see at least one created user in the page")
}

func TestAPIUsersSearch_AnnotatePermission_InvalidParam(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/users/search?annotatePermissionId=abc"
	resp := makeAPIRequest(t, "GET", url, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	var errResp api.ErrorResponse
	_ = json.NewDecoder(resp.Body).Decode(&errResp)
	assert.Equal(t, "Invalid annotatePermissionId value", errResp.ErrorDescription)
}

func TestAPIUsersSearch_AnnotatePermission_PermissionNotFound(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)
	missingID := int64(fake.Number(8_000_000, 8_999_999))
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/users/search?annotatePermissionId=" + strconv.FormatInt(missingID, 10)
	resp := makeAPIRequest(t, "GET", url, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
	var errResp api.ErrorResponse
	_ = json.NewDecoder(resp.Body).Decode(&errResp)
	assert.Equal(t, "Permission not found", errResp.ErrorDescription)
}

func TestAPIUsersSearch_AnnotatePermission_Unauthorized(t *testing.T) {
	res := createResource(t)
	perm := createPermission(t, res.ID)
	u := appConfig.AuthServer.BaseURL + "/api/v1/admin/users/search?annotatePermissionId=" + neturl.QueryEscape(strconv.FormatInt(perm.ID, 10))
	httpClient := createHTTPClient(t)
	req, _ := http.NewRequest("GET", u, nil)
	resp, err := httpClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}

func TestAPIUsersSearch_AnnotatePermission_ConflictWithGroupAnnotation(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	res := createResource(t)
	perm := createPermission(t, res.ID)

	// Create a group to reference
	grp := createTestGroup(t)
	defer func() { _ = database.DeleteGroup(context.Background(), nil, grp.ID) }()

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/users/search?annotatePermissionId=" + strconv.FormatInt(perm.ID, 10) + "&annotateGroupMembership=" + strconv.FormatInt(grp.ID, 10)
	resp := makeAPIRequest(t, "GET", url, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	var errResp api.ErrorResponse
	_ = json.NewDecoder(resp.Body).Decode(&errResp)
	assert.Equal(t, "annotateGroupMembership and annotatePermissionId cannot be used together", errResp.ErrorDescription)
}

// Annotating against a permission on the authserver resource is answered as against any other,
// whether a built-in or one identified userinfo. The endpoint refused userinfo with 400 until #449,
// when the row stopped meaning anything and was deleted; an administrator may create one of that
// name, and it is an ordinary permission.
func TestAPIUsersSearch_AnnotatePermission_AnAuthServerPermission(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	authRes, err := database.GetResourceByResourceIdentifier(context.Background(), nil, builtin.AuthServerResourceIdentifier)
	require.NoError(t, err)
	require.NotNil(t, authRes, "the seed creates the authserver resource")
	perms, err := database.GetPermissionsByResourceID(context.Background(), nil, authRes.ID)
	require.NoError(t, err)
	var manageAccount *record.Permission
	for i := range perms {
		if perms[i].PermissionIdentifier == builtin.ManageAccountPermissionIdentifier {
			manageAccount = &perms[i]
		}
	}
	require.NotNil(t, manageAccount, "the seed writes the manage-account permission")
	userinfoNamed := createTestPermission(t, authRes.ID, "userinfo", "Created by an administrator")
	t.Cleanup(func() { _ = database.DeletePermission(context.Background(), nil, userinfoNamed.ID) })

	for _, perm := range []*record.Permission{manageAccount, userinfoNamed} {
		t.Run(perm.PermissionIdentifier, func(t *testing.T) {
			randSuffix := fake.LetterN(8)
			holder := &record.User{Subject: fake.UUID(), Enabled: true, Username: "annauth-" + randSuffix, Email: "annauth-" + randSuffix + "@test.com", GivenName: "A", FamilyName: "T"}
			other := &record.User{Subject: fake.UUID(), Enabled: true, Username: "annauth-other-" + randSuffix, Email: "annauth-other-" + randSuffix + "@test.com", GivenName: "B", FamilyName: "T"}
			require.NoError(t, database.CreateUser(context.Background(), nil, holder))
			require.NoError(t, database.CreateUser(context.Background(), nil, other))
			t.Cleanup(func() {
				_ = database.DeleteUser(context.Background(), nil, holder.ID)
				_ = database.DeleteUser(context.Background(), nil, other.ID)
			})
			assignPermissionToUser(t, holder.ID, perm.ID)

			url := appConfig.AuthServer.BaseURL + "/api/v1/admin/users/search?query=" + randSuffix + "&annotatePermissionId=" + strconv.FormatInt(perm.ID, 10) + "&page=1&size=200"
			resp := makeAPIRequest(t, "GET", url, accessToken, nil)
			defer func() { _ = resp.Body.Close() }()
			require.Equal(t, http.StatusOK, resp.StatusCode)

			var apiResp api.SearchUsersWithPermissionAnnotationResponse
			require.NoError(t, json.NewDecoder(resp.Body).Decode(&apiResp))
			annotated := map[string]bool{}
			for _, u := range apiResp.Users {
				annotated[u.Email] = u.HasPermission
			}
			assert.Equal(t, map[string]bool{holder.Email: true, other.Email: false}, annotated)
		})
	}
}

// GET /api/v1/admin/users/search is under users.find, but requesting annotateGroupMembership or
// annotatePermissionId also requires users.access.read, refused with the gate's 403
// INSUFFICIENT_SCOPE before parameter validation or database reads (#1131 decision 8).
func TestAPIUsersSearch_MarksRequireUsersAccessRead(t *testing.T) {
	ctx := context.Background()

	supportToken, supportClient := createClientWithGranularScope(t, builtin.SupportUsersPermissionIdentifier)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, supportClient.ID) })
	readUsersToken, readUsersClient := createClientWithGranularScope(t, builtin.ReadUsersPermissionIdentifier)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, readUsersClient.ID) })

	suffix := fake.LetterN(8)
	user := &record.User{
		Subject:   fake.UUID(),
		Enabled:   true,
		Username:  "markuser-" + suffix,
		Email:     "markuser-" + suffix + "@test.com",
		GivenName: "Mark",
	}
	require.NoError(t, database.CreateUser(ctx, nil, user))
	t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, user.ID) })

	grp := createTestGroup(t)
	t.Cleanup(func() { _ = database.DeleteGroup(context.Background(), nil, grp.ID) })
	require.NoError(t, database.CreateUserGroup(ctx, nil, &record.UserGroup{
		UserID:  user.ID,
		GroupID: grp.ID,
	}))

	res := createResource(t)
	t.Cleanup(func() { _ = database.DeleteResource(context.Background(), nil, res.ID) })
	perm := createPermission(t, res.ID)
	assignPermissionToUser(t, user.ID, perm.ID)

	baseSearch := appConfig.AuthServer.BaseURL + "/api/v1/admin/users/search?query=" + neturl.QueryEscape(suffix) + "&page=1&size=50"
	grpParam := "annotateGroupMembership=" + strconv.FormatInt(grp.ID, 10)
	permParam := "annotatePermissionId=" + strconv.FormatInt(perm.ID, 10)

	t.Run("support-users searches without marks", func(t *testing.T) {
		resp := makeAPIRequest(t, http.MethodGet, baseSearch, supportToken, nil)
		defer func() { _ = resp.Body.Close() }()
		require.Equal(t, http.StatusOK, resp.StatusCode)

		var searchResp api.SearchUsersResponse
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&searchResp))
		require.Len(t, searchResp.Users, 1)
		assert.Equal(t, user.Email, searchResp.Users[0].Email)
	})

	t.Run("support-users searches with empty annotation parameters", func(t *testing.T) {
		resp := makeAPIRequest(t, http.MethodGet, baseSearch+"&annotateGroupMembership=&annotatePermissionId=", supportToken, nil)
		defer func() { _ = resp.Body.Close() }()
		require.Equal(t, http.StatusOK, resp.StatusCode)

		var raw struct {
			Users []map[string]any `json:"users"`
		}
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&raw))
		require.Len(t, raw.Users, 1)
		assert.Equal(t, user.Email, raw.Users[0]["email"])
		assert.NotContains(t, raw.Users[0], "inGroup")
		assert.NotContains(t, raw.Users[0], "hasPermission")
	})

	for _, tc := range []struct {
		name  string
		query string
	}{
		{"support-users refused group mark", baseSearch + "&" + grpParam},
		{"support-users refused permission mark", baseSearch + "&" + permParam},
		{"support-users refused both marks with 403 ahead of 400", baseSearch + "&" + grpParam + "&" + permParam},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := makeAPIRequest(t, http.MethodGet, tc.query, supportToken, nil)
			defer func() { _ = resp.Body.Close() }()
			require.Equal(t, http.StatusForbidden, resp.StatusCode)
			assert.Contains(t, resp.Header.Get("WWW-Authenticate"), `error="insufficient_scope"`)

			var errResp api.ErrorResponse
			require.NoError(t, json.NewDecoder(resp.Body).Decode(&errResp))
			assert.Equal(t, "INSUFFICIENT_SCOPE", errResp.ErrorCode)
		})
	}

	t.Run("read-users answered with group mark", func(t *testing.T) {
		resp := makeAPIRequest(t, http.MethodGet, baseSearch+"&"+grpParam, readUsersToken, nil)
		defer func() { _ = resp.Body.Close() }()
		require.Equal(t, http.StatusOK, resp.StatusCode)

		var searchResp api.SearchUsersWithGroupAnnotationResponse
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&searchResp))
		require.Len(t, searchResp.Users, 1)
		assert.Equal(t, user.Email, searchResp.Users[0].Email)
		assert.True(t, searchResp.Users[0].InGroup)
	})

	t.Run("read-users answered with permission mark", func(t *testing.T) {
		resp := makeAPIRequest(t, http.MethodGet, baseSearch+"&"+permParam, readUsersToken, nil)
		defer func() { _ = resp.Body.Close() }()
		require.Equal(t, http.StatusOK, resp.StatusCode)

		var searchResp api.SearchUsersWithPermissionAnnotationResponse
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&searchResp))
		require.Len(t, searchResp.Users, 1)
		assert.Equal(t, user.Email, searchResp.Users[0].Email)
		assert.True(t, searchResp.Users[0].HasPermission)
	})
}
