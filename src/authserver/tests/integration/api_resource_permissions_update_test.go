package integration

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Test successful create/update/delete of resource permissions via PUT
func TestAPIResourcePermissionsPut_Success_CreateUpdateDelete(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	// Create resource
	resource := createTestResource(t, "perm-put-res-"+fake.LetterN(6), "Perms Test")
	defer func() { _ = database.DeleteResource(context.Background(), nil, resource.ID) }()

	// Seed existing permissions
	p1 := createTestPermission(t, resource.ID, "read", "Read")
	p2 := createTestPermission(t, resource.ID, "write", "Write")
	defer func() {
		_ = database.DeletePermission(context.Background(), nil, p1.ID)
		_ = database.DeletePermission(context.Background(), nil, p2.ID)
	}()

	// Build request: update p1 description, remove p2 (not included), add new p3
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/resources/" + strconv.FormatInt(resource.ID, 10) + "/permissions"
	req := api.UpdateResourcePermissionsRequest{
		Permissions: []api.ResourcePermissionUpsert{
			{ID: p1.ID, PermissionIdentifier: "read", Description: "Read updated"},
			{ID: 0, PermissionIdentifier: "admin", Description: "Admin"},
			{ID: 0, PermissionIdentifier: "read-extra", Description: "Extra"},
		},
		ExpectedPermissions: storedPermissionEntries(t, resource.ID),
	}

	resp := makeAPIRequest(t, "PUT", url, accessToken, req)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	var success api.SuccessResponse
	err := json.NewDecoder(resp.Body).Decode(&success)
	require.NoError(t, err)
	assert.True(t, success.Success)

	// Verify via GET that we have read (updated), admin, read-extra and not write
	getResp := makeAPIRequest(t, "GET", url, accessToken, nil)
	defer func() { _ = getResp.Body.Close() }()
	assert.Equal(t, http.StatusOK, getResp.StatusCode)
	var list api.GetPermissionsByResourceResponse
	err = json.NewDecoder(getResp.Body).Decode(&list)
	require.NoError(t, err)

	idents := map[string]bool{}
	descByIdent := map[string]string{}
	for _, pr := range list.Permissions {
		idents[pr.PermissionIdentifier] = true
		descByIdent[pr.PermissionIdentifier] = pr.Description
	}
	assert.True(t, idents["read"], "read should remain")
	assert.True(t, idents["admin"], "admin should be created")
	assert.True(t, idents["read-extra"], "read-extra should be created")
	assert.False(t, idents["write"], "write should be deleted")
	assert.Equal(t, "Read updated", descByIdent["read"])
}

// Test validations: empty identifier, invalid format, html in description, too long, duplicate
func TestAPIResourcePermissionsPut_ValidationErrors(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	resource := createTestResource(t, "perm-put-val-"+fake.LetterN(6), "Val Test")
	defer func() { _ = database.DeleteResource(context.Background(), nil, resource.ID) }()

	baseURL := appConfig.AuthServer.BaseURL + "/api/v1/admin/resources/" + strconv.FormatInt(resource.ID, 10) + "/permissions"

	cases := []struct {
		name       string
		req        api.UpdateResourcePermissionsRequest
		wantStatus int
		wantMsg    string
		// wantCode is the refusal's catalog key, which every one of these answers as its
		// error_code (#617).
		wantCode string
	}{
		{"empty identifier", api.UpdateResourcePermissionsRequest{Permissions: []api.ResourcePermissionUpsert{{PermissionIdentifier: "", Description: "x"}}}, http.StatusBadRequest, "Permission identifier is required", "handler.permission.identifier_required"},
		{"invalid format", api.UpdateResourcePermissionsRequest{Permissions: []api.ResourcePermissionUpsert{{PermissionIdentifier: "__bad", Description: "x"}}}, http.StatusBadRequest, "Invalid identifier format", "validator.identifier.invalid_format"},
		// The identifier reaches IdentifierValidator.Validate as it was sent. It used to be run through the
		// HTML sanitizer first, which turned "valid<b" into "valid" and created a permission under
		// a name the caller never asked for (#275).
		{"html in identifier", api.UpdateResourcePermissionsRequest{Permissions: []api.ResourcePermissionUpsert{{PermissionIdentifier: "valid<b", Description: "x"}}}, http.StatusBadRequest, "Invalid identifier format", "validator.identifier.invalid_format"},
		{"html in description", api.UpdateResourcePermissionsRequest{Permissions: []api.ResourcePermissionUpsert{{PermissionIdentifier: "good", Description: "<b>x</b>"}}}, http.StatusBadRequest, "The description contains invalid characters, as we do not permit the use of HTML in the description.", "handler.admin_resource_permissions.description_html_not_allowed"},
		{"too long description", api.UpdateResourcePermissionsRequest{Permissions: []api.ResourcePermissionUpsert{{PermissionIdentifier: "good", Description: strings.Repeat("a", 101)}}}, http.StatusBadRequest, "The description cannot exceed a maximum length of 100 characters.", "handler.admin_resource_permissions.description_too_long"},
		{"duplicate identifiers", api.UpdateResourcePermissionsRequest{Permissions: []api.ResourcePermissionUpsert{{PermissionIdentifier: "dup", Description: "x"}, {PermissionIdentifier: "dup", Description: "y"}}}, http.StatusBadRequest, "Permission dup is duplicated.", "handler.permission.duplicated"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// The resource has no permissions, which is the list every row loaded (#428).
			tc.req.ExpectedPermissions = []api.ResourcePermissionUpsert{}
			resp := makeAPIRequest(t, "PUT", baseURL, accessToken, tc.req)
			defer func() { _ = resp.Body.Close() }()
			assert.Equal(t, tc.wantStatus, resp.StatusCode)
			var errResp api.ErrorResponse
			_ = json.NewDecoder(resp.Body).Decode(&errResp)
			assert.Contains(t, errResp.ErrorDescription, tc.wantMsg)
			assert.Equal(t, tc.wantCode, errResp.ErrorCode)
		})
	}

	// Nothing in the table above was created, "valid<b" included.
	perms, err := database.GetPermissionsByResourceID(context.Background(), nil, resource.ID)
	require.NoError(t, err)
	assert.Empty(t, perms)
}

// Test conflict when updating to an existing identifier
func TestAPIResourcePermissionsPut_UpdateConflict(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	resource := createTestResource(t, "perm-put-conf-"+fake.LetterN(6), "Conf Test")
	defer func() { _ = database.DeleteResource(context.Background(), nil, resource.ID) }()

	p1 := createTestPermission(t, resource.ID, "aaa", "A")
	p2 := createTestPermission(t, resource.ID, "bbb", "B")
	defer func() {
		_ = database.DeletePermission(context.Background(), nil, p1.ID)
		_ = database.DeletePermission(context.Background(), nil, p2.ID)
	}()

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/resources/" + strconv.FormatInt(resource.ID, 10) + "/permissions"
	// Try to change p1 identifier to "bbb" which already exists in DB (do not include p2 in request)
	// This should fail before deletion phase due to identifier conflict with existing permission p2
	req := api.UpdateResourcePermissionsRequest{
		Permissions:         []api.ResourcePermissionUpsert{{ID: p1.ID, PermissionIdentifier: "bbb", Description: "A"}},
		ExpectedPermissions: storedPermissionEntries(t, resource.ID),
	}
	resp := makeAPIRequest(t, "PUT", url, accessToken, req)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	var errResp api.ErrorResponse
	_ = json.NewDecoder(resp.Body).Decode(&errResp)
	assert.Contains(t, errResp.ErrorDescription, "already in use")
}

// Test that adding a new permission to the authserver resource is refused (#1126 decision 11)
func TestAPIResourcePermissionsPut_SystemResourceAddPermissionRefused(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	sysRes, err := database.GetResourceByResourceIdentifier(context.Background(), nil, builtin.AuthServerResourceIdentifier)
	require.NoError(t, err)
	if sysRes == nil {
		t.Skip("system authserver resource not found")
	}

	existingPerms, err := database.GetPermissionsByResourceID(context.Background(), nil, sysRes.ID)
	require.NoError(t, err)

	// Build request with all existing permissions PLUS a new one
	var permUpserts []api.ResourcePermissionUpsert
	for _, p := range existingPerms {
		permUpserts = append(permUpserts, api.ResourcePermissionUpsert{
			ID:                   p.ID,
			PermissionIdentifier: p.PermissionIdentifier,
			Description:          p.Description,
		})
	}
	newPermIdentifier := "test-new-perm-" + fake.LetterN(6)
	permUpserts = append(permUpserts, api.ResourcePermissionUpsert{
		ID:                   0,
		PermissionIdentifier: newPermIdentifier,
		Description:          "Test new permission",
	})

	// Defensive cleanup in case a buggy server wrote it anyway.
	t.Cleanup(func() {
		afterPerms, _ := database.GetPermissionsByResourceID(context.Background(), nil, sysRes.ID)
		for _, p := range afterPerms {
			if p.PermissionIdentifier == newPermIdentifier {
				_ = database.DeletePermission(context.Background(), nil, p.ID)
				break
			}
		}
	})

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/resources/" + strconv.FormatInt(sysRes.ID, 10) + "/permissions"
	req := api.UpdateResourcePermissionsRequest{Permissions: permUpserts, ExpectedPermissions: storedPermissionEntries(t, sysRes.ID)}
	resp := makeAPIRequest(t, "PUT", url, accessToken, req)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)

	var errResp api.ErrorResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&errResp))
	assert.Equal(t, "handler.permission.authserver_add_not_allowed", errResp.ErrorCode)
	assert.Equal(t, "Permissions cannot be added to the authserver resource.", errResp.ErrorDescription)

	afterPerms, err := database.GetPermissionsByResourceID(context.Background(), nil, sysRes.ID)
	require.NoError(t, err)
	for _, p := range afterPerms {
		assert.NotEqual(t, newPermIdentifier, p.PermissionIdentifier, "refused save must not create the permission")
	}
}

// Test that delete+recreate of a built-in permission is blocked (prevents FK orphaning)
func TestAPIResourcePermissionsPut_SystemResourceDeleteRecreateBuiltInBlocked(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	sysRes, err := database.GetResourceByResourceIdentifier(context.Background(), nil, builtin.AuthServerResourceIdentifier)
	require.NoError(t, err)
	if sysRes == nil {
		t.Skip("system authserver resource not found")
	}

	existingPerms, err := database.GetPermissionsByResourceID(context.Background(), nil, sysRes.ID)
	require.NoError(t, err)

	// Find the "manage" built-in permission
	var managePermID int64
	for _, p := range existingPerms {
		if p.PermissionIdentifier == builtin.ManagePermissionIdentifier {
			managePermID = p.ID
			break
		}
	}
	if managePermID == 0 {
		t.Skip("manage permission not found")
	}

	// Build request that omits the original "manage" row and adds a new one with ID=0
	// This attempts to delete the original and recreate with a new DB ID, orphaning FK references
	var permUpserts []api.ResourcePermissionUpsert
	for _, p := range existingPerms {
		if p.ID == managePermID {
			continue // Omit original manage row
		}
		permUpserts = append(permUpserts, api.ResourcePermissionUpsert{
			ID:                   p.ID,
			PermissionIdentifier: p.PermissionIdentifier,
			Description:          p.Description,
		})
	}
	// Add new row with same identifier but ID=0 (new)
	permUpserts = append(permUpserts, api.ResourcePermissionUpsert{
		ID:                   0,
		PermissionIdentifier: builtin.ManagePermissionIdentifier,
		Description:          "Recreated manage",
	})

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/resources/" + strconv.FormatInt(sysRes.ID, 10) + "/permissions"
	req := api.UpdateResourcePermissionsRequest{Permissions: permUpserts, ExpectedPermissions: storedPermissionEntries(t, sysRes.ID)}
	resp := makeAPIRequest(t, "PUT", url, accessToken, req)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)

	var errResp api.ErrorResponse
	err = json.NewDecoder(resp.Body).Decode(&errResp)
	require.NoError(t, err)
	assert.Contains(t, errResp.ErrorDescription, "Built-in permission")
	assert.Contains(t, errResp.ErrorDescription, "cannot be deleted")
}

// Test that duplicate IDs in request are rejected (prevents built-in permission rename bypass)
// Attack vector: send two entries with the same built-in permission ID — first with correct
// identifier (passes validation), second with a renamed identifier (would be applied).
func TestAPIResourcePermissionsPut_DuplicateIDRejected(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	sysRes, err := database.GetResourceByResourceIdentifier(context.Background(), nil, builtin.AuthServerResourceIdentifier)
	require.NoError(t, err)
	if sysRes == nil {
		t.Skip("system authserver resource not found")
	}

	existingPerms, err := database.GetPermissionsByResourceID(context.Background(), nil, sysRes.ID)
	require.NoError(t, err)

	// Find the "manage" built-in permission
	var managePermID int64
	for _, p := range existingPerms {
		if p.PermissionIdentifier == builtin.ManagePermissionIdentifier {
			managePermID = p.ID
			break
		}
	}
	if managePermID == 0 {
		t.Skip("manage permission not found")
	}

	// Build request: include all existing permissions normally, then add a second
	// entry for the manage permission ID with a renamed identifier
	var permUpserts []api.ResourcePermissionUpsert
	for _, p := range existingPerms {
		permUpserts = append(permUpserts, api.ResourcePermissionUpsert{
			ID:                   p.ID,
			PermissionIdentifier: p.PermissionIdentifier,
			Description:          p.Description,
		})
	}
	// Duplicate entry for manage ID with a different identifier
	permUpserts = append(permUpserts, api.ResourcePermissionUpsert{
		ID:                   managePermID,
		PermissionIdentifier: "manage-renamed",
		Description:          "Bypass attempt",
	})

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/resources/" + strconv.FormatInt(sysRes.ID, 10) + "/permissions"
	req := api.UpdateResourcePermissionsRequest{Permissions: permUpserts, ExpectedPermissions: storedPermissionEntries(t, sysRes.ID)}
	resp := makeAPIRequest(t, "PUT", url, accessToken, req)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)

	var errResp api.ErrorResponse
	err = json.NewDecoder(resp.Body).Decode(&errResp)
	require.NoError(t, err)
	assert.Contains(t, errResp.ErrorDescription, "Duplicate permission IDs")
}

// Test unauthorized and invalid token
func TestAPIResourcePermissionsPut_Unauthorized(t *testing.T) {
	// Create a resource
	res := createTestResource(t, "perm-put-unauth-"+fake.LetterN(6), "Unauth Test")
	defer func() { _ = database.DeleteResource(context.Background(), nil, res.ID) }()

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/resources/" + strconv.FormatInt(res.ID, 10) + "/permissions"

	// No token
	req, _ := http.NewRequest("PUT", url, strings.NewReader(`{"permissions":[]}`))
	req.Header.Set("Content-Type", "application/json")
	httpClient := createHTTPClient(t)
	resp, err := httpClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	// Invalid token
	resp2 := makeAPIRequest(t, "PUT", url, "invalid-token", api.UpdateResourcePermissionsRequest{Permissions: []api.ResourcePermissionUpsert{}})
	defer func() { _ = resp2.Body.Close() }()
	assert.Equal(t, http.StatusUnauthorized, resp2.StatusCode)
}

// storedPermissionEntries is the resource's stored permissions as the loaded list a caller that
// read them sends back: every entry's id, identifier and description (#428).
func storedPermissionEntries(t *testing.T, resourceID int64) []api.ResourcePermissionUpsert {
	t.Helper()
	stored, err := database.GetPermissionsByResourceID(context.Background(), nil, resourceID)
	require.NoError(t, err)
	entries := make([]api.ResourcePermissionUpsert, 0, len(stored))
	for _, p := range stored {
		entries = append(entries, api.ResourcePermissionUpsert{ID: p.ID, PermissionIdentifier: p.PermissionIdentifier, Description: p.Description})
	}
	return entries
}

// readResourcePermissions is the resource's permissions as the API's own GET answers them.
func readResourcePermissions(t *testing.T, url, accessToken string) []api.ResourcePermissionResponse {
	t.Helper()
	resp := makeAPIRequest(t, "GET", url, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var list api.GetPermissionsByResourceResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&list))
	return list.Permissions
}

// The save requires the list as its caller loaded it: a body without expectedPermissions, or with
// it null, is refused 400 naming the field, and nothing is written (#428).
func TestAPIResourcePermissionsPut_TheLoadedListIsRequired(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	resource := createTestResource(t, "perm-put-req-"+fake.LetterN(6), "Required Test")
	defer func() { _ = database.DeleteResource(context.Background(), nil, resource.ID) }()
	p1 := createTestPermission(t, resource.ID, "read", "Read")
	defer func() { _ = database.DeletePermission(context.Background(), nil, p1.ID) }()

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/resources/" + strconv.FormatInt(resource.ID, 10) + "/permissions"
	for name, body := range map[string]string{
		"absent": `{"permissions":[]}`,
		"null":   `{"permissions":[],"expectedPermissions":null}`,
	} {
		t.Run(name, func(t *testing.T) {
			resp := makeAPIRequest(t, "PUT", url, accessToken, json.RawMessage(body))
			defer func() { _ = resp.Body.Close() }()
			assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
			var errResp api.ErrorResponse
			require.NoError(t, json.NewDecoder(resp.Body).Decode(&errResp))
			assert.Equal(t, "VALIDATION_ERROR", errResp.ErrorCode)
			assert.Contains(t, errResp.ErrorDescription, "expectedPermissions is required")

			assert.Equal(t, []api.ResourcePermissionUpsert{{ID: p1.ID, PermissionIdentifier: "read", Description: "Read"}},
				storedPermissionEntries(t, resource.ID), "the save that would have dropped read wrote nothing")
		})
	}
}

// Two administrators load the same list. Each competing pair lets the first effective save
// succeed and refuses the stale second writer with 409 CONCURRENT_UPDATE leaving rows and
// timestamps untouched, and retrying after re-reading succeeds (#428, #1202 decision 11).
func TestAPIResourcePermissionsPut_AnOutdatedLoadedListIsRefused(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	t.Run("first re-describes and second drops", func(t *testing.T) {
		resource := createTestResource(t, "perm-put-old-"+fake.LetterN(6), "Outdated Test")
		defer func() { _ = database.DeleteResource(context.Background(), nil, resource.ID) }()
		p1 := createTestPermission(t, resource.ID, "read", "Read")
		p2 := createTestPermission(t, resource.ID, "write", "Write")
		defer func() {
			_ = database.DeletePermission(context.Background(), nil, p1.ID)
			_ = database.DeletePermission(context.Background(), nil, p2.ID)
		}()

		url := appConfig.AuthServer.BaseURL + "/api/v1/admin/resources/" + strconv.FormatInt(resource.ID, 10) + "/permissions"
		loaded := storedPermissionEntries(t, resource.ID)

		first := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateResourcePermissionsRequest{
			Permissions: []api.ResourcePermissionUpsert{
				{ID: p1.ID, PermissionIdentifier: "read", Description: "Read"},
				{ID: p2.ID, PermissionIdentifier: "write", Description: "Write anything"},
			},
			ExpectedPermissions: loaded,
		})
		defer func() { _ = first.Body.Close() }()
		require.Equal(t, http.StatusOK, first.StatusCode)
		afterFirstRows, err := database.GetPermissionsByResourceID(context.Background(), nil, resource.ID)
		require.NoError(t, err)

		second := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateResourcePermissionsRequest{
			Permissions:         []api.ResourcePermissionUpsert{{ID: p1.ID, PermissionIdentifier: "read", Description: "Read"}},
			ExpectedPermissions: loaded,
		})
		defer func() { _ = second.Body.Close() }()
		assert.Equal(t, http.StatusConflict, second.StatusCode)
		var errResp api.ErrorResponse
		require.NoError(t, json.NewDecoder(second.Body).Decode(&errResp))
		assert.Equal(t, "CONCURRENT_UPDATE", errResp.ErrorCode)

		afterSecondRows, err := database.GetPermissionsByResourceID(context.Background(), nil, resource.ID)
		require.NoError(t, err)
		assert.Equal(t, afterFirstRows, afterSecondRows, "the outdated save wrote nothing and left timestamps untouched")
		assert.ElementsMatch(t, []api.ResourcePermissionUpsert{
			{ID: p1.ID, PermissionIdentifier: "read", Description: "Read"},
			{ID: p2.ID, PermissionIdentifier: "write", Description: "Write anything"},
		}, storedPermissionEntries(t, resource.ID))
	})

	t.Run("starting from an empty list", func(t *testing.T) {
		resource := createTestResource(t, "perm-put-empty-"+fake.LetterN(6), "Empty Outdated Test")
		defer func() { _ = database.DeleteResource(context.Background(), nil, resource.ID) }()

		url := appConfig.AuthServer.BaseURL + "/api/v1/admin/resources/" + strconv.FormatInt(resource.ID, 10) + "/permissions"
		emptyLoaded := []api.ResourcePermissionUpsert{}

		first := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateResourcePermissionsRequest{
			Permissions:         []api.ResourcePermissionUpsert{{PermissionIdentifier: "read", Description: "Read by A"}},
			ExpectedPermissions: emptyLoaded,
		})
		defer func() { _ = first.Body.Close() }()
		require.Equal(t, http.StatusOK, first.StatusCode)
		afterFirstRows, err := database.GetPermissionsByResourceID(context.Background(), nil, resource.ID)
		require.NoError(t, err)
		require.Len(t, afterFirstRows, 1)

		// Second writer holding [] tries to add a permission (even with the same identifier) -> 409 CONCURRENT_UPDATE.
		second := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateResourcePermissionsRequest{
			Permissions:         []api.ResourcePermissionUpsert{{PermissionIdentifier: "read", Description: "Read by B"}},
			ExpectedPermissions: emptyLoaded,
		})
		defer func() { _ = second.Body.Close() }()
		assert.Equal(t, http.StatusConflict, second.StatusCode)
		var errResp api.ErrorResponse
		require.NoError(t, json.NewDecoder(second.Body).Decode(&errResp))
		assert.Equal(t, "CONCURRENT_UPDATE", errResp.ErrorCode)

		afterSecondRows, err := database.GetPermissionsByResourceID(context.Background(), nil, resource.ID)
		require.NoError(t, err)
		assert.Equal(t, afterFirstRows, afterSecondRows, "the stale empty-list save wrote nothing")
	})

	t.Run("two edits of the same description including line-ending change", func(t *testing.T) {
		resource := createTestResource(t, "perm-put-same-"+fake.LetterN(6), "Same Row Outdated Test")
		defer func() { _ = database.DeleteResource(context.Background(), nil, resource.ID) }()
		p1 := createTestPermission(t, resource.ID, "read", "Read\nDocs")
		defer func() { _ = database.DeletePermission(context.Background(), nil, p1.ID) }()

		url := appConfig.AuthServer.BaseURL + "/api/v1/admin/resources/" + strconv.FormatInt(resource.ID, 10) + "/permissions"
		loaded := storedPermissionEntries(t, resource.ID)

		first := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateResourcePermissionsRequest{
			Permissions:         []api.ResourcePermissionUpsert{{ID: p1.ID, PermissionIdentifier: "read", Description: "Read\r\nDocs"}},
			ExpectedPermissions: loaded,
		})
		defer func() { _ = first.Body.Close() }()
		require.Equal(t, http.StatusOK, first.StatusCode)
		afterFirstRows, err := database.GetPermissionsByResourceID(context.Background(), nil, resource.ID)
		require.NoError(t, err)

		second := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateResourcePermissionsRequest{
			Permissions:         []api.ResourcePermissionUpsert{{ID: p1.ID, PermissionIdentifier: "read", Description: "Read edited by B"}},
			ExpectedPermissions: loaded,
		})
		defer func() { _ = second.Body.Close() }()
		assert.Equal(t, http.StatusConflict, second.StatusCode)
		var errResp api.ErrorResponse
		require.NoError(t, json.NewDecoder(second.Body).Decode(&errResp))
		assert.Equal(t, "CONCURRENT_UPDATE", errResp.ErrorCode)

		afterSecondRows, err := database.GetPermissionsByResourceID(context.Background(), nil, resource.ID)
		require.NoError(t, err)
		assert.Equal(t, afterFirstRows, afterSecondRows)
	})

	t.Run("two edits of different rows from one list then review and retry", func(t *testing.T) {
		resource := createTestResource(t, "perm-put-diff-"+fake.LetterN(6), "Different Rows Outdated Test")
		defer func() { _ = database.DeleteResource(context.Background(), nil, resource.ID) }()
		p1 := createTestPermission(t, resource.ID, "read", "Read")
		p2 := createTestPermission(t, resource.ID, "write", "Write")
		defer func() {
			_ = database.DeletePermission(context.Background(), nil, p1.ID)
			_ = database.DeletePermission(context.Background(), nil, p2.ID)
		}()

		url := appConfig.AuthServer.BaseURL + "/api/v1/admin/resources/" + strconv.FormatInt(resource.ID, 10) + "/permissions"
		loaded := storedPermissionEntries(t, resource.ID)

		first := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateResourcePermissionsRequest{
			Permissions: []api.ResourcePermissionUpsert{
				{ID: p1.ID, PermissionIdentifier: "read", Description: "Read by A"},
				{ID: p2.ID, PermissionIdentifier: "write", Description: "Write"},
			},
			ExpectedPermissions: loaded,
		})
		defer func() { _ = first.Body.Close() }()
		require.Equal(t, http.StatusOK, first.StatusCode)
		afterFirstRows, err := database.GetPermissionsByResourceID(context.Background(), nil, resource.ID)
		require.NoError(t, err)

		second := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateResourcePermissionsRequest{
			Permissions: []api.ResourcePermissionUpsert{
				{ID: p1.ID, PermissionIdentifier: "read", Description: "Read"},
				{ID: p2.ID, PermissionIdentifier: "write", Description: "Write by B"},
			},
			ExpectedPermissions: loaded,
		})
		defer func() { _ = second.Body.Close() }()
		assert.Equal(t, http.StatusConflict, second.StatusCode)
		var errResp api.ErrorResponse
		require.NoError(t, json.NewDecoder(second.Body).Decode(&errResp))
		assert.Equal(t, "CONCURRENT_UPDATE", errResp.ErrorCode)

		afterSecondRows, err := database.GetPermissionsByResourceID(context.Background(), nil, resource.ID)
		require.NoError(t, err)
		assert.Equal(t, afterFirstRows, afterSecondRows, "second save must not merge or move timestamps")

		// Re-read and reapply B's edit on top of A's committed list -> 200 OK.
		refreshed := readResourcePermissions(t, url, accessToken)
		refreshedExpected := make([]api.ResourcePermissionUpsert, 0, len(refreshed))
		refreshedWanted := make([]api.ResourcePermissionUpsert, 0, len(refreshed))
		for _, p := range refreshed {
			entry := api.ResourcePermissionUpsert{ID: p.ID, PermissionIdentifier: p.PermissionIdentifier, Description: p.Description}
			refreshedExpected = append(refreshedExpected, entry)
			if p.ID == p2.ID {
				entry.Description = "Write by B"
			}
			refreshedWanted = append(refreshedWanted, entry)
		}
		retry := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateResourcePermissionsRequest{
			Permissions:         refreshedWanted,
			ExpectedPermissions: refreshedExpected,
		})
		defer func() { _ = retry.Body.Close() }()
		require.Equal(t, http.StatusOK, retry.StatusCode)
		assert.ElementsMatch(t, []api.ResourcePermissionUpsert{
			{ID: p1.ID, PermissionIdentifier: "read", Description: "Read by A"},
			{ID: p2.ID, PermissionIdentifier: "write", Description: "Write by B"},
		}, storedPermissionEntries(t, resource.ID))
	})
}

// What the console does: read the resource's permissions through the API's GET, edit them, and
// send the entries as the GET answered them as the loaded list. That GET is the only list a caller
// has, so its entries have to compare equal to the stored ones, id, identifier and description, or
// every save from the page would be refused as outdated. The system resource's own read and save
// are TestAPIResourcePermissionsPut_TheSystemResourceSavedWithTheListTheAPIRead.
func TestAPIResourcePermissionsPut_SavedWithTheListTheAPIRead(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	resource := createTestResource(t, "perm-put-read-"+fake.LetterN(6), "Read Test")
	defer func() { _ = database.DeleteResource(context.Background(), nil, resource.ID) }()
	p1 := createTestPermission(t, resource.ID, "read", "Reads the invoices")
	p2 := createTestPermission(t, resource.ID, "write", "Writes the invoices")
	defer func() {
		_ = database.DeletePermission(context.Background(), nil, p1.ID)
		_ = database.DeletePermission(context.Background(), nil, p2.ID)
	}()

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/resources/" + strconv.FormatInt(resource.ID, 10) + "/permissions"
	read := readResourcePermissions(t, url, accessToken)
	require.Len(t, read, 2)
	loaded := make([]api.ResourcePermissionUpsert, 0, len(read))
	for _, p := range read {
		loaded = append(loaded, api.ResourcePermissionUpsert{ID: p.ID, PermissionIdentifier: p.PermissionIdentifier, Description: p.Description})
	}

	resp := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateResourcePermissionsRequest{
		Permissions: []api.ResourcePermissionUpsert{
			{ID: p1.ID, PermissionIdentifier: "read", Description: "Reads every invoice"},
			{PermissionIdentifier: "export", Description: "Exports the invoices"},
		},
		ExpectedPermissions: loaded,
	})
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode)

	descByIdent := map[string]string{}
	for _, p := range readResourcePermissions(t, url, accessToken) {
		descByIdent[p.PermissionIdentifier] = p.Description
	}
	assert.Equal(t, map[string]string{"read": "Reads every invoice", "export": "Exports the invoices"}, descByIdent)
}

// The system resource's page does what every resource's does: read the permissions through the
// API's GET and send them back, unchanged or with a description edited, as both the list to save
// and the loaded list. That save was refused on this resource alone until #449, because the GET
// left out the userinfo permission and the save demanded it as a built-in, so nobody could edit a
// built-in's description from the page.
func TestAPIResourcePermissionsPut_TheSystemResourceSavedWithTheListTheAPIRead(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	sysRes, err := database.GetResourceByResourceIdentifier(context.Background(), nil, builtin.AuthServerResourceIdentifier)
	require.NoError(t, err)
	require.NotNil(t, sysRes, "the seed creates the authserver resource")

	var manageID int64
	var manageDescription string
	for _, p := range storedPermissionEntries(t, sysRes.ID) {
		if p.PermissionIdentifier == builtin.ManagePermissionIdentifier {
			manageID, manageDescription = p.ID, p.Description
		}
	}
	require.NotZero(t, manageID, "the seed writes the manage permission")
	t.Cleanup(func() {
		perm, _ := database.GetPermissionByID(context.Background(), nil, manageID)
		if perm != nil {
			perm.Description = manageDescription
			_ = database.UpdatePermission(context.Background(), nil, perm)
		}
	})

	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/resources/" + strconv.FormatInt(sysRes.ID, 10) + "/permissions"
	entriesAsRead := func() []api.ResourcePermissionUpsert {
		read := readResourcePermissions(t, url, accessToken)
		entries := make([]api.ResourcePermissionUpsert, 0, len(read))
		for _, p := range read {
			entries = append(entries, api.ResourcePermissionUpsert{ID: p.ID, PermissionIdentifier: p.PermissionIdentifier, Description: p.Description})
		}
		return entries
	}

	t.Run("unchanged", func(t *testing.T) {
		loaded := entriesAsRead()
		resp := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateResourcePermissionsRequest{Permissions: loaded, ExpectedPermissions: loaded})
		defer func() { _ = resp.Body.Close() }()
		require.Equal(t, http.StatusOK, resp.StatusCode)
		assert.ElementsMatch(t, loaded, storedPermissionEntries(t, sysRes.ID), "an unchanged save writes nothing")
	})

	t.Run("a built-in's description edited", func(t *testing.T) {
		loaded := entriesAsRead()
		edited := make([]api.ResourcePermissionUpsert, len(loaded))
		copy(edited, loaded)
		for i := range edited {
			if edited[i].ID == manageID {
				edited[i].Description = "Edited from the system resource's page"
			}
		}
		resp := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateResourcePermissionsRequest{Permissions: edited, ExpectedPermissions: loaded})
		defer func() { _ = resp.Body.Close() }()
		require.Equal(t, http.StatusOK, resp.StatusCode)
		assert.ElementsMatch(t, edited, storedPermissionEntries(t, sysRes.ID), "the save wrote the edited description and nothing else")
	})
}

// Every one of the eighteen built-ins is refused on delete and on rename, from a list the API read,
// with nothing written. The two single cases above hold manage and manage-account; this holds the
// list, which lost userinfo in #449 and gained eleven narrower administrative permissions in #1126,
// to protecting each entry it still names.
func TestAPIResourcePermissionsPut_EveryBuiltInIsProtected(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)

	sysRes, err := database.GetResourceByResourceIdentifier(context.Background(), nil, builtin.AuthServerResourceIdentifier)
	require.NoError(t, err)
	require.NotNil(t, sysRes, "the seed creates the authserver resource")
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/resources/" + strconv.FormatInt(sysRes.ID, 10) + "/permissions"
	require.Len(t, builtin.AuthServerPermissionIdentifiers(), 18)

	for _, identifier := range builtin.AuthServerPermissionIdentifiers() {
		for _, change := range []struct {
			name     string
			apply    func([]api.ResourcePermissionUpsert) []api.ResourcePermissionUpsert
			wantEnd  string
			wantCode string
		}{
			{"deleted", func(entries []api.ResourcePermissionUpsert) []api.ResourcePermissionUpsert {
				kept := make([]api.ResourcePermissionUpsert, 0, len(entries))
				for _, e := range entries {
					if e.PermissionIdentifier != identifier {
						kept = append(kept, e)
					}
				}
				return kept
			}, "cannot be deleted.", "handler.permission.built_in_deleted"},
			{"renamed", func(entries []api.ResourcePermissionUpsert) []api.ResourcePermissionUpsert {
				renamed := make([]api.ResourcePermissionUpsert, len(entries))
				copy(renamed, entries)
				for i := range renamed {
					if renamed[i].PermissionIdentifier == identifier {
						renamed[i].PermissionIdentifier = identifier + "-renamed"
					}
				}
				return renamed
			}, "cannot be renamed.", "handler.permission.built_in_renamed"},
		} {
			t.Run(identifier+" "+change.name, func(t *testing.T) {
				read := readResourcePermissions(t, url, accessToken)
				loaded := make([]api.ResourcePermissionUpsert, 0, len(read))
				for _, p := range read {
					loaded = append(loaded, api.ResourcePermissionUpsert{ID: p.ID, PermissionIdentifier: p.PermissionIdentifier, Description: p.Description})
				}

				resp := makeAPIRequest(t, "PUT", url, accessToken, api.UpdateResourcePermissionsRequest{Permissions: change.apply(loaded), ExpectedPermissions: loaded})
				defer func() { _ = resp.Body.Close() }()
				assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
				var errResp api.ErrorResponse
				require.NoError(t, json.NewDecoder(resp.Body).Decode(&errResp))
				assert.Equal(t, change.wantCode, errResp.ErrorCode)
				assert.Equal(t, "Built-in permission '"+identifier+"' "+change.wantEnd, errResp.ErrorDescription)
				assert.ElementsMatch(t, loaded, storedPermissionEntries(t, sysRes.ID), "a refused save writes nothing")
			})
		}
	}
}
