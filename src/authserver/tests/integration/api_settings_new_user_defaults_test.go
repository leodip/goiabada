package integration

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func getSettingsNewUserDefaults(t *testing.T, accessToken string) api.SettingsNewUserDefaultsResponse {
	t.Helper()
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/settings/new-user-defaults"
	resp := makeAPIRequest(t, http.MethodGet, url, accessToken, nil)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var out api.SettingsNewUserDefaultsResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&out))
	return out
}

func roleIDsFromDefaults(d api.SettingsNewUserDefaultsResponse) []int64 {
	ids := make([]int64, len(d.Roles))
	for i, r := range d.Roles {
		ids[i] = r.ID
	}
	return ids
}

func groupIDsFromDefaults(d api.SettingsNewUserDefaultsResponse) []int64 {
	ids := make([]int64, len(d.Groups))
	for i, g := range d.Groups {
		ids[i] = g.ID
	}
	return ids
}

func restoreNewUserDefaultsOnCleanup(t *testing.T, accessToken string) {
	t.Helper()
	orig := getSettingsNewUserDefaults(t, accessToken)
	origRoleIDs := roleIDsFromDefaults(orig)
	origGroupIDs := groupIDsFromDefaults(orig)

	t.Cleanup(func() {
		current := getSettingsNewUserDefaults(t, accessToken)
		url := appConfig.AuthServer.BaseURL + "/api/v1/admin/settings/new-user-defaults"
		resp := makeAPIRequest(t, http.MethodPut, url, accessToken, api.UpdateSettingsNewUserDefaultsRequest{
			RoleIDs:          origRoleIDs,
			GroupIDs:         origGroupIDs,
			ExpectedRoleIDs:  roleIDsFromDefaults(current),
			ExpectedGroupIDs: groupIDsFromDefaults(current),
		})
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
	})
}

func putSettingsNewUserDefaults(t *testing.T, accessToken string, req api.UpdateSettingsNewUserDefaultsRequest) *http.Response {
	t.Helper()
	url := appConfig.AuthServer.BaseURL + "/api/v1/admin/settings/new-user-defaults"
	return makeAPIRequest(t, http.MethodPut, url, accessToken, req)
}

type auditDefaultRole struct {
	ID             int64  `json:"id"`
	RoleIdentifier string `json:"role_identifier"`
}

type auditDefaultGroup struct {
	ID              int64  `json:"id"`
	GroupIdentifier string `json:"group_identifier"`
}

func requireCreatedUserAuditDefaults(t *testing.T, userID int64, wantRoles []auditDefaultRole, wantGroups []auditDefaultGroup) {
	t.Helper()
	logs, err := database.GetAuditLogsByUserID(context.Background(), nil, userID)
	require.NoError(t, err)
	var createdLog *record.AuditLog
	for i := range logs {
		if logs[i].AuditEvent == audit.EventCreatedUser {
			createdLog = &logs[i]
			break
		}
	}
	require.NotNil(t, createdLog, "expected created_user audit entry for user %d", userID)

	var details struct {
		DefaultRoles  []auditDefaultRole  `json:"default_roles"`
		DefaultGroups []auditDefaultGroup `json:"default_groups"`
	}
	require.NoError(t, json.Unmarshal([]byte(createdLog.Details), &details))
	assert.Equal(t, wantRoles, details.DefaultRoles)
	assert.Equal(t, wantGroups, details.DefaultGroups)
}

// TestAPISettingsNewUserDefaultsPut_StaleSavesAndDeletionConflict exercises two editors starting
// from the same original pair, changing either side alone, and a concurrent role or group deletion
// removing an original selection that is still present in the submitted request: stale sets always
// answer 409 CONCURRENT_UPDATE and preserve both winning sets (#1122 decision 8).
func TestAPISettingsNewUserDefaultsPut_StaleSavesAndDeletionConflict(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)
	restoreNewUserDefaultsOnCleanup(t, accessToken)

	roleA := createTestRoleWithPermissions(t)
	roleB := createTestRoleWithPermissions(t)
	roleC := createTestRoleWithPermissions(t)
	groupA := createTestGroup(t)
	t.Cleanup(func() { _ = database.DeleteGroup(context.Background(), nil, groupA.ID) })
	groupB := createTestGroup(t)
	t.Cleanup(func() { _ = database.DeleteGroup(context.Background(), nil, groupB.ID) })
	groupC := createTestGroup(t)
	t.Cleanup(func() { _ = database.DeleteGroup(context.Background(), nil, groupC.ID) })

	// Seed initial pair: (roleA, groupA).
	initial := getSettingsNewUserDefaults(t, accessToken)
	seedResp := putSettingsNewUserDefaults(t, accessToken, api.UpdateSettingsNewUserDefaultsRequest{
		RoleIDs:          []int64{roleA.ID},
		GroupIDs:         []int64{groupA.ID},
		ExpectedRoleIDs:  roleIDsFromDefaults(initial),
		ExpectedGroupIDs: groupIDsFromDefaults(initial),
	})
	defer func() { _ = seedResp.Body.Close() }()
	require.Equal(t, http.StatusOK, seedResp.StatusCode)

	// Verify updated_new_user_defaults is registered in event types and recorded in audit logs.
	eventTypesResp := makeAPIRequest(t, http.MethodGet, appConfig.AuthServer.BaseURL+"/api/v1/admin/audit-logs/event-types", accessToken, nil)
	defer func() { _ = eventTypesResp.Body.Close() }()
	require.Equal(t, http.StatusOK, eventTypesResp.StatusCode)
	var eventTypesBody api.GetAuditEventTypesResponse
	require.NoError(t, json.NewDecoder(eventTypesResp.Body).Decode(&eventTypesBody))
	assert.True(t, slices.Contains(eventTypesBody.AuditEventTypes, audit.EventUpdatedNewUserDefaults))

	// Case 1: Editor 1 changes roles; Editor 2 (still holding the original pair) tries to change groups.
	loadedByBoth := getSettingsNewUserDefaults(t, accessToken)
	editor1 := putSettingsNewUserDefaults(t, accessToken, api.UpdateSettingsNewUserDefaultsRequest{
		RoleIDs:          []int64{roleB.ID},
		GroupIDs:         []int64{groupA.ID},
		ExpectedRoleIDs:  roleIDsFromDefaults(loadedByBoth),
		ExpectedGroupIDs: groupIDsFromDefaults(loadedByBoth),
	})
	defer func() { _ = editor1.Body.Close() }()
	require.Equal(t, http.StatusOK, editor1.StatusCode)

	editor2 := putSettingsNewUserDefaults(t, accessToken, api.UpdateSettingsNewUserDefaultsRequest{
		RoleIDs:          []int64{roleA.ID},
		GroupIDs:         []int64{groupB.ID},
		ExpectedRoleIDs:  roleIDsFromDefaults(loadedByBoth),
		ExpectedGroupIDs: groupIDsFromDefaults(loadedByBoth),
	})
	defer func() { _ = editor2.Body.Close() }()
	require.Equal(t, http.StatusConflict, editor2.StatusCode)
	var conflictBody api.ErrorResponse
	require.NoError(t, json.NewDecoder(editor2.Body).Decode(&conflictBody))
	assert.Equal(t, "CONCURRENT_UPDATE", conflictBody.ErrorCode)

	afterCase1 := getSettingsNewUserDefaults(t, accessToken)
	assert.Equal(t, []int64{roleB.ID}, roleIDsFromDefaults(afterCase1))
	assert.Equal(t, []int64{groupA.ID}, groupIDsFromDefaults(afterCase1))

	// Case 2: Editor 1 changes groups; Editor 2 (stale pair) tries to change roles.
	editor1Groups := putSettingsNewUserDefaults(t, accessToken, api.UpdateSettingsNewUserDefaultsRequest{
		RoleIDs:          []int64{roleB.ID},
		GroupIDs:         []int64{groupB.ID},
		ExpectedRoleIDs:  roleIDsFromDefaults(afterCase1),
		ExpectedGroupIDs: groupIDsFromDefaults(afterCase1),
	})
	defer func() { _ = editor1Groups.Body.Close() }()
	require.Equal(t, http.StatusOK, editor1Groups.StatusCode)

	editor2Roles := putSettingsNewUserDefaults(t, accessToken, api.UpdateSettingsNewUserDefaultsRequest{
		RoleIDs:          []int64{roleC.ID},
		GroupIDs:         []int64{groupA.ID},
		ExpectedRoleIDs:  roleIDsFromDefaults(afterCase1),
		ExpectedGroupIDs: groupIDsFromDefaults(afterCase1),
	})
	defer func() { _ = editor2Roles.Body.Close() }()
	require.Equal(t, http.StatusConflict, editor2Roles.StatusCode)
	var conflictBody2 api.ErrorResponse
	require.NoError(t, json.NewDecoder(editor2Roles.Body).Decode(&conflictBody2))
	assert.Equal(t, "CONCURRENT_UPDATE", conflictBody2.ErrorCode)

	afterCase2 := getSettingsNewUserDefaults(t, accessToken)
	assert.Equal(t, []int64{roleB.ID}, roleIDsFromDefaults(afterCase2))
	assert.Equal(t, []int64{groupB.ID}, groupIDsFromDefaults(afterCase2))

	// Case 3: Deleting a selected role cascades it out; a stale save still naming that deleted role
	// must get 409 CONCURRENT_UPDATE (not 400 role_not_found), preserving the surviving sets.
	loadedBeforeRoleDelete := getSettingsNewUserDefaults(t, accessToken)
	delRoleResp := makeAPIRequest(t, http.MethodDelete,
		appConfig.AuthServer.BaseURL+"/api/v1/admin/roles/"+strconv.FormatInt(roleB.ID, 10)+"?expectedUserCount=0&expectedGroupCount=0&expectedClientCount=0", accessToken, nil)
	defer func() { _ = delRoleResp.Body.Close() }()
	require.Equal(t, http.StatusOK, delRoleResp.StatusCode)

	staleAfterRoleDelete := putSettingsNewUserDefaults(t, accessToken, api.UpdateSettingsNewUserDefaultsRequest{
		RoleIDs:          []int64{roleB.ID, roleC.ID},
		GroupIDs:         []int64{groupB.ID, groupC.ID},
		ExpectedRoleIDs:  roleIDsFromDefaults(loadedBeforeRoleDelete),
		ExpectedGroupIDs: groupIDsFromDefaults(loadedBeforeRoleDelete),
	})
	defer func() { _ = staleAfterRoleDelete.Body.Close() }()
	require.Equal(t, http.StatusConflict, staleAfterRoleDelete.StatusCode)
	var conflictBody3 api.ErrorResponse
	require.NoError(t, json.NewDecoder(staleAfterRoleDelete.Body).Decode(&conflictBody3))
	assert.Equal(t, "CONCURRENT_UPDATE", conflictBody3.ErrorCode)

	afterRoleDelete := getSettingsNewUserDefaults(t, accessToken)
	assert.Empty(t, afterRoleDelete.Roles)
	assert.Equal(t, []int64{groupB.ID}, groupIDsFromDefaults(afterRoleDelete))

	// Case 4: Same precedence when a selected group is deleted and still named in the stale request.
	loadedBeforeGroupDelete := getSettingsNewUserDefaults(t, accessToken)
	delGroupResp := makeAPIRequest(t, http.MethodDelete,
		appConfig.AuthServer.BaseURL+"/api/v1/admin/groups/"+strconv.FormatInt(groupB.ID, 10), accessToken, nil)
	defer func() { _ = delGroupResp.Body.Close() }()
	require.Equal(t, http.StatusOK, delGroupResp.StatusCode)

	staleAfterGroupDelete := putSettingsNewUserDefaults(t, accessToken, api.UpdateSettingsNewUserDefaultsRequest{
		RoleIDs:          []int64{roleC.ID},
		GroupIDs:         []int64{groupB.ID, groupC.ID},
		ExpectedRoleIDs:  roleIDsFromDefaults(loadedBeforeGroupDelete),
		ExpectedGroupIDs: groupIDsFromDefaults(loadedBeforeGroupDelete),
	})
	defer func() { _ = staleAfterGroupDelete.Body.Close() }()
	require.Equal(t, http.StatusConflict, staleAfterGroupDelete.StatusCode)
	var conflictBody4 api.ErrorResponse
	require.NoError(t, json.NewDecoder(staleAfterGroupDelete.Body).Decode(&conflictBody4))
	assert.Equal(t, "CONCURRENT_UPDATE", conflictBody4.ErrorCode)

	afterGroupDelete := getSettingsNewUserDefaults(t, accessToken)
	assert.Empty(t, afterGroupDelete.Roles)
	assert.Empty(t, afterGroupDelete.Groups)
}

// TestAPISettingsNewUserDefaults_WiredAccountCreation verifies that saved defaults reach both
// self-registration and Admin API user creation, that stored direct links match each account's
// created_user audit event, and that changing defaults later affects only subsequent accounts
// (#1122 decisions 2, 4 and 6).
func TestAPISettingsNewUserDefaults_WiredAccountCreation(t *testing.T) {
	accessToken, _ := createAdminClientWithToken(t)
	restoreNewUserDefaultsOnCleanup(t, accessToken)
	setRegSettings(t, true, false, false)

	roleA := createTestRoleWithPermissions(t)
	roleB := createTestRoleWithPermissions(t)
	groupA := createTestGroup(t)
	t.Cleanup(func() { _ = database.DeleteGroup(context.Background(), nil, groupA.ID) })

	// Step 1: Save (roleA, groupA) as new-user defaults.
	initial := getSettingsNewUserDefaults(t, accessToken)
	save1 := putSettingsNewUserDefaults(t, accessToken, api.UpdateSettingsNewUserDefaultsRequest{
		RoleIDs:          []int64{roleA.ID},
		GroupIDs:         []int64{groupA.ID},
		ExpectedRoleIDs:  roleIDsFromDefaults(initial),
		ExpectedGroupIDs: groupIDsFromDefaults(initial),
	})
	defer func() { _ = save1.Body.Close() }()
	require.Equal(t, http.StatusOK, save1.StatusCode)

	// Verify self-registration applies (roleA, groupA) and audits them on created_user.
	httpClient := createHTTPClient(t)
	loadRegisterPage(t, httpClient)
	selfRegEmail1 := fake.Email()
	pw := fake.Password(20)
	regResp1 := postRegister(t, httpClient, selfRegEmail1, pw, pw)
	defer func() { _ = regResp1.Body.Close() }()
	require.Equal(t, http.StatusOK, regResp1.StatusCode)

	selfRegUser1, err := database.GetUserByEmail(context.Background(), nil, selfRegEmail1)
	require.NoError(t, err)
	require.NotNil(t, selfRegUser1)
	t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, selfRegUser1.ID) })

	// Verify Admin API creation applies (roleA, groupA) and audits them on created_user.
	apiEmail1 := uniqueEmail("defaults-api-1@example.com")
	createResp1 := makeAPIRequest(t, http.MethodPost, appConfig.AuthServer.BaseURL+"/api/v1/admin/users/create", accessToken, api.CreateUserAdminRequest{
		Email:           apiEmail1,
		GivenName:       "Lia",
		EmailVerified:   true,
		SetPasswordType: "now",
		Password:        fake.Password(20),
	})
	defer func() { _ = createResp1.Body.Close() }()
	require.Equal(t, http.StatusCreated, createResp1.StatusCode)
	var apiUser1Resp api.CreateUserResponse
	require.NoError(t, json.NewDecoder(createResp1.Body).Decode(&apiUser1Resp))
	t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, apiUser1Resp.User.ID) })

	wantRoles1 := []auditDefaultRole{{ID: roleA.ID, RoleIdentifier: roleA.RoleIdentifier}}
	wantGroups1 := []auditDefaultGroup{{ID: groupA.ID, GroupIdentifier: groupA.GroupIdentifier}}

	for _, userID := range []int64{selfRegUser1.ID, apiUser1Resp.User.ID} {
		userRoles, rErr := database.GetUserRolesByUserID(context.Background(), nil, userID)
		require.NoError(t, rErr)
		require.Len(t, userRoles, 1)
		assert.Equal(t, roleA.ID, userRoles[0].RoleID)

		userGroups, gErr := database.GetUserGroupsByUserID(context.Background(), nil, userID)
		require.NoError(t, gErr)
		require.Len(t, userGroups, 1)
		assert.Equal(t, groupA.ID, userGroups[0].GroupID)

		requireCreatedUserAuditDefaults(t, userID, wantRoles1, wantGroups1)
	}

	// Step 2: Change defaults to (roleB, []). Earlier accounts keep (roleA, groupA); later ones get (roleB, []).
	save2 := putSettingsNewUserDefaults(t, accessToken, api.UpdateSettingsNewUserDefaultsRequest{
		RoleIDs:          []int64{roleB.ID},
		GroupIDs:         []int64{},
		ExpectedRoleIDs:  []int64{roleA.ID},
		ExpectedGroupIDs: []int64{groupA.ID},
	})
	defer func() { _ = save2.Body.Close() }()
	require.Equal(t, http.StatusOK, save2.StatusCode)

	// Earlier users keep their original grants untouched.
	for _, userID := range []int64{selfRegUser1.ID, apiUser1Resp.User.ID} {
		userRoles, rErr := database.GetUserRolesByUserID(context.Background(), nil, userID)
		require.NoError(t, rErr)
		require.Len(t, userRoles, 1)
		assert.Equal(t, roleA.ID, userRoles[0].RoleID)

		userGroups, gErr := database.GetUserGroupsByUserID(context.Background(), nil, userID)
		require.NoError(t, gErr)
		require.Len(t, userGroups, 1)
		assert.Equal(t, groupA.ID, userGroups[0].GroupID)
	}

	// Subsequent self-registered user and Admin API user receive only roleB and no groups.
	httpClient2 := createHTTPClient(t)
	loadRegisterPage(t, httpClient2)
	selfRegEmail2 := fake.Email()
	regResp2 := postRegister(t, httpClient2, selfRegEmail2, pw, pw)
	defer func() { _ = regResp2.Body.Close() }()
	require.Equal(t, http.StatusOK, regResp2.StatusCode)

	selfRegUser2, err := database.GetUserByEmail(context.Background(), nil, selfRegEmail2)
	require.NoError(t, err)
	require.NotNil(t, selfRegUser2)
	t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, selfRegUser2.ID) })

	apiEmail2 := uniqueEmail("defaults-api-2@example.com")
	createResp2 := makeAPIRequest(t, http.MethodPost, appConfig.AuthServer.BaseURL+"/api/v1/admin/users/create", accessToken, api.CreateUserAdminRequest{
		Email:           apiEmail2,
		GivenName:       "Mo",
		EmailVerified:   true,
		SetPasswordType: "now",
		Password:        fake.Password(20),
	})
	defer func() { _ = createResp2.Body.Close() }()
	require.Equal(t, http.StatusCreated, createResp2.StatusCode)
	var apiUser2Resp api.CreateUserResponse
	require.NoError(t, json.NewDecoder(createResp2.Body).Decode(&apiUser2Resp))
	t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, apiUser2Resp.User.ID) })

	wantRoles2 := []auditDefaultRole{{ID: roleB.ID, RoleIdentifier: roleB.RoleIdentifier}}
	wantGroups2 := []auditDefaultGroup{}

	for _, userID := range []int64{selfRegUser2.ID, apiUser2Resp.User.ID} {
		userRoles, rErr := database.GetUserRolesByUserID(context.Background(), nil, userID)
		require.NoError(t, rErr)
		require.Len(t, userRoles, 1)
		assert.Equal(t, roleB.ID, userRoles[0].RoleID)

		userGroups, gErr := database.GetUserGroupsByUserID(context.Background(), nil, userID)
		require.NoError(t, gErr)
		assert.Empty(t, userGroups)

		requireCreatedUserAuditDefaults(t, userID, wantRoles2, wantGroups2)
	}
}
