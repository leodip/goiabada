package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The last-administrator guard: an administrator remains while at least one enabled user holds
// authserver:manage, directly, through a role, or through a group (its own permissions or its
// roles), and each of the writes that can end that is refused 409 LAST_ADMINISTRATOR, with nothing
// written and no audit record, when it would bring the count to zero (#402 decisions 10 and 12,
// #1116 decision 14). Revoking manage from a user or from a group, removing a user from a group
// that gives it by either membership route, deleting such a group, disabling a user and deleting
// one: each is refused for the last holder and allowed for one of two.
//
// The tier's server is seeded with an administrator, and other tests make more, so each case first
// disables every other enabled holder, directly in the database, and enables them again when it
// ends. The token every case calls with belongs to a client holding manage, which is also the
// proof that clients do not count.

// lastAdministratorDescription is decision 12's sentence, written out here rather than read from
// the code under test.
const lastAdministratorDescription = "This change would leave no enabled user holding authserver:manage. Grant it to another user first."

// disableOtherAdministrators disables every enabled user holding manage, directly, through a role,
// or through a group (its own permissions or its roles), and registers their re-enabling, so the
// user a case makes an administrator next is the only one.
func disableOtherAdministrators(t *testing.T) {
	t.Helper()
	disableOtherAdministratorsExcept(t, 0)
}

// disableOtherAdministratorsExcept disables every enabled user holding manage except keepUserID
// (0 disables all of them) and registers their re-enabling. When keepUserID is non-zero, it
// asserts that exactly one enabled holder remains.
func disableOtherAdministratorsExcept(t *testing.T, keepUserID int64) {
	t.Helper()
	ctx := context.Background()
	manage := authServerPermissionID(t, builtin.ManagePermissionIdentifier)

	holders := map[int64]bool{}
	direct, _, err := database.GetUsersByPermissionIDPaginated(ctx, nil, manage, 1, 10000)
	require.NoError(t, err)
	for _, user := range direct {
		holders[user.ID] = true
	}
	groups, err := database.GetAllGroups(ctx, nil)
	require.NoError(t, err)
	for _, group := range groups {
		grant, grantErr := database.GetGroupPermissionByGroupIDAndPermissionID(ctx, nil, group.ID, manage)
		require.NoError(t, grantErr)
		if grant == nil {
			continue
		}
		members, _, membersErr := database.GetGroupMembersPaginated(ctx, nil, group.ID, 1, 10000)
		require.NoError(t, membersErr)
		for _, member := range members {
			holders[member.ID] = true
		}
	}
	roles, _, err := database.GetRolesByPermissionIDPaginated(ctx, nil, manage, 1, 10000)
	require.NoError(t, err)
	for _, role := range roles {
		reach, reachErr := database.GetRoleReach(ctx, nil, role.ID)
		require.NoError(t, reachErr)
		for _, userID := range reach.UserIDs {
			holders[userID] = true
		}
	}

	for userID := range holders {
		if keepUserID != 0 && userID == keepUserID {
			continue
		}
		flipped, flipErr := database.TrySetUserEnabled(ctx, nil, userID, true, false)
		require.NoError(t, flipErr)
		if flipped {
			t.Cleanup(func() {
				_, _ = database.TrySetUserEnabled(context.Background(), nil, userID, false, true)
			})
		}
	}

	remaining, err := database.CountEnabledUsersHoldingPermission(ctx, nil, manage)
	require.NoError(t, err)
	if keepUserID != 0 {
		require.Equal(t, 1, remaining, "disableOtherAdministratorsExcept must leave only the kept administrator enabled")
	} else {
		require.Zero(t, remaining, "disableOtherAdministrators must disable every enabled holder of manage")
	}
}

// lastAdministratorFixture is one administrator, and the group or role that gives them manage
// where the write is about a group or a role.
type lastAdministratorFixture struct {
	userID  int64
	groupID int64
	roleID  int64
	manage  int64
}

// newAdministrator creates an enabled user holding manage directly.
func newAdministrator(t *testing.T, manage int64) int64 {
	t.Helper()
	user := &record.User{Subject: fake.UUID(), Enabled: true, Email: uniqueEmail("last@administrators.test"), GivenName: "Last"}
	require.NoError(t, database.CreateUser(context.Background(), nil, user))
	t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, user.ID) })
	require.NoError(t, database.CreateUserPermission(context.Background(), nil, &record.UserPermission{UserID: user.ID, PermissionID: manage}))
	return user.ID
}

// newAdministratorThroughGroup creates an enabled user holding manage only through a group.
func newAdministratorThroughGroup(t *testing.T, manage int64) (userID, groupID int64) {
	t.Helper()
	user := &record.User{Subject: fake.UUID(), Enabled: true, Email: uniqueEmail("last@administrators.test"), GivenName: "Last"}
	require.NoError(t, database.CreateUser(context.Background(), nil, user))
	t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, user.ID) })
	group := createTestGroup(t)
	t.Cleanup(func() { _ = database.DeleteGroup(context.Background(), nil, group.ID) })
	require.NoError(t, database.CreateGroupPermission(context.Background(), nil, &record.GroupPermission{GroupID: group.ID, PermissionID: manage}))
	require.NoError(t, database.CreateUserGroup(context.Background(), nil, &record.UserGroup{UserID: user.ID, GroupID: group.ID}))
	return user.ID, group.ID
}

// newAdministratorThroughRole creates an enabled user holding manage only through a role.
func newAdministratorThroughRole(t *testing.T, manage int64) (userID, roleID int64) {
	t.Helper()
	user := &record.User{Subject: fake.UUID(), Enabled: true, Email: uniqueEmail("last@administrators.test"), GivenName: "Last"}
	require.NoError(t, database.CreateUser(context.Background(), nil, user))
	t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, user.ID) })
	role := createTestRoleWithPermissions(t, manage)
	require.NoError(t, database.CreateUserRole(context.Background(), nil, &record.UserRole{UserID: user.ID, RoleID: role.ID}))
	return user.ID, role.ID
}

// newAdministratorThroughGroupRole creates an enabled user holding manage only through a role
// assigned to a group they belong to.
func newAdministratorThroughGroupRole(t *testing.T, manage int64) (userID, groupID, roleID int64) {
	t.Helper()
	user := &record.User{Subject: fake.UUID(), Enabled: true, Email: uniqueEmail("last@administrators.test"), GivenName: "Last"}
	require.NoError(t, database.CreateUser(context.Background(), nil, user))
	t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, user.ID) })
	group := createTestGroup(t)
	t.Cleanup(func() { _ = database.DeleteGroup(context.Background(), nil, group.ID) })
	role := createTestRoleWithPermissions(t, manage)
	require.NoError(t, database.CreateGroupRole(context.Background(), nil, &record.GroupRole{GroupID: group.ID, RoleID: role.ID}))
	require.NoError(t, database.CreateUserGroup(context.Background(), nil, &record.UserGroup{UserID: user.ID, GroupID: group.ID}))
	return user.ID, group.ID, role.ID
}

// lastAdministratorWrite is one of the guarded writes.
type lastAdministratorWrite struct {
	name string
	// prepare makes the administrator the write would remove.
	prepare func(t *testing.T, manage int64) lastAdministratorFixture
	method  string
	path    func(f lastAdministratorFixture) string
	body    func(f lastAdministratorFixture) any
	// removed reports whether the write's effect is in the store.
	removed func(t *testing.T, f lastAdministratorFixture) bool
}

func directAdministrator(t *testing.T, manage int64) lastAdministratorFixture {
	return lastAdministratorFixture{userID: newAdministrator(t, manage), manage: manage}
}

func groupAdministrator(t *testing.T, manage int64) lastAdministratorFixture {
	userID, groupID := newAdministratorThroughGroup(t, manage)
	return lastAdministratorFixture{userID: userID, groupID: groupID, manage: manage}
}

func roleAdministrator(t *testing.T, manage int64) lastAdministratorFixture {
	userID, roleID := newAdministratorThroughRole(t, manage)
	return lastAdministratorFixture{userID: userID, roleID: roleID, manage: manage}
}

func groupRoleAdministrator(t *testing.T, manage int64) lastAdministratorFixture {
	userID, groupID, roleID := newAdministratorThroughGroupRole(t, manage)
	return lastAdministratorFixture{userID: userID, groupID: groupID, roleID: roleID, manage: manage}
}

func roleGone(t *testing.T, roleID int64) bool {
	t.Helper()
	role, err := database.GetRoleByID(context.Background(), nil, roleID)
	require.NoError(t, err)
	return role == nil
}

func rolePermissionIDs(t *testing.T, roleID int64) []int64 {
	t.Helper()
	rows, err := database.GetRolePermissionsByRoleID(context.Background(), nil, roleID)
	require.NoError(t, err)
	ids := make([]int64, 0, len(rows))
	for _, row := range rows {
		ids = append(ids, row.PermissionID)
	}
	return ids
}

func userRoleIDs(t *testing.T, userID int64) []int64 {
	t.Helper()
	rows, err := database.GetUserRolesByUserID(context.Background(), nil, userID)
	require.NoError(t, err)
	ids := make([]int64, 0, len(rows))
	for _, row := range rows {
		ids = append(ids, row.RoleID)
	}
	return ids
}

func groupRoleIDs(t *testing.T, groupID int64) []int64 {
	t.Helper()
	rows, err := database.GetGroupRolesByGroupID(context.Background(), nil, groupID)
	require.NoError(t, err)
	ids := make([]int64, 0, len(rows))
	for _, row := range rows {
		ids = append(ids, row.RoleID)
	}
	return ids
}

func userGone(t *testing.T, userID int64) bool {
	t.Helper()
	user, err := database.GetUserByID(context.Background(), nil, userID)
	require.NoError(t, err)
	return user == nil
}

func groupGone(t *testing.T, groupID int64) bool {
	t.Helper()
	group, err := database.GetGroupByID(context.Background(), nil, groupID)
	require.NoError(t, err)
	return group == nil
}

var lastAdministratorWrites = []lastAdministratorWrite{
	{
		name:    "revoking manage from a user",
		prepare: directAdministrator,
		method:  http.MethodPut,
		path: func(f lastAdministratorFixture) string {
			return fmt.Sprintf("/api/v1/admin/users/%d/permissions", f.userID)
		},
		body: func(f lastAdministratorFixture) any {
			return map[string]any{"permissionIDs": []int64{}, "expectedPermissionIds": []int64{f.manage}}
		},
		removed: func(t *testing.T, f lastAdministratorFixture) bool {
			return len(userPermissionIDs(t, f.userID)) == 0
		},
	},
	{
		name:    "revoking manage from a group",
		prepare: groupAdministrator,
		method:  http.MethodPut,
		path: func(f lastAdministratorFixture) string {
			return fmt.Sprintf("/api/v1/admin/groups/%d/permissions", f.groupID)
		},
		body: func(f lastAdministratorFixture) any {
			return map[string]any{"permissionIDs": []int64{}, "expectedPermissionIds": []int64{f.manage}}
		},
		removed: func(t *testing.T, f lastAdministratorFixture) bool {
			return len(groupPermissionIDs(t, f.groupID)) == 0
		},
	},
	{
		name:    "removing a user from the group through the user's groups",
		prepare: groupAdministrator,
		method:  http.MethodPut,
		path:    func(f lastAdministratorFixture) string { return fmt.Sprintf("/api/v1/admin/users/%d/groups", f.userID) },
		body: func(f lastAdministratorFixture) any {
			return map[string]any{"groupIds": []int64{}, "expectedGroupIds": []int64{f.groupID}}
		},
		removed: func(t *testing.T, f lastAdministratorFixture) bool {
			return len(userGroupIDs(t, f.userID)) == 0
		},
	},
	{
		name:    "removing a user from the group through the group's members",
		prepare: groupAdministrator,
		method:  http.MethodDelete,
		path: func(f lastAdministratorFixture) string {
			return fmt.Sprintf("/api/v1/admin/groups/%d/members/%d", f.groupID, f.userID)
		},
		removed: func(t *testing.T, f lastAdministratorFixture) bool {
			return len(userGroupIDs(t, f.userID)) == 0
		},
	},
	{
		name:    "deleting the group",
		prepare: groupAdministrator,
		method:  http.MethodDelete,
		path:    func(f lastAdministratorFixture) string { return fmt.Sprintf("/api/v1/admin/groups/%d", f.groupID) },
		removed: func(t *testing.T, f lastAdministratorFixture) bool {
			return groupGone(t, f.groupID)
		},
	},
	{
		name:    "disabling the user",
		prepare: directAdministrator,
		method:  http.MethodPut,
		path: func(f lastAdministratorFixture) string {
			return fmt.Sprintf("/api/v1/admin/users/%d/enabled", f.userID)
		},
		body: func(f lastAdministratorFixture) any { return map[string]any{"enabled": false} },
		removed: func(t *testing.T, f lastAdministratorFixture) bool {
			return !storedUser(t, f.userID).Enabled
		},
	},
	{
		name:    "deleting the user",
		prepare: directAdministrator,
		method:  http.MethodDelete,
		path:    func(f lastAdministratorFixture) string { return fmt.Sprintf("/api/v1/admin/users/%d", f.userID) },
		removed: func(t *testing.T, f lastAdministratorFixture) bool {
			return userGone(t, f.userID)
		},
	},
	{
		name:    "disabling a user holding manage through a role",
		prepare: roleAdministrator,
		method:  http.MethodPut,
		path: func(f lastAdministratorFixture) string {
			return fmt.Sprintf("/api/v1/admin/users/%d/enabled", f.userID)
		},
		body: func(f lastAdministratorFixture) any { return map[string]any{"enabled": false} },
		removed: func(t *testing.T, f lastAdministratorFixture) bool {
			return !storedUser(t, f.userID).Enabled
		},
	},
	{
		name:    "deleting a user holding manage through a role",
		prepare: roleAdministrator,
		method:  http.MethodDelete,
		path:    func(f lastAdministratorFixture) string { return fmt.Sprintf("/api/v1/admin/users/%d", f.userID) },
		removed: func(t *testing.T, f lastAdministratorFixture) bool {
			return userGone(t, f.userID)
		},
	},
	{
		name:    "disabling a user holding manage through a group's role",
		prepare: groupRoleAdministrator,
		method:  http.MethodPut,
		path: func(f lastAdministratorFixture) string {
			return fmt.Sprintf("/api/v1/admin/users/%d/enabled", f.userID)
		},
		body: func(f lastAdministratorFixture) any { return map[string]any{"enabled": false} },
		removed: func(t *testing.T, f lastAdministratorFixture) bool {
			return !storedUser(t, f.userID).Enabled
		},
	},
	{
		name:    "deleting a user holding manage through a group's role",
		prepare: groupRoleAdministrator,
		method:  http.MethodDelete,
		path:    func(f lastAdministratorFixture) string { return fmt.Sprintf("/api/v1/admin/users/%d", f.userID) },
		removed: func(t *testing.T, f lastAdministratorFixture) bool {
			return userGone(t, f.userID)
		},
	},
	{
		name:    "removing a user from a group holding manage through a role via the user's groups",
		prepare: groupRoleAdministrator,
		method:  http.MethodPut,
		path:    func(f lastAdministratorFixture) string { return fmt.Sprintf("/api/v1/admin/users/%d/groups", f.userID) },
		body: func(f lastAdministratorFixture) any {
			return map[string]any{"groupIds": []int64{}, "expectedGroupIds": []int64{f.groupID}}
		},
		removed: func(t *testing.T, f lastAdministratorFixture) bool {
			return len(userGroupIDs(t, f.userID)) == 0
		},
	},
	{
		name:    "removing a user from a group holding manage through a role via the group's members",
		prepare: groupRoleAdministrator,
		method:  http.MethodDelete,
		path: func(f lastAdministratorFixture) string {
			return fmt.Sprintf("/api/v1/admin/groups/%d/members/%d", f.groupID, f.userID)
		},
		removed: func(t *testing.T, f lastAdministratorFixture) bool {
			return len(userGroupIDs(t, f.userID)) == 0
		},
	},
	{
		name:    "deleting a group holding manage through a role",
		prepare: groupRoleAdministrator,
		method:  http.MethodDelete,
		path:    func(f lastAdministratorFixture) string { return fmt.Sprintf("/api/v1/admin/groups/%d", f.groupID) },
		removed: func(t *testing.T, f lastAdministratorFixture) bool {
			return groupGone(t, f.groupID)
		},
	},
	{
		name:    "revoking manage from a role held directly by a user",
		prepare: roleAdministrator,
		method:  http.MethodPut,
		path: func(f lastAdministratorFixture) string {
			return fmt.Sprintf("/api/v1/admin/roles/%d/permissions", f.roleID)
		},
		body: func(f lastAdministratorFixture) any {
			return map[string]any{
				"permissionIds":         []int64{},
				"expectedPermissionIds": []int64{f.manage},
				"expectedUserCount":     1,
				"expectedGroupCount":    0,
				"expectedClientCount":   0,
			}
		},
		removed: func(t *testing.T, f lastAdministratorFixture) bool {
			return len(rolePermissionIDs(t, f.roleID)) == 0
		},
	},
	{
		name:    "deleting a role holding manage held directly by a user",
		prepare: roleAdministrator,
		method:  http.MethodDelete,
		path: func(f lastAdministratorFixture) string {
			return fmt.Sprintf("/api/v1/admin/roles/%d?expectedUserCount=1&expectedGroupCount=0&expectedClientCount=0", f.roleID)
		},
		removed: func(t *testing.T, f lastAdministratorFixture) bool {
			return roleGone(t, f.roleID)
		},
	},
	{
		name:    "revoking manage from a role held by a group",
		prepare: groupRoleAdministrator,
		method:  http.MethodPut,
		path: func(f lastAdministratorFixture) string {
			return fmt.Sprintf("/api/v1/admin/roles/%d/permissions", f.roleID)
		},
		body: func(f lastAdministratorFixture) any {
			return map[string]any{
				"permissionIds":         []int64{},
				"expectedPermissionIds": []int64{f.manage},
				"expectedUserCount":     0,
				"expectedGroupCount":    1,
				"expectedClientCount":   0,
			}
		},
		removed: func(t *testing.T, f lastAdministratorFixture) bool {
			return len(rolePermissionIDs(t, f.roleID)) == 0
		},
	},
	{
		name:    "deleting a role holding manage held by a group",
		prepare: groupRoleAdministrator,
		method:  http.MethodDelete,
		path: func(f lastAdministratorFixture) string {
			return fmt.Sprintf("/api/v1/admin/roles/%d?expectedUserCount=0&expectedGroupCount=1&expectedClientCount=0", f.roleID)
		},
		removed: func(t *testing.T, f lastAdministratorFixture) bool {
			return roleGone(t, f.roleID)
		},
	},
	{
		name:    "taking a role holding manage from a user via the user's roles",
		prepare: roleAdministrator,
		method:  http.MethodPut,
		path:    func(f lastAdministratorFixture) string { return fmt.Sprintf("/api/v1/admin/users/%d/roles", f.userID) },
		body: func(f lastAdministratorFixture) any {
			return map[string]any{"roleIds": []int64{}, "expectedRoleIds": []int64{f.roleID}}
		},
		removed: func(t *testing.T, f lastAdministratorFixture) bool {
			return len(userRoleIDs(t, f.userID)) == 0
		},
	},
	{
		name:    "taking a role holding manage from a user via the role's users",
		prepare: roleAdministrator,
		method:  http.MethodDelete,
		path: func(f lastAdministratorFixture) string {
			return fmt.Sprintf("/api/v1/admin/roles/%d/users/%d", f.roleID, f.userID)
		},
		removed: func(t *testing.T, f lastAdministratorFixture) bool {
			return len(userRoleIDs(t, f.userID)) == 0
		},
	},
	{
		name:    "taking a role holding manage from a group via the group's roles",
		prepare: groupRoleAdministrator,
		method:  http.MethodPut,
		path: func(f lastAdministratorFixture) string {
			return fmt.Sprintf("/api/v1/admin/groups/%d/roles", f.groupID)
		},
		body: func(f lastAdministratorFixture) any {
			return map[string]any{"roleIds": []int64{}, "expectedRoleIds": []int64{f.roleID}}
		},
		removed: func(t *testing.T, f lastAdministratorFixture) bool {
			return len(groupRoleIDs(t, f.groupID)) == 0
		},
	},
	{
		name:    "taking a role holding manage from a group via the role's groups",
		prepare: groupRoleAdministrator,
		method:  http.MethodDelete,
		path: func(f lastAdministratorFixture) string {
			return fmt.Sprintf("/api/v1/admin/roles/%d/groups/%d", f.roleID, f.groupID)
		},
		removed: func(t *testing.T, f lastAdministratorFixture) bool {
			return len(groupRoleIDs(t, f.groupID)) == 0
		},
	},
}

// sendAdminRequest sends one admin API request under its own request id, so the audit rows it
// leaves can be read back by that id alone.
func sendAdminRequest(t *testing.T, accessToken, method, path string, body any) (*http.Response, string) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		require.NoError(t, err)
		reader = bytes.NewReader(encoded)
	}
	req, err := http.NewRequest(method, appConfig.AuthServer.BaseURL+path, reader)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	requestID := "last-admin-" + fake.LetterN(16)
	req.Header.Set("X-Request-Id", requestID)

	resp, err := createHTTPClient(t).Do(req)
	require.NoError(t, err)
	return resp, requestID
}

// auditRowsOfRequest is every audit row one request left, whatever its event.
func auditRowsOfRequest(t *testing.T, readerToken, requestID string) int {
	t.Helper()
	logs := requireAuditLogs(t, readerToken, "requestId="+url.QueryEscape(requestID))
	return len(logs.AuditLogs)
}

func TestLastAdministrator_EachGuardedWriteIsRefusedForTheLastHolder(t *testing.T) {
	requireDatabaseAuditLogs(t)
	manageToken, _ := createAdminClientWithToken(t)
	manage := authServerPermissionID(t, builtin.ManagePermissionIdentifier)

	for _, write := range lastAdministratorWrites {
		t.Run(write.name, func(t *testing.T) {
			disableOtherAdministrators(t)
			f := write.prepare(t, manage)

			var body any
			if write.body != nil {
				body = write.body(f)
			}
			resp, requestID := sendAdminRequest(t, manageToken, write.method, write.path(f), body)
			defer func() { _ = resp.Body.Close() }()

			assert.Equal(t, http.StatusConflict, resp.StatusCode)
			var envelope struct {
				ErrorCode        string `json:"error_code"`
				ErrorDescription string `json:"error_description"`
			}
			require.NoError(t, json.NewDecoder(resp.Body).Decode(&envelope))
			assert.Equal(t, "LAST_ADMINISTRATOR", envelope.ErrorCode)
			assert.Equal(t, lastAdministratorDescription, envelope.ErrorDescription)

			assert.False(t, write.removed(t, f), "the refused write changed nothing")
			assert.Zero(t, auditRowsOfRequest(t, manageToken, requestID), "a refusal under the guard is not audited")
		})
	}
}

func TestLastAdministrator_EachGuardedWriteIsAllowedForOneOfTwo(t *testing.T) {
	requireDatabaseAuditLogs(t)
	manageToken, _ := createAdminClientWithToken(t)
	manage := authServerPermissionID(t, builtin.ManagePermissionIdentifier)

	for _, write := range lastAdministratorWrites {
		t.Run(write.name, func(t *testing.T) {
			disableOtherAdministrators(t)
			f := write.prepare(t, manage)
			newAdministrator(t, manage)

			var body any
			if write.body != nil {
				body = write.body(f)
			}
			resp, _ := sendAdminRequest(t, manageToken, write.method, write.path(f), body)
			respBody, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()

			assert.Equal(t, http.StatusOK, resp.StatusCode, "another administrator remains: %s", respBody)
			assert.True(t, write.removed(t, f), "the write took effect")
		})
	}
}

// The guard counts holders, not grants: a user who keeps manage through a group may lose the direct
// grant, and a disabled holder is no administrator, so neither keeps nor needs the guard.
func TestLastAdministrator_ItCountsEnabledHoldersNotGrants(t *testing.T) {
	manageToken, _ := createAdminClientWithToken(t)
	manage := authServerPermissionID(t, builtin.ManagePermissionIdentifier)

	t.Run("revoking the direct grant of a user who keeps manage through a group", func(t *testing.T) {
		disableOtherAdministrators(t)
		userID, _ := newAdministratorThroughGroup(t, manage)
		require.NoError(t, database.CreateUserPermission(context.Background(), nil, &record.UserPermission{UserID: userID, PermissionID: manage}))

		resp, _ := sendAdminRequest(t, manageToken, http.MethodPut, fmt.Sprintf("/api/v1/admin/users/%d/permissions", userID),
			map[string]any{"permissionIDs": []int64{}, "expectedPermissionIds": []int64{manage}})
		respBody, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode, "they remain an administrator through the group: %s", respBody)
	})

	t.Run("disabling the only enabled holder while a disabled one also holds manage", func(t *testing.T) {
		disableOtherAdministrators(t)
		dormant := newAdministrator(t, manage)
		flipped, err := database.TrySetUserEnabled(context.Background(), nil, dormant, true, false)
		require.NoError(t, err)
		require.True(t, flipped)
		last := newAdministrator(t, manage)

		resp, _ := sendAdminRequest(t, manageToken, http.MethodPut, fmt.Sprintf("/api/v1/admin/users/%d/enabled", last),
			map[string]any{"enabled": false})
		_ = resp.Body.Close()
		assert.Equal(t, http.StatusConflict, resp.StatusCode, "a disabled holder is no administrator")
		assert.True(t, storedUser(t, last).Enabled)
	})

	t.Run("revoking the direct grant of a user who keeps manage through a role", func(t *testing.T) {
		disableOtherAdministrators(t)
		userID, _ := newAdministratorThroughRole(t, manage)
		require.NoError(t, database.CreateUserPermission(context.Background(), nil, &record.UserPermission{UserID: userID, PermissionID: manage}))

		resp, _ := sendAdminRequest(t, manageToken, http.MethodPut, fmt.Sprintf("/api/v1/admin/users/%d/permissions", userID),
			map[string]any{"permissionIDs": []int64{}, "expectedPermissionIds": []int64{manage}})
		respBody, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode, "they remain an administrator through the role: %s", respBody)
	})

	t.Run("disabling a direct administrator while another holds manage through a role", func(t *testing.T) {
		disableOtherAdministrators(t)
		direct := newAdministrator(t, manage)
		_, _ = newAdministratorThroughRole(t, manage)

		resp, _ := sendAdminRequest(t, manageToken, http.MethodPut, fmt.Sprintf("/api/v1/admin/users/%d/enabled", direct),
			map[string]any{"enabled": false})
		respBody, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode, "a second administrator remains through a role: %s", respBody)
		assert.False(t, storedUser(t, direct).Enabled)
	})
}

// The first administrator of a freshly seeded installation holds authserver-administrator and no
// direct authserver:manage (#1126 decisions 8 and 10). Signing in through the admin console's
// client produces a token carrying authserver:manage through the role, and while every other
// holder of manage is disabled, disabling them, deleting them and taking the role away are each
// refused 409 LAST_ADMINISTRATOR.
func TestLastAdministrator_FirstAdministratorThroughStandardRole(t *testing.T) {
	requireDatabaseAuditLogs(t)
	ctx := context.Background()

	adminEmail := strings.ToLower(strings.TrimSpace(appConfig.AdminEmail))
	require.NotEmpty(t, adminEmail)
	require.NotEmpty(t, appConfig.AdminPassword)

	firstAdmin, err := database.GetUserByEmail(ctx, nil, adminEmail)
	require.NoError(t, err)
	require.NotNil(t, firstAdmin, "first administrator must exist on a freshly seeded database")
	require.True(t, firstAdmin.Enabled)

	// Holds manage-account directly and no direct manage.
	manageID := authServerPermissionID(t, builtin.ManagePermissionIdentifier)
	manageAccountID := authServerPermissionID(t, builtin.ManageAccountPermissionIdentifier)
	directPerms := userPermissionIDs(t, firstAdmin.ID)
	assert.Contains(t, directPerms, manageAccountID)
	assert.NotContains(t, directPerms, manageID, "first administrator must not hold authserver:manage directly")

	// Holds authserver-administrator through a role.
	adminRole, err := database.GetRoleByRoleIdentifier(ctx, nil, "authserver-administrator")
	require.NoError(t, err)
	require.NotNil(t, adminRole, "standard role authserver-administrator must exist")
	assert.Contains(t, userRoleIDs(t, firstAdmin.ID), adminRole.ID, "first administrator must hold authserver-administrator")

	// Sign in through the admin console's client with their own password: the access token
	// carries authserver:manage through the role.
	consoleScope := "openid authserver:manage authserver:manage-account"
	accessToken := consoleAccessTokenWithScope(t, firstAdmin, appConfig.AdminPassword, consoleScope)
	claims := decodeJWTPayload(t, accessToken)
	tokenScope, ok := claims["scope"].(string)
	require.True(t, ok, "access token must carry a scope claim")
	assert.Contains(t, strings.Fields(tokenScope), "authserver:manage",
		"signing in through the console client must grant authserver:manage through authserver-administrator")

	// Sweep every other enabled holder of manage, leaving the first administrator as the sole one.
	disableOtherAdministratorsExcept(t, firstAdmin.ID)
	manageToken, adminClient := createAdminClientWithToken(t)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, adminClient.ID) })

	cases := []struct {
		name   string
		method string
		path   string
		body   any
		intact func(t *testing.T)
	}{
		{
			name:   "disabling the first administrator",
			method: http.MethodPut,
			path:   fmt.Sprintf("/api/v1/admin/users/%d/enabled", firstAdmin.ID),
			body:   map[string]any{"enabled": false},
			intact: func(t *testing.T) {
				assert.True(t, storedUser(t, firstAdmin.ID).Enabled)
			},
		},
		{
			name:   "deleting the first administrator",
			method: http.MethodDelete,
			path:   fmt.Sprintf("/api/v1/admin/users/%d", firstAdmin.ID),
			intact: func(t *testing.T) {
				assert.False(t, userGone(t, firstAdmin.ID))
			},
		},
		{
			name:   "taking authserver-administrator from the first administrator via user roles",
			method: http.MethodPut,
			path:   fmt.Sprintf("/api/v1/admin/users/%d/roles", firstAdmin.ID),
			body:   map[string]any{"roleIds": []int64{}, "expectedRoleIds": []int64{adminRole.ID}},
			intact: func(t *testing.T) {
				assert.Contains(t, userRoleIDs(t, firstAdmin.ID), adminRole.ID)
			},
		},
		{
			name:   "taking authserver-administrator from the first administrator via role users",
			method: http.MethodDelete,
			path:   fmt.Sprintf("/api/v1/admin/roles/%d/users/%d", adminRole.ID, firstAdmin.ID),
			intact: func(t *testing.T) {
				assert.Contains(t, userRoleIDs(t, firstAdmin.ID), adminRole.ID)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp, requestID := sendAdminRequest(t, manageToken, tc.method, tc.path, tc.body)
			defer func() { _ = resp.Body.Close() }()

			assert.Equal(t, http.StatusConflict, resp.StatusCode)
			var envelope struct {
				ErrorCode        string `json:"error_code"`
				ErrorDescription string `json:"error_description"`
			}
			require.NoError(t, json.NewDecoder(resp.Body).Decode(&envelope))
			assert.Equal(t, "LAST_ADMINISTRATOR", envelope.ErrorCode)
			assert.Equal(t, lastAdministratorDescription, envelope.ErrorDescription)

			tc.intact(t)
			assert.Zero(t, auditRowsOfRequest(t, manageToken, requestID), "a refusal under the guard is not audited")
		})
	}
}
