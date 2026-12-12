package apihandlers

import (
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// The grant ceiling on group membership and group deletion: joining or leaving a group that holds
// an administrative permission (directly or through any of its roles) grants or revokes it, so
// only an authserver:manage token moves a user into or out of such a group, by either membership
// route, or deletes one. A granular token is refused 403 MANAGE_SCOPE_REQUIRED before any write,
// with one administrator_change_refused record, and keeps full control of every other group (#402
// decisions 1, 2, 4 and 5, #1116 decisions 11, 12 and 23).

// The groups the cases move a user into and out of. The administrative group holds manage beside a
// permission of another resource; the ordinary one holds manage-account, an operator's custom
// authserver permission, and an ordinary role, none of them administrative. A third administrative
// group holds admin-read alone, and a fourth holds manage only through a role (beside an ordinary
// role, which must not appear in role_ids).
const (
	ceilingMemberID           = int64(42)
	administrativeGroupID     = int64(7)
	ordinaryGroupID           = int64(8)
	adminReadGroupID          = int64(9)
	administrativeRoleGroupID = int64(10)
	ceilingMembershipRowID    = int64(31)
	adminRoleID               = int64(101)
	ordinaryRoleID            = int64(102)
)

// groupPermissionRows is what each case group holds directly.
var groupPermissionRows = map[int64][]int64{
	administrativeGroupID:     {6, permManage},
	ordinaryGroupID:           {permManageAccount, permCustomOnAuthServer},
	adminReadGroupID:          {permAdminRead},
	administrativeRoleGroupID: {permManageAccount},
}

// groupRoleRows is which roles each case group holds.
var groupRoleRows = map[int64][]int64{
	ordinaryGroupID:           {ordinaryRoleID},
	administrativeRoleGroupID: {ordinaryRoleID, adminRoleID},
}

// rolePermissionRows is which permissions each case role holds.
var rolePermissionRows = map[int64][]int64{
	adminRoleID:    {6, permManage},
	ordinaryRoleID: {permManageAccount},
}

// expectGroupPermissions registers the policy's reads of what the groups it judges hold (direct
// grants and roles), outside any transaction.
func expectGroupPermissions(database *datamocks.Database, groupIDs ...int64) {
	expectGroupPermissionsOn(database, nil, groupIDs...)
}

// expectGroupPermissionsOn registers the same reads on tx.
func expectGroupPermissionsOn(database *datamocks.Database, tx *sql.Tx, groupIDs ...int64) {
	var rows []record.GroupPermission
	var groupRoles []record.GroupRole
	var roleIDs []int64
	for _, groupID := range groupIDs {
		for _, permissionID := range groupPermissionRows[groupID] {
			rows = append(rows, record.GroupPermission{GroupID: groupID, PermissionID: permissionID})
		}
		for _, roleID := range groupRoleRows[groupID] {
			groupRoles = append(groupRoles, record.GroupRole{GroupID: groupID, RoleID: roleID})
			roleIDs = append(roleIDs, roleID)
		}
	}
	database.On("GetGroupPermissionsByGroupIDs", mock.Anything, tx, groupIDs).Return(rows, nil).Once()
	database.On("GetGroupRolesByGroupIDs", mock.Anything, tx, groupIDs).Return(groupRoles, nil).Once()
	uniqueRoleIDs := firstOccurrences(roleIDs)
	if len(uniqueRoleIDs) > 0 {
		var rolePerms []record.RolePermission
		for _, roleID := range uniqueRoleIDs {
			for _, permissionID := range rolePermissionRows[roleID] {
				rolePerms = append(rolePerms, record.RolePermission{RoleID: roleID, PermissionID: permissionID})
			}
		}
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, uniqueRoleIDs).Return(rolePerms, nil).Once()
	}
}

// membershipRequest builds a request for one of the routes, with its path values set and a
// validated token carrying scope, or none when scope is empty.
func membershipRequest(method, target, body string, scope string, params map[string]string) *http.Request {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	for key, value := range params {
		r.SetPathValue(key, value)
	}
	if scope != "" {
		r = setTokenContextWithClaims(r, map[string]interface{}{"scope": scope, "sub": grantCaller})
	}
	return r
}

// membershipChange is one of the five writes the ceiling guards, against a given group.
type membershipChange struct {
	name string
	// serve runs the write against group, as a caller holding scope.
	serve func(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, group int64, scope string) *httptest.ResponseRecorder
	// expectReads registers the reads the write makes before the ceiling judges it. granular says
	// whether the caller is held to the ceiling, which reads what it needs to judge.
	expectReads func(database *datamocks.Database, group int64, granular bool)
	// writes is every write the route makes, none of which a refusal may reach.
	writes []string
	// expectWrite registers the write and its audit record for a write that proceeds. granular is
	// true for a caller below authserver:manage, which re-checks its ceilings under the
	// administrators' lock inside the transaction (#1116 decision 15).
	expectWrite func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, group int64, granular bool)
	// targetKind is the target a refusal names: the user whose memberships change, or the group.
	targetKind string
	// namesGroups says whether a refusal names the groups that caused it beside its target.
	namesGroups bool
	// change is what the write does to the permissions the group holds, as an
	// administrative_permission_changed record names it: granted for joining, revoked for leaving,
	// and empty for a deletion, which keeps its own record alone.
	change string
}

func (c membershipChange) targetID(group int64) int64 {
	if c.targetKind == targetKindGroup {
		return group
	}
	return ceilingMemberID
}

// expectMember registers the member read every membership route makes before the ceiling.
func expectMember(database *datamocks.Database) {
	database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), ceilingMemberID).
		Return(&record.User{ID: ceilingMemberID, Subject: "sub-42"}, nil).Once()
}

func expectGroup(database *datamocks.Database, group int64) {
	database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), group).
		Return(&record.Group{ID: group, GroupIdentifier: "g"}, nil).Once()
}

func expectAudit(auditLogger *handlersmocks.AuditLogger, event string) {
	auditLogger.On("Log", mock.Anything, event, mock.Anything).Return().Once()
}

var membershipChanges = []membershipChange{
	{
		name: "PUT /users/{id}/groups joining",
		serve: func(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, group int64, scope string) *httptest.ResponseRecorder {
			body := `{"groupIds":[` + itoa(group) + `],"expectedGroupIds":[]}`
			r := membershipRequest(http.MethodPut, "/api/v1/admin/users/42/groups", body, scope, map[string]string{"id": "42"})
			rr := httptest.NewRecorder()
			HandleUserGroupsPut(database, auditLogger).ServeHTTP(rr, r)
			return rr
		},
		expectReads: func(database *datamocks.Database, group int64, _ bool) {
			expectMember(database)
			database.On("GetGroupsByIDs", mock.Anything, (*sql.Tx)(nil), []int64{group}).
				Return([]record.Group{{ID: group, GroupIdentifier: "g"}}, nil).Once()
		},
		writes: []string{"RunInTransaction", "CreateUserGroup", "DeleteUserGroup"},
		expectWrite: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, group int64, granular bool) {
			datamocks.ExpectRunInTransaction(database, userGroupsTx)
			expectAdministratorsLock(database, userGroupsTx)
			expectStoredMemberships(database)
			if granular {
				expectGroupPermissionsOn(database, userGroupsTx, group)
				expectAuthServerPermissionsOn(database, userGroupsTx)
				expectHoldsNothingOn(database, userGroupsTx, ceilingMemberID)
			}
			database.On("CreateUserGroup", mock.Anything, userGroupsTx, mock.MatchedBy(func(ug *record.UserGroup) bool {
				return ug.UserID == ceilingMemberID && ug.GroupID == group
			})).Return(nil).Once()
			if !granular {
				expectGroupPermissionsOn(database, userGroupsTx, group)
				expectAuthServerPermissionsOn(database, userGroupsTx)
			}
			expectAudit(auditLogger, audit.EventUserAddedToGroup)
			expectReload(database, nil)
		},
		targetKind:  targetKindUser,
		namesGroups: true,
		change:      "granted",
	},
	{
		name: "PUT /users/{id}/groups leaving",
		serve: func(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, group int64, scope string) *httptest.ResponseRecorder {
			body := `{"groupIds":[],"expectedGroupIds":[` + itoa(group) + `]}`
			r := membershipRequest(http.MethodPut, "/api/v1/admin/users/42/groups", body, scope, map[string]string{"id": "42"})
			rr := httptest.NewRecorder()
			HandleUserGroupsPut(database, auditLogger).ServeHTTP(rr, r)
			return rr
		},
		expectReads: func(database *datamocks.Database, group int64, granular bool) {
			expectMember(database)
			if granular {
				// What the user belongs to, read to judge only the memberships the save can remove.
				database.On("GetUserGroupsByUserID", mock.Anything, (*sql.Tx)(nil), ceilingMemberID).
					Return([]record.UserGroup{{ID: ceilingMembershipRowID, UserID: ceilingMemberID, GroupID: group}}, nil).Once()
			}
		},
		writes: []string{"RunInTransaction", "CreateUserGroup", "DeleteUserGroup"},
		expectWrite: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, group int64, granular bool) {
			datamocks.ExpectRunInTransaction(database, userGroupsTx)
			expectAdministratorsLock(database, userGroupsTx)
			expectStoredMemberships(database, membershipRow{id: ceilingMembershipRowID, groupID: group})
			if granular {
				expectGroupPermissionsOn(database, userGroupsTx, group)
				expectAuthServerPermissionsOn(database, userGroupsTx)
				expectHoldsNothingOn(database, userGroupsTx, ceilingMemberID)
			} else {
				expectGuardOfGroup(database, userGroupsTx, group)
			}
			database.On("DeleteUserGroup", mock.Anything, userGroupsTx, ceilingMembershipRowID).Return(nil).Once()
			if !granular {
				expectGroupPermissionsOn(database, userGroupsTx, group)
				expectAuthServerPermissionsOn(database, userGroupsTx)
			}
			expectAudit(auditLogger, audit.EventUserRemovedFromGroup)
			expectReload(database, nil)
		},
		targetKind:  targetKindUser,
		namesGroups: true,
		change:      "revoked",
	},
	{
		name: "POST /groups/{id}/members",
		serve: func(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, group int64, scope string) *httptest.ResponseRecorder {
			r := membershipRequest(http.MethodPost, "/api/v1/admin/groups/"+itoa(group)+"/members", `{"userId":42}`, scope,
				map[string]string{"id": itoa(group)})
			rr := httptest.NewRecorder()
			HandleGroupMemberAddPost(database, auditLogger).ServeHTTP(rr, r)
			return rr
		},
		expectReads: func(database *datamocks.Database, group int64, _ bool) {
			expectGroup(database, group)
			expectMember(database)
			database.On("GetUserGroupByUserIDAndGroupID", mock.Anything, (*sql.Tx)(nil), ceilingMemberID, group).
				Return((*record.UserGroup)(nil), nil).Once()
		},
		writes: []string{"RunInTransaction", "CreateUserGroup"},
		expectWrite: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, group int64, granular bool) {
			datamocks.ExpectRunInTransaction(database, guardTx)
			expectAdministratorsLock(database, guardTx)
			database.On("GetUserGroupByUserIDAndGroupID", mock.Anything, guardTx, ceilingMemberID, group).
				Return((*record.UserGroup)(nil), nil).Once()
			if granular {
				expectGroupPermissionsOn(database, guardTx, group)
				expectAuthServerPermissionsOn(database, guardTx)
				expectHoldsNothingOn(database, guardTx, ceilingMemberID)
			}
			database.On("CreateUserGroup", mock.Anything, guardTx, mock.MatchedBy(func(ug *record.UserGroup) bool {
				return ug.UserID == ceilingMemberID && ug.GroupID == group
			})).Return(nil).Once()
			if !granular {
				expectGroupPermissionsOn(database, guardTx, group)
				expectAuthServerPermissionsOn(database, guardTx)
			}
			expectAudit(auditLogger, audit.EventUserAddedToGroup)
		},
		targetKind:  targetKindUser,
		namesGroups: true,
		change:      "granted",
	},
	{
		name: "DELETE /groups/{id}/members/{userId}",
		serve: func(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, group int64, scope string) *httptest.ResponseRecorder {
			r := membershipRequest(http.MethodDelete, "/api/v1/admin/groups/"+itoa(group)+"/members/42", "", scope,
				map[string]string{"id": itoa(group), "userId": "42"})
			rr := httptest.NewRecorder()
			HandleGroupMemberDelete(database, auditLogger).ServeHTTP(rr, r)
			return rr
		},
		expectReads: func(database *datamocks.Database, group int64, _ bool) {
			expectGroup(database, group)
			expectMember(database)
			database.On("GetUserGroupByUserIDAndGroupID", mock.Anything, (*sql.Tx)(nil), ceilingMemberID, group).
				Return(&record.UserGroup{ID: ceilingMembershipRowID, UserID: ceilingMemberID, GroupID: group}, nil).Once()
		},
		writes: []string{"RunInTransaction", "DeleteUserGroup"},
		expectWrite: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, group int64, granular bool) {
			datamocks.ExpectRunInTransaction(database, guardTx)
			expectAdministratorsLock(database, guardTx)
			database.On("GetUserGroupByUserIDAndGroupID", mock.Anything, guardTx, ceilingMemberID, group).
				Return(&record.UserGroup{ID: ceilingMembershipRowID, UserID: ceilingMemberID, GroupID: group}, nil).Once()
			if granular {
				expectGroupPermissionsOn(database, guardTx, group)
				expectAuthServerPermissionsOn(database, guardTx)
				expectHoldsNothingOn(database, guardTx, ceilingMemberID)
			} else {
				expectGuardOfGroup(database, guardTx, group)
			}
			database.On("DeleteUserGroup", mock.Anything, guardTx, ceilingMembershipRowID).Return(nil).Once()
			if !granular {
				expectGroupPermissionsOn(database, guardTx, group)
				expectAuthServerPermissionsOn(database, guardTx)
			}
			expectAudit(auditLogger, audit.EventUserRemovedFromGroup)
		},
		targetKind:  targetKindUser,
		namesGroups: true,
		change:      "revoked",
	},
	{
		name: "DELETE /groups/{id}",
		serve: func(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, group int64, scope string) *httptest.ResponseRecorder {
			r := membershipRequest(http.MethodDelete, "/api/v1/admin/groups/"+itoa(group), "", scope, map[string]string{"id": itoa(group)})
			rr := httptest.NewRecorder()
			HandleGroupDelete(database, auditLogger).ServeHTTP(rr, r)
			return rr
		},
		expectReads: func(database *datamocks.Database, group int64, _ bool) {
			expectGroup(database, group)
		},
		writes: []string{"RunInTransaction", "DeleteGroup"},
		expectWrite: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, group int64, granular bool) {
			if granular {
				database.On("CountGroupClientMembers", mock.Anything, (*sql.Tx)(nil), group).Return(0, nil).Once()
			}
			datamocks.ExpectRunInTransaction(database, guardTx)
			expectAdministratorsLock(database, guardTx)
			database.On("GetGroupByID", mock.Anything, guardTx, group).Return(&record.Group{ID: group, GroupIdentifier: "group"}, nil).Once()
			if granular {
				expectGroupPermissionsOn(database, guardTx, group)
				expectAuthServerPermissionsOn(database, guardTx)
				database.On("CountGroupClientMembers", mock.Anything, guardTx, group).Return(0, nil).Once()
			} else {
				expectGroupPermissionsOn(database, guardTx, group)
				expectAuthServerPermissionsOn(database, guardTx)
				if group == administrativeGroupID || group == administrativeRoleGroupID || group == adminReadGroupID {
					if group == administrativeGroupID || group == administrativeRoleGroupID {
						database.On("CountEnabledUsersHoldingPermission", mock.Anything, guardTx, permManage).Return(2, nil).Once()
					}
					database.On("CountGroupMembers", mock.Anything, guardTx, group).Return(1, nil).Once()
					database.On("CountGroupClientMembers", mock.Anything, guardTx, group).Return(0, nil).Once()
				}
			}
			database.On("DeleteGroup", mock.Anything, guardTx, group).Return(nil).Once()
			if !granular && (group == administrativeGroupID || group == administrativeRoleGroupID) {
				database.On("CountEnabledUsersHoldingPermission", mock.Anything, guardTx, permManage).Return(1, nil).Once()
			}
			expectAudit(auditLogger, audit.EventDeletedGroup)
			if !granular && (group == administrativeGroupID || group == administrativeRoleGroupID || group == adminReadGroupID) {
				expectAudit(auditLogger, audit.EventAdministrativePermissionChanged)
			}
		},
		targetKind: targetKindGroup,
	},
}

func itoa(id int64) string {
	return strconv.FormatInt(id, 10)
}

// assertNoPolicyRead holds a path to reading nothing for the policy: neither the groups' grants nor
// the administrative set, nor the user's memberships outside the save's transaction.
func assertNoPolicyRead(t *testing.T, database *datamocks.Database) {
	t.Helper()
	assertNotAttemptedOnClientDatabase(t, database, "GetResourceByResourceIdentifier", "GetPermissionsByResourceID")
	for _, call := range database.Calls {
		// What a group holds is read on a write's transaction by the last-administrator guard,
		// which is no read for the policy (#402 decision 11); outside any transaction it is.
		if call.Method == "GetGroupPermissionsByGroupIDs" && call.Arguments.Get(1) == (*sql.Tx)(nil) {
			t.Errorf("what the groups hold was read outside any transaction for the policy")
		}
		if call.Method == "GetGroupRolesByGroupIDs" && call.Arguments.Get(1) == (*sql.Tx)(nil) {
			t.Errorf("what roles the groups hold was read outside any transaction for the policy")
		}
		if call.Method == "GetUserGroupsByUserID" && call.Arguments.Get(1) == (*sql.Tx)(nil) {
			t.Errorf("the user's memberships were read outside the save's transaction for the policy")
		}
	}
}

func TestMembershipCeiling_AGranularTokenMovingAUserThroughAnAdministrativeGroupIsRefused(t *testing.T) {
	for _, change := range membershipChanges {
		t.Run(change.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			change.expectReads(database, administrativeGroupID, true)
			expectGroupPermissions(database, administrativeGroupID)
			expectAuthServerPermissions(database)
			records := recordLoggedEvents(auditLogger)

			rr := change.serve(database, auditLogger, administrativeGroupID, "authserver:manage-users")

			status := rr.Code
			code, description := decodeErrorEnvelope(t, rr)
			assertManageScopeRequired(t, rr, status, code, description)
			database.AssertExpectations(t)
			assertNotAttemptedOnClientDatabase(t, database, change.writes...)

			require.Len(t, *records, 1, "one record per refused request")
			refusal := (*records)[0]
			assert.Equal(t, "administrator_change_refused", refusal.event)
			assert.Equal(t, grantCaller, refusal.details["logged_in_user"])
			assert.Contains(t, refusal.details, "method")
			assert.Contains(t, refusal.details, "route")
			assert.Equal(t, "grant", refusal.details["ceiling"])
			assert.Equal(t, change.targetKind, refusal.details["target_kind"])
			assert.Equal(t, change.targetID(administrativeGroupID), refusal.details["target_id"])
			assertUserIDOfAUserTarget(t, refusal.details, change.targetKind, change.targetID(administrativeGroupID))
			assert.Equal(t, []int64{permManage}, refusal.details["permission_ids"], "the administrative permission the group holds, and not its other one")
			assert.NotContains(t, refusal.details, "role_ids", "no role caused a direct group refusal")
			if change.namesGroups {
				assert.Equal(t, []int64{administrativeGroupID}, refusal.details["group_ids"])
			} else {
				assert.NotContains(t, refusal.details, "group_ids")
			}
		})
	}
}

// A group holding an administrative permission only through a role is judged as an administrative
// group by every membership route and by group deletion, and the refusal names the administrative
// role in role_ids (omitting any ordinary role on the same group) (#1116 decisions 11, 12 and 23).
func TestMembershipCeiling_AGranularTokenMovingAUserThroughAGroupWithAnAdministrativeRoleIsRefused(t *testing.T) {
	for _, change := range membershipChanges {
		t.Run(change.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			change.expectReads(database, administrativeRoleGroupID, true)
			expectGroupPermissions(database, administrativeRoleGroupID)
			expectAuthServerPermissions(database)
			records := recordLoggedEvents(auditLogger)

			rr := change.serve(database, auditLogger, administrativeRoleGroupID, "authserver:manage-users")

			status := rr.Code
			code, description := decodeErrorEnvelope(t, rr)
			assertManageScopeRequired(t, rr, status, code, description)
			database.AssertExpectations(t)
			assertNotAttemptedOnClientDatabase(t, database, change.writes...)

			require.Len(t, *records, 1, "one record per refused request")
			refusal := (*records)[0]
			assert.Equal(t, "administrator_change_refused", refusal.event)
			assert.Equal(t, grantCaller, refusal.details["logged_in_user"])
			assert.Equal(t, "grant", refusal.details["ceiling"])
			assert.Equal(t, change.targetKind, refusal.details["target_kind"])
			assert.Equal(t, change.targetID(administrativeRoleGroupID), refusal.details["target_id"])
			assertUserIDOfAUserTarget(t, refusal.details, change.targetKind, change.targetID(administrativeRoleGroupID))
			assert.Equal(t, []int64{permManage}, refusal.details["permission_ids"])
			assert.Equal(t, []int64{adminRoleID}, refusal.details["role_ids"], "only the administrative role, not the ordinary one")
			if change.namesGroups {
				assert.Equal(t, []int64{administrativeRoleGroupID}, refusal.details["group_ids"])
			} else {
				assert.NotContains(t, refusal.details, "group_ids")
			}
		})
	}
}

// Every token below authserver:manage is held to the ceiling, and so is a request that reached the
// handler with no validated token at all: the policy fails closed.
func TestMembershipCeiling_EveryOtherCallerIsHeldToIt(t *testing.T) {
	callers := []struct {
		name  string
		scope string
	}{
		{name: "admin-read", scope: "authserver:admin-read"},
		{name: "two granular scopes", scope: "authserver:manage-users authserver:manage-clients"},
		{name: "no validated token", scope: ""},
	}

	for _, change := range membershipChanges {
		for _, caller := range callers {
			t.Run(change.name+"/"+caller.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				change.expectReads(database, adminReadGroupID, true)
				expectGroupPermissions(database, adminReadGroupID)
				expectAuthServerPermissions(database)
				records := recordLoggedEvents(auditLogger)

				rr := change.serve(database, auditLogger, adminReadGroupID, caller.scope)

				status := rr.Code
				code, description := decodeErrorEnvelope(t, rr)
				assertManageScopeRequired(t, rr, status, code, description)
				assertNotAttemptedOnClientDatabase(t, database, change.writes...)
				require.Len(t, *records, 1)
				assert.Equal(t, "administrator_change_refused", (*records)[0].event)
				assert.Equal(t, []int64{permAdminRead}, (*records)[0].details["permission_ids"])
			})
		}
	}
}

// A granular token keeps moving users into and out of every group that holds no administrative
// permission, and deleting it: manage-account and a custom authserver permission are not
// administrative. The write and its record are as before.
func TestMembershipCeiling_AGranularTokenChangingAnOrdinaryGroupProceeds(t *testing.T) {
	for _, change := range membershipChanges {
		t.Run(change.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			change.expectReads(database, ordinaryGroupID, true)
			expectGroupPermissions(database, ordinaryGroupID)
			expectAuthServerPermissions(database)
			if change.targetKind == targetKindUser {
				// The target ceiling's reads of the user moved, who holds nothing of their own.
				expectHoldsNothing(database, ceilingMemberID)
			}
			change.expectWrite(t, database, auditLogger, ordinaryGroupID, true)

			rr := change.serve(database, auditLogger, ordinaryGroupID, "authserver:manage-users")

			assert.Less(t, rr.Code, 300, rr.Body.String())
			assert.Empty(t, rr.Header().Get("WWW-Authenticate"))
			database.AssertExpectations(t)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, audit.EventAdministratorChangeRefused, mock.Anything)
		})
	}
}

// The policy failing to read what it judges is one 500, with no write and no record: a change the
// policy could not judge is not let through.
func TestMembershipCeiling_AFailedPolicyReadIsOneFiveHundred(t *testing.T) {
	for _, change := range membershipChanges {
		t.Run(change.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			change.expectReads(database, administrativeGroupID, true)
			database.On("GetGroupPermissionsByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{administrativeGroupID}).
				Return(nil, errors.New("the read failed")).Once()

			rr := change.serve(database, auditLogger, administrativeGroupID, "authserver:manage-users")

			assert.Equal(t, http.StatusInternalServerError, rr.Code)
			assert.Equal(t, 1, strings.Count(rr.Body.String(), "INTERNAL_SERVER_ERROR"), "exactly one error response")
			database.AssertExpectations(t)
			assertNotAttemptedOnClientDatabase(t, database, change.writes...)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

// The refusal comes after the request's 400 answers: adding a member who is already in the group,
// or removing one who is not, is answered as before, with nothing read for the policy and nothing
// audited.
func TestMembershipCeiling_TheMembershipRoutesAnswerTheirOwnFourHundredFirst(t *testing.T) {
	t.Run("adding a member already in the group", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		expectGroup(database, administrativeGroupID)
		expectMember(database)
		database.On("GetUserGroupByUserIDAndGroupID", mock.Anything, (*sql.Tx)(nil), ceilingMemberID, administrativeGroupID).
			Return(&record.UserGroup{ID: ceilingMembershipRowID}, nil).Once()

		r := membershipRequest(http.MethodPost, "/api/v1/admin/groups/7/members", `{"userId":42}`, "authserver:manage-users", map[string]string{"id": "7"})
		rr := httptest.NewRecorder()
		HandleGroupMemberAddPost(database, auditLogger).ServeHTTP(rr, r)

		assert.Equal(t, http.StatusBadRequest, rr.Code)
		database.AssertExpectations(t)
		assertNoPolicyRead(t, database)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("removing a member not in the group", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		expectGroup(database, administrativeGroupID)
		expectMember(database)
		database.On("GetUserGroupByUserIDAndGroupID", mock.Anything, (*sql.Tx)(nil), ceilingMemberID, administrativeGroupID).
			Return((*record.UserGroup)(nil), nil).Once()

		r := membershipRequest(http.MethodDelete, "/api/v1/admin/groups/7/members/42", "", "authserver:manage-users",
			map[string]string{"id": "7", "userId": "42"})
		rr := httptest.NewRecorder()
		HandleGroupMemberDelete(database, auditLogger).ServeHTTP(rr, r)

		assert.Equal(t, http.StatusBadRequest, rr.Code)
		database.AssertExpectations(t)
		assertNoPolicyRead(t, database)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})
}

// A save of a user's groups is judged on what it changes: the groups it adds, and the groups it
// removes from those the user belongs to. Joining an ordinary group beside an administrative one,
// and leaving an administrative one, is refused naming the two administrative groups and what they
// hold.
func TestMembershipCeiling_AUserGroupsSaveIsJudgedOnEveryGroupItChanges(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	expectMember(database)
	database.On("GetGroupsByIDs", mock.Anything, (*sql.Tx)(nil), []int64{ordinaryGroupID, administrativeGroupID}).
		Return([]record.Group{{ID: ordinaryGroupID}, {ID: administrativeGroupID}}, nil).Once()
	database.On("GetUserGroupsByUserID", mock.Anything, (*sql.Tx)(nil), ceilingMemberID).
		Return([]record.UserGroup{{ID: ceilingMembershipRowID, UserID: ceilingMemberID, GroupID: adminReadGroupID}}, nil).Once()
	expectGroupPermissions(database, ordinaryGroupID, administrativeGroupID, adminReadGroupID)
	expectAuthServerPermissions(database)
	records := recordLoggedEvents(auditLogger)

	body := `{"groupIds":[8,7],"expectedGroupIds":[9]}`
	r := membershipRequest(http.MethodPut, "/api/v1/admin/users/42/groups", body, "authserver:manage-users", map[string]string{"id": "42"})
	rr := httptest.NewRecorder()
	HandleUserGroupsPut(database, auditLogger).ServeHTTP(rr, r)

	assert.Equal(t, http.StatusForbidden, rr.Code)
	database.AssertExpectations(t)
	assertNotAttemptedOnClientDatabase(t, database, "RunInTransaction", "CreateUserGroup", "DeleteUserGroup")
	require.Len(t, *records, 1)
	assert.Equal(t, []int64{administrativeGroupID, adminReadGroupID}, (*records)[0].details["group_ids"])
	assert.Equal(t, []int64{permManage, permAdminRead}, (*records)[0].details["permission_ids"])
}

// A removal the user's stored memberships do not hold removes nothing if the save commits, since
// the save's transaction refuses unless the stored memberships are the loaded list. It is not read
// for the policy, so a loaded list of any length costs the policy nothing, and the save meets its
// 409 as before.
func TestMembershipCeiling_ARemovalTheUserDoesNotHoldIsLeftToTheSavesConflict(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	expectMember(database)
	database.On("GetUserGroupsByUserID", mock.Anything, (*sql.Tx)(nil), ceilingMemberID).Return([]record.UserGroup{}, nil).Once()
	expectHoldsNothing(database, ceilingMemberID)
	datamocks.ExpectRunInTransaction(database, userGroupsTx)
	expectAdministratorsLock(database, userGroupsTx)
	expectStoredMemberships(database)

	body := `{"groupIds":[],"expectedGroupIds":[7]}`
	r := membershipRequest(http.MethodPut, "/api/v1/admin/users/42/groups", body, "authserver:manage-users", map[string]string{"id": "42"})
	rr := httptest.NewRecorder()
	HandleUserGroupsPut(database, auditLogger).ServeHTTP(rr, r)

	assert.Equal(t, http.StatusConflict, rr.Code)
	code, _ := decodeErrorEnvelope(t, rr)
	assert.Equal(t, "CONCURRENT_UPDATE", code)
	database.AssertExpectations(t)
	assertNotAttemptedOnClientDatabase(t, database, "GetGroupPermissionsByGroupIDs", "DeleteUserGroup", "CreateUserGroup")
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
}

// Client group membership ceiling tests (#1120 decisions 5 and 15).
// Moving a client into or out of a group holding an administrative permission (directly or through
// a role) requires authserver:manage across both PUT /clients/{id}/groups and
// POST/DELETE /groups/{id}/client-members.

const ceilingClientMemberID = int64(58)

func expectClientMember(database *datamocks.Database) {
	database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), ceilingClientMemberID).
		Return(&record.Client{ID: ceilingClientMemberID, ClientIdentifier: "svc-58"}, nil).Once()
}

func expectClientHoldsNothingOn(database *datamocks.Database, tx *sql.Tx, clientID int64) {
	database.On("GetClientPermissionsByClientID", mock.Anything, tx, clientID).Return([]record.ClientPermission{}, nil).Once()
	database.On("GetClientRolesByClientID", mock.Anything, tx, clientID).Return([]record.ClientRole{}, nil).Once()
	database.On("GetClientGroupsByClientID", mock.Anything, tx, clientID).Return([]record.ClientGroup{}, nil).Once()
}

type clientMembershipChange struct {
	name        string
	serve       func(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, group int64, scope string) *httptest.ResponseRecorder
	expectReads func(database *datamocks.Database, group int64, granular bool)
	writes      []string
	expectWrite func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, group int64, granular bool)
	change      string
	event       string
}

var clientMembershipChanges = []clientMembershipChange{
	{
		name: "PUT /clients/{id}/groups joining",
		serve: func(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, group int64, scope string) *httptest.ResponseRecorder {
			body := `{"groupIds":[` + itoa(group) + `],"expectedGroupIds":[]}`
			r := membershipRequest(http.MethodPut, "/api/v1/admin/clients/58/groups", body, scope, map[string]string{"id": "58"})
			rr := httptest.NewRecorder()
			HandleClientGroupsPut(database, auditLogger).ServeHTTP(rr, r)
			return rr
		},
		expectReads: func(database *datamocks.Database, group int64, _ bool) {
			expectClientMember(database)
			database.On("GetGroupsByIDs", mock.Anything, (*sql.Tx)(nil), []int64{group}).
				Return([]record.Group{{ID: group, GroupIdentifier: "g"}}, nil).Once()
		},
		writes: []string{"RunInTransaction", "CreateClientGroup", "DeleteClientGroup"},
		expectWrite: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, group int64, granular bool) {
			datamocks.ExpectRunInTransaction(database, clientGroupsTx)
			expectAdministratorsLock(database, clientGroupsTx)
			database.On("GetClientByID", mock.Anything, clientGroupsTx, ceilingClientMemberID).
				Return(&record.Client{ID: ceilingClientMemberID, ClientIdentifier: "svc-58"}, nil).Once()
			database.On("GetClientGroupsByClientID", mock.Anything, clientGroupsTx, ceilingClientMemberID).
				Return([]record.ClientGroup{}, nil).Once()
			database.On("GetGroupsByIDs", mock.Anything, clientGroupsTx, []int64{group}).
				Return([]record.Group{{ID: group, GroupIdentifier: "g"}}, nil).Once()
			if granular {
				expectGroupPermissionsOn(database, clientGroupsTx, group)
				expectAuthServerPermissionsOn(database, clientGroupsTx)
				expectClientHoldsNothingOn(database, clientGroupsTx, ceilingClientMemberID)
			}
			database.On("CreateClientGroup", mock.Anything, clientGroupsTx, mock.MatchedBy(func(cg *record.ClientGroup) bool {
				return cg.ClientID == ceilingClientMemberID && cg.GroupID == group
			})).Return(nil).Once()
			if !granular {
				expectGroupPermissionsOn(database, clientGroupsTx, group)
				expectAuthServerPermissionsOn(database, clientGroupsTx)
			}
			database.On("GetClientGroupsByClientID", mock.Anything, (*sql.Tx)(nil), ceilingClientMemberID).
				Return([]record.ClientGroup{{ID: 1, ClientID: ceilingClientMemberID, GroupID: group}}, nil).Once()
			database.On("GetGroupsByIDs", mock.Anything, (*sql.Tx)(nil), []int64{group}).
				Return([]record.Group{{ID: group, GroupIdentifier: "g"}}, nil).Once()
		},
		change: "granted",
		event:  audit.EventClientAddedToGroup,
	},
	{
		name: "PUT /clients/{id}/groups leaving",
		serve: func(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, group int64, scope string) *httptest.ResponseRecorder {
			body := `{"groupIds":[],"expectedGroupIds":[` + itoa(group) + `]}`
			r := membershipRequest(http.MethodPut, "/api/v1/admin/clients/58/groups", body, scope, map[string]string{"id": "58"})
			rr := httptest.NewRecorder()
			HandleClientGroupsPut(database, auditLogger).ServeHTTP(rr, r)
			return rr
		},
		expectReads: func(database *datamocks.Database, group int64, granular bool) {
			expectClientMember(database)
			if granular {
				database.On("GetClientGroupsByClientID", mock.Anything, (*sql.Tx)(nil), ceilingClientMemberID).
					Return([]record.ClientGroup{{ID: ceilingMembershipRowID, ClientID: ceilingClientMemberID, GroupID: group}}, nil).Once()
			}
		},
		writes: []string{"RunInTransaction", "CreateClientGroup", "DeleteClientGroup"},
		expectWrite: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, group int64, granular bool) {
			datamocks.ExpectRunInTransaction(database, clientGroupsTx)
			expectAdministratorsLock(database, clientGroupsTx)
			database.On("GetClientByID", mock.Anything, clientGroupsTx, ceilingClientMemberID).
				Return(&record.Client{ID: ceilingClientMemberID, ClientIdentifier: "svc-58"}, nil).Once()
			database.On("GetClientGroupsByClientID", mock.Anything, clientGroupsTx, ceilingClientMemberID).
				Return([]record.ClientGroup{{ID: ceilingMembershipRowID, ClientID: ceilingClientMemberID, GroupID: group}}, nil).Once()
			if granular {
				expectGroupPermissionsOn(database, clientGroupsTx, group)
				expectAuthServerPermissionsOn(database, clientGroupsTx)
				expectClientHoldsNothingOn(database, clientGroupsTx, ceilingClientMemberID)
			}
			database.On("DeleteClientGroup", mock.Anything, clientGroupsTx, ceilingMembershipRowID).Return(nil).Once()
			if !granular {
				expectGroupPermissionsOn(database, clientGroupsTx, group)
				expectAuthServerPermissionsOn(database, clientGroupsTx)
			}
			database.On("GetClientGroupsByClientID", mock.Anything, (*sql.Tx)(nil), ceilingClientMemberID).
				Return([]record.ClientGroup{}, nil).Once()
		},
		change: "revoked",
		event:  audit.EventClientRemovedFromGroup,
	},
	{
		name: "POST /groups/{id}/client-members",
		serve: func(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, group int64, scope string) *httptest.ResponseRecorder {
			r := membershipRequest(http.MethodPost, "/api/v1/admin/groups/"+itoa(group)+"/client-members", `{"clientId":58}`, scope,
				map[string]string{"id": itoa(group)})
			rr := httptest.NewRecorder()
			HandleGroupClientMemberAddPost(database, auditLogger).ServeHTTP(rr, r)
			return rr
		},
		expectReads: func(database *datamocks.Database, group int64, _ bool) {
			expectGroup(database, group)
			expectClientMember(database)
			database.On("GetClientGroupByClientIDAndGroupID", mock.Anything, (*sql.Tx)(nil), ceilingClientMemberID, group).
				Return((*record.ClientGroup)(nil), nil).Once()
		},
		writes: []string{"RunInTransaction", "CreateClientGroup"},
		expectWrite: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, group int64, granular bool) {
			datamocks.ExpectRunInTransaction(database, groupClientMembersTx)
			expectAdministratorsLock(database, groupClientMembersTx)
			database.On("GetGroupByID", mock.Anything, groupClientMembersTx, group).
				Return(&record.Group{ID: group, GroupIdentifier: "g"}, nil).Once()
			database.On("GetClientByID", mock.Anything, groupClientMembersTx, ceilingClientMemberID).
				Return(&record.Client{ID: ceilingClientMemberID, ClientIdentifier: "svc-58"}, nil).Once()
			database.On("GetClientGroupByClientIDAndGroupID", mock.Anything, groupClientMembersTx, ceilingClientMemberID, group).
				Return((*record.ClientGroup)(nil), nil).Once()
			if granular {
				expectGroupPermissionsOn(database, groupClientMembersTx, group)
				expectAuthServerPermissionsOn(database, groupClientMembersTx)
				expectClientHoldsNothingOn(database, groupClientMembersTx, ceilingClientMemberID)
			}
			database.On("CreateClientGroup", mock.Anything, groupClientMembersTx, mock.MatchedBy(func(cg *record.ClientGroup) bool {
				return cg.ClientID == ceilingClientMemberID && cg.GroupID == group
			})).Return(nil).Once()
			if !granular {
				expectGroupPermissionsOn(database, groupClientMembersTx, group)
				expectAuthServerPermissionsOn(database, groupClientMembersTx)
			}
		},
		change: "granted",
		event:  audit.EventClientAddedToGroup,
	},
	{
		name: "DELETE /groups/{id}/client-members/{clientId}",
		serve: func(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, group int64, scope string) *httptest.ResponseRecorder {
			r := membershipRequest(http.MethodDelete, "/api/v1/admin/groups/"+itoa(group)+"/client-members/58", "", scope,
				map[string]string{"id": itoa(group), "clientId": "58"})
			rr := httptest.NewRecorder()
			HandleGroupClientMemberDelete(database, auditLogger).ServeHTTP(rr, r)
			return rr
		},
		expectReads: func(database *datamocks.Database, group int64, _ bool) {
			expectGroup(database, group)
			expectClientMember(database)
			database.On("GetClientGroupByClientIDAndGroupID", mock.Anything, (*sql.Tx)(nil), ceilingClientMemberID, group).
				Return(&record.ClientGroup{ID: ceilingMembershipRowID, ClientID: ceilingClientMemberID, GroupID: group}, nil).Once()
		},
		writes: []string{"RunInTransaction", "DeleteClientGroup"},
		expectWrite: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, group int64, granular bool) {
			datamocks.ExpectRunInTransaction(database, groupClientMembersTx)
			expectAdministratorsLock(database, groupClientMembersTx)
			database.On("GetClientGroupByClientIDAndGroupID", mock.Anything, groupClientMembersTx, ceilingClientMemberID, group).
				Return(&record.ClientGroup{ID: ceilingMembershipRowID, ClientID: ceilingClientMemberID, GroupID: group}, nil).Once()
			if granular {
				database.On("GetClientByID", mock.Anything, groupClientMembersTx, ceilingClientMemberID).
					Return(&record.Client{ID: ceilingClientMemberID, ClientIdentifier: "svc-58"}, nil).Once()
				expectGroupPermissionsOn(database, groupClientMembersTx, group)
				expectAuthServerPermissionsOn(database, groupClientMembersTx)
				expectClientHoldsNothingOn(database, groupClientMembersTx, ceilingClientMemberID)
			}
			database.On("DeleteClientGroup", mock.Anything, groupClientMembersTx, ceilingMembershipRowID).Return(nil).Once()
			if !granular {
				expectGroupPermissionsOn(database, groupClientMembersTx, group)
				expectAuthServerPermissionsOn(database, groupClientMembersTx)
			}
		},
		change: "revoked",
		event:  audit.EventClientRemovedFromGroup,
	},
}

func TestClientMembershipCeiling_GranularTokenRefusedForAdministrativeGroup(t *testing.T) {
	groups := []struct {
		name        string
		groupID     int64
		wantPermIDs []int64
		wantRoleIDs []int64
	}{
		{name: "direct administrative grant", groupID: administrativeGroupID, wantPermIDs: []int64{permManage}},
		{name: "administrative role grant", groupID: administrativeRoleGroupID, wantPermIDs: []int64{permManage}, wantRoleIDs: []int64{adminRoleID}},
	}
	for _, g := range groups {
		for _, change := range clientMembershipChanges {
			t.Run(g.name+"/"+change.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				change.expectReads(database, g.groupID, true)
				expectGroupPermissions(database, g.groupID)
				expectAuthServerPermissions(database)
				records := recordLoggedEvents(auditLogger)

				rr := change.serve(database, auditLogger, g.groupID, "authserver:manage-clients")

				code, description := decodeErrorEnvelope(t, rr)
				assertManageScopeRequired(t, rr, rr.Code, code, description)
				database.AssertExpectations(t)
				assertNotAttemptedOnClientDatabase(t, database, change.writes...)
				require.Len(t, *records, 1)
				refusal := (*records)[0]
				assert.Equal(t, audit.EventAdministratorChangeRefused, refusal.event)
				assert.Equal(t, ceilingGrant, refusal.details["ceiling"])
				assert.Equal(t, targetKindClient, refusal.details["target_kind"])
				assert.Equal(t, ceilingClientMemberID, refusal.details["target_id"])
				assert.NotContains(t, refusal.details, "user_id")
				assert.Equal(t, []int64{g.groupID}, refusal.details["group_ids"])
				assert.Equal(t, g.wantPermIDs, refusal.details["permission_ids"])
				if len(g.wantRoleIDs) > 0 {
					assert.Equal(t, g.wantRoleIDs, refusal.details["role_ids"])
				} else {
					assert.NotContains(t, refusal.details, "role_ids")
				}
			})
		}
	}
}

func TestClientMembershipCeiling_GranularTokenAllowedForOrdinaryGroupAndManageAllowedForAdminGroup(t *testing.T) {
	t.Run("granular token proceeds on ordinary group", func(t *testing.T) {
		for _, change := range clientMembershipChanges {
			t.Run(change.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				change.expectReads(database, ordinaryGroupID, true)
				expectGroupPermissions(database, ordinaryGroupID)
				expectAuthServerPermissions(database)
				expectClientOrdinaryBeforeTx(database, ceilingClientMemberID, false)
				change.expectWrite(t, database, auditLogger, ordinaryGroupID, true)
				records := recordLoggedEvents(auditLogger)

				rr := change.serve(database, auditLogger, ordinaryGroupID, "authserver:manage-clients")

				assert.Less(t, rr.Code, 300, rr.Body.String())
				assert.Empty(t, rr.Header().Get("WWW-Authenticate"))
				assert.Equal(t, []string{change.event}, eventNames(*records))
				database.AssertExpectations(t)
			})
		}
	})

	t.Run("manage token proceeds on administrative role group and audits ordinary then administrative event", func(t *testing.T) {
		for _, change := range clientMembershipChanges {
			t.Run(change.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				change.expectReads(database, administrativeRoleGroupID, false)
				change.expectWrite(t, database, auditLogger, administrativeRoleGroupID, false)
				records := recordLoggedEvents(auditLogger)

				rr := change.serve(database, auditLogger, administrativeRoleGroupID, "authserver:manage")

				assert.Less(t, rr.Code, 300, rr.Body.String())
				require.Len(t, *records, 2)
				assert.Equal(t, []string{change.event, audit.EventAdministrativePermissionChanged}, eventNames(*records))
				assert.Equal(t, map[string]interface{}{
					"change":                 change.change,
					"target_kind":            targetKindClient,
					"target_id":              ceilingClientMemberID,
					"group_id":               administrativeRoleGroupID,
					"permission_identifiers": []string{"authserver:manage"},
					"role_ids":               []int64{adminRoleID},
					"logged_in_user":         grantCaller,
				}, (*records)[1].details)
				database.AssertExpectations(t)
			})
		}
	})

	t.Run("failed policy read answers 500 with no write or audit", func(t *testing.T) {
		for _, change := range clientMembershipChanges {
			t.Run(change.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				change.expectReads(database, administrativeGroupID, true)
				database.On("GetGroupPermissionsByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{administrativeGroupID}).
					Return(nil, errors.New("db down")).Once()

				rr := change.serve(database, auditLogger, administrativeGroupID, "authserver:manage-clients")

				assert.Equal(t, http.StatusInternalServerError, rr.Code)
				assertNotAttemptedOnClientDatabase(t, database, change.writes...)
				auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
				database.AssertExpectations(t)
			})
		}
	})
}
