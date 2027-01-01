package apihandlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/accountvalidation"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/backchannel"
	"github.com/leodip/goiabada/authserver/internal/data"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/revocation"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/inputvalidation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// The check and the write under one lock (#1116 decision 15). Each write that re-reads its
// administrative ceilings inside its transaction takes AcquireManagePermissionRow as the
// transaction's first statement, then any user or client row lock before ordinary reads, and rolls
// back answering the same 403 MANAGE_SCOPE_REQUIRED and administrator_change_refused record as a
// refusal before the transaction. Every write that makes someone an administrator takes the same
// lock, and adding a group member checks existing membership under it so two overlapping adds
// store one row.

var ceilingLockTx = &sql.Tx{}

// callsOn returns every database method called with tx as its second argument, in call order.
func callsOn(database *datamocks.Database, tx *sql.Tx) []string {
	var methods []string
	for _, call := range database.Calls {
		if len(call.Arguments) >= 2 && call.Arguments.Get(1) == tx {
			methods = append(methods, call.Method)
		}
	}
	return methods
}

// expectHoldsNothingOn registers the user target policy's reads on tx for an ordinary user who
// holds no direct permissions, roles, or groups.
func expectHoldsNothingOn(database *datamocks.Database, tx *sql.Tx, userID int64) {
	database.On("GetUserPermissionsByUserID", mock.Anything, tx, userID).Return([]record.UserPermission{}, nil).Once()
	database.On("GetUserRolesByUserID", mock.Anything, tx, userID).Return([]record.UserRole{}, nil).Once()
	database.On("GetUserGroupsByUserID", mock.Anything, tx, userID).Return([]record.UserGroup{}, nil).Once()
}

// expectUserAdminDirectlyOn registers the user target policy's reads on tx for a user who gained
// authserver:manage directly after the pre-transaction check.
func expectUserAdminDirectlyOn(database *datamocks.Database, tx *sql.Tx, userID int64) {
	database.On("GetUserPermissionsByUserID", mock.Anything, tx, userID).
		Return([]record.UserPermission{{UserID: userID, PermissionID: permManage}}, nil).Once()
	database.On("GetUserRolesByUserID", mock.Anything, tx, userID).Return([]record.UserRole{}, nil).Once()
	database.On("GetUserGroupsByUserID", mock.Anything, tx, userID).Return([]record.UserGroup{}, nil).Once()
	expectAuthServerPermissionsOn(database, tx)
}

// expectClientOrdinaryBeforeTx registers the client target policy's pre-transaction reads for an
// ordinary client with no grants, roles or groups.
func expectClientOrdinaryBeforeTx(database *datamocks.Database, clientID int64, credentials bool) {
	database.On("GetClientPermissionsByClientID", mock.Anything, (*sql.Tx)(nil), clientID).
		Return([]record.ClientPermission{}, nil).Once()
	database.On("GetClientRolesByClientID", mock.Anything, (*sql.Tx)(nil), clientID).
		Return([]record.ClientRole{}, nil).Once()
	database.On("GetClientGroupsByClientID", mock.Anything, (*sql.Tx)(nil), clientID).
		Return([]record.ClientGroup{}, nil).Once()
	if credentials {
		database.On("GetClientIntrospectionResourcesByClientID", mock.Anything, (*sql.Tx)(nil), clientID).
			Return([]record.ClientIntrospectionResource{}, nil).Once()
	}
}

func TestCeilingUnderLock_ClientAllowanceSwitchAndDeleteTakeAdministratorsLock(t *testing.T) {
	t.Run("PUT /clients/{id}/administrative-scopes takes AcquireManagePermissionRow before writing", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		updated := &record.Client{ID: targetClientID, ClientIdentifier: "svc", AdministrativeScopesAllowed: true}
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
			Return(&record.Client{ID: targetClientID, ClientIdentifier: "svc"}, nil).Once()
		datamocks.ExpectRunInTransaction(database, ceilingLockTx)
		expectAdministratorsLock(database, ceilingLockTx)
		database.On("SetClientAdministrativeScopesAllowed", mock.Anything, ceilingLockTx, targetClientID, true).Return(nil).Once()
		auditLogger.On("Log", mock.Anything, audit.EventUpdatedClientAdministrativeScopes, mock.Anything).Return().Once()
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).Return(updated, nil).Once()
		database.On("ClientLoadRedirectURIs", mock.Anything, (*sql.Tx)(nil), updated).Return(nil).Once()
		database.On("ClientLoadPostLogoutRedirectURIs", mock.Anything, (*sql.Tx)(nil), updated).Return(nil).Once()
		database.On("ClientLoadAccountReturnURIs", mock.Anything, (*sql.Tx)(nil), updated).Return(nil).Once()
		database.On("ClientLoadWebOrigins", mock.Anything, (*sql.Tx)(nil), updated).Return(nil).Once()

		r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/administrative-scopes", `{"allowed":true}`, "authserver:manage")
		rr := httptest.NewRecorder()
		HandleClientAdministrativeScopesPut(database, auditLogger).ServeHTTP(rr, r)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assert.Equal(t, []string{"AcquireManagePermissionRow", "SetClientAdministrativeScopesAllowed"}, callsOn(database, ceilingLockTx))
		database.AssertExpectations(t)
	})

	t.Run("DELETE /clients/{id} with authserver:manage takes AcquireManagePermissionRow before DeleteClient", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
			Return(&record.Client{ID: targetClientID, ClientIdentifier: "svc"}, nil).Once()
		datamocks.ExpectRunInTransaction(database, ceilingLockTx)
		expectAdministratorsLock(database, ceilingLockTx)
		database.On("DeleteClient", mock.Anything, ceilingLockTx, targetClientID).Return(nil).Once()
		auditLogger.On("Log", mock.Anything, audit.EventDeletedClient, mock.Anything).Return().Once()

		r := clientRequest(http.MethodDelete, "/api/v1/admin/clients/58", "", "authserver:manage")
		rr := httptest.NewRecorder()
		HandleClientDelete(database, auditLogger).ServeHTTP(rr, r)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assert.Equal(t, []string{"AcquireManagePermissionRow", "DeleteClient"}, callsOn(database, ceilingLockTx))
		database.AssertExpectations(t)
	})
}

// Adding a group member re-checks existing membership inside its transaction under the
// administrators' lock so two overlapping adds cannot store two rows (#1116).
func TestCeilingUnderLock_GroupMemberAddChecksExistingMembershipUnderLock(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	expectGroup(database, ordinaryGroupID)
	expectMember(database)
	database.On("GetUserGroupByUserIDAndGroupID", mock.Anything, (*sql.Tx)(nil), ceilingMemberID, ordinaryGroupID).
		Return((*record.UserGroup)(nil), nil).Once()
	expectGroupPermissions(database, ordinaryGroupID)
	expectAuthServerPermissions(database)
	expectHoldsNothing(database, ceilingMemberID)

	stub := datamocks.ExpectRunInTransaction(database, ceilingLockTx)
	expectAdministratorsLock(database, ceilingLockTx)
	database.On("GetUserGroupByUserIDAndGroupID", mock.Anything, ceilingLockTx, ceilingMemberID, ordinaryGroupID).
		Return(&record.UserGroup{ID: ceilingMembershipRowID, UserID: ceilingMemberID, GroupID: ordinaryGroupID}, nil).Once()

	r := membershipRequest(http.MethodPost, "/api/v1/admin/groups/8/members", `{"userId":42}`, "authserver:manage-users",
		map[string]string{"id": "8"})
	rr := httptest.NewRecorder()
	HandleGroupMemberAddPost(database, auditLogger).ServeHTTP(rr, r)

	assert.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
	code, _ := decodeErrorEnvelope(t, rr)
	assert.Equal(t, "handler.group_member.already_member", code)
	require.Error(t, stub.BodyErr, "the transaction must roll back")
	assert.Equal(t, []string{"AcquireManagePermissionRow", "GetUserGroupByUserIDAndGroupID"}, callsOn(database, ceilingLockTx))
	assertNotAttemptedOnClientDatabase(t, database, "CreateUserGroup")
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	database.AssertExpectations(t)
}

// Removing a group member reloads the membership under the administrators' lock: an overlapping
// removal sees the row already gone and returns 400 without auditing, and a re-added membership
// deletes its current row ID rather than the stale pre-transaction ID.
func TestCeilingUnderLock_GroupMemberDeleteChecksMembershipUnderLock(t *testing.T) {
	t.Run("already removed under lock returns 400 with no audit event", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		expectGroup(database, administrativeGroupID)
		expectMember(database)
		database.On("GetUserGroupByUserIDAndGroupID", mock.Anything, (*sql.Tx)(nil), ceilingMemberID, administrativeGroupID).
			Return(&record.UserGroup{ID: ceilingMembershipRowID, UserID: ceilingMemberID, GroupID: administrativeGroupID}, nil).Once()

		stub := datamocks.ExpectRunInTransaction(database, ceilingLockTx)
		expectAdministratorsLock(database, ceilingLockTx)
		database.On("GetUserGroupByUserIDAndGroupID", mock.Anything, ceilingLockTx, ceilingMemberID, administrativeGroupID).
			Return((*record.UserGroup)(nil), nil).Once()

		r := membershipRequest(http.MethodDelete, "/api/v1/admin/groups/7/members/42", "", "authserver:manage",
			map[string]string{"id": "7", "userId": "42"})
		rr := httptest.NewRecorder()
		HandleGroupMemberDelete(database, auditLogger).ServeHTTP(rr, r)

		assert.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
		code, _ := decodeErrorEnvelope(t, rr)
		assert.Equal(t, "handler.group_member.not_member", code)
		require.Error(t, stub.BodyErr, "the transaction must roll back")
		assert.Equal(t, []string{"AcquireManagePermissionRow", "GetUserGroupByUserIDAndGroupID"}, callsOn(database, ceilingLockTx))
		assertNotAttemptedOnClientDatabase(t, database, "DeleteUserGroup")
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		database.AssertExpectations(t)
	})

	t.Run("deletes the current membership row ID read under lock", func(t *testing.T) {
		const refreshedRowID = int64(999)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		expectGroup(database, ordinaryGroupID)
		expectMember(database)
		database.On("GetUserGroupByUserIDAndGroupID", mock.Anything, (*sql.Tx)(nil), ceilingMemberID, ordinaryGroupID).
			Return(&record.UserGroup{ID: ceilingMembershipRowID, UserID: ceilingMemberID, GroupID: ordinaryGroupID}, nil).Once()

		datamocks.ExpectRunInTransaction(database, ceilingLockTx)
		expectAdministratorsLock(database, ceilingLockTx)
		database.On("GetUserGroupByUserIDAndGroupID", mock.Anything, ceilingLockTx, ceilingMemberID, ordinaryGroupID).
			Return(&record.UserGroup{ID: refreshedRowID, UserID: ceilingMemberID, GroupID: ordinaryGroupID}, nil).Once()
		expectGroupPermissionsOn(database, ceilingLockTx, ordinaryGroupID)
		database.On("DeleteUserGroup", mock.Anything, ceilingLockTx, refreshedRowID).Return(nil).Once()
		expectGroupPermissionsOn(database, ceilingLockTx, ordinaryGroupID)
		expectAuthServerPermissionsOn(database, ceilingLockTx)
		auditLogger.On("Log", mock.Anything, audit.EventUserRemovedFromGroup, mock.Anything).Return().Once()

		r := membershipRequest(http.MethodDelete, "/api/v1/admin/groups/8/members/42", "", "authserver:manage",
			map[string]string{"id": "8", "userId": "42"})
		rr := httptest.NewRecorder()
		HandleGroupMemberDelete(database, auditLogger).ServeHTTP(rr, r)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		database.AssertExpectations(t)
	})
}

// Moving members (both routes) and deleting a group re-read their grant ceiling (and, for
// membership routes, their target ceiling) inside the transaction under AcquireManagePermissionRow.
// A ceiling that was satisfied before the transaction and fails under the lock rolls back and
// answers the same 403 MANAGE_SCOPE_REQUIRED and administrator_change_refused record (#1116 decision 15).
func TestCeilingUnderLock_MovingMembersAndGroupDeletionRefusedUnderLock(t *testing.T) {
	t.Run("grant ceiling refused under lock", func(t *testing.T) {
		for _, change := range membershipChanges {
			t.Run(change.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				// Before the transaction, ordinaryGroupID holds nothing administrative and user 42 is ordinary.
				change.expectReads(database, ordinaryGroupID, true)
				expectGroupPermissions(database, ordinaryGroupID)
				expectAuthServerPermissions(database)
				switch change.targetKind {
				case targetKindUser:
					expectHoldsNothing(database, ceilingMemberID)
				case targetKindGroup:
					database.On("CountGroupClientMembers", mock.Anything, (*sql.Tx)(nil), ordinaryGroupID).Return(0, nil).Once()
				}

				// Inside the transaction, under the administrators' lock, the group now holds authserver:manage.
				stub := datamocks.ExpectRunInTransaction(database, ceilingLockTx)
				expectAdministratorsLock(database, ceilingLockTx)
				switch change.name {
				case "PUT /users/{id}/groups joining":
					database.On("GetUserGroupsByUserID", mock.Anything, ceilingLockTx, ceilingMemberID).
						Return([]record.UserGroup{}, nil).Once()
				case "PUT /users/{id}/groups leaving":
					database.On("GetUserGroupsByUserID", mock.Anything, ceilingLockTx, ceilingMemberID).
						Return([]record.UserGroup{{ID: ceilingMembershipRowID, UserID: ceilingMemberID, GroupID: ordinaryGroupID}}, nil).Once()
				case "POST /groups/{id}/members":
					database.On("GetUserGroupByUserIDAndGroupID", mock.Anything, ceilingLockTx, ceilingMemberID, ordinaryGroupID).
						Return((*record.UserGroup)(nil), nil).Once()
				case "DELETE /groups/{id}/members/{userId}":
					database.On("GetUserGroupByUserIDAndGroupID", mock.Anything, ceilingLockTx, ceilingMemberID, ordinaryGroupID).
						Return(&record.UserGroup{ID: ceilingMembershipRowID, UserID: ceilingMemberID, GroupID: ordinaryGroupID}, nil).Once()
				case "DELETE /groups/{id}":
					database.On("GetGroupByID", mock.Anything, ceilingLockTx, ordinaryGroupID).
						Return(&record.Group{ID: ordinaryGroupID, GroupIdentifier: "group"}, nil).Once()
				}
				database.On("GetGroupPermissionsByGroupIDs", mock.Anything, ceilingLockTx, []int64{ordinaryGroupID}).
					Return([]record.GroupPermission{{GroupID: ordinaryGroupID, PermissionID: permManage}}, nil).Once()
				database.On("GetGroupRolesByGroupIDs", mock.Anything, ceilingLockTx, []int64{ordinaryGroupID}).
					Return([]record.GroupRole{}, nil).Once()
				expectAuthServerPermissionsOn(database, ceilingLockTx)
				records := recordLoggedEvents(auditLogger)

				rr := change.serve(database, auditLogger, ordinaryGroupID, "authserver:manage-users")

				code, description := decodeErrorEnvelope(t, rr)
				assertManageScopeRequired(t, rr, rr.Code, code, description)
				require.Error(t, stub.BodyErr, "the transaction must roll back")
				assert.Equal(t, "AcquireManagePermissionRow", firstCallOn(database, ceilingLockTx))
				assertNotAttemptedOnClientDatabase(t, database, "CreateUserGroup", "DeleteUserGroup", "DeleteGroup")
				require.Len(t, *records, 1)
				refusal := (*records)[0]
				assert.Equal(t, audit.EventAdministratorChangeRefused, refusal.event)
				assert.Equal(t, ceilingGrant, refusal.details["ceiling"])
				assert.Equal(t, change.targetKind, refusal.details["target_kind"])
				assert.Equal(t, change.targetID(ordinaryGroupID), refusal.details["target_id"])
				assert.Equal(t, []int64{permManage}, refusal.details["permission_ids"])
				if change.namesGroups {
					assert.Equal(t, []int64{ordinaryGroupID}, refusal.details["group_ids"])
				}
				database.AssertExpectations(t)
			})
		}
	})

	t.Run("target ceiling refused under lock on membership routes", func(t *testing.T) {
		for _, change := range membershipChanges {
			if change.targetKind != targetKindUser {
				continue
			}
			t.Run(change.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				change.expectReads(database, ordinaryGroupID, true)
				expectGroupPermissions(database, ordinaryGroupID)
				expectAuthServerPermissions(database)
				expectHoldsNothing(database, ceilingMemberID)

				stub := datamocks.ExpectRunInTransaction(database, ceilingLockTx)
				expectAdministratorsLock(database, ceilingLockTx)
				switch change.name {
				case "PUT /users/{id}/groups joining":
					database.On("GetUserGroupsByUserID", mock.Anything, ceilingLockTx, ceilingMemberID).
						Return([]record.UserGroup{}, nil).Once()
				case "PUT /users/{id}/groups leaving":
					database.On("GetUserGroupsByUserID", mock.Anything, ceilingLockTx, ceilingMemberID).
						Return([]record.UserGroup{{ID: ceilingMembershipRowID, UserID: ceilingMemberID, GroupID: ordinaryGroupID}}, nil).Once()
				case "POST /groups/{id}/members":
					database.On("GetUserGroupByUserIDAndGroupID", mock.Anything, ceilingLockTx, ceilingMemberID, ordinaryGroupID).
						Return((*record.UserGroup)(nil), nil).Once()
				case "DELETE /groups/{id}/members/{userId}":
					database.On("GetUserGroupByUserIDAndGroupID", mock.Anything, ceilingLockTx, ceilingMemberID, ordinaryGroupID).
						Return(&record.UserGroup{ID: ceilingMembershipRowID, UserID: ceilingMemberID, GroupID: ordinaryGroupID}, nil).Once()
				}
				// The group is still ordinary, but the user became an administrator under the lock.
				expectGroupPermissionsOn(database, ceilingLockTx, ordinaryGroupID)
				expectAuthServerPermissionsOn(database, ceilingLockTx)
				expectUserAdminDirectlyOn(database, ceilingLockTx, ceilingMemberID)
				records := recordLoggedEvents(auditLogger)

				rr := change.serve(database, auditLogger, ordinaryGroupID, "authserver:manage-users")

				code, description := decodeErrorEnvelope(t, rr)
				assertManageScopeRequired(t, rr, rr.Code, code, description)
				require.Error(t, stub.BodyErr, "the transaction must roll back")
				assert.Equal(t, "AcquireManagePermissionRow", firstCallOn(database, ceilingLockTx))
				assertNotAttemptedOnClientDatabase(t, database, "CreateUserGroup", "DeleteUserGroup")
				require.Len(t, *records, 1)
				refusal := (*records)[0]
				assert.Equal(t, audit.EventAdministratorChangeRefused, refusal.event)
				assert.Equal(t, ceilingTarget, refusal.details["ceiling"])
				assert.Equal(t, targetKindUser, refusal.details["target_kind"])
				assert.Equal(t, ceilingMemberID, refusal.details["target_id"])
				assert.Equal(t, ceilingMemberID, refusal.details["user_id"])
				database.AssertExpectations(t)
			})
		}
	})
}

// Saving a user's or group's permissions re-checks the target ceiling inside its transaction under
// AcquireManagePermissionRow for callers without authserver:manage. A target that was ordinary
// before the transaction and became administrative under the lock (for example, through a role)
// rolls back with nothing written and answers 403 MANAGE_SCOPE_REQUIRED with
// administrator_change_refused.
func TestCeilingUnderLock_PermissionSavesRefusedWhenTargetBecomesAdministratorUnderLock(t *testing.T) {
	t.Run("PUT /users/{id}/permissions", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		// Before the transaction, the user holds nothing and permission 6 is ordinary.
		expectTargetUser(database, nil)
		expectPermissionsExist(database, 6)
		expectAuthServerPermissions(database)
		expectHoldsNothing(database, targetUserID)

		// Inside the transaction, under the administrators' lock, direct grants are still []
		// (matching expectedPermissionIds), while the user now holds an administrative role.
		stub := datamocks.ExpectRunInTransaction(database, ceilingLockTx)
		expectAdministratorsLock(database, ceilingLockTx)
		database.On("GetUserPermissionsByUserID", mock.Anything, ceilingLockTx, targetUserID).
			Return([]record.UserPermission{}, nil).Twice()
		database.On("GetUserRolesByUserID", mock.Anything, ceilingLockTx, targetUserID).
			Return([]record.UserRole{{UserID: targetUserID, RoleID: heldAdminRoleID}}, nil).Once()
		database.On("GetUserGroupsByUserID", mock.Anything, ceilingLockTx, targetUserID).
			Return([]record.UserGroup{}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, ceilingLockTx, []int64{heldAdminRoleID}).
			Return([]record.RolePermission{{RoleID: heldAdminRoleID, PermissionID: permManage}}, nil).Once()
		expectAuthServerPermissionsOn(database, ceilingLockTx)
		records := recordLoggedEvents(auditLogger)

		r := targetRequest(http.MethodPut, "/api/v1/admin/users/52/permissions",
			`{"permissionIds":[6],"expectedPermissionIds":[]}`, "authserver:grant-permissions", map[string]string{"id": "52"})
		rr := httptest.NewRecorder()
		HandleUserPermissionsPut(database, auditLogger).ServeHTTP(rr, r)

		code, description := decodeErrorEnvelope(t, rr)
		assertManageScopeRequired(t, rr, rr.Code, code, description)
		require.Error(t, stub.BodyErr, "the transaction must roll back")
		assert.Equal(t, "AcquireManagePermissionRow", firstCallOn(database, ceilingLockTx))
		assertNotAttemptedOnClientDatabase(t, database, "CreateUserPermission", "DeleteUserPermission")
		require.Len(t, *records, 1)
		refusal := (*records)[0]
		assert.Equal(t, audit.EventAdministratorChangeRefused, refusal.event)
		assert.Equal(t, ceilingTarget, refusal.details["ceiling"])
		assert.Equal(t, targetKindUser, refusal.details["target_kind"])
		assert.Equal(t, targetUserID, refusal.details["target_id"])
		assert.Equal(t, targetUserID, refusal.details["user_id"])
		assert.Equal(t, []int64{heldAdminRoleID}, refusal.details["role_ids"])
		database.AssertExpectations(t)
	})

	t.Run("PUT /groups/{id}/permissions", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		// Before the transaction, the group holds nothing and permission 5 is ordinary.
		expectTargetGroup(database)
		expectPermissionsExist(database, 5)
		expectAuthServerPermissions(database)
		database.On("GetGroupPermissionsByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{targetGroupID}).
			Return([]record.GroupPermission{}, nil).Once()
		database.On("GetGroupRolesByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{targetGroupID}).
			Return([]record.GroupRole{}, nil).Once()
		database.On("CountGroupClientMembers", mock.Anything, (*sql.Tx)(nil), targetGroupID).
			Return(0, nil).Once()

		// Inside the transaction, under the administrators' lock, direct grants are still []
		// (matching expectedPermissionIds), while the group now holds an administrative role.
		stub := datamocks.ExpectRunInTransaction(database, ceilingLockTx)
		expectAdministratorsLock(database, ceilingLockTx)
		database.On("GetGroupByID", mock.Anything, ceilingLockTx, targetGroupID).
			Return(&record.Group{ID: targetGroupID, GroupIdentifier: "target-group"}, nil).Once()
		database.On("GetGroupPermissionsByGroupID", mock.Anything, ceilingLockTx, targetGroupID).
			Return([]record.GroupPermission{}, nil).Once()
		database.On("GetGroupPermissionsByGroupIDs", mock.Anything, ceilingLockTx, []int64{targetGroupID}).
			Return([]record.GroupPermission{}, nil).Once()
		database.On("GetGroupRolesByGroupIDs", mock.Anything, ceilingLockTx, []int64{targetGroupID}).
			Return([]record.GroupRole{{GroupID: targetGroupID, RoleID: heldAdminRoleID}}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, ceilingLockTx, []int64{heldAdminRoleID}).
			Return([]record.RolePermission{{RoleID: heldAdminRoleID, PermissionID: permManage}}, nil).Once()
		expectAuthServerPermissionsOn(database, ceilingLockTx)
		records := recordLoggedEvents(auditLogger)

		r := targetRequest(http.MethodPut, "/api/v1/admin/groups/57/permissions",
			`{"permissionIds":[5],"expectedPermissionIds":[]}`, "authserver:grant-permissions", map[string]string{"id": "57"})
		rr := httptest.NewRecorder()
		HandleGroupPermissionsPut(database, auditLogger).ServeHTTP(rr, r)

		code, description := decodeErrorEnvelope(t, rr)
		assertManageScopeRequired(t, rr, rr.Code, code, description)
		require.Error(t, stub.BodyErr, "the transaction must roll back")
		assert.Equal(t, "AcquireManagePermissionRow", firstCallOn(database, ceilingLockTx))
		assertNotAttemptedOnClientDatabase(t, database, "CreateGroupPermission", "DeleteGroupPermission")
		require.Len(t, *records, 1)
		refusal := (*records)[0]
		assert.Equal(t, audit.EventAdministratorChangeRefused, refusal.event)
		assert.Equal(t, ceilingTarget, refusal.details["ceiling"])
		assert.Equal(t, targetKindGroup, refusal.details["target_kind"])
		assert.Equal(t, targetGroupID, refusal.details["target_id"])
		assert.Equal(t, []int64{heldAdminRoleID}, refusal.details["role_ids"])
		database.AssertExpectations(t)
	})
}

// Each user write in this table (password, OTP, email, enabled, delete, profile, address, phone,
// and email verification code) takes AcquireManagePermissionRow first, then GetUserByIDForUpdate,
// then re-reads userIsAdministrator on the transaction; if the user became an administrator
// meanwhile, the transaction rolls back with nothing written and answers 403 MANAGE_SCOPE_REQUIRED
// with administrator_change_refused. User writes that do not lock the user row (attributes,
// profile pictures, session termination and disconnects) are tested in their own tables.
func TestCeilingUnderLock_UserWritesRefusedWhenUserBecomesAdministratorUnderLock(t *testing.T) {
	cases := []struct {
		name                 string
		serve                func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) *httptest.ResponseRecorder
		expectPreReads       func(database *datamocks.Database)
		lockedUser           *record.User
		expectAdminUnderLock func(database *datamocks.Database)
		wantRoleIDs          []int64
		assertBody           func(t *testing.T, rr *httptest.ResponseRecorder)
		forbiddenCalls       []string
	}{
		{
			name: "PUT /users/{id}/password",
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				r := targetRequest(http.MethodPut, "/api/v1/admin/users/52/password",
					`{"newPassword":"a new password to sign in with"}`, granularScopeOfTarget, map[string]string{"id": "52"})
				rr := httptest.NewRecorder()
				HandleUserPasswordPut(database, accountvalidation.NewPasswordValidator(), auditLogger,
					heldNotifier(t, &heldJobs{}), &recordingLogoutTokens{}).ServeHTTP(rr, withPasswordSettings(r))
				return rr
			},
			expectPreReads: func(database *datamocks.Database) { expectTargetUser(database, nil) },
			lockedUser:     &record.User{ID: targetUserID, Subject: "sub-52", Email: "target@example.com", Enabled: true},
			forbiddenCalls: []string{"SetUserPasswordHash"},
		},
		{
			name: "DELETE /users/{id}/recovery-codes",
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				r := targetRequest(http.MethodDelete, "/api/v1/admin/users/52/recovery-codes", "", granularScopeOfTarget, map[string]string{"id": "52"})
				rr := httptest.NewRecorder()
				HandleUserRecoveryCodesDelete(database, auditLogger, heldNotifier(t, &heldJobs{})).ServeHTTP(rr, r)
				return rr
			},
			expectPreReads: func(*datamocks.Database) {},
			lockedUser:     &record.User{ID: targetUserID, Subject: "sub-52"},
			forbiddenCalls: []string{"DeleteUserRecoveryCodes", "ClearUserRecoveryCodeConsecutiveFailures"},
		},
		{
			name: "PUT /users/{id}/otp",
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				r := targetRequest(http.MethodPut, "/api/v1/admin/users/52/otp",
					`{"enabled":false}`, granularScopeOfTarget, map[string]string{"id": "52"})
				rr := httptest.NewRecorder()
				HandleUserOTPPut(database, auditLogger, heldNotifier(t, &heldJobs{})).ServeHTTP(rr, r)
				return rr
			},
			expectPreReads: func(database *datamocks.Database) {
				expectTargetUser(database, &record.User{ID: targetUserID, Subject: "sub-52", OTPEnabled: true})
			},
			lockedUser:     &record.User{ID: targetUserID, Subject: "sub-52", OTPEnabled: true},
			forbiddenCalls: []string{"TryRemoveUserOTP", "DeleteRememberedBrowsersByUserID"},
		},
		{
			name: "PUT /users/{id}/email",
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				r := targetRequest(http.MethodPut, "/api/v1/admin/users/52/email",
					`{"email":"taken-over@example.com","emailVerified":true}`, granularScopeOfTarget, map[string]string{"id": "52"})
				rr := httptest.NewRecorder()
				HandleUserEmailPut(database, accountvalidation.NewEmailValidator(database), auditLogger, &recordingAccountNotifier{}).ServeHTTP(rr, r)
				return rr
			},
			expectPreReads: func(database *datamocks.Database) {
				expectTargetUser(database, nil)
				database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), "sub-52").
					Return(&record.User{ID: targetUserID, Subject: "sub-52"}, nil).Once()
				database.On("GetUserByEmail", mock.Anything, (*sql.Tx)(nil), "taken-over@example.com").Return(nil, nil).Once()
			},
			lockedUser:     &record.User{ID: targetUserID, Subject: "sub-52", Email: "target@example.com", Enabled: true},
			forbiddenCalls: []string{"SetUserEmail"},
		},
		{
			name: "PUT /users/{id}/enabled disabling",
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				r := targetRequest(http.MethodPut, "/api/v1/admin/users/52/enabled",
					`{"enabled":false}`, granularScopeOfTarget, map[string]string{"id": "52"})
				rr := httptest.NewRecorder()
				HandleUserEnabledPut(database, auditLogger, &recordingLogoutTokens{}).ServeHTTP(rr, withSessionSettings(r))
				return rr
			},
			expectPreReads: func(database *datamocks.Database) { expectTargetUser(database, nil) },
			lockedUser:     &record.User{ID: targetUserID, Subject: "sub-52", Enabled: true},
			forbiddenCalls: []string{"TrySetUserEnabled"},
		},
		{
			name: "PUT /users/{id}/enabled enabling",
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				r := targetRequest(http.MethodPut, "/api/v1/admin/users/52/enabled",
					`{"enabled":true}`, granularScopeOfTarget, map[string]string{"id": "52"})
				rr := httptest.NewRecorder()
				HandleUserEnabledPut(database, auditLogger, &recordingLogoutTokens{}).ServeHTTP(rr, withSessionSettings(r))
				return rr
			},
			expectPreReads: func(database *datamocks.Database) { expectTargetUser(database, nil) },
			lockedUser:     &record.User{ID: targetUserID, Subject: "sub-52", Enabled: false},
			forbiddenCalls: []string{"TrySetUserEnabled"},
		},
		{
			name: "DELETE /users/{id}",
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				r := targetRequest(http.MethodDelete, "/api/v1/admin/users/52",
					"", granularScopeOfTarget, map[string]string{"id": "52"})
				rr := httptest.NewRecorder()
				HandleUserDelete(database, auditLogger, discardNotices{}, &recordingLogoutTokens{}).ServeHTTP(rr, withSessionSettings(r))
				return rr
			},
			expectPreReads: func(database *datamocks.Database) { expectTargetUser(database, nil) },
			lockedUser:     &record.User{ID: targetUserID, Subject: "sub-52", Enabled: true},
			forbiddenCalls: []string{"DeleteRememberedBrowsersByUserID", "DeleteUser"},
		},
		{
			name: "PUT /users/{id}/profile",
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				r := targetRequest(http.MethodPut, "/api/v1/admin/users/52/profile",
					`{"username":"","givenName":"Ann","middleName":"","familyName":"Lovelace","nickname":"","website":"","gender":"","dateOfBirth":"","zoneInfoCountryName":"","zoneInfo":"","locale":""}`, granularScopeOfTarget, map[string]string{"id": "52"})
				rr := httptest.NewRecorder()
				HandleUserProfilePut(database, accountvalidation.NewProfileValidator(database), auditLogger, &recordingAccountNotifier{}).ServeHTTP(rr, r)
				return rr
			},
			expectPreReads: func(database *datamocks.Database) { expectTargetUser(database, nil) },
			lockedUser:     &record.User{ID: targetUserID, Subject: "sub-52", Email: "target@example.com", Enabled: true},
			forbiddenCalls: []string{"SetUserProfile"},
		},
		{
			name: "PUT /users/{id}/address",
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				r := targetRequest(http.MethodPut, "/api/v1/admin/users/52/address",
					`{"addressLine1":"1 Long Road","addressLine2":"","addressLocality":"","addressRegion":"","addressPostalCode":"","addressCountry":""}`, granularScopeOfTarget, map[string]string{"id": "52"})
				rr := httptest.NewRecorder()
				HandleUserAddressPut(database, accountvalidation.NewAddressValidator(), auditLogger).ServeHTTP(rr, r)
				return rr
			},
			expectPreReads: func(database *datamocks.Database) { expectTargetUser(database, nil) },
			lockedUser:     &record.User{ID: targetUserID, Subject: "sub-52", Email: "target@example.com", Enabled: true},
			expectAdminUnderLock: func(database *datamocks.Database) {
				database.On("GetUserPermissionsByUserID", mock.Anything, ceilingLockTx, targetUserID).Return([]record.UserPermission{}, nil).Once()
				database.On("GetUserRolesByUserID", mock.Anything, ceilingLockTx, targetUserID).Return([]record.UserRole{}, nil).Once()
				database.On("GetUserGroupsByUserID", mock.Anything, ceilingLockTx, targetUserID).
					Return([]record.UserGroup{{UserID: targetUserID, GroupID: heldAdminGroupID}}, nil).Once()
				database.On("GetGroupPermissionsByGroupIDs", mock.Anything, ceilingLockTx, []int64{heldAdminGroupID}).
					Return([]record.GroupPermission{{GroupID: heldAdminGroupID, PermissionID: permManage}}, nil).Once()
				database.On("GetGroupRolesByGroupIDs", mock.Anything, ceilingLockTx, []int64{heldAdminGroupID}).
					Return([]record.GroupRole{}, nil).Once()
				expectAuthServerPermissionsOn(database, ceilingLockTx)
			},
			forbiddenCalls: []string{"SetUserAddress"},
		},
		{
			name: "PUT /users/{id}/phone",
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				r := targetRequest(http.MethodPut, "/api/v1/admin/users/52/phone",
					`{"phoneCountryUniqueId":"PRT_0","phoneNumber":"912 345 678","phoneNumberVerified":true}`, granularScopeOfTarget, map[string]string{"id": "52"})
				rr := httptest.NewRecorder()
				HandleUserPhonePut(database, accountvalidation.NewPhoneValidator(), auditLogger).ServeHTTP(rr, r)
				return rr
			},
			expectPreReads: func(database *datamocks.Database) { expectTargetUser(database, nil) },
			lockedUser:     &record.User{ID: targetUserID, Subject: "sub-52", Email: "target@example.com", Enabled: true},
			expectAdminUnderLock: func(database *datamocks.Database) {
				database.On("GetUserPermissionsByUserID", mock.Anything, ceilingLockTx, targetUserID).Return([]record.UserPermission{}, nil).Once()
				database.On("GetUserRolesByUserID", mock.Anything, ceilingLockTx, targetUserID).
					Return([]record.UserRole{{UserID: targetUserID, RoleID: heldAdminRoleID}}, nil).Once()
				database.On("GetUserGroupsByUserID", mock.Anything, ceilingLockTx, targetUserID).Return([]record.UserGroup{}, nil).Once()
				database.On("GetRolePermissionsByRoleIDs", mock.Anything, ceilingLockTx, []int64{heldAdminRoleID}).
					Return([]record.RolePermission{{RoleID: heldAdminRoleID, PermissionID: permAdminRead}}, nil).Once()
				expectAuthServerPermissionsOn(database, ceilingLockTx)
			},
			wantRoleIDs:    []int64{heldAdminRoleID},
			forbiddenCalls: []string{"SetUserPhone"},
		},
		{
			name: "POST /users/{id}/email/verification-code",
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				r := targetRequest(http.MethodPost, "/api/v1/admin/users/52/email/verification-code",
					"", granularScopeOfTarget, map[string]string{"id": "52"})
				rr := httptest.NewRecorder()
				HandleUserEmailVerificationCodePost(database, auditLogger, testDataCipher).ServeHTTP(rr, r)
				return rr
			},
			expectPreReads: func(database *datamocks.Database) { expectTargetUser(database, nil) },
			// Email also moved before the lock: the target-ceiling refusal takes priority over 409.
			lockedUser: &record.User{ID: targetUserID, Subject: "sub-52", Email: "moved@example.com", Enabled: true},
			expectAdminUnderLock: func(database *datamocks.Database) {
				database.On("GetUserPermissionsByUserID", mock.Anything, ceilingLockTx, targetUserID).Return([]record.UserPermission{}, nil).Once()
				database.On("GetUserRolesByUserID", mock.Anything, ceilingLockTx, targetUserID).Return([]record.UserRole{}, nil).Once()
				database.On("GetUserGroupsByUserID", mock.Anything, ceilingLockTx, targetUserID).
					Return([]record.UserGroup{{UserID: targetUserID, GroupID: heldAdminRoleGroupID}}, nil).Once()
				database.On("GetGroupPermissionsByGroupIDs", mock.Anything, ceilingLockTx, []int64{heldAdminRoleGroupID}).
					Return([]record.GroupPermission{}, nil).Once()
				database.On("GetGroupRolesByGroupIDs", mock.Anything, ceilingLockTx, []int64{heldAdminRoleGroupID}).
					Return([]record.GroupRole{{GroupID: heldAdminRoleGroupID, RoleID: heldGroupAdminRoleID}}, nil).Once()
				database.On("GetRolePermissionsByRoleIDs", mock.Anything, ceilingLockTx, []int64{heldGroupAdminRoleID}).
					Return([]record.RolePermission{{RoleID: heldGroupAdminRoleID, PermissionID: permManage}}, nil).Once()
				expectAuthServerPermissionsOn(database, ceilingLockTx)
			},
			wantRoleIDs: []int64{heldGroupAdminRoleID},
			assertBody: func(t *testing.T, rr *httptest.ResponseRecorder) {
				assert.NotContains(t, rr.Body.String(), "verificationCode")
			},
			forbiddenCalls: []string{"TryIssueEmailVerificationCode"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			tc.expectPreReads(database)
			expectHoldsNothing(database, targetUserID)

			stub := datamocks.ExpectRunInTransaction(database, ceilingLockTx)
			expectAdministratorsLock(database, ceilingLockTx)
			database.On("GetUserByIDForUpdate", mock.Anything, ceilingLockTx, targetUserID).
				Return(tc.lockedUser, nil).Once()
			if tc.expectAdminUnderLock != nil {
				tc.expectAdminUnderLock(database)
			} else {
				expectUserAdminDirectlyOn(database, ceilingLockTx, targetUserID)
			}
			records := recordLoggedEvents(auditLogger)

			rr := tc.serve(t, database, auditLogger)

			code, description := decodeErrorEnvelope(t, rr)
			assertManageScopeRequired(t, rr, rr.Code, code, description)
			if tc.assertBody != nil {
				tc.assertBody(t, rr)
			}
			require.Error(t, stub.BodyErr, "the transaction must roll back")
			txCalls := callsOn(database, ceilingLockTx)
			require.GreaterOrEqual(t, len(txCalls), 2)
			assert.Equal(t, []string{"AcquireManagePermissionRow", "GetUserByIDForUpdate"}, txCalls[:2],
				"lock order: administrators' lock first, user's row second before ordinary reads")
			assertNotAttemptedOnClientDatabase(t, database, tc.forbiddenCalls...)
			require.Len(t, *records, 1)
			refusal := (*records)[0]
			assert.Equal(t, audit.EventAdministratorChangeRefused, refusal.event)
			assert.Equal(t, grantCaller, refusal.details["logged_in_user"])
			assert.Contains(t, refusal.details, "method")
			assert.Contains(t, refusal.details, "route")
			assert.Equal(t, ceilingTarget, refusal.details["ceiling"])
			assert.Equal(t, targetKindUser, refusal.details["target_kind"])
			assert.Equal(t, targetUserID, refusal.details["target_id"])
			assert.Equal(t, targetUserID, refusal.details["user_id"])
			if len(tc.wantRoleIDs) > 0 {
				assert.Equal(t, tc.wantRoleIDs, refusal.details["role_ids"])
			}
			database.AssertExpectations(t)
		})
	}
}

// Each client write in this table (settings, token settings, DPoP, back-channel logout,
// authentication, OAuth2 flows, and delete) takes AcquireManagePermissionRow first, then
// AcquireClientRow, then reads the client row and re-checks the ceiling; if the client became an
// administrator (by grant, role, group, or the administrative-scopes switch) or, for rotating its
// secret, was listed for the authserver resource's tokens, the transaction rolls back with nothing
// written and answers 403 MANAGE_SCOPE_REQUIRED. Client writes that use GetClientByIDForUpdate
// (brand assignment, introspection resources) or reload under AcquireManagePermissionRow without
// AcquireClientRow (logos, permissions and the other lists) are tested in their own tables.
func TestCeilingUnderLock_ClientWritesRefusedWhenClientBecomesAdministratorUnderLock(t *testing.T) {
	cases := []struct {
		name           string
		credentials    bool
		serve          func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) *httptest.ResponseRecorder
		forbiddenCalls []string
	}{
		{
			name: "PUT /clients/{id}",
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58",
					withExpectedClientSettingsJSON(`{"clientIdentifier":"target-client","description":"changed","enabled":true}`,
						&record.Client{ID: targetClientID, ClientIdentifier: "target-client"}),
					granularScopeOfClients)
				rr := httptest.NewRecorder()
				HandleClientUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, r)
				return rr
			},
			forbiddenCalls: []string{"GetClientByClientIdentifier", "SetClientIdentifier", "SetClientRememberConsent", "UpdateClient", "RevokeCodesByClientID"},
		},
		{
			name: "PUT /clients/{id}/tokens",
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/tokens",
					`{"tokenExpirationInSeconds":300,"refreshTokenOfflineIdleTimeoutInSeconds":0,"refreshTokenOfflineMaxLifetimeInSeconds":0,"includeOpenIDConnectClaimsInAccessToken":"on","includeOpenIDConnectClaimsInIdToken":"default"}`, granularScopeOfClients)
				r = r.WithContext(reqctx.WithSettings(r.Context(), &record.Settings{}))
				rr := httptest.NewRecorder()
				HandleClientTokensPut(database, auditLogger).ServeHTTP(rr, r)
				return rr
			},
			forbiddenCalls: []string{"UpdateClient"},
		},
		{
			name: "PUT /clients/{id}/dpop",
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/dpop",
					`{"dpopBoundAccessTokens":true}`, granularScopeOfClients)
				rr := httptest.NewRecorder()
				HandleClientDPoPPut(database, auditLogger).ServeHTTP(rr, r)
				return rr
			},
			forbiddenCalls: []string{"SetClientDPoPBoundAccessTokens"},
		},
		{
			name: "PUT /clients/{id}/backchannel-logout",
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/backchannel-logout",
					`{"backchannelLogoutUri":"","backchannelLogoutSessionRequired":true}`, granularScopeOfClients)
				r = r.WithContext(reqctx.WithSettings(r.Context(), &record.Settings{}))
				rr := httptest.NewRecorder()
				HandleClientBackchannelLogoutPut(database, auditLogger).ServeHTTP(rr, r)
				return rr
			},
			forbiddenCalls: []string{"SetClientBackchannelLogout"},
		},
		{
			name: "PUT /clients/{id}/authentication making public",
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/authentication", `{"isPublic":true}`, granularScopeOfClients)
				rr := httptest.NewRecorder()
				HandleClientAuthenticationPut(database, auditLogger, testDataCipher).ServeHTTP(rr, r)
				return rr
			},
			forbiddenCalls: []string{"SetClientPublic", "DeleteClientIntrospectionResourcesByClientID", "UpdateClient"},
		},
		{
			name:        "PUT /clients/{id}/authentication rotating secret",
			credentials: true,
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/authentication",
					`{"isPublic":false,"clientSecret":"`+strings.Repeat("s", 60)+`"}`, granularScopeOfClients)
				rr := httptest.NewRecorder()
				HandleClientAuthenticationPut(database, auditLogger, testDataCipher).ServeHTTP(rr, r)
				return rr
			},
			forbiddenCalls: []string{"UpdateClient", "SetClientRememberConsent"},
		},
		{
			name: "PUT /clients/{id}/oauth2-flows",
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/oauth2-flows",
					`{"authorizationCodeEnabled":true,"clientCredentialsEnabled":true,"pkceRequired":null,"implicitGrantEnabled":null,"resourceOwnerPasswordCredentialsEnabled":null}`, granularScopeOfClients)
				rr := httptest.NewRecorder()
				HandleClientOAuth2FlowsPut(database, auditLogger).ServeHTTP(rr, r)
				return rr
			},
			forbiddenCalls: []string{"UpdateClient"},
		},
		{
			name: "DELETE /clients/{id}",
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				r := clientRequest(http.MethodDelete, "/api/v1/admin/clients/58", "", granularScopeOfClients)
				rr := httptest.NewRecorder()
				HandleClientDelete(database, auditLogger).ServeHTTP(rr, r)
				return rr
			},
			forbiddenCalls: []string{"DeleteClient"},
		},
	}

	reasons := []struct {
		name              string
		credentialsOnly   bool
		lockedRow         func() *record.Client
		expectPolicyReads func(database *datamocks.Database)
	}{
		{
			name: "administrative scopes switched on",
			lockedRow: func() *record.Client {
				return &record.Client{ID: targetClientID, ClientIdentifier: "target-client", AdministrativeScopesAllowed: true}
			},
		},
		{
			name: "administrative permission granted",
			lockedRow: func() *record.Client {
				return &record.Client{ID: targetClientID, ClientIdentifier: "target-client"}
			},
			expectPolicyReads: func(database *datamocks.Database) {
				database.On("GetClientPermissionsByClientID", mock.Anything, ceilingLockTx, targetClientID).
					Return([]record.ClientPermission{{ClientID: targetClientID, PermissionID: permManage}}, nil).Once()
				database.On("GetClientRolesByClientID", mock.Anything, ceilingLockTx, targetClientID).
					Return([]record.ClientRole{}, nil).Once()
				database.On("GetClientGroupsByClientID", mock.Anything, ceilingLockTx, targetClientID).
					Return([]record.ClientGroup{}, nil).Once()
				expectAuthServerPermissionsOn(database, ceilingLockTx)
			},
		},
		{
			name: "administrative group joined",
			lockedRow: func() *record.Client {
				return &record.Client{ID: targetClientID, ClientIdentifier: "target-client"}
			},
			expectPolicyReads: func(database *datamocks.Database) {
				database.On("GetClientPermissionsByClientID", mock.Anything, ceilingLockTx, targetClientID).
					Return([]record.ClientPermission{}, nil).Once()
				database.On("GetClientRolesByClientID", mock.Anything, ceilingLockTx, targetClientID).
					Return([]record.ClientRole{}, nil).Once()
				database.On("GetClientGroupsByClientID", mock.Anything, ceilingLockTx, targetClientID).
					Return([]record.ClientGroup{{ClientID: targetClientID, GroupID: heldAdminGroupID}}, nil).Once()
				database.On("GetGroupPermissionsByGroupIDs", mock.Anything, ceilingLockTx, []int64{heldAdminGroupID}).
					Return([]record.GroupPermission{{GroupID: heldAdminGroupID, PermissionID: permManage}}, nil).Once()
				database.On("GetGroupRolesByGroupIDs", mock.Anything, ceilingLockTx, []int64{heldAdminGroupID}).
					Return([]record.GroupRole{}, nil).Once()
				expectAuthServerPermissionsOn(database, ceilingLockTx)
			},
		},
		{
			name: "administrative group role joined",
			lockedRow: func() *record.Client {
				return &record.Client{ID: targetClientID, ClientIdentifier: "target-client"}
			},
			expectPolicyReads: func(database *datamocks.Database) {
				database.On("GetClientPermissionsByClientID", mock.Anything, ceilingLockTx, targetClientID).
					Return([]record.ClientPermission{}, nil).Once()
				database.On("GetClientRolesByClientID", mock.Anything, ceilingLockTx, targetClientID).
					Return([]record.ClientRole{}, nil).Once()
				database.On("GetClientGroupsByClientID", mock.Anything, ceilingLockTx, targetClientID).
					Return([]record.ClientGroup{{ClientID: targetClientID, GroupID: heldAdminRoleGroupID}}, nil).Once()
				database.On("GetGroupPermissionsByGroupIDs", mock.Anything, ceilingLockTx, []int64{heldAdminRoleGroupID}).
					Return([]record.GroupPermission{}, nil).Once()
				database.On("GetGroupRolesByGroupIDs", mock.Anything, ceilingLockTx, []int64{heldAdminRoleGroupID}).
					Return([]record.GroupRole{{GroupID: heldAdminRoleGroupID, RoleID: heldGroupAdminRoleID}}, nil).Once()
				database.On("GetRolePermissionsByRoleIDs", mock.Anything, ceilingLockTx, []int64{heldGroupAdminRoleID}).
					Return([]record.RolePermission{{RoleID: heldGroupAdminRoleID, PermissionID: permManage}}, nil).Once()
				expectAuthServerPermissionsOn(database, ceilingLockTx)
			},
		},
		{
			name:            "authserver introspection resource added",
			credentialsOnly: true,
			lockedRow: func() *record.Client {
				return &record.Client{ID: targetClientID, ClientIdentifier: "target-client"}
			},
			expectPolicyReads: func(database *datamocks.Database) {
				database.On("GetClientPermissionsByClientID", mock.Anything, ceilingLockTx, targetClientID).
					Return([]record.ClientPermission{}, nil).Once()
				database.On("GetClientRolesByClientID", mock.Anything, ceilingLockTx, targetClientID).
					Return([]record.ClientRole{}, nil).Once()
				database.On("GetClientGroupsByClientID", mock.Anything, ceilingLockTx, targetClientID).
					Return([]record.ClientGroup{}, nil).Once()
				database.On("GetClientIntrospectionResourcesByClientID", mock.Anything, ceilingLockTx, targetClientID).
					Return([]record.ClientIntrospectionResource{{ClientID: targetClientID, ResourceID: ceilingResourceID}}, nil).Once()
				database.On("GetResourceByResourceIdentifier", mock.Anything, ceilingLockTx, "authserver").
					Return(&record.Resource{ID: ceilingResourceID, ResourceIdentifier: "authserver"}, nil).Once()
			},
		},
	}

	for _, tc := range cases {
		for _, reason := range reasons {
			if reason.credentialsOnly && !tc.credentials {
				continue
			}
			t.Run(tc.name+"/"+reason.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
					Return(&record.Client{ID: targetClientID, ClientIdentifier: "target-client"}, nil).Once()
				expectClientOrdinaryBeforeTx(database, targetClientID, tc.credentials)

				stub := datamocks.ExpectRunInTransaction(database, ceilingLockTx)
				expectAdministratorsLock(database, ceilingLockTx)
				database.On("AcquireClientRow", mock.Anything, ceilingLockTx, targetClientID).Return(nil).Once()
				database.On("GetClientByID", mock.Anything, ceilingLockTx, targetClientID).Return(reason.lockedRow(), nil).Once()
				if reason.expectPolicyReads != nil {
					reason.expectPolicyReads(database)
				}
				records := recordLoggedEvents(auditLogger)

				rr := tc.serve(t, database, auditLogger)

				code, description := decodeErrorEnvelope(t, rr)
				assertManageScopeRequired(t, rr, rr.Code, code, description)
				require.Error(t, stub.BodyErr, "the transaction must roll back")
				txCalls := callsOn(database, ceilingLockTx)
				require.GreaterOrEqual(t, len(txCalls), 2)
				assert.Equal(t, []string{"AcquireManagePermissionRow", "AcquireClientRow"}, txCalls[:2],
					"lock order: administrators' lock first, client's row second before ordinary reads")
				assertNotAttemptedOnClientDatabase(t, database, tc.forbiddenCalls...)
				require.Len(t, *records, 1)
				refusal := (*records)[0]
				assert.Equal(t, audit.EventAdministratorChangeRefused, refusal.event)
				assert.Equal(t, ceilingTarget, refusal.details["ceiling"])
				assert.Equal(t, targetKindClient, refusal.details["target_kind"])
				assert.Equal(t, targetClientID, refusal.details["target_id"])
				database.AssertExpectations(t)
			})
		}
	}
}

// A target that became administrative through a role under the administrators' lock names that
// role in the target-ceiling refusal's role_ids for users, groups and clients (#1116 decision 23).
func TestCeilingUnderLock_RoleBasedTargetRefusalNamesCausingRoles(t *testing.T) {
	t.Run("user target became administrative through a role under lock", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		expectTargetUser(database, nil)
		expectHoldsNothing(database, targetUserID)

		stub := datamocks.ExpectRunInTransaction(database, ceilingLockTx)
		expectAdministratorsLock(database, ceilingLockTx)
		database.On("GetUserByIDForUpdate", mock.Anything, ceilingLockTx, targetUserID).
			Return(&record.User{ID: targetUserID, Subject: "sub-52", Enabled: true}, nil).Once()
		database.On("GetUserPermissionsByUserID", mock.Anything, ceilingLockTx, targetUserID).Return([]record.UserPermission{}, nil).Once()
		database.On("GetUserRolesByUserID", mock.Anything, ceilingLockTx, targetUserID).
			Return([]record.UserRole{{UserID: targetUserID, RoleID: heldOrdinaryRoleID}, {UserID: targetUserID, RoleID: heldAdminRoleID}}, nil).Once()
		database.On("GetUserGroupsByUserID", mock.Anything, ceilingLockTx, targetUserID).Return([]record.UserGroup{}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, ceilingLockTx, []int64{heldOrdinaryRoleID, heldAdminRoleID}).
			Return([]record.RolePermission{
				{RoleID: heldOrdinaryRoleID, PermissionID: permCustomOnAuthServer},
				{RoleID: heldAdminRoleID, PermissionID: permAdminRead},
			}, nil).Once()
		expectAuthServerPermissionsOn(database, ceilingLockTx)
		records := recordLoggedEvents(auditLogger)

		r := targetRequest(http.MethodPut, "/api/v1/admin/users/52/enabled", `{"enabled":false}`, granularScopeOfTarget, map[string]string{"id": "52"})
		rr := httptest.NewRecorder()
		HandleUserEnabledPut(database, auditLogger, &recordingLogoutTokens{}).ServeHTTP(rr, withSessionSettings(r))

		code, description := decodeErrorEnvelope(t, rr)
		assertManageScopeRequired(t, rr, rr.Code, code, description)
		require.Error(t, stub.BodyErr)
		require.Len(t, *records, 1)
		refusal := (*records)[0]
		assert.Equal(t, audit.EventAdministratorChangeRefused, refusal.event)
		assert.Equal(t, ceilingTarget, refusal.details["ceiling"])
		assert.Equal(t, targetKindUser, refusal.details["target_kind"])
		assert.Equal(t, targetUserID, refusal.details["target_id"])
		assert.Equal(t, []int64{heldAdminRoleID}, refusal.details["role_ids"])
		database.AssertExpectations(t)
	})

	t.Run("group target became administrative through a role under lock", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(9)).Return(&record.Role{ID: 9, RoleIdentifier: "ordinary"}, nil).Once()
		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Group{ID: 7, GroupIdentifier: "ops"}, nil).Once()
		database.On("GetGroupRoleByGroupIDAndRoleID", mock.Anything, (*sql.Tx)(nil), int64(7), int64(9)).Return((*record.GroupRole)(nil), nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{9}).Return([]record.RolePermission{}, nil).Once()
		database.On("GetGroupPermissionsByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{7}).Return([]record.GroupPermission{}, nil).Once()
		database.On("GetGroupRolesByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{7}).Return([]record.GroupRole{}, nil).Once()
		database.On("CountGroupClientMembers", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(0, nil).Once()

		stub := datamocks.ExpectRunInTransaction(database, ceilingLockTx)
		expectAdministratorsLock(database, ceilingLockTx)
		database.On("GetRoleByID", mock.Anything, ceilingLockTx, int64(9)).Return(&record.Role{ID: 9, RoleIdentifier: "ordinary"}, nil).Once()
		database.On("GetGroupByID", mock.Anything, ceilingLockTx, int64(7)).Return(&record.Group{ID: 7, GroupIdentifier: "ops"}, nil).Once()
		database.On("GetGroupRoleByGroupIDAndRoleID", mock.Anything, ceilingLockTx, int64(7), int64(9)).Return((*record.GroupRole)(nil), nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, ceilingLockTx, []int64{9}).Return([]record.RolePermission{}, nil).Once()
		// Under lock, group 7 now holds administrative role heldAdminRoleID.
		database.On("GetGroupPermissionsByGroupIDs", mock.Anything, ceilingLockTx, []int64{7}).Return([]record.GroupPermission{}, nil).Once()
		database.On("GetGroupRolesByGroupIDs", mock.Anything, ceilingLockTx, []int64{7}).
			Return([]record.GroupRole{{GroupID: 7, RoleID: heldAdminRoleID}}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, ceilingLockTx, []int64{heldAdminRoleID}).
			Return([]record.RolePermission{{RoleID: heldAdminRoleID, PermissionID: permManage}}, nil).Once()
		expectAuthServerPermissionsOn(database, ceilingLockTx)
		records := recordLoggedEvents(auditLogger)

		rr := httptest.NewRecorder()
		HandleRoleGroupAddPost(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodPost, "/api/v1/admin/roles/9/groups",
			api.AddRoleGroupRequest{GroupID: 7}, "authserver:manage-users", map[string]string{"id": "9"}))

		code, description := decodeErrorEnvelope(t, rr)
		assertManageScopeRequired(t, rr, rr.Code, code, description)
		require.Error(t, stub.BodyErr)
		require.Len(t, *records, 1)
		refusal := (*records)[0]
		assert.Equal(t, audit.EventAdministratorChangeRefused, refusal.event)
		assert.Equal(t, ceilingTarget, refusal.details["ceiling"])
		assert.Equal(t, targetKindGroup, refusal.details["target_kind"])
		assert.Equal(t, int64(7), refusal.details["target_id"])
		assert.Equal(t, []int64{heldAdminRoleID}, refusal.details["role_ids"])
		database.AssertExpectations(t)
	})

	t.Run("client target became administrative through a role under lock", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
			Return(&record.Client{ID: targetClientID, ClientIdentifier: "target-client"}, nil).Once()
		expectClientOrdinaryBeforeTx(database, targetClientID, false)

		stub := datamocks.ExpectRunInTransaction(database, ceilingLockTx)
		expectAdministratorsLock(database, ceilingLockTx)
		database.On("AcquireClientRow", mock.Anything, ceilingLockTx, targetClientID).Return(nil).Once()
		database.On("GetClientByID", mock.Anything, ceilingLockTx, targetClientID).
			Return(&record.Client{ID: targetClientID, ClientIdentifier: "target-client"}, nil).Once()
		database.On("GetClientPermissionsByClientID", mock.Anything, ceilingLockTx, targetClientID).Return([]record.ClientPermission{}, nil).Once()
		database.On("GetClientRolesByClientID", mock.Anything, ceilingLockTx, targetClientID).
			Return([]record.ClientRole{{ClientID: targetClientID, RoleID: heldAdminRoleID}}, nil).Once()
		database.On("GetClientGroupsByClientID", mock.Anything, ceilingLockTx, targetClientID).Return([]record.ClientGroup{}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, ceilingLockTx, []int64{heldAdminRoleID}).
			Return([]record.RolePermission{{RoleID: heldAdminRoleID, PermissionID: permManageClients}}, nil).Once()
		expectAuthServerPermissionsOn(database, ceilingLockTx)
		records := recordLoggedEvents(auditLogger)

		r := clientRequest(http.MethodDelete, "/api/v1/admin/clients/58", "", granularScopeOfClients)
		rr := httptest.NewRecorder()
		HandleClientDelete(database, auditLogger).ServeHTTP(rr, r)

		code, description := decodeErrorEnvelope(t, rr)
		assertManageScopeRequired(t, rr, rr.Code, code, description)
		require.Error(t, stub.BodyErr)
		require.Len(t, *records, 1)
		refusal := (*records)[0]
		assert.Equal(t, audit.EventAdministratorChangeRefused, refusal.event)
		assert.Equal(t, ceilingTarget, refusal.details["ceiling"])
		assert.Equal(t, targetKindClient, refusal.details["target_kind"])
		assert.Equal(t, targetClientID, refusal.details["target_id"])
		assert.Equal(t, []int64{heldAdminRoleID}, refusal.details["role_ids"])
		database.AssertExpectations(t)
	})

	t.Run("client target became administrative through a group's role under lock", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
			Return(&record.Client{ID: targetClientID, ClientIdentifier: "target-client"}, nil).Once()
		expectClientOrdinaryBeforeTx(database, targetClientID, false)

		stub := datamocks.ExpectRunInTransaction(database, ceilingLockTx)
		expectAdministratorsLock(database, ceilingLockTx)
		database.On("AcquireClientRow", mock.Anything, ceilingLockTx, targetClientID).Return(nil).Once()
		database.On("GetClientByID", mock.Anything, ceilingLockTx, targetClientID).
			Return(&record.Client{ID: targetClientID, ClientIdentifier: "target-client"}, nil).Once()
		database.On("GetClientPermissionsByClientID", mock.Anything, ceilingLockTx, targetClientID).Return([]record.ClientPermission{}, nil).Once()
		database.On("GetClientRolesByClientID", mock.Anything, ceilingLockTx, targetClientID).Return([]record.ClientRole{}, nil).Once()
		database.On("GetClientGroupsByClientID", mock.Anything, ceilingLockTx, targetClientID).
			Return([]record.ClientGroup{{ClientID: targetClientID, GroupID: heldAdminRoleGroupID}}, nil).Once()
		database.On("GetGroupPermissionsByGroupIDs", mock.Anything, ceilingLockTx, []int64{heldAdminRoleGroupID}).
			Return([]record.GroupPermission{}, nil).Once()
		database.On("GetGroupRolesByGroupIDs", mock.Anything, ceilingLockTx, []int64{heldAdminRoleGroupID}).
			Return([]record.GroupRole{{GroupID: heldAdminRoleGroupID, RoleID: heldGroupAdminRoleID}}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, ceilingLockTx, []int64{heldGroupAdminRoleID}).
			Return([]record.RolePermission{{RoleID: heldGroupAdminRoleID, PermissionID: permManageClients}}, nil).Once()
		expectAuthServerPermissionsOn(database, ceilingLockTx)
		records := recordLoggedEvents(auditLogger)

		r := clientRequest(http.MethodDelete, "/api/v1/admin/clients/58", "", granularScopeOfClients)
		rr := httptest.NewRecorder()
		HandleClientDelete(database, auditLogger).ServeHTTP(rr, r)

		code, description := decodeErrorEnvelope(t, rr)
		assertManageScopeRequired(t, rr, rr.Code, code, description)
		require.Error(t, stub.BodyErr)
		require.Len(t, *records, 1)
		refusal := (*records)[0]
		assert.Equal(t, audit.EventAdministratorChangeRefused, refusal.event)
		assert.Equal(t, ceilingTarget, refusal.details["ceiling"])
		assert.Equal(t, targetKindClient, refusal.details["target_kind"])
		assert.Equal(t, targetClientID, refusal.details["target_id"])
		assert.Equal(t, []int64{heldGroupAdminRoleID}, refusal.details["role_ids"])
		database.AssertExpectations(t)
	})
}

func TestCeilingUnderLock_ClientMembershipRoutes(t *testing.T) {
	t.Run("grant ceiling refused under lock on client membership routes", func(t *testing.T) {
		for _, change := range clientMembershipChanges {
			t.Run(change.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				change.expectReads(database, ordinaryGroupID, true)
				expectGroupPermissions(database, ordinaryGroupID)
				expectAuthServerPermissions(database)
				expectClientOrdinaryBeforeTx(database, ceilingClientMemberID, false)

				stub := datamocks.ExpectRunInTransaction(database, ceilingLockTx)
				expectAdministratorsLock(database, ceilingLockTx)
				switch change.name {
				case "PUT /clients/{id}/groups joining":
					database.On("GetClientByID", mock.Anything, ceilingLockTx, ceilingClientMemberID).
						Return(&record.Client{ID: ceilingClientMemberID, ClientIdentifier: "svc-58"}, nil).Once()
					database.On("GetClientGroupsByClientID", mock.Anything, ceilingLockTx, ceilingClientMemberID).
						Return([]record.ClientGroup{}, nil).Once()
					database.On("GetGroupsByIDs", mock.Anything, ceilingLockTx, []int64{ordinaryGroupID}).
						Return([]record.Group{{ID: ordinaryGroupID, GroupIdentifier: "g"}}, nil).Once()
				case "PUT /clients/{id}/groups leaving":
					database.On("GetClientByID", mock.Anything, ceilingLockTx, ceilingClientMemberID).
						Return(&record.Client{ID: ceilingClientMemberID, ClientIdentifier: "svc-58"}, nil).Once()
					database.On("GetClientGroupsByClientID", mock.Anything, ceilingLockTx, ceilingClientMemberID).
						Return([]record.ClientGroup{{ID: ceilingMembershipRowID, ClientID: ceilingClientMemberID, GroupID: ordinaryGroupID}}, nil).Once()
				case "POST /groups/{id}/client-members":
					database.On("GetGroupByID", mock.Anything, ceilingLockTx, ordinaryGroupID).
						Return(&record.Group{ID: ordinaryGroupID, GroupIdentifier: "g"}, nil).Once()
					database.On("GetClientByID", mock.Anything, ceilingLockTx, ceilingClientMemberID).
						Return(&record.Client{ID: ceilingClientMemberID, ClientIdentifier: "svc-58"}, nil).Once()
					database.On("GetClientGroupByClientIDAndGroupID", mock.Anything, ceilingLockTx, ceilingClientMemberID, ordinaryGroupID).
						Return((*record.ClientGroup)(nil), nil).Once()
				case "DELETE /groups/{id}/client-members/{clientId}":
					database.On("GetClientGroupByClientIDAndGroupID", mock.Anything, ceilingLockTx, ceilingClientMemberID, ordinaryGroupID).
						Return(&record.ClientGroup{ID: ceilingMembershipRowID, ClientID: ceilingClientMemberID, GroupID: ordinaryGroupID}, nil).Once()
					database.On("GetClientByID", mock.Anything, ceilingLockTx, ceilingClientMemberID).
						Return(&record.Client{ID: ceilingClientMemberID, ClientIdentifier: "svc-58"}, nil).Once()
				}
				database.On("GetGroupPermissionsByGroupIDs", mock.Anything, ceilingLockTx, []int64{ordinaryGroupID}).
					Return([]record.GroupPermission{{GroupID: ordinaryGroupID, PermissionID: permManage}}, nil).Once()
				database.On("GetGroupRolesByGroupIDs", mock.Anything, ceilingLockTx, []int64{ordinaryGroupID}).
					Return([]record.GroupRole{}, nil).Once()
				expectAuthServerPermissionsOn(database, ceilingLockTx)
				records := recordLoggedEvents(auditLogger)

				rr := change.serve(database, auditLogger, ordinaryGroupID, "authserver:manage-clients")

				code, description := decodeErrorEnvelope(t, rr)
				assertManageScopeRequired(t, rr, rr.Code, code, description)
				require.Error(t, stub.BodyErr)
				assert.Equal(t, "AcquireManagePermissionRow", firstCallOn(database, ceilingLockTx))
				assertNotAttemptedOnClientDatabase(t, database, "CreateClientGroup", "DeleteClientGroup")
				require.Len(t, *records, 1)
				refusal := (*records)[0]
				assert.Equal(t, audit.EventAdministratorChangeRefused, refusal.event)
				assert.Equal(t, ceilingGrant, refusal.details["ceiling"])
				assert.Equal(t, targetKindClient, refusal.details["target_kind"])
				assert.Equal(t, ceilingClientMemberID, refusal.details["target_id"])
				assert.Equal(t, []int64{ordinaryGroupID}, refusal.details["group_ids"])
				assert.Equal(t, []int64{permManage}, refusal.details["permission_ids"])
				database.AssertExpectations(t)
			})
		}
	})

	t.Run("target ceiling refused under lock when client becomes administrative", func(t *testing.T) {
		for _, change := range clientMembershipChanges {
			t.Run(change.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				change.expectReads(database, ordinaryGroupID, true)
				expectGroupPermissions(database, ordinaryGroupID)
				expectAuthServerPermissions(database)
				expectClientOrdinaryBeforeTx(database, ceilingClientMemberID, false)

				stub := datamocks.ExpectRunInTransaction(database, ceilingLockTx)
				expectAdministratorsLock(database, ceilingLockTx)
				// Reloaded client now has AdministrativeScopesAllowed = true.
				allowedClient := &record.Client{ID: ceilingClientMemberID, ClientIdentifier: "svc-58", AdministrativeScopesAllowed: true}
				switch change.name {
				case "PUT /clients/{id}/groups joining":
					database.On("GetClientByID", mock.Anything, ceilingLockTx, ceilingClientMemberID).Return(allowedClient, nil).Once()
					database.On("GetClientGroupsByClientID", mock.Anything, ceilingLockTx, ceilingClientMemberID).
						Return([]record.ClientGroup{}, nil).Once()
					database.On("GetGroupsByIDs", mock.Anything, ceilingLockTx, []int64{ordinaryGroupID}).
						Return([]record.Group{{ID: ordinaryGroupID, GroupIdentifier: "g"}}, nil).Once()
				case "PUT /clients/{id}/groups leaving":
					database.On("GetClientByID", mock.Anything, ceilingLockTx, ceilingClientMemberID).Return(allowedClient, nil).Once()
					database.On("GetClientGroupsByClientID", mock.Anything, ceilingLockTx, ceilingClientMemberID).
						Return([]record.ClientGroup{{ID: ceilingMembershipRowID, ClientID: ceilingClientMemberID, GroupID: ordinaryGroupID}}, nil).Once()
				case "POST /groups/{id}/client-members":
					database.On("GetGroupByID", mock.Anything, ceilingLockTx, ordinaryGroupID).
						Return(&record.Group{ID: ordinaryGroupID, GroupIdentifier: "g"}, nil).Once()
					database.On("GetClientByID", mock.Anything, ceilingLockTx, ceilingClientMemberID).Return(allowedClient, nil).Once()
					database.On("GetClientGroupByClientIDAndGroupID", mock.Anything, ceilingLockTx, ceilingClientMemberID, ordinaryGroupID).
						Return((*record.ClientGroup)(nil), nil).Once()
				case "DELETE /groups/{id}/client-members/{clientId}":
					database.On("GetClientGroupByClientIDAndGroupID", mock.Anything, ceilingLockTx, ceilingClientMemberID, ordinaryGroupID).
						Return(&record.ClientGroup{ID: ceilingMembershipRowID, ClientID: ceilingClientMemberID, GroupID: ordinaryGroupID}, nil).Once()
					database.On("GetClientByID", mock.Anything, ceilingLockTx, ceilingClientMemberID).Return(allowedClient, nil).Once()
				}
				expectGroupPermissionsOn(database, ceilingLockTx, ordinaryGroupID)
				expectAuthServerPermissionsOn(database, ceilingLockTx)
				records := recordLoggedEvents(auditLogger)

				rr := change.serve(database, auditLogger, ordinaryGroupID, "authserver:manage-clients")

				code, description := decodeErrorEnvelope(t, rr)
				assertManageScopeRequired(t, rr, rr.Code, code, description)
				require.Error(t, stub.BodyErr)
				assert.Equal(t, "AcquireManagePermissionRow", firstCallOn(database, ceilingLockTx))
				assertNotAttemptedOnClientDatabase(t, database, "CreateClientGroup", "DeleteClientGroup")
				require.Len(t, *records, 1)
				refusal := (*records)[0]
				assert.Equal(t, audit.EventAdministratorChangeRefused, refusal.event)
				assert.Equal(t, ceilingTarget, refusal.details["ceiling"])
				assert.Equal(t, targetKindClient, refusal.details["target_kind"])
				assert.Equal(t, ceilingClientMemberID, refusal.details["target_id"])
				assert.NotContains(t, refusal.details, "user_id")
				database.AssertExpectations(t)
			})
		}
	})

	t.Run("group client member add checks existing membership under lock", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		expectGroup(database, ordinaryGroupID)
		expectClientMember(database)
		database.On("GetClientGroupByClientIDAndGroupID", mock.Anything, (*sql.Tx)(nil), ceilingClientMemberID, ordinaryGroupID).
			Return((*record.ClientGroup)(nil), nil).Once()
		expectGroupPermissions(database, ordinaryGroupID)
		expectAuthServerPermissions(database)
		expectClientOrdinaryBeforeTx(database, ceilingClientMemberID, false)

		stub := datamocks.ExpectRunInTransaction(database, ceilingLockTx)
		expectAdministratorsLock(database, ceilingLockTx)
		database.On("GetGroupByID", mock.Anything, ceilingLockTx, ordinaryGroupID).
			Return(&record.Group{ID: ordinaryGroupID, GroupIdentifier: "g"}, nil).Once()
		database.On("GetClientByID", mock.Anything, ceilingLockTx, ceilingClientMemberID).
			Return(&record.Client{ID: ceilingClientMemberID, ClientIdentifier: "svc-58"}, nil).Once()
		database.On("GetClientGroupByClientIDAndGroupID", mock.Anything, ceilingLockTx, ceilingClientMemberID, ordinaryGroupID).
			Return(&record.ClientGroup{ID: ceilingMembershipRowID, ClientID: ceilingClientMemberID, GroupID: ordinaryGroupID}, nil).Once()

		r := membershipRequest(http.MethodPost, "/api/v1/admin/groups/8/client-members", `{"clientId":58}`, "authserver:manage-clients",
			map[string]string{"id": "8"})
		rr := httptest.NewRecorder()
		HandleGroupClientMemberAddPost(database, auditLogger).ServeHTTP(rr, r)

		assert.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
		code, _ := decodeErrorEnvelope(t, rr)
		assert.Equal(t, "handler.group_client_member.already_member", code)
		require.Error(t, stub.BodyErr)
		assert.Equal(t, "AcquireManagePermissionRow", firstCallOn(database, ceilingLockTx))
		assertNotAttemptedOnClientDatabase(t, database, "CreateClientGroup")
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		database.AssertExpectations(t)
	})

	t.Run("group client member delete reloads current row id under lock and detects already removed", func(t *testing.T) {
		const refreshedRowID = int64(999)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		expectGroup(database, ordinaryGroupID)
		expectClientMember(database)
		database.On("GetClientGroupByClientIDAndGroupID", mock.Anything, (*sql.Tx)(nil), ceilingClientMemberID, ordinaryGroupID).
			Return(&record.ClientGroup{ID: ceilingMembershipRowID, ClientID: ceilingClientMemberID, GroupID: ordinaryGroupID}, nil).Once()

		datamocks.ExpectRunInTransaction(database, ceilingLockTx)
		expectAdministratorsLock(database, ceilingLockTx)
		database.On("GetClientGroupByClientIDAndGroupID", mock.Anything, ceilingLockTx, ceilingClientMemberID, ordinaryGroupID).
			Return(&record.ClientGroup{ID: refreshedRowID, ClientID: ceilingClientMemberID, GroupID: ordinaryGroupID}, nil).Once()
		database.On("DeleteClientGroup", mock.Anything, ceilingLockTx, refreshedRowID).Return(nil).Once()
		expectGroupPermissionsOn(database, ceilingLockTx, ordinaryGroupID)
		expectAuthServerPermissionsOn(database, ceilingLockTx)
		auditLogger.On("Log", mock.Anything, audit.EventClientRemovedFromGroup, mock.Anything).Return().Once()

		r := membershipRequest(http.MethodDelete, "/api/v1/admin/groups/8/client-members/58", "", "authserver:manage",
			map[string]string{"id": "8", "clientId": "58"})
		rr := httptest.NewRecorder()
		HandleGroupClientMemberDelete(database, auditLogger).ServeHTTP(rr, r)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		database.AssertExpectations(t)
	})

	t.Run("group client member delete already removed under lock returns 400 with no audit event", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		expectGroup(database, ordinaryGroupID)
		expectClientMember(database)
		database.On("GetClientGroupByClientIDAndGroupID", mock.Anything, (*sql.Tx)(nil), ceilingClientMemberID, ordinaryGroupID).
			Return(&record.ClientGroup{ID: ceilingMembershipRowID, ClientID: ceilingClientMemberID, GroupID: ordinaryGroupID}, nil).Once()

		stub := datamocks.ExpectRunInTransaction(database, ceilingLockTx)
		expectAdministratorsLock(database, ceilingLockTx)
		database.On("GetClientGroupByClientIDAndGroupID", mock.Anything, ceilingLockTx, ceilingClientMemberID, ordinaryGroupID).
			Return((*record.ClientGroup)(nil), nil).Once()
		database.On("GetGroupByID", mock.Anything, ceilingLockTx, ordinaryGroupID).
			Return(&record.Group{ID: ordinaryGroupID, GroupIdentifier: "g"}, nil).Once()
		database.On("GetClientByID", mock.Anything, ceilingLockTx, ceilingClientMemberID).
			Return(&record.Client{ID: ceilingClientMemberID, ClientIdentifier: "svc-58"}, nil).Once()

		r := membershipRequest(http.MethodDelete, "/api/v1/admin/groups/8/client-members/58", "", "authserver:manage",
			map[string]string{"id": "8", "clientId": "58"})
		rr := httptest.NewRecorder()
		HandleGroupClientMemberDelete(database, auditLogger).ServeHTTP(rr, r)

		assert.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
		code, _ := decodeErrorEnvelope(t, rr)
		assert.Equal(t, "handler.group_client_member.not_member", code)
		require.Error(t, stub.BodyErr, "the transaction must roll back")
		assertNotAttemptedOnClientDatabase(t, database, "DeleteClientGroup")
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		database.AssertExpectations(t)
	})
}

// Profile, address, phone and email verification code writes take AcquireManagePermissionRow first
// and GetUserByIDForUpdate second on every caller's transaction, including authserver:manage
// (#1135 decisions 2-5). authserver:manage skips target-policy reads; narrower callers re-check
// the target ceiling on tx. A disappeared user rolls back and answers 404 NOT_FOUND for the three
// field saves and 409 CONCURRENT_UPDATE for verification-code issuance, lock and policy read errors
// fail closed with 500, and deadlock retries re-run locking, reads and decisions with attempt-local
// state.
func TestCeilingUnderLock_UserFieldAndVerificationCodeWrites(t *testing.T) {
	type userWriteSpec struct {
		name         string
		writeMethod  string
		auditEvent   string
		missingCode  int
		missingErr   string
		expectWrite  func(database *datamocks.Database, tx *sql.Tx)
		serve        func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder
		assertNoLeak func(t *testing.T, rr *httptest.ResponseRecorder)
	}

	specs := []userWriteSpec{
		{
			name:        "PUT /users/{id}/profile",
			writeMethod: "SetUserProfile",
			auditEvent:  audit.EventUpdatedUserProfile,
			missingCode: http.StatusNotFound,
			missingErr:  "NOT_FOUND",
			expectWrite: func(database *datamocks.Database, tx *sql.Tx) {
				database.On("SetUserProfile", mock.Anything, tx, mock.Anything, false).Return(nil).Once()
			},
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
				r := targetRequest(http.MethodPut, "/api/v1/admin/users/52/profile",
					`{"username":"","givenName":"Ann","middleName":"","familyName":"Lovelace","nickname":"","website":"","gender":"","dateOfBirth":"","zoneInfoCountryName":"","zoneInfo":"","locale":""}`, scope, map[string]string{"id": "52"})
				rr := httptest.NewRecorder()
				HandleUserProfilePut(database, accountvalidation.NewProfileValidator(database), auditLogger, &recordingAccountNotifier{}).ServeHTTP(rr, r)
				return rr
			},
		},
		{
			name:        "PUT /users/{id}/address",
			writeMethod: "SetUserAddress",
			auditEvent:  audit.EventUpdatedUserAddress,
			missingCode: http.StatusNotFound,
			missingErr:  "NOT_FOUND",
			expectWrite: func(database *datamocks.Database, tx *sql.Tx) {
				database.On("SetUserAddress", mock.Anything, tx, mock.Anything).Return(nil).Once()
			},
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
				r := targetRequest(http.MethodPut, "/api/v1/admin/users/52/address",
					`{"addressLine1":"1 Long Road","addressLine2":"","addressLocality":"","addressRegion":"","addressPostalCode":"","addressCountry":""}`, scope, map[string]string{"id": "52"})
				rr := httptest.NewRecorder()
				HandleUserAddressPut(database, accountvalidation.NewAddressValidator(), auditLogger).ServeHTTP(rr, r)
				return rr
			},
		},
		{
			name:        "PUT /users/{id}/phone",
			writeMethod: "SetUserPhone",
			auditEvent:  audit.EventUpdatedUserPhone,
			missingCode: http.StatusNotFound,
			missingErr:  "NOT_FOUND",
			expectWrite: func(database *datamocks.Database, tx *sql.Tx) {
				database.On("SetUserPhone", mock.Anything, tx, mock.Anything).Return(nil).Once()
			},
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
				r := targetRequest(http.MethodPut, "/api/v1/admin/users/52/phone",
					`{"phoneCountryUniqueId":"PRT_0","phoneNumber":"912 345 678","phoneNumberVerified":true}`, scope, map[string]string{"id": "52"})
				rr := httptest.NewRecorder()
				HandleUserPhonePut(database, accountvalidation.NewPhoneValidator(), auditLogger).ServeHTTP(rr, r)
				return rr
			},
		},
		{
			name:        "POST /users/{id}/email/verification-code",
			writeMethod: "TryIssueEmailVerificationCode",
			auditEvent:  audit.EventGeneratedEmailVerificationCode,
			missingCode: http.StatusConflict,
			missingErr:  "CONCURRENT_UPDATE",
			expectWrite: func(database *datamocks.Database, tx *sql.Tx) {
				database.On("TryIssueEmailVerificationCode", mock.Anything, tx, targetUserID, "target@example.com",
					mock.Anything, mock.Anything).Return(true, nil).Once()
			},
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
				r := targetRequest(http.MethodPost, "/api/v1/admin/users/52/email/verification-code",
					"", scope, map[string]string{"id": "52"})
				rr := httptest.NewRecorder()
				HandleUserEmailVerificationCodePost(database, auditLogger, testDataCipher).ServeHTTP(rr, r)
				return rr
			},
			assertNoLeak: func(t *testing.T, rr *httptest.ResponseRecorder) {
				assert.NotContains(t, rr.Body.String(), "verificationCode")
			},
		},
	}

	t.Run("authserver:manage takes lock and row lock on tx and skips policy reads", func(t *testing.T) {
		for _, spec := range specs {
			t.Run(spec.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				expectTargetUser(database, nil)
				datamocks.ExpectRunInTransaction(database, ceilingLockTx)
				expectAdministratorsLock(database, ceilingLockTx)
				database.On("GetUserByIDForUpdate", mock.Anything, ceilingLockTx, targetUserID).
					Return(&record.User{ID: targetUserID, Subject: "sub-52", Email: "target@example.com", Enabled: true}, nil).Once()
				spec.expectWrite(database, ceilingLockTx)
				auditLogger.On("Log", mock.Anything, spec.auditEvent, mock.Anything).Return().Once()

				rr := spec.serve(t, database, auditLogger, "authserver:manage")

				require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
				assert.Equal(t, []string{"AcquireManagePermissionRow", "GetUserByIDForUpdate", spec.writeMethod}, callsOn(database, ceilingLockTx))
				assertNotAttemptedOnClientDatabase(t, database, "GetUserPermissionsByUserID", "GetUserRolesByUserID", "GetUserGroupsByUserID")
				database.AssertExpectations(t)
				auditLogger.AssertExpectations(t)
			})
		}
	})

	t.Run("granular caller on ordinary user re-checks under lock and commits on tx", func(t *testing.T) {
		for _, spec := range specs {
			t.Run(spec.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				expectTargetUser(database, nil)
				expectHoldsNothing(database, targetUserID)
				datamocks.ExpectRunInTransaction(database, ceilingLockTx)
				expectAdministratorsLock(database, ceilingLockTx)
				database.On("GetUserByIDForUpdate", mock.Anything, ceilingLockTx, targetUserID).
					Return(&record.User{ID: targetUserID, Subject: "sub-52", Email: "target@example.com", Enabled: true}, nil).Once()
				expectHoldsNothingOn(database, ceilingLockTx, targetUserID)
				spec.expectWrite(database, ceilingLockTx)
				auditLogger.On("Log", mock.Anything, spec.auditEvent, mock.Anything).Return().Once()

				rr := spec.serve(t, database, auditLogger, granularScopeOfTarget)

				require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
				txCalls := callsOn(database, ceilingLockTx)
				require.GreaterOrEqual(t, len(txCalls), 3)
				assert.Equal(t, []string{"AcquireManagePermissionRow", "GetUserByIDForUpdate"}, txCalls[:2])
				assert.Equal(t, spec.writeMethod, txCalls[len(txCalls)-1])
				database.AssertExpectations(t)
				auditLogger.AssertExpectations(t)
			})
		}
	})

	t.Run("missing user under lock rolls back without audit", func(t *testing.T) {
		for _, spec := range specs {
			t.Run(spec.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				expectTargetUser(database, nil)
				expectHoldsNothing(database, targetUserID)
				stub := datamocks.ExpectRunInTransaction(database, ceilingLockTx)
				expectAdministratorsLock(database, ceilingLockTx)
				database.On("GetUserByIDForUpdate", mock.Anything, ceilingLockTx, targetUserID).
					Return((*record.User)(nil), nil).Once()

				rr := spec.serve(t, database, auditLogger, granularScopeOfTarget)

				require.Equal(t, spec.missingCode, rr.Code, rr.Body.String())
				code, _ := decodeErrorEnvelope(t, rr)
				assert.Equal(t, spec.missingErr, code)
				require.Error(t, stub.BodyErr, "the transaction must roll back when the user is gone")
				if spec.missingCode == http.StatusNotFound {
					require.ErrorIs(t, stub.BodyErr, errAccountGone)
				}
				if spec.assertNoLeak != nil {
					spec.assertNoLeak(t, rr)
				}
				assert.Equal(t, []string{"AcquireManagePermissionRow", "GetUserByIDForUpdate"}, callsOn(database, ceilingLockTx))
				assertNotAttemptedOnClientDatabase(t, database, spec.writeMethod)
				auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
				database.AssertExpectations(t)
			})
		}
	})

	t.Run("lock, row-read and tx policy failures fail closed with 500", func(t *testing.T) {
		failures := []struct {
			name   string
			expect func(database *datamocks.Database)
		}{
			{
				name: "AcquireManagePermissionRow fails",
				expect: func(database *datamocks.Database) {
					database.On("AcquireManagePermissionRow", mock.Anything, ceilingLockTx).
						Return(int64(0), errors.New("lock timeout")).Once()
				},
			},
			{
				name: "GetUserByIDForUpdate fails",
				expect: func(database *datamocks.Database) {
					expectAdministratorsLock(database, ceilingLockTx)
					database.On("GetUserByIDForUpdate", mock.Anything, ceilingLockTx, targetUserID).
						Return((*record.User)(nil), errors.New("row read failed")).Once()
				},
			},
			{
				name: "tx policy read fails",
				expect: func(database *datamocks.Database) {
					expectAdministratorsLock(database, ceilingLockTx)
					database.On("GetUserByIDForUpdate", mock.Anything, ceilingLockTx, targetUserID).
						Return(&record.User{ID: targetUserID, Subject: "sub-52", Email: "target@example.com", Enabled: true}, nil).Once()
					database.On("GetUserPermissionsByUserID", mock.Anything, ceilingLockTx, targetUserID).
						Return(nil, errors.New("policy read failed")).Once()
				},
			},
		}

		for _, spec := range specs {
			for _, f := range failures {
				t.Run(spec.name+"/"+f.name, func(t *testing.T) {
					database := datamocks.NewDatabase(t)
					auditLogger := handlersmocks.NewAuditLogger(t)

					expectTargetUser(database, nil)
					expectHoldsNothing(database, targetUserID)
					stub := datamocks.ExpectRunInTransaction(database, ceilingLockTx)
					f.expect(database)

					rr := spec.serve(t, database, auditLogger, granularScopeOfTarget)

					require.Equal(t, http.StatusInternalServerError, rr.Code, rr.Body.String())
					require.Error(t, stub.BodyErr)
					if spec.assertNoLeak != nil {
						spec.assertNoLeak(t, rr)
					}
					assertNotAttemptedOnClientDatabase(t, database, spec.writeMethod)
					auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
					database.AssertExpectations(t)
				})
			}
		}
	})

	t.Run("deadlock retry refuses on promotion and discards earlier attempt state", func(t *testing.T) {
		t.Run("profile retry sees promotion on second attempt", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			tx1, tx2 := &sql.Tx{}, &sql.Tx{}

			expectTargetUser(database, nil)
			expectHoldsNothing(database, targetUserID)
			database.On("RunInTransaction", mock.Anything, mock.Anything).
				Run(func(args mock.Arguments) {
					fn := args.Get(1).(func(*sql.Tx) error)
					require.NoError(t, fn(tx1))
				}).
				Return(func(_ context.Context, fn func(*sql.Tx) error) error {
					return fn(tx2)
				}).Once()

			// Attempt 1 succeeds up to commit deadlock.
			expectAdministratorsLock(database, tx1)
			database.On("GetUserByIDForUpdate", mock.Anything, tx1, targetUserID).
				Return(&record.User{ID: targetUserID, Subject: "sub-52", Email: "target@example.com"}, nil).Once()
			expectHoldsNothingOn(database, tx1, targetUserID)
			database.On("SetUserProfile", mock.Anything, tx1, mock.Anything, false).Return(nil).Once()

			// Attempt 2 sees user promoted to administrator.
			expectAdministratorsLock(database, tx2)
			database.On("GetUserByIDForUpdate", mock.Anything, tx2, targetUserID).
				Return(&record.User{ID: targetUserID, Subject: "sub-52", Email: "target@example.com"}, nil).Once()
			expectUserAdminDirectlyOn(database, tx2, targetUserID)
			records := recordLoggedEvents(auditLogger)

			r := targetRequest(http.MethodPut, "/api/v1/admin/users/52/profile",
				`{"username":"","givenName":"Ann","middleName":"","familyName":"Lovelace","nickname":"","website":"","gender":"","dateOfBirth":"","zoneInfoCountryName":"","zoneInfo":"","locale":""}`, granularScopeOfTarget, map[string]string{"id": "52"})
			rr := httptest.NewRecorder()
			HandleUserProfilePut(database, accountvalidation.NewProfileValidator(database), auditLogger, &recordingAccountNotifier{}).ServeHTTP(rr, r)

			code, description := decodeErrorEnvelope(t, rr)
			assertManageScopeRequired(t, rr, rr.Code, code, description)
			require.Len(t, *records, 1)
			assert.Equal(t, audit.EventAdministratorChangeRefused, (*records)[0].event)
			assert.Equal(t, []string{
				"AcquireManagePermissionRow", "GetUserByIDForUpdate",
				"GetUserPermissionsByUserID", "GetUserRolesByUserID", "GetUserGroupsByUserID",
				"GetResourceByResourceIdentifier", "GetPermissionsByResourceID",
			}, callsOn(database, tx2))
			database.AssertExpectations(t)
		})

		t.Run("profile retry returns the committed attempt's locked row", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			tx1, tx2 := &sql.Tx{}, &sql.Tx{}

			expectTargetUser(database, nil)
			database.On("RunInTransaction", mock.Anything, mock.Anything).
				Run(func(args mock.Arguments) {
					fn := args.Get(1).(func(*sql.Tx) error)
					require.NoError(t, fn(tx1))
				}).
				Return(func(_ context.Context, fn func(*sql.Tx) error) error {
					return fn(tx2)
				}).Once()

			expectAdministratorsLock(database, tx1)
			database.On("GetUserByIDForUpdate", mock.Anything, tx1, targetUserID).
				Return(&record.User{ID: targetUserID, Subject: "sub-52", PageLanguage: "fr"}, nil).Once()
			database.On("SetUserProfile", mock.Anything, tx1, mock.Anything, false).Return(nil).Once()

			expectAdministratorsLock(database, tx2)
			database.On("GetUserByIDForUpdate", mock.Anything, tx2, targetUserID).
				Return(&record.User{ID: targetUserID, Subject: "sub-52", PageLanguage: "de"}, nil).Once()
			database.On("SetUserProfile", mock.Anything, tx2, mock.Anything, false).Return(nil).Once()
			auditLogger.On("Log", mock.Anything, audit.EventUpdatedUserProfile, mock.Anything).Return().Once()

			r := targetRequest(http.MethodPut, "/api/v1/admin/users/52/profile",
				`{"username":"","givenName":"Ann","middleName":"","familyName":"Lovelace","nickname":"","website":"","gender":"","dateOfBirth":"","zoneInfoCountryName":"","zoneInfo":"","locale":""}`, "authserver:manage", map[string]string{"id": "52"})
			rr := httptest.NewRecorder()
			HandleUserProfilePut(database, accountvalidation.NewProfileValidator(database), auditLogger, &recordingAccountNotifier{}).ServeHTTP(rr, r)

			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			var body api.UpdateUserResponse
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
			assert.Equal(t, "de", body.User.PageLanguage)
			assert.Equal(t, []string{"AcquireManagePermissionRow", "GetUserByIDForUpdate", "SetUserProfile"}, callsOn(database, tx2))
			database.AssertExpectations(t)
		})

		t.Run("verification-code retry sees promotion on second attempt and discloses no code", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			tx1, tx2 := &sql.Tx{}, &sql.Tx{}

			expectTargetUser(database, nil)
			expectHoldsNothing(database, targetUserID)
			database.On("RunInTransaction", mock.Anything, mock.Anything).
				Run(func(args mock.Arguments) {
					fn := args.Get(1).(func(*sql.Tx) error)
					require.NoError(t, fn(tx1))
				}).
				Return(func(_ context.Context, fn func(*sql.Tx) error) error {
					return fn(tx2)
				}).Once()

			expectAdministratorsLock(database, tx1)
			database.On("GetUserByIDForUpdate", mock.Anything, tx1, targetUserID).
				Return(&record.User{ID: targetUserID, Subject: "sub-52", Email: "target@example.com"}, nil).Once()
			expectHoldsNothingOn(database, tx1, targetUserID)
			database.On("TryIssueEmailVerificationCode", mock.Anything, tx1, targetUserID, "target@example.com",
				mock.Anything, mock.Anything).Return(true, nil).Once()

			expectAdministratorsLock(database, tx2)
			database.On("GetUserByIDForUpdate", mock.Anything, tx2, targetUserID).
				Return(&record.User{ID: targetUserID, Subject: "sub-52", Email: "target@example.com"}, nil).Once()
			expectUserAdminDirectlyOn(database, tx2, targetUserID)
			records := recordLoggedEvents(auditLogger)

			r := targetRequest(http.MethodPost, "/api/v1/admin/users/52/email/verification-code",
				"", granularScopeOfTarget, map[string]string{"id": "52"})
			rr := httptest.NewRecorder()
			HandleUserEmailVerificationCodePost(database, auditLogger, testDataCipher).ServeHTTP(rr, r)

			code, description := decodeErrorEnvelope(t, rr)
			assertManageScopeRequired(t, rr, rr.Code, code, description)
			assert.NotContains(t, rr.Body.String(), "verificationCode")
			require.Len(t, *records, 1)
			assert.Equal(t, audit.EventAdministratorChangeRefused, (*records)[0].event)
			assert.Equal(t, []string{
				"AcquireManagePermissionRow", "GetUserByIDForUpdate",
				"GetUserPermissionsByUserID", "GetUserRolesByUserID", "GetUserGroupsByUserID",
				"GetResourceByResourceIdentifier", "GetPermissionsByResourceID",
			}, callsOn(database, tx2))
			database.AssertExpectations(t)
		})
	})
}

// User attribute creation, update and deletion and profile picture upload and removal take
// AcquireManagePermissionRow as their transaction's first statement for every caller, including
// authserver:manage, with no parent user-row lock (#1135 decisions 2-4). Narrower callers re-check
// the owning user's target ceiling on tx (including updates and deletes addressed by attribute ID);
// authserver:manage skips target-policy reads. Profile picture upload decides create vs replace on
// tx, lock/read/policy failures fail closed with 500, and deadlock retries re-run with
// attempt-local state.
func TestCeilingUnderLock_UserAttributesAndProfilePictures(t *testing.T) {
	servePictureUpload := func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
		t.Helper()
		r, err := createMultipartRequest(http.MethodPost, "/api/v1/admin/users/52/profile-picture", "picture", createTestPNG(100, 100))
		require.NoError(t, err)
		r.SetPathValue("id", "52")
		if scope != "" {
			r = setTokenContextWithClaims(r, map[string]interface{}{"scope": scope, "sub": grantCaller})
		}
		rr := httptest.NewRecorder()
		HandleUserProfilePicturePost(database, auditLogger, testBaseURL, testMaxUploadBytes).ServeHTTP(rr, r)
		return rr
	}

	type childWriteSpec struct {
		name                 string
		expectPreReads       func(database *datamocks.Database)
		expectTxBeforePolicy func(database *datamocks.Database, tx *sql.Tx)
		expectAdminUnderLock func(database *datamocks.Database)
		wantRoleIDs          []int64
		forbiddenCalls       []string
		wantStatus           int
		auditEvent           string
		expectTxOps          func(database *datamocks.Database, tx *sql.Tx)
		wantManageTxCalls    []string
		wantGranularTail     []string
		serve                func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder
	}

	specs := []childWriteSpec{
		{
			name:           "POST /user-attributes",
			expectPreReads: func(database *datamocks.Database) { expectTargetUser(database, nil) },
			forbiddenCalls: []string{"CreateUserAttribute"},
			wantStatus:     http.StatusCreated,
			auditEvent:     audit.EventAddedUserAttribute,
			expectTxOps: func(database *datamocks.Database, tx *sql.Tx) {
				database.On("CreateUserAttribute", mock.Anything, tx, mock.MatchedBy(func(attr *record.UserAttribute) bool {
					return attr.UserID == targetUserID && attr.Key == "tier" && attr.Value == "gold"
				})).Run(func(args mock.Arguments) {
					args.Get(2).(*record.UserAttribute).ID = 701
				}).Return(nil).Once()
			},
			wantManageTxCalls: []string{"AcquireManagePermissionRow", "CreateUserAttribute"},
			wantGranularTail:  []string{"CreateUserAttribute"},
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
				r := targetRequest(http.MethodPost, "/api/v1/admin/user-attributes",
					`{"userId":52,"key":"tier","value":"gold"}`, scope, nil)
				rr := httptest.NewRecorder()
				HandleUserAttributeCreatePost(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, r)
				return rr
			},
		},
		{
			name: "PUT /user-attributes/{id}",
			expectPreReads: func(database *datamocks.Database) {
				database.On("GetUserAttributeByID", mock.Anything, (*sql.Tx)(nil), targetAttributeID).
					Return(&record.UserAttribute{ID: targetAttributeID, UserID: targetUserID, Key: "tier", Value: "gold"}, nil).Once()
			},
			expectAdminUnderLock: func(database *datamocks.Database) {
				database.On("GetUserPermissionsByUserID", mock.Anything, ceilingLockTx, targetUserID).Return([]record.UserPermission{}, nil).Once()
				database.On("GetUserRolesByUserID", mock.Anything, ceilingLockTx, targetUserID).Return([]record.UserRole{}, nil).Once()
				database.On("GetUserGroupsByUserID", mock.Anything, ceilingLockTx, targetUserID).
					Return([]record.UserGroup{{UserID: targetUserID, GroupID: heldAdminGroupID}}, nil).Once()
				database.On("GetGroupPermissionsByGroupIDs", mock.Anything, ceilingLockTx, []int64{heldAdminGroupID}).
					Return([]record.GroupPermission{{GroupID: heldAdminGroupID, PermissionID: permManage}}, nil).Once()
				database.On("GetGroupRolesByGroupIDs", mock.Anything, ceilingLockTx, []int64{heldAdminGroupID}).
					Return([]record.GroupRole{}, nil).Once()
				expectAuthServerPermissionsOn(database, ceilingLockTx)
			},
			forbiddenCalls: []string{"UpdateUserAttribute"},
			wantStatus:     http.StatusOK,
			auditEvent:     audit.EventUpdatedUserAttribute,
			expectTxOps: func(database *datamocks.Database, tx *sql.Tx) {
				database.On("UpdateUserAttribute", mock.Anything, tx, mock.MatchedBy(func(attr *record.UserAttribute) bool {
					return attr.ID == targetAttributeID && attr.UserID == targetUserID && attr.Key == "tier" && attr.Value == "platinum"
				})).Return(nil).Once()
			},
			wantManageTxCalls: []string{"AcquireManagePermissionRow", "UpdateUserAttribute"},
			wantGranularTail:  []string{"UpdateUserAttribute"},
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
				r := targetRequest(http.MethodPut, "/api/v1/admin/user-attributes/90",
					`{"key":"tier","value":"platinum","includeInIdToken":false,"includeInAccessToken":false}`, scope, map[string]string{"id": "90"})
				rr := httptest.NewRecorder()
				HandleUserAttributeUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, r)
				return rr
			},
		},
		{
			name: "DELETE /user-attributes/{id}",
			expectPreReads: func(database *datamocks.Database) {
				database.On("GetUserAttributeByID", mock.Anything, (*sql.Tx)(nil), targetAttributeID).
					Return(&record.UserAttribute{ID: targetAttributeID, UserID: targetUserID, Key: "tier"}, nil).Once()
			},
			expectAdminUnderLock: func(database *datamocks.Database) {
				database.On("GetUserPermissionsByUserID", mock.Anything, ceilingLockTx, targetUserID).Return([]record.UserPermission{}, nil).Once()
				database.On("GetUserRolesByUserID", mock.Anything, ceilingLockTx, targetUserID).
					Return([]record.UserRole{{UserID: targetUserID, RoleID: heldAdminRoleID}}, nil).Once()
				database.On("GetUserGroupsByUserID", mock.Anything, ceilingLockTx, targetUserID).Return([]record.UserGroup{}, nil).Once()
				database.On("GetRolePermissionsByRoleIDs", mock.Anything, ceilingLockTx, []int64{heldAdminRoleID}).
					Return([]record.RolePermission{{RoleID: heldAdminRoleID, PermissionID: permAdminRead}}, nil).Once()
				expectAuthServerPermissionsOn(database, ceilingLockTx)
			},
			wantRoleIDs:    []int64{heldAdminRoleID},
			forbiddenCalls: []string{"DeleteUserAttribute"},
			wantStatus:     http.StatusOK,
			auditEvent:     audit.EventDeleteUserAttribute,
			expectTxOps: func(database *datamocks.Database, tx *sql.Tx) {
				database.On("DeleteUserAttribute", mock.Anything, tx, targetAttributeID).Return(nil).Once()
			},
			wantManageTxCalls: []string{"AcquireManagePermissionRow", "DeleteUserAttribute"},
			wantGranularTail:  []string{"DeleteUserAttribute"},
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
				r := targetRequest(http.MethodDelete, "/api/v1/admin/user-attributes/90",
					"", scope, map[string]string{"id": "90"})
				rr := httptest.NewRecorder()
				HandleUserAttributeDelete(database, auditLogger).ServeHTTP(rr, r)
				return rr
			},
		},
		{
			name:           "POST /users/{id}/profile-picture (create)",
			expectPreReads: func(database *datamocks.Database) { expectTargetUser(database, nil) },
			expectAdminUnderLock: func(database *datamocks.Database) {
				database.On("GetUserPermissionsByUserID", mock.Anything, ceilingLockTx, targetUserID).Return([]record.UserPermission{}, nil).Once()
				database.On("GetUserRolesByUserID", mock.Anything, ceilingLockTx, targetUserID).Return([]record.UserRole{}, nil).Once()
				database.On("GetUserGroupsByUserID", mock.Anything, ceilingLockTx, targetUserID).
					Return([]record.UserGroup{{UserID: targetUserID, GroupID: heldAdminRoleGroupID}}, nil).Once()
				database.On("GetGroupPermissionsByGroupIDs", mock.Anything, ceilingLockTx, []int64{heldAdminRoleGroupID}).
					Return([]record.GroupPermission{}, nil).Once()
				database.On("GetGroupRolesByGroupIDs", mock.Anything, ceilingLockTx, []int64{heldAdminRoleGroupID}).
					Return([]record.GroupRole{{GroupID: heldAdminRoleGroupID, RoleID: heldGroupAdminRoleID}}, nil).Once()
				database.On("GetRolePermissionsByRoleIDs", mock.Anything, ceilingLockTx, []int64{heldGroupAdminRoleID}).
					Return([]record.RolePermission{{RoleID: heldGroupAdminRoleID, PermissionID: permManage}}, nil).Once()
				expectAuthServerPermissionsOn(database, ceilingLockTx)
			},
			wantRoleIDs:    []int64{heldGroupAdminRoleID},
			forbiddenCalls: []string{"GetUserProfilePictureByUserID", "CreateUserProfilePicture", "UpdateUserProfilePicture"},
			wantStatus:     http.StatusOK,
			auditEvent:     audit.EventUpdatedUserProfilePicture,
			expectTxOps: func(database *datamocks.Database, tx *sql.Tx) {
				database.On("GetUserProfilePictureByUserID", mock.Anything, tx, targetUserID).Return(nil, nil).Once()
				database.On("CreateUserProfilePicture", mock.Anything, tx, mock.MatchedBy(func(pp *record.UserProfilePicture) bool {
					return pp.UserID == targetUserID && pp.ContentType == "image/png"
				})).Return(nil).Once()
			},
			wantManageTxCalls: []string{"AcquireManagePermissionRow", "GetUserProfilePictureByUserID", "CreateUserProfilePicture"},
			wantGranularTail:  []string{"GetUserProfilePictureByUserID", "CreateUserProfilePicture"},
			serve:             servePictureUpload,
		},
		{
			name:           "POST /users/{id}/profile-picture (replace)",
			expectPreReads: func(database *datamocks.Database) { expectTargetUser(database, nil) },
			forbiddenCalls: []string{"GetUserProfilePictureByUserID", "CreateUserProfilePicture", "UpdateUserProfilePicture"},
			wantStatus:     http.StatusOK,
			auditEvent:     audit.EventUpdatedUserProfilePicture,
			expectTxOps: func(database *datamocks.Database, tx *sql.Tx) {
				database.On("GetUserProfilePictureByUserID", mock.Anything, tx, targetUserID).
					Return(&record.UserProfilePicture{ID: 88, UserID: targetUserID, ContentType: "image/jpeg"}, nil).Once()
				database.On("UpdateUserProfilePicture", mock.Anything, tx, mock.MatchedBy(func(pp *record.UserProfilePicture) bool {
					return pp.ID == 88 && pp.UserID == targetUserID && pp.ContentType == "image/png"
				})).Return(nil).Once()
			},
			wantManageTxCalls: []string{"AcquireManagePermissionRow", "GetUserProfilePictureByUserID", "UpdateUserProfilePicture"},
			wantGranularTail:  []string{"GetUserProfilePictureByUserID", "UpdateUserProfilePicture"},
			serve:             servePictureUpload,
		},
		{
			name:           "DELETE /users/{id}/profile-picture",
			expectPreReads: func(database *datamocks.Database) { expectTargetUser(database, nil) },
			forbiddenCalls: []string{"DeleteUserProfilePicture"},
			wantStatus:     http.StatusOK,
			auditEvent:     audit.EventDeletedUserProfilePicture,
			expectTxOps: func(database *datamocks.Database, tx *sql.Tx) {
				database.On("DeleteUserProfilePicture", mock.Anything, tx, targetUserID).Return(nil).Once()
			},
			wantManageTxCalls: []string{"AcquireManagePermissionRow", "DeleteUserProfilePicture"},
			wantGranularTail:  []string{"DeleteUserProfilePicture"},
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
				r := targetRequest(http.MethodDelete, "/api/v1/admin/users/52/profile-picture",
					"", scope, map[string]string{"id": "52"})
				rr := httptest.NewRecorder()
				HandleUserProfilePictureDelete(database, auditLogger).ServeHTTP(rr, r)
				return rr
			},
		},
	}

	t.Run("refused under lock when user becomes administrator", func(t *testing.T) {
		for _, spec := range specs {
			if spec.name == "POST /users/{id}/profile-picture (replace)" {
				continue
			}
			t.Run(spec.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				spec.expectPreReads(database)
				expectHoldsNothing(database, targetUserID)

				stub := datamocks.ExpectRunInTransaction(database, ceilingLockTx)
				expectAdministratorsLock(database, ceilingLockTx)
				if spec.expectTxBeforePolicy != nil {
					spec.expectTxBeforePolicy(database, ceilingLockTx)
				}
				if spec.expectAdminUnderLock != nil {
					spec.expectAdminUnderLock(database)
				} else {
					expectUserAdminDirectlyOn(database, ceilingLockTx, targetUserID)
				}
				records := recordLoggedEvents(auditLogger)

				rr := spec.serve(t, database, auditLogger, granularScopeOfTarget)

				code, description := decodeErrorEnvelope(t, rr)
				assertManageScopeRequired(t, rr, rr.Code, code, description)
				require.Error(t, stub.BodyErr, "the transaction must roll back")
				assert.Equal(t, "AcquireManagePermissionRow", firstCallOn(database, ceilingLockTx))
				assertNotAttemptedOnClientDatabase(t, database, append([]string{"GetUserByIDForUpdate"}, spec.forbiddenCalls...)...)
				require.Len(t, *records, 1)
				refusal := (*records)[0]
				assert.Equal(t, audit.EventAdministratorChangeRefused, refusal.event)
				assert.Equal(t, grantCaller, refusal.details["logged_in_user"])
				assert.Contains(t, refusal.details, "method")
				assert.Contains(t, refusal.details, "route")
				assert.Equal(t, ceilingTarget, refusal.details["ceiling"])
				assert.Equal(t, targetKindUser, refusal.details["target_kind"])
				assert.Equal(t, targetUserID, refusal.details["target_id"])
				assert.Equal(t, targetUserID, refusal.details["user_id"])
				if len(spec.wantRoleIDs) > 0 {
					assert.Equal(t, spec.wantRoleIDs, refusal.details["role_ids"])
				}
				database.AssertExpectations(t)
			})
		}
	})

	t.Run("authserver:manage takes lock on tx, skips policy reads, and commits on tx", func(t *testing.T) {
		for _, spec := range specs {
			t.Run(spec.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				spec.expectPreReads(database)
				datamocks.ExpectRunInTransaction(database, ceilingLockTx)
				expectAdministratorsLock(database, ceilingLockTx)
				if spec.expectTxBeforePolicy != nil {
					spec.expectTxBeforePolicy(database, ceilingLockTx)
				}
				spec.expectTxOps(database, ceilingLockTx)
				auditLogger.On("Log", mock.Anything, spec.auditEvent, mock.Anything).Return().Once()

				rr := spec.serve(t, database, auditLogger, "authserver:manage")

				require.Equal(t, spec.wantStatus, rr.Code, rr.Body.String())
				assert.Equal(t, spec.wantManageTxCalls, callsOn(database, ceilingLockTx))
				assertNotAttemptedOnClientDatabase(t, database,
					"GetUserByIDForUpdate", "GetUserPermissionsByUserID", "GetUserRolesByUserID", "GetUserGroupsByUserID")
				database.AssertExpectations(t)
				auditLogger.AssertExpectations(t)
			})
		}
	})

	t.Run("granular caller on ordinary user re-checks under lock and commits on tx", func(t *testing.T) {
		for _, spec := range specs {
			t.Run(spec.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				spec.expectPreReads(database)
				expectHoldsNothing(database, targetUserID)
				datamocks.ExpectRunInTransaction(database, ceilingLockTx)
				expectAdministratorsLock(database, ceilingLockTx)
				expectHoldsNothingOn(database, ceilingLockTx, targetUserID)
				spec.expectTxOps(database, ceilingLockTx)
				auditLogger.On("Log", mock.Anything, spec.auditEvent, mock.Anything).Return().Once()

				rr := spec.serve(t, database, auditLogger, granularScopeOfTarget)

				require.Equal(t, spec.wantStatus, rr.Code, rr.Body.String())
				txCalls := callsOn(database, ceilingLockTx)
				require.GreaterOrEqual(t, len(txCalls), 1+len(spec.wantGranularTail))
				assert.Equal(t, "AcquireManagePermissionRow", txCalls[0])
				assert.Equal(t, spec.wantGranularTail, txCalls[len(txCalls)-len(spec.wantGranularTail):])
				assertNotAttemptedOnClientDatabase(t, database, "GetUserByIDForUpdate")
				database.AssertExpectations(t)
				auditLogger.AssertExpectations(t)
			})
		}
	})

	t.Run("lock, tx policy read and picture read failures fail closed with 500", func(t *testing.T) {
		failures := []struct {
			name   string
			expect func(database *datamocks.Database)
		}{
			{
				name: "AcquireManagePermissionRow fails",
				expect: func(database *datamocks.Database) {
					database.On("AcquireManagePermissionRow", mock.Anything, ceilingLockTx).
						Return(int64(0), errors.New("lock timeout")).Once()
				},
			},
			{
				name: "tx policy read fails",
				expect: func(database *datamocks.Database) {
					expectAdministratorsLock(database, ceilingLockTx)
					database.On("GetUserPermissionsByUserID", mock.Anything, ceilingLockTx, targetUserID).
						Return(nil, errors.New("policy read failed")).Once()
				},
			},
		}

		for _, spec := range specs {
			if spec.name == "POST /users/{id}/profile-picture (replace)" {
				continue
			}
			for _, f := range failures {
				t.Run(spec.name+"/"+f.name, func(t *testing.T) {
					database := datamocks.NewDatabase(t)
					auditLogger := handlersmocks.NewAuditLogger(t)

					spec.expectPreReads(database)
					expectHoldsNothing(database, targetUserID)
					stub := datamocks.ExpectRunInTransaction(database, ceilingLockTx)
					f.expect(database)

					rr := spec.serve(t, database, auditLogger, granularScopeOfTarget)

					require.Equal(t, http.StatusInternalServerError, rr.Code, rr.Body.String())
					require.Error(t, stub.BodyErr)
					assertNotAttemptedOnClientDatabase(t, database, spec.forbiddenCalls...)
					auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
					database.AssertExpectations(t)
				})
			}
		}

		t.Run("POST /users/{id}/profile-picture/GetUserProfilePictureByUserID fails on tx", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			expectTargetUser(database, nil)
			expectHoldsNothing(database, targetUserID)
			stub := datamocks.ExpectRunInTransaction(database, ceilingLockTx)
			expectAdministratorsLock(database, ceilingLockTx)
			expectHoldsNothingOn(database, ceilingLockTx, targetUserID)
			database.On("GetUserProfilePictureByUserID", mock.Anything, ceilingLockTx, targetUserID).
				Return((*record.UserProfilePicture)(nil), errors.New("picture read failed")).Once()

			rr := servePictureUpload(t, database, auditLogger, granularScopeOfTarget)

			require.Equal(t, http.StatusInternalServerError, rr.Code, rr.Body.String())
			require.Error(t, stub.BodyErr)
			assertNotAttemptedOnClientDatabase(t, database, "CreateUserProfilePicture", "UpdateUserProfilePicture")
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
			database.AssertExpectations(t)
		})
	})

	t.Run("deadlock retry refuses on promotion and re-decides with attempt-local state", func(t *testing.T) {
		t.Run("attribute create retry returns committed attempt ID", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			tx1, tx2 := &sql.Tx{}, &sql.Tx{}

			expectTargetUser(database, nil)
			database.On("RunInTransaction", mock.Anything, mock.Anything).
				Run(func(args mock.Arguments) {
					fn := args.Get(1).(func(*sql.Tx) error)
					require.NoError(t, fn(tx1))
				}).
				Return(func(_ context.Context, fn func(*sql.Tx) error) error {
					return fn(tx2)
				}).Once()

			expectAdministratorsLock(database, tx1)
			database.On("CreateUserAttribute", mock.Anything, tx1, mock.Anything).
				Run(func(args mock.Arguments) {
					args.Get(2).(*record.UserAttribute).ID = 701
				}).Return(nil).Once()

			expectAdministratorsLock(database, tx2)
			database.On("CreateUserAttribute", mock.Anything, tx2, mock.MatchedBy(func(attr *record.UserAttribute) bool {
				return attr.ID == 0 && attr.UserID == targetUserID && attr.Key == "tier" && attr.Value == "gold"
			})).Run(func(args mock.Arguments) {
				args.Get(2).(*record.UserAttribute).ID = 702
			}).Return(nil).Once()

			auditLogger.On("Log", mock.Anything, audit.EventAddedUserAttribute, mock.MatchedBy(func(details map[string]interface{}) bool {
				return details["user_id"] == targetUserID && details["user_attribute_id"] == int64(702)
			})).Return().Once()

			r := targetRequest(http.MethodPost, "/api/v1/admin/user-attributes",
				`{"userId":52,"key":"tier","value":"gold"}`, "authserver:manage", nil)
			rr := httptest.NewRecorder()
			HandleUserAttributeCreatePost(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, r)

			require.Equal(t, http.StatusCreated, rr.Code, rr.Body.String())
			var body api.CreateUserAttributeResponse
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
			assert.Equal(t, int64(702), body.Attribute.ID)
			assert.Equal(t, []string{"AcquireManagePermissionRow", "CreateUserAttribute"}, callsOn(database, tx2))
			database.AssertExpectations(t)
			auditLogger.AssertExpectations(t)
		})

		t.Run("attribute update retry refuses when user promoted on second attempt", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			tx1, tx2 := &sql.Tx{}, &sql.Tx{}

			database.On("GetUserAttributeByID", mock.Anything, (*sql.Tx)(nil), targetAttributeID).
				Return(&record.UserAttribute{ID: targetAttributeID, UserID: targetUserID, Key: "tier", Value: "gold"}, nil).Once()
			expectHoldsNothing(database, targetUserID)
			database.On("RunInTransaction", mock.Anything, mock.Anything).
				Run(func(args mock.Arguments) {
					fn := args.Get(1).(func(*sql.Tx) error)
					require.NoError(t, fn(tx1))
				}).
				Return(func(_ context.Context, fn func(*sql.Tx) error) error {
					return fn(tx2)
				}).Once()

			expectAdministratorsLock(database, tx1)
			expectHoldsNothingOn(database, tx1, targetUserID)
			database.On("UpdateUserAttribute", mock.Anything, tx1, mock.Anything).Return(nil).Once()

			expectAdministratorsLock(database, tx2)
			expectUserAdminDirectlyOn(database, tx2, targetUserID)
			records := recordLoggedEvents(auditLogger)

			r := targetRequest(http.MethodPut, "/api/v1/admin/user-attributes/90",
				`{"key":"tier","value":"platinum","includeInIdToken":false,"includeInAccessToken":false}`, granularScopeOfTarget, map[string]string{"id": "90"})
			rr := httptest.NewRecorder()
			HandleUserAttributeUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, r)

			code, description := decodeErrorEnvelope(t, rr)
			assertManageScopeRequired(t, rr, rr.Code, code, description)
			require.Len(t, *records, 1)
			assert.Equal(t, audit.EventAdministratorChangeRefused, (*records)[0].event)
			assert.Equal(t, []string{
				"AcquireManagePermissionRow", "GetUserPermissionsByUserID", "GetUserRolesByUserID",
				"GetUserGroupsByUserID", "GetResourceByResourceIdentifier", "GetPermissionsByResourceID",
			}, callsOn(database, tx2))
			database.AssertExpectations(t)
		})

		t.Run("picture upload retry switches from create to replace on second attempt", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			tx1, tx2 := &sql.Tx{}, &sql.Tx{}

			expectTargetUser(database, nil)
			database.On("RunInTransaction", mock.Anything, mock.Anything).
				Run(func(args mock.Arguments) {
					fn := args.Get(1).(func(*sql.Tx) error)
					require.NoError(t, fn(tx1))
				}).
				Return(func(_ context.Context, fn func(*sql.Tx) error) error {
					return fn(tx2)
				}).Once()

			// Attempt 1 sees no picture and creates.
			expectAdministratorsLock(database, tx1)
			database.On("GetUserProfilePictureByUserID", mock.Anything, tx1, targetUserID).Return(nil, nil).Once()
			database.On("CreateUserProfilePicture", mock.Anything, tx1, mock.Anything).Return(nil).Once()

			// Attempt 2 sees a picture committed meanwhile and replaces it.
			expectAdministratorsLock(database, tx2)
			database.On("GetUserProfilePictureByUserID", mock.Anything, tx2, targetUserID).
				Return(&record.UserProfilePicture{ID: 88, UserID: targetUserID, ContentType: "image/jpeg"}, nil).Once()
			database.On("UpdateUserProfilePicture", mock.Anything, tx2, mock.MatchedBy(func(pp *record.UserProfilePicture) bool {
				return pp.ID == 88 && pp.UserID == targetUserID && pp.ContentType == "image/png"
			})).Return(nil).Once()

			auditLogger.On("Log", mock.Anything, audit.EventUpdatedUserProfilePicture, mock.Anything).Return().Once()

			rr := servePictureUpload(t, database, auditLogger, "authserver:manage")

			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			assert.Equal(t, []string{"AcquireManagePermissionRow", "GetUserProfilePictureByUserID", "CreateUserProfilePicture"}, callsOn(database, tx1))
			assert.Equal(t, []string{"AcquireManagePermissionRow", "GetUserProfilePictureByUserID", "UpdateUserProfilePicture"}, callsOn(database, tx2))
			database.AssertExpectations(t)
			auditLogger.AssertExpectations(t)
		})

		t.Run("picture upload retry refuses when user promoted on second attempt", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			tx1, tx2 := &sql.Tx{}, &sql.Tx{}

			expectTargetUser(database, nil)
			expectHoldsNothing(database, targetUserID)
			database.On("RunInTransaction", mock.Anything, mock.Anything).
				Run(func(args mock.Arguments) {
					fn := args.Get(1).(func(*sql.Tx) error)
					require.NoError(t, fn(tx1))
				}).
				Return(func(_ context.Context, fn func(*sql.Tx) error) error {
					return fn(tx2)
				}).Once()

			expectAdministratorsLock(database, tx1)
			expectHoldsNothingOn(database, tx1, targetUserID)
			database.On("GetUserProfilePictureByUserID", mock.Anything, tx1, targetUserID).Return(nil, nil).Once()
			database.On("CreateUserProfilePicture", mock.Anything, tx1, mock.Anything).Return(nil).Once()

			expectAdministratorsLock(database, tx2)
			expectUserAdminDirectlyOn(database, tx2, targetUserID)
			records := recordLoggedEvents(auditLogger)

			rr := servePictureUpload(t, database, auditLogger, granularScopeOfTarget)

			code, description := decodeErrorEnvelope(t, rr)
			assertManageScopeRequired(t, rr, rr.Code, code, description)
			require.Len(t, *records, 1)
			assert.Equal(t, audit.EventAdministratorChangeRefused, (*records)[0].event)
			assert.Equal(t, []string{
				"AcquireManagePermissionRow", "GetUserPermissionsByUserID", "GetUserRolesByUserID",
				"GetUserGroupsByUserID", "GetResourceByResourceIdentifier", "GetPermissionsByResourceID",
			}, callsOn(database, tx2))
			database.AssertExpectations(t)
		})
	})
}

// Group details saves (identifier, description and token switches) and group attribute creation,
// update and deletion take AcquireManagePermissionRow as their transaction's first statement for
// every caller, including authserver:manage (#1135 decisions 2-4). Narrower callers re-check the
// owning group's target ceiling on tx (including updates and deletes addressed by attribute ID);
// authserver:manage skips target-policy reads. Lock, policy-read and audit-group-read failures
// fail closed with 500, and deadlock retries re-run with attempt-local state.
func TestCeilingUnderLock_GroupDetailsAndAttributes(t *testing.T) {
	expectGroupOrdinary := func(database *datamocks.Database, tx *sql.Tx, groupID int64) {
		database.On("GetGroupPermissionsByGroupIDs", mock.Anything, tx, []int64{groupID}).Return([]record.GroupPermission{}, nil).Once()
		database.On("GetGroupRolesByGroupIDs", mock.Anything, tx, []int64{groupID}).Return([]record.GroupRole{}, nil).Once()
	}
	expectGroupAdminDirectlyOn := func(database *datamocks.Database, tx *sql.Tx, groupID int64) {
		database.On("GetGroupPermissionsByGroupIDs", mock.Anything, tx, []int64{groupID}).
			Return([]record.GroupPermission{{GroupID: groupID, PermissionID: permManage}}, nil).Once()
		database.On("GetGroupRolesByGroupIDs", mock.Anything, tx, []int64{groupID}).Return([]record.GroupRole{}, nil).Once()
		expectAuthServerPermissionsOn(database, tx)
	}
	expectGroupAdminThroughRoleOn := func(database *datamocks.Database, tx *sql.Tx, groupID int64) {
		database.On("GetGroupPermissionsByGroupIDs", mock.Anything, tx, []int64{groupID}).Return([]record.GroupPermission{}, nil).Once()
		database.On("GetGroupRolesByGroupIDs", mock.Anything, tx, []int64{groupID}).
			Return([]record.GroupRole{{GroupID: groupID, RoleID: heldAdminRoleID}}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{heldAdminRoleID}).
			Return([]record.RolePermission{{RoleID: heldAdminRoleID, PermissionID: permManageSettings}}, nil).Once()
		expectAuthServerPermissionsOn(database, tx)
	}

	type groupWriteSpec struct {
		name                 string
		expectPreReads       func(database *datamocks.Database)
		expectTxBeforePolicy func(database *datamocks.Database, tx *sql.Tx)
		expectAdminUnderLock func(database *datamocks.Database)
		wantRoleIDs          []int64
		forbiddenTxCalls     []string
		forbiddenCalls       []string
		wantStatus           int
		auditEvent           string
		expectTxOps          func(database *datamocks.Database, tx *sql.Tx)
		expectPostCommit     func(database *datamocks.Database)
		wantManageTxCalls    []string
		wantGranularTail     []string
		assertBody           func(t *testing.T, rr *httptest.ResponseRecorder)
		serve                func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder
	}

	specs := []groupWriteSpec{
		{
			name: "PUT /groups/{id}",
			expectPreReads: func(database *datamocks.Database) {
				database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), targetGroupID).
					Return(&record.Group{
						ID:                   targetGroupID,
						GroupIdentifier:      "target-group",
						Description:          "Original",
						IncludeInIDToken:     false,
						IncludeInAccessToken: false,
					}, nil).Once()
			},
			expectTxBeforePolicy: func(database *datamocks.Database, tx *sql.Tx) {
				database.On("GetGroupByID", mock.Anything, tx, targetGroupID).
					Return(&record.Group{
						ID:                   targetGroupID,
						GroupIdentifier:      "target-group",
						Description:          "Original",
						IncludeInIDToken:     false,
						IncludeInAccessToken: false,
					}, nil).Once()
			},
			forbiddenCalls: []string{"UpdateGroup"},
			wantStatus:     http.StatusOK,
			auditEvent:     audit.EventUpdatedGroup,
			expectTxOps: func(database *datamocks.Database, tx *sql.Tx) {
				database.On("GetGroupByGroupIdentifier", mock.Anything, tx, "renamed-group").Return(nil, nil).Once()
				database.On("UpdateGroup", mock.Anything, tx, mock.MatchedBy(func(g *record.Group) bool {
					return g.ID == targetGroupID &&
						g.GroupIdentifier == "renamed-group" &&
						g.Description == "Updated description" &&
						g.IncludeInIDToken &&
						g.IncludeInAccessToken
				})).Return(nil).Once()
			},
			expectPostCommit: func(database *datamocks.Database) {
				database.On("CountGroupMembers", mock.Anything, (*sql.Tx)(nil), targetGroupID).Return(3, nil).Once()
				database.On("CountGroupClientMembersByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{targetGroupID}).
					Return(map[int64]int{targetGroupID: 1}, nil).Once()
			},
			wantManageTxCalls: []string{"AcquireManagePermissionRow", "GetGroupByID", "GetGroupByGroupIdentifier", "UpdateGroup"},
			wantGranularTail:  []string{"GetGroupByGroupIdentifier", "UpdateGroup"},
			assertBody: func(t *testing.T, rr *httptest.ResponseRecorder) {
				var body api.UpdateGroupResponse
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
				assert.Equal(t, "renamed-group", body.Group.GroupIdentifier)
				assert.Equal(t, "Updated description", body.Group.Description)
				assert.True(t, body.Group.IncludeInIDToken)
				assert.True(t, body.Group.IncludeInAccessToken)
				assert.Equal(t, 3, body.Group.MemberCount)
				assert.Equal(t, 1, body.Group.ClientMemberCount)
			},
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
				r := targetRequest(http.MethodPut, "/api/v1/admin/groups/57",
					`{"groupIdentifier":"renamed-group","description":"Updated description","includeInIdToken":true,"includeInAccessToken":true,"expectedSettings":{"groupIdentifier":"target-group","description":"Original","includeInIdToken":false,"includeInAccessToken":false}}`,
					scope, map[string]string{"id": "57"})
				rr := httptest.NewRecorder()
				HandleGroupUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, r)
				return rr
			},
		},
		{
			name:           "POST /group-attributes",
			expectPreReads: func(database *datamocks.Database) { expectTargetGroup(database) },
			expectAdminUnderLock: func(database *datamocks.Database) {
				expectGroupAdminThroughRoleOn(database, ceilingLockTx, targetGroupID)
			},
			wantRoleIDs:    []int64{heldAdminRoleID},
			forbiddenCalls: []string{"CreateGroupAttribute"},
			wantStatus:     http.StatusCreated,
			auditEvent:     audit.EventAddedGroupAttribute,
			expectTxOps: func(database *datamocks.Database, tx *sql.Tx) {
				database.On("CreateGroupAttribute", mock.Anything, tx, mock.MatchedBy(func(attr *record.GroupAttribute) bool {
					return attr.GroupID == targetGroupID && attr.Key == "tier" && attr.Value == "gold" &&
						attr.IncludeInIDToken && !attr.IncludeInAccessToken
				})).Run(func(args mock.Arguments) {
					args.Get(2).(*record.GroupAttribute).ID = 701
				}).Return(nil).Once()
			},
			wantManageTxCalls: []string{"AcquireManagePermissionRow", "CreateGroupAttribute"},
			wantGranularTail:  []string{"CreateGroupAttribute"},
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
				r := targetRequest(http.MethodPost, "/api/v1/admin/group-attributes",
					`{"groupId":57,"key":"tier","value":"gold","includeInIdToken":true,"includeInAccessToken":false}`,
					scope, nil)
				rr := httptest.NewRecorder()
				HandleGroupAttributeCreatePost(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, r)
				return rr
			},
		},
		{
			name: "PUT /group-attributes/{id}",
			expectPreReads: func(database *datamocks.Database) {
				database.On("GetGroupAttributeByID", mock.Anything, (*sql.Tx)(nil), targetAttributeID).
					Return(&record.GroupAttribute{ID: targetAttributeID, GroupID: targetGroupID, Key: "tier", Value: "gold"}, nil).Once()
			},
			forbiddenTxCalls: []string{"GetGroupByID", "UpdateGroupAttribute"},
			forbiddenCalls:   []string{"UpdateGroupAttribute"},
			wantStatus:       http.StatusOK,
			auditEvent:       audit.EventUpdatedGroupAttribute,
			expectTxOps: func(database *datamocks.Database, tx *sql.Tx) {
				database.On("GetGroupByID", mock.Anything, tx, targetGroupID).
					Return(&record.Group{ID: targetGroupID, GroupIdentifier: "target-group"}, nil).Once()
				database.On("UpdateGroupAttribute", mock.Anything, tx, mock.MatchedBy(func(attr *record.GroupAttribute) bool {
					return attr.ID == targetAttributeID && attr.GroupID == targetGroupID && attr.Key == "tier" && attr.Value == "platinum"
				})).Return(nil).Once()
			},
			wantManageTxCalls: []string{"AcquireManagePermissionRow", "GetGroupByID", "UpdateGroupAttribute"},
			wantGranularTail:  []string{"GetGroupByID", "UpdateGroupAttribute"},
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
				r := targetRequest(http.MethodPut, "/api/v1/admin/group-attributes/90",
					`{"key":"tier","value":"platinum","includeInIdToken":true,"includeInAccessToken":false}`, scope, map[string]string{"id": "90"})
				rr := httptest.NewRecorder()
				HandleGroupAttributeUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, r)
				return rr
			},
		},
		{
			name: "DELETE /group-attributes/{id}",
			expectPreReads: func(database *datamocks.Database) {
				database.On("GetGroupAttributeByID", mock.Anything, (*sql.Tx)(nil), targetAttributeID).
					Return(&record.GroupAttribute{ID: targetAttributeID, GroupID: targetGroupID, Key: "tier"}, nil).Once()
			},
			expectAdminUnderLock: func(database *datamocks.Database) {
				expectGroupAdminThroughRoleOn(database, ceilingLockTx, targetGroupID)
			},
			wantRoleIDs:      []int64{heldAdminRoleID},
			forbiddenTxCalls: []string{"GetGroupByID", "DeleteGroupAttribute"},
			forbiddenCalls:   []string{"DeleteGroupAttribute"},
			wantStatus:       http.StatusOK,
			auditEvent:       audit.EventDeleteGroupAttribute,
			expectTxOps: func(database *datamocks.Database, tx *sql.Tx) {
				database.On("GetGroupByID", mock.Anything, tx, targetGroupID).
					Return(&record.Group{ID: targetGroupID, GroupIdentifier: "target-group"}, nil).Once()
				database.On("DeleteGroupAttribute", mock.Anything, tx, targetAttributeID).Return(nil).Once()
			},
			wantManageTxCalls: []string{"AcquireManagePermissionRow", "GetGroupByID", "DeleteGroupAttribute"},
			wantGranularTail:  []string{"GetGroupByID", "DeleteGroupAttribute"},
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
				r := targetRequest(http.MethodDelete, "/api/v1/admin/group-attributes/90",
					"", scope, map[string]string{"id": "90"})
				rr := httptest.NewRecorder()
				HandleGroupAttributeDelete(database, auditLogger).ServeHTTP(rr, r)
				return rr
			},
		},
	}

	t.Run("refused under lock when group becomes administrator", func(t *testing.T) {
		for _, spec := range specs {
			t.Run(spec.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				spec.expectPreReads(database)
				expectGroupOrdinary(database, nil, targetGroupID)

				stub := datamocks.ExpectRunInTransaction(database, ceilingLockTx)
				expectAdministratorsLock(database, ceilingLockTx)
				if spec.expectTxBeforePolicy != nil {
					spec.expectTxBeforePolicy(database, ceilingLockTx)
				}
				if spec.expectAdminUnderLock != nil {
					spec.expectAdminUnderLock(database)
				} else {
					expectGroupAdminDirectlyOn(database, ceilingLockTx, targetGroupID)
				}
				records := recordLoggedEvents(auditLogger)

				rr := spec.serve(t, database, auditLogger, granularScopeOfTarget)

				code, description := decodeErrorEnvelope(t, rr)
				assertManageScopeRequired(t, rr, rr.Code, code, description)
				require.Error(t, stub.BodyErr, "the transaction must roll back")
				assert.Equal(t, "AcquireManagePermissionRow", firstCallOn(database, ceilingLockTx))
				assertNotAttemptedOnClientDatabase(t, database, spec.forbiddenCalls...)
				for _, m := range spec.forbiddenTxCalls {
					assert.NotContains(t, callsOn(database, ceilingLockTx), m)
				}
				require.Len(t, *records, 1)
				refusal := (*records)[0]
				assert.Equal(t, audit.EventAdministratorChangeRefused, refusal.event)
				assert.Equal(t, grantCaller, refusal.details["logged_in_user"])
				assert.Contains(t, refusal.details, "method")
				assert.Contains(t, refusal.details, "route")
				assert.Equal(t, ceilingTarget, refusal.details["ceiling"])
				assert.Equal(t, targetKindGroup, refusal.details["target_kind"])
				assert.Equal(t, targetGroupID, refusal.details["target_id"])
				assert.NotContains(t, refusal.details, "user_id")
				if len(spec.wantRoleIDs) > 0 {
					assert.Equal(t, spec.wantRoleIDs, refusal.details["role_ids"])
				} else {
					assert.NotContains(t, refusal.details, "role_ids")
				}
				database.AssertExpectations(t)
			})
		}
	})

	t.Run("authserver:manage takes lock on tx, skips policy reads, and commits on tx", func(t *testing.T) {
		for _, spec := range specs {
			t.Run(spec.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				spec.expectPreReads(database)
				datamocks.ExpectRunInTransaction(database, ceilingLockTx)
				expectAdministratorsLock(database, ceilingLockTx)
				if spec.expectTxBeforePolicy != nil {
					spec.expectTxBeforePolicy(database, ceilingLockTx)
				}
				spec.expectTxOps(database, ceilingLockTx)
				if spec.expectPostCommit != nil {
					spec.expectPostCommit(database)
				}
				auditLogger.On("Log", mock.Anything, spec.auditEvent, mock.Anything).Return().Once()

				rr := spec.serve(t, database, auditLogger, "authserver:manage")

				require.Equal(t, spec.wantStatus, rr.Code, rr.Body.String())
				if spec.assertBody != nil {
					spec.assertBody(t, rr)
				}
				assert.Equal(t, spec.wantManageTxCalls, callsOn(database, ceilingLockTx))
				assertNotAttemptedOnClientDatabase(t, database,
					"GetGroupPermissionsByGroupIDs", "GetGroupRolesByGroupIDs", "GetRolePermissionsByRoleIDs", "CountGroupClientMembers")
				database.AssertExpectations(t)
				auditLogger.AssertExpectations(t)
			})
		}
	})

	t.Run("granular caller on ordinary group re-checks under lock and commits on tx", func(t *testing.T) {
		for _, spec := range specs {
			t.Run(spec.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				spec.expectPreReads(database)
				expectGroupOrdinary(database, nil, targetGroupID)
				datamocks.ExpectRunInTransaction(database, ceilingLockTx)
				expectAdministratorsLock(database, ceilingLockTx)
				if spec.expectTxBeforePolicy != nil {
					spec.expectTxBeforePolicy(database, ceilingLockTx)
				}
				expectGroupOrdinary(database, ceilingLockTx, targetGroupID)
				spec.expectTxOps(database, ceilingLockTx)
				if spec.expectPostCommit != nil {
					spec.expectPostCommit(database)
				}
				auditLogger.On("Log", mock.Anything, spec.auditEvent, mock.Anything).Return().Once()

				rr := spec.serve(t, database, auditLogger, granularScopeOfTarget)

				require.Equal(t, spec.wantStatus, rr.Code, rr.Body.String())
				if spec.assertBody != nil {
					spec.assertBody(t, rr)
				}
				txCalls := callsOn(database, ceilingLockTx)
				require.GreaterOrEqual(t, len(txCalls), 1+len(spec.wantGranularTail))
				assert.Equal(t, "AcquireManagePermissionRow", txCalls[0])
				assert.Equal(t, spec.wantGranularTail, txCalls[len(txCalls)-len(spec.wantGranularTail):])
				assertNotAttemptedOnClientDatabase(t, database, "CountGroupClientMembers")
				database.AssertExpectations(t)
				auditLogger.AssertExpectations(t)
			})
		}
	})

	t.Run("lock, tx policy read and audit-group read failures fail closed with 500", func(t *testing.T) {
		failures := []struct {
			name   string
			expect func(database *datamocks.Database)
		}{
			{
				name: "AcquireManagePermissionRow fails",
				expect: func(database *datamocks.Database) {
					database.On("AcquireManagePermissionRow", mock.Anything, ceilingLockTx).
						Return(int64(0), errors.New("lock timeout")).Once()
				},
			},
			{
				name: "tx policy read fails",
				expect: func(database *datamocks.Database) {
					expectAdministratorsLock(database, ceilingLockTx)
					database.On("GetGroupPermissionsByGroupIDs", mock.Anything, ceilingLockTx, []int64{targetGroupID}).
						Return(nil, errors.New("policy read failed")).Once()
				},
			},
		}

		for _, spec := range specs {
			for _, f := range failures {
				t.Run(spec.name+"/"+f.name, func(t *testing.T) {
					database := datamocks.NewDatabase(t)
					auditLogger := handlersmocks.NewAuditLogger(t)

					spec.expectPreReads(database)
					expectGroupOrdinary(database, nil, targetGroupID)
					stub := datamocks.ExpectRunInTransaction(database, ceilingLockTx)
					if f.name == "tx policy read fails" && spec.expectTxBeforePolicy != nil {
						expectAdministratorsLock(database, ceilingLockTx)
						spec.expectTxBeforePolicy(database, ceilingLockTx)
						database.On("GetGroupPermissionsByGroupIDs", mock.Anything, ceilingLockTx, []int64{targetGroupID}).
							Return(nil, errors.New("policy read failed")).Once()
					} else {
						f.expect(database)
					}

					rr := spec.serve(t, database, auditLogger, granularScopeOfTarget)

					require.Equal(t, http.StatusInternalServerError, rr.Code, rr.Body.String())
					require.Error(t, stub.BodyErr)
					assertNotAttemptedOnClientDatabase(t, database, spec.forbiddenCalls...)
					auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
					database.AssertExpectations(t)
				})
			}
		}

		for _, spec := range specs {
			if spec.name != "PUT /group-attributes/{id}" && spec.name != "DELETE /group-attributes/{id}" {
				continue
			}
			t.Run(spec.name+"/GetGroupByID fails on tx", func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				spec.expectPreReads(database)
				expectGroupOrdinary(database, nil, targetGroupID)
				stub := datamocks.ExpectRunInTransaction(database, ceilingLockTx)
				expectAdministratorsLock(database, ceilingLockTx)
				expectGroupOrdinary(database, ceilingLockTx, targetGroupID)
				database.On("GetGroupByID", mock.Anything, ceilingLockTx, targetGroupID).
					Return((*record.Group)(nil), errors.New("group read failed")).Once()

				rr := spec.serve(t, database, auditLogger, granularScopeOfTarget)

				require.Equal(t, http.StatusInternalServerError, rr.Code, rr.Body.String())
				require.Error(t, stub.BodyErr)
				assertNotAttemptedOnClientDatabase(t, database, spec.forbiddenCalls...)
				auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
				database.AssertExpectations(t)
			})
		}
	})

	t.Run("deadlock retry refuses on promotion and re-runs with attempt-local state", func(t *testing.T) {
		t.Run("group details retry refuses when group promoted on second attempt", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			tx1, tx2 := &sql.Tx{}, &sql.Tx{}

			expectTargetGroup(database)
			expectGroupOrdinary(database, nil, targetGroupID)
			database.On("RunInTransaction", mock.Anything, mock.Anything).
				Run(func(args mock.Arguments) {
					fn := args.Get(1).(func(*sql.Tx) error)
					require.NoError(t, fn(tx1))
				}).
				Return(func(_ context.Context, fn func(*sql.Tx) error) error {
					return fn(tx2)
				}).Once()

			stored := &record.Group{ID: targetGroupID, GroupIdentifier: "target-group"}
			expectAdministratorsLock(database, tx1)
			database.On("GetGroupByID", mock.Anything, tx1, targetGroupID).Return(stored, nil).Once()
			expectGroupOrdinary(database, tx1, targetGroupID)
			database.On("GetGroupByGroupIdentifier", mock.Anything, tx1, "renamed-group").Return(nil, nil).Once()
			database.On("UpdateGroup", mock.Anything, tx1, mock.Anything).Return(nil).Once()

			expectAdministratorsLock(database, tx2)
			database.On("GetGroupByID", mock.Anything, tx2, targetGroupID).Return(stored, nil).Once()
			expectGroupAdminThroughRoleOn(database, tx2, targetGroupID)
			records := recordLoggedEvents(auditLogger)

			r := targetRequest(http.MethodPut, "/api/v1/admin/groups/57",
				`{"groupIdentifier":"renamed-group","description":"Updated","includeInIdToken":true,"includeInAccessToken":true,"expectedSettings":{"groupIdentifier":"target-group","description":"","includeInIdToken":false,"includeInAccessToken":false}}`,
				granularScopeOfTarget, map[string]string{"id": "57"})
			rr := httptest.NewRecorder()
			HandleGroupUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, r)

			code, description := decodeErrorEnvelope(t, rr)
			assertManageScopeRequired(t, rr, rr.Code, code, description)
			require.Len(t, *records, 1)
			assert.Equal(t, audit.EventAdministratorChangeRefused, (*records)[0].event)
			assert.Equal(t, []int64{heldAdminRoleID}, (*records)[0].details["role_ids"])
			assert.Equal(t, []string{
				"AcquireManagePermissionRow", "GetGroupByID", "GetGroupPermissionsByGroupIDs", "GetGroupRolesByGroupIDs",
				"GetRolePermissionsByRoleIDs", "GetResourceByResourceIdentifier", "GetPermissionsByResourceID",
			}, callsOn(database, tx2))
			database.AssertExpectations(t)
		})

		t.Run("attribute create retry returns committed attempt ID", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			tx1, tx2 := &sql.Tx{}, &sql.Tx{}

			expectTargetGroup(database)
			database.On("RunInTransaction", mock.Anything, mock.Anything).
				Run(func(args mock.Arguments) {
					fn := args.Get(1).(func(*sql.Tx) error)
					require.NoError(t, fn(tx1))
				}).
				Return(func(_ context.Context, fn func(*sql.Tx) error) error {
					return fn(tx2)
				}).Once()

			expectAdministratorsLock(database, tx1)
			database.On("CreateGroupAttribute", mock.Anything, tx1, mock.Anything).
				Run(func(args mock.Arguments) {
					args.Get(2).(*record.GroupAttribute).ID = 701
				}).Return(nil).Once()

			expectAdministratorsLock(database, tx2)
			database.On("CreateGroupAttribute", mock.Anything, tx2, mock.MatchedBy(func(attr *record.GroupAttribute) bool {
				return attr.ID == 0 && attr.GroupID == targetGroupID && attr.Key == "tier" && attr.Value == "gold"
			})).Run(func(args mock.Arguments) {
				args.Get(2).(*record.GroupAttribute).ID = 702
			}).Return(nil).Once()

			auditLogger.On("Log", mock.Anything, audit.EventAddedGroupAttribute, mock.MatchedBy(func(details map[string]interface{}) bool {
				return details["group_id"] == targetGroupID && details["group_attribute_id"] == int64(702)
			})).Return().Once()

			r := targetRequest(http.MethodPost, "/api/v1/admin/group-attributes",
				`{"groupId":57,"key":"tier","value":"gold"}`, "authserver:manage", nil)
			rr := httptest.NewRecorder()
			HandleGroupAttributeCreatePost(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, r)

			require.Equal(t, http.StatusCreated, rr.Code, rr.Body.String())
			var body api.CreateGroupAttributeResponse
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
			assert.Equal(t, int64(702), body.Attribute.ID)
			assert.Equal(t, []string{"AcquireManagePermissionRow", "CreateGroupAttribute"}, callsOn(database, tx2))
			database.AssertExpectations(t)
			auditLogger.AssertExpectations(t)
		})

		t.Run("attribute update retry refuses when group promoted on second attempt", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			tx1, tx2 := &sql.Tx{}, &sql.Tx{}

			database.On("GetGroupAttributeByID", mock.Anything, (*sql.Tx)(nil), targetAttributeID).
				Return(&record.GroupAttribute{ID: targetAttributeID, GroupID: targetGroupID, Key: "tier", Value: "gold"}, nil).Once()
			expectGroupOrdinary(database, nil, targetGroupID)
			database.On("RunInTransaction", mock.Anything, mock.Anything).
				Run(func(args mock.Arguments) {
					fn := args.Get(1).(func(*sql.Tx) error)
					require.NoError(t, fn(tx1))
				}).
				Return(func(_ context.Context, fn func(*sql.Tx) error) error {
					return fn(tx2)
				}).Once()

			expectAdministratorsLock(database, tx1)
			expectGroupOrdinary(database, tx1, targetGroupID)
			database.On("GetGroupByID", mock.Anything, tx1, targetGroupID).
				Return(&record.Group{ID: targetGroupID, GroupIdentifier: "target-group"}, nil).Once()
			database.On("UpdateGroupAttribute", mock.Anything, tx1, mock.Anything).Return(nil).Once()

			expectAdministratorsLock(database, tx2)
			expectGroupAdminDirectlyOn(database, tx2, targetGroupID)
			records := recordLoggedEvents(auditLogger)

			r := targetRequest(http.MethodPut, "/api/v1/admin/group-attributes/90",
				`{"key":"tier","value":"platinum","includeInIdToken":false,"includeInAccessToken":false}`, granularScopeOfTarget, map[string]string{"id": "90"})
			rr := httptest.NewRecorder()
			HandleGroupAttributeUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, r)

			code, description := decodeErrorEnvelope(t, rr)
			assertManageScopeRequired(t, rr, rr.Code, code, description)
			require.Len(t, *records, 1)
			assert.Equal(t, audit.EventAdministratorChangeRefused, (*records)[0].event)
			assert.Equal(t, []string{
				"AcquireManagePermissionRow", "GetGroupPermissionsByGroupIDs", "GetGroupRolesByGroupIDs",
				"GetResourceByResourceIdentifier", "GetPermissionsByResourceID",
			}, callsOn(database, tx2))
			database.AssertExpectations(t)
		})

		t.Run("attribute delete retry uses committed attempt group identifier", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			tx1, tx2 := &sql.Tx{}, &sql.Tx{}

			database.On("GetGroupAttributeByID", mock.Anything, (*sql.Tx)(nil), targetAttributeID).
				Return(&record.GroupAttribute{ID: targetAttributeID, GroupID: targetGroupID, Key: "tier"}, nil).Once()
			database.On("RunInTransaction", mock.Anything, mock.Anything).
				Run(func(args mock.Arguments) {
					fn := args.Get(1).(func(*sql.Tx) error)
					require.NoError(t, fn(tx1))
				}).
				Return(func(_ context.Context, fn func(*sql.Tx) error) error {
					return fn(tx2)
				}).Once()

			expectAdministratorsLock(database, tx1)
			database.On("GetGroupByID", mock.Anything, tx1, targetGroupID).
				Return(&record.Group{ID: targetGroupID, GroupIdentifier: "before-rename"}, nil).Once()
			database.On("DeleteGroupAttribute", mock.Anything, tx1, targetAttributeID).Return(nil).Once()

			expectAdministratorsLock(database, tx2)
			database.On("GetGroupByID", mock.Anything, tx2, targetGroupID).
				Return(&record.Group{ID: targetGroupID, GroupIdentifier: "after-rename"}, nil).Once()
			database.On("DeleteGroupAttribute", mock.Anything, tx2, targetAttributeID).Return(nil).Once()

			auditLogger.On("Log", mock.Anything, audit.EventDeleteGroupAttribute, mock.MatchedBy(func(details map[string]interface{}) bool {
				return details["group_id"] == targetGroupID &&
					details["group_attribute_id"] == targetAttributeID &&
					details["group_identifier"] == "after-rename"
			})).Return().Once()

			r := targetRequest(http.MethodDelete, "/api/v1/admin/group-attributes/90",
				"", "authserver:manage", map[string]string{"id": "90"})
			rr := httptest.NewRecorder()
			HandleGroupAttributeDelete(database, auditLogger).ServeHTTP(rr, r)

			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			assert.Equal(t, []string{"AcquireManagePermissionRow", "GetGroupByID", "DeleteGroupAttribute"}, callsOn(database, tx2))
			database.AssertExpectations(t)
			auditLogger.AssertExpectations(t)
		})
	})
}

// Administrative session termination (DELETE /api/v1/admin/user-sessions/{id}), consent withdrawal
// (DELETE /api/v1/admin/user-consents/{id}) and connected-client removal
// (DELETE /api/v1/admin/users/{id}/connected-clients/{clientId}) run their lock and target-ceiling
// checks inside the shared retrying revocation transactions (#1135 decisions 2, 3, 4 and 6).
//
// Admin session termination reads the subject outside, then takes AcquireManagePermissionRow first,
// AcquireUserSessionRow second (even without a subject, so MySQL's snapshot is not fixed before
// the session wait) and re-checks the user's target ceiling without taking a user-row lock before
// recipient reads or destructive work. Both admin disconnects take AcquireManagePermissionRow first
// and re-check the user's target ceiling before collecting recipients, deleting any consent or
// sweeping grants, even when no consent exists. Full authserver:manage callers still take the lock
// first and skip target-policy reads. Self-service account routes stay unguarded.
func TestCeilingUnderLock_AdminSessionTerminationAndDisconnects(t *testing.T) {
	const disconnectClientID = int64(3)
	const connectedConsentID = int64(77)

	expectUserAdminThroughRoleOn := func(database *datamocks.Database, tx *sql.Tx, userID int64) {
		database.On("GetUserPermissionsByUserID", mock.Anything, tx, userID).Return([]record.UserPermission{}, nil).Once()
		database.On("GetUserRolesByUserID", mock.Anything, tx, userID).
			Return([]record.UserRole{{UserID: userID, RoleID: heldAdminRoleID}}, nil).Once()
		database.On("GetUserGroupsByUserID", mock.Anything, tx, userID).Return([]record.UserGroup{}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{heldAdminRoleID}).
			Return([]record.RolePermission{{RoleID: heldAdminRoleID, PermissionID: permAdminRead}}, nil).Once()
		expectAuthServerPermissionsOn(database, tx)
	}

	expectUserAdminThroughGroupOn := func(database *datamocks.Database, tx *sql.Tx, userID int64) {
		database.On("GetUserPermissionsByUserID", mock.Anything, tx, userID).Return([]record.UserPermission{}, nil).Once()
		database.On("GetUserRolesByUserID", mock.Anything, tx, userID).Return([]record.UserRole{}, nil).Once()
		database.On("GetUserGroupsByUserID", mock.Anything, tx, userID).
			Return([]record.UserGroup{{UserID: userID, GroupID: administrativeGroupID}}, nil).Once()
		database.On("GetGroupPermissionsByGroupIDs", mock.Anything, tx, []int64{administrativeGroupID}).
			Return([]record.GroupPermission{{GroupID: administrativeGroupID, PermissionID: permManage}}, nil).Once()
		database.On("GetGroupRolesByGroupIDs", mock.Anything, tx, []int64{administrativeGroupID}).
			Return([]record.GroupRole{}, nil).Once()
		expectAuthServerPermissionsOn(database, tx)
	}

	sessionOfTarget := func() *record.UserSession {
		return liveSessionOf(targetSessionID, "sid-91", targetUserID)
	}

	disconnectLogoutClient := record.Client{
		ID:                   disconnectClientID,
		ClientIdentifier:     "app-3",
		BackchannelLogoutURI: "https://app-3.example/bc",
	}

	type adminRevocationSpec struct {
		name                 string
		expectPreReads       func(database *datamocks.Database)
		expectBeforePolicy   func(database *datamocks.Database, tx *sql.Tx)
		expectAdminUnderLock func(database *datamocks.Database, tx *sql.Tx, userID int64)
		wantRoleIDs          []int64
		wantRefusalPrefix    []string
		forbiddenTxCalls     []string
		expectSuccessTxOps   func(database *datamocks.Database, tx *sql.Tx)
		wantManageTxCalls    []string
		wantGranularTail     []string
		expectAuditEvents    func(auditLogger *handlersmocks.AuditLogger)
		wantDeliveries       []backchannel.Delivery
		serve                func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, logoutTokens *recordingLogoutTokens, scope string) *httptest.ResponseRecorder
	}

	specs := []adminRevocationSpec{
		{
			name: "DELETE /user-sessions/{id}",
			expectPreReads: func(database *datamocks.Database) {
				database.On("GetUserSessionByID", mock.Anything, (*sql.Tx)(nil), targetSessionID).
					Return(sessionOfTarget(), nil).Once()
				database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), targetUserID).
					Return(&record.User{ID: targetUserID, Subject: "subject-of-session-user"}, nil).Once()
			},
			expectBeforePolicy: func(database *datamocks.Database, tx *sql.Tx) {
				database.On("AcquireUserSessionRow", mock.Anything, tx, "sid-91").Return(true, nil).Once()
			},
			expectAdminUnderLock: expectUserAdminDirectlyOn,
			wantRefusalPrefix:    []string{"AcquireManagePermissionRow", "AcquireUserSessionRow", "GetUserPermissionsByUserID"},
			forbiddenTxCalls: []string{
				"GetUserByIDForUpdate",
				"GetCommittedUserSessionClients",
				"DeleteUserSession",
				"RevokeCodesBySessionIdentifier",
				"GetRefreshTokensBySessionIdentifier",
				"RecordRefreshTokenFamilyRevoked",
				"UpdateRefreshToken",
			},
			expectSuccessTxOps: func(database *datamocks.Database, tx *sql.Tx) {
				session := sessionOfTarget()
				database.On("GetCommittedUserSessionClients", mock.Anything, tx, session.ID).
					Return([]record.UserSessionClient{
						{ID: 1, UserSessionID: session.ID, ClientID: toldClient.ID, Client: toldClient},
					}, nil).Once()
				database.On("DeleteUserSession", mock.Anything, tx, session.ID).Return(nil).Once()
				database.On("RevokeCodesBySessionIdentifier", mock.Anything, tx, session.SessionIdentifier).
					Return(int64(1), nil).Once()
				database.On("GetRefreshTokensBySessionIdentifier", mock.Anything, tx, session.SessionIdentifier).
					Return([]*record.RefreshToken{{ID: 11, RefreshTokenJTI: "rt-1", FirstRefreshTokenJTI: "rt-first"}}, nil).Once()
				database.On("RecordRefreshTokenFamilyRevoked", mock.Anything, tx, "rt-first", revocation.ReasonSessionTerminated).
					Return(true, nil).Once()
				database.On("UpdateRefreshToken", mock.Anything, tx, mock.MatchedBy(func(rt *record.RefreshToken) bool {
					return rt.ID == 11 && rt.Revoked
				})).Return(nil).Once()
			},
			wantManageTxCalls: []string{
				"AcquireManagePermissionRow",
				"AcquireUserSessionRow",
				"GetCommittedUserSessionClients",
				"DeleteUserSession",
				"RevokeCodesBySessionIdentifier",
				"GetRefreshTokensBySessionIdentifier",
				"RecordRefreshTokenFamilyRevoked",
				"UpdateRefreshToken",
			},
			wantGranularTail: []string{
				"GetCommittedUserSessionClients",
				"DeleteUserSession",
				"RevokeCodesBySessionIdentifier",
				"GetRefreshTokensBySessionIdentifier",
				"RecordRefreshTokenFamilyRevoked",
				"UpdateRefreshToken",
			},
			expectAuditEvents: func(auditLogger *handlersmocks.AuditLogger) {
				auditLogger.On("Log", mock.Anything, audit.EventDeletedUserSession, mock.Anything).Return().Once()
				auditLogger.On("Log", mock.Anything, audit.EventTerminatedUserSession, mock.Anything).Return().Once()
			},
			wantDeliveries: []backchannel.Delivery{toldDelivery(sessionOfTarget())},
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, logoutTokens *recordingLogoutTokens, scope string) *httptest.ResponseRecorder {
				r := targetRequest(http.MethodDelete, "/api/v1/admin/user-sessions/91", "", scope, map[string]string{"id": "91"})
				r = r.WithContext(reqctx.WithSettings(r.Context(), sessionSettings))
				rr := httptest.NewRecorder()
				HandleUserSessionDelete(database, auditLogger, logoutTokens).ServeHTTP(rr, r)
				return rr
			},
		},
		{
			name: "DELETE /user-consents/{id}",
			expectPreReads: func(database *datamocks.Database) {
				database.On("GetUserConsentByID", mock.Anything, (*sql.Tx)(nil), targetConsentID).
					Return(&record.UserConsent{ID: targetConsentID, UserID: targetUserID, ClientID: disconnectClientID}, nil).Once()
			},
			expectAdminUnderLock: expectUserAdminThroughRoleOn,
			wantRoleIDs:          []int64{heldAdminRoleID},
			wantRefusalPrefix:    []string{"AcquireManagePermissionRow", "GetUserPermissionsByUserID"},
			forbiddenTxCalls: []string{
				"GetUserByIDForUpdate",
				"GetClientsByIDs",
				"GetUserByID",
				"GetUserSessionsByUserID",
				"GetUserSessionClientsByUserSessionIDs",
				"DeleteUserConsent",
				"RevokeUnusedCodesByUserIDAndClientID",
				"GetRefreshTokensByUserIDAndClientID",
				"RecordRefreshTokenFamilyRevoked",
				"MarkRefreshTokenAsRevoked",
			},
			expectSuccessTxOps: func(database *datamocks.Database, tx *sql.Tx) {
				database.On("GetClientsByIDs", mock.Anything, tx, []int64{disconnectClientID}).
					Return([]record.Client{disconnectLogoutClient}, nil).Once()
				database.On("GetUserByID", mock.Anything, tx, targetUserID).
					Return(&record.User{ID: targetUserID, Subject: "subject-of-52"}, nil).Once()
				database.On("DeleteUserConsent", mock.Anything, tx, targetConsentID).Return(true, nil).Once()
				database.On("RevokeUnusedCodesByUserIDAndClientID", mock.Anything, tx, targetUserID, disconnectClientID).
					Return(int64(1), nil).Once()
				database.On("GetRefreshTokensByUserIDAndClientID", mock.Anything, tx, targetUserID, disconnectClientID).
					Return([]*record.RefreshToken{{ID: 21, RefreshTokenJTI: "rt-c1", FirstRefreshTokenJTI: "rt-cfirst"}}, nil).Once()
				database.On("RecordRefreshTokenFamilyRevoked", mock.Anything, tx, "rt-cfirst", revocation.ReasonClientDisconnected).
					Return(true, nil).Once()
				database.On("MarkRefreshTokenAsRevoked", mock.Anything, tx, int64(21)).Return(true, nil).Once()
			},
			wantManageTxCalls: []string{
				"AcquireManagePermissionRow",
				"GetClientsByIDs",
				"GetUserByID",
				"DeleteUserConsent",
				"RevokeUnusedCodesByUserIDAndClientID",
				"GetRefreshTokensByUserIDAndClientID",
				"RecordRefreshTokenFamilyRevoked",
				"MarkRefreshTokenAsRevoked",
			},
			wantGranularTail: []string{
				"GetClientsByIDs",
				"GetUserByID",
				"DeleteUserConsent",
				"RevokeUnusedCodesByUserIDAndClientID",
				"GetRefreshTokensByUserIDAndClientID",
				"RecordRefreshTokenFamilyRevoked",
				"MarkRefreshTokenAsRevoked",
			},
			expectAuditEvents: func(auditLogger *handlersmocks.AuditLogger) {
				auditLogger.On("Log", mock.Anything, audit.EventDeletedUserConsent, mock.Anything).Return().Once()
				auditLogger.On("Log", mock.Anything, audit.EventDisconnectedClient, mock.Anything).Return().Once()
			},
			wantDeliveries: []backchannel.Delivery{{
				ClientID:         disconnectClientID,
				ClientIdentifier: "app-3",
				URI:              "https://app-3.example/bc",
				UserID:           targetUserID,
				Subject:          "subject-of-52",
			}},
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, logoutTokens *recordingLogoutTokens, scope string) *httptest.ResponseRecorder {
				r := targetRequest(http.MethodDelete, "/api/v1/admin/user-consents/92", "", scope, map[string]string{"id": "92"})
				rr := httptest.NewRecorder()
				HandleUserConsentDelete(database, auditLogger, logoutTokens).ServeHTTP(rr, withSessionSettings(r))
				return rr
			},
		},
		{
			name: "DELETE /users/{id}/connected-clients/{clientId}",
			expectPreReads: func(database *datamocks.Database) {
				expectTargetUser(database, nil)
				database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), disconnectClientID).
					Return(&record.Client{ID: disconnectClientID, ClientIdentifier: "app-3"}, nil).Once()
			},
			expectAdminUnderLock: expectUserAdminThroughGroupOn,
			wantRefusalPrefix:    []string{"AcquireManagePermissionRow", "GetUserPermissionsByUserID"},
			forbiddenTxCalls: []string{
				"GetUserByIDForUpdate",
				"GetClientsByIDs",
				"GetUserByID",
				"GetUserSessionsByUserID",
				"GetUserSessionClientsByUserSessionIDs",
				"GetConsentByUserIDAndClientIDForUpdate",
				"DeleteUserConsent",
				"RevokeUnusedCodesByUserIDAndClientID",
				"GetRefreshTokensByUserIDAndClientID",
				"RecordRefreshTokenFamilyRevoked",
				"MarkRefreshTokenAsRevoked",
			},
			expectSuccessTxOps: func(database *datamocks.Database, tx *sql.Tx) {
				database.On("GetClientsByIDs", mock.Anything, tx, []int64{disconnectClientID}).
					Return([]record.Client{disconnectLogoutClient}, nil).Once()
				database.On("GetUserByID", mock.Anything, tx, targetUserID).
					Return(&record.User{ID: targetUserID, Subject: "subject-of-52"}, nil).Once()
				database.On("GetConsentByUserIDAndClientIDForUpdate", mock.Anything, tx, targetUserID, disconnectClientID).
					Return(&record.UserConsent{ID: connectedConsentID, UserID: targetUserID, ClientID: disconnectClientID}, nil).Once()
				database.On("DeleteUserConsent", mock.Anything, tx, connectedConsentID).Return(true, nil).Once()
				database.On("RevokeUnusedCodesByUserIDAndClientID", mock.Anything, tx, targetUserID, disconnectClientID).
					Return(int64(1), nil).Once()
				database.On("GetRefreshTokensByUserIDAndClientID", mock.Anything, tx, targetUserID, disconnectClientID).
					Return([]*record.RefreshToken{{ID: 31, RefreshTokenJTI: "rt-k1", FirstRefreshTokenJTI: "rt-kfirst"}}, nil).Once()
				database.On("RecordRefreshTokenFamilyRevoked", mock.Anything, tx, "rt-kfirst", revocation.ReasonClientDisconnected).
					Return(true, nil).Once()
				database.On("MarkRefreshTokenAsRevoked", mock.Anything, tx, int64(31)).Return(true, nil).Once()
			},
			wantManageTxCalls: []string{
				"AcquireManagePermissionRow",
				"GetClientsByIDs",
				"GetUserByID",
				"GetConsentByUserIDAndClientIDForUpdate",
				"DeleteUserConsent",
				"RevokeUnusedCodesByUserIDAndClientID",
				"GetRefreshTokensByUserIDAndClientID",
				"RecordRefreshTokenFamilyRevoked",
				"MarkRefreshTokenAsRevoked",
			},
			wantGranularTail: []string{
				"GetClientsByIDs",
				"GetUserByID",
				"GetConsentByUserIDAndClientIDForUpdate",
				"DeleteUserConsent",
				"RevokeUnusedCodesByUserIDAndClientID",
				"GetRefreshTokensByUserIDAndClientID",
				"RecordRefreshTokenFamilyRevoked",
				"MarkRefreshTokenAsRevoked",
			},
			expectAuditEvents: func(auditLogger *handlersmocks.AuditLogger) {
				auditLogger.On("Log", mock.Anything, audit.EventDeletedUserConsent, mock.MatchedBy(func(details map[string]interface{}) bool {
					return details["user_id"] == targetUserID && details["consent_id"] == connectedConsentID
				})).Return().Once()
				auditLogger.On("Log", mock.Anything, audit.EventDisconnectedClient, mock.Anything).Return().Once()
			},
			wantDeliveries: []backchannel.Delivery{{
				ClientID:         disconnectClientID,
				ClientIdentifier: "app-3",
				URI:              "https://app-3.example/bc",
				UserID:           targetUserID,
				Subject:          "subject-of-52",
			}},
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, logoutTokens *recordingLogoutTokens, scope string) *httptest.ResponseRecorder {
				r := targetRequest(http.MethodDelete, "/api/v1/admin/users/52/connected-clients/3", "", scope,
					map[string]string{"id": "52", "clientId": "3"})
				rr := httptest.NewRecorder()
				HandleUserConnectedClientDelete(database, auditLogger, logoutTokens).ServeHTTP(rr, withSessionSettings(r))
				return rr
			},
		},
	}

	t.Run("refused under lock before recipients, revocation or delivery", func(t *testing.T) {
		for _, spec := range specs {
			t.Run(spec.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				logoutTokens := &recordingLogoutTokens{}

				spec.expectPreReads(database)
				expectHoldsNothing(database, targetUserID)

				stub := datamocks.ExpectRunInTransaction(database, ceilingLockTx)
				expectAdministratorsLock(database, ceilingLockTx)
				if spec.expectBeforePolicy != nil {
					spec.expectBeforePolicy(database, ceilingLockTx)
				}
				spec.expectAdminUnderLock(database, ceilingLockTx, targetUserID)
				records := recordLoggedEvents(auditLogger)

				rr := spec.serve(t, database, auditLogger, logoutTokens, granularScopeOfTarget)

				code, description := decodeErrorEnvelope(t, rr)
				assertManageScopeRequired(t, rr, rr.Code, code, description)
				require.Error(t, stub.BodyErr, "the transaction must roll back")
				txCalls := callsOn(database, ceilingLockTx)
				require.GreaterOrEqual(t, len(txCalls), len(spec.wantRefusalPrefix))
				assert.Equal(t, spec.wantRefusalPrefix, txCalls[:len(spec.wantRefusalPrefix)])
				for _, m := range spec.forbiddenTxCalls {
					assert.NotContains(t, txCalls, m)
				}
				assert.Empty(t, logoutTokens.sent, "refusal must send no back-channel logout tokens")
				require.Len(t, *records, 1)
				refusal := (*records)[0]
				assert.Equal(t, audit.EventAdministratorChangeRefused, refusal.event)
				assert.Equal(t, grantCaller, refusal.details["logged_in_user"])
				assert.Contains(t, refusal.details, "method")
				assert.Contains(t, refusal.details, "route")
				assert.Equal(t, ceilingTarget, refusal.details["ceiling"])
				assert.Equal(t, targetKindUser, refusal.details["target_kind"])
				assert.Equal(t, targetUserID, refusal.details["target_id"])
				assert.Equal(t, targetUserID, refusal.details["user_id"])
				if len(spec.wantRoleIDs) > 0 {
					assert.Equal(t, spec.wantRoleIDs, refusal.details["role_ids"])
				} else {
					assert.NotContains(t, refusal.details, "role_ids")
				}
				database.AssertExpectations(t)
			})
		}

		t.Run("DELETE /user-sessions/{id} acquires session row even without subject before target check", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			logoutTokens := &recordingLogoutTokens{}

			database.On("GetUserSessionByID", mock.Anything, (*sql.Tx)(nil), targetSessionID).
				Return(sessionOfTarget(), nil).Once()
			expectHoldsNothing(database, targetUserID)
			// User deleted before TerminateUserSessionWithHooksTx reads subject: subject is empty,
			// yet AcquireUserSessionRow must still run before the target check so MySQL's snapshot
			// is not fixed ahead of the session wait.
			database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), targetUserID).Return(nil, nil).Once()

			stub := datamocks.ExpectRunInTransaction(database, ceilingLockTx)
			expectAdministratorsLock(database, ceilingLockTx)
			database.On("AcquireUserSessionRow", mock.Anything, ceilingLockTx, "sid-91").Return(false, nil).Once()
			expectUserAdminDirectlyOn(database, ceilingLockTx, targetUserID)
			records := recordLoggedEvents(auditLogger)

			rr := specs[0].serve(t, database, auditLogger, logoutTokens, granularScopeOfTarget)

			code, description := decodeErrorEnvelope(t, rr)
			assertManageScopeRequired(t, rr, rr.Code, code, description)
			require.Error(t, stub.BodyErr)
			txCalls := callsOn(database, ceilingLockTx)
			require.GreaterOrEqual(t, len(txCalls), 3)
			assert.Equal(t, []string{"AcquireManagePermissionRow", "AcquireUserSessionRow", "GetUserPermissionsByUserID"}, txCalls[:3])
			assert.NotContains(t, txCalls, "GetUserByIDForUpdate")
			assert.NotContains(t, txCalls, "GetCommittedUserSessionClients")
			assert.NotContains(t, txCalls, "DeleteUserSession")
			assert.Empty(t, logoutTokens.sent)
			require.Len(t, *records, 1)
			assert.Equal(t, audit.EventAdministratorChangeRefused, (*records)[0].event)
			database.AssertExpectations(t)
		})
	})

	t.Run("authserver:manage takes lock first, skips policy reads, and commits on tx", func(t *testing.T) {
		for _, spec := range specs {
			t.Run(spec.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				logoutTokens := &recordingLogoutTokens{}

				spec.expectPreReads(database)
				datamocks.ExpectRunInTransaction(database, ceilingLockTx)
				expectAdministratorsLock(database, ceilingLockTx)
				if spec.expectBeforePolicy != nil {
					spec.expectBeforePolicy(database, ceilingLockTx)
				}
				spec.expectSuccessTxOps(database, ceilingLockTx)
				spec.expectAuditEvents(auditLogger)

				rr := spec.serve(t, database, auditLogger, logoutTokens, "authserver:manage")

				require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
				assert.Equal(t, spec.wantManageTxCalls, callsOn(database, ceilingLockTx))
				assertNotAttemptedOnClientDatabase(t, database,
					"GetUserPermissionsByUserID", "GetUserRolesByUserID", "GetUserGroupsByUserID", "GetUserByIDForUpdate")
				assert.Equal(t, [][]backchannel.Delivery{spec.wantDeliveries}, logoutTokens.sent)
				database.AssertExpectations(t)
				auditLogger.AssertExpectations(t)
			})
		}

		t.Run("DELETE /users/{id}/connected-clients/{clientId} without consent still locks first and disconnects", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			logoutTokens := &recordingLogoutTokens{}

			expectTargetUser(database, nil)
			database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), disconnectClientID).
				Return(&record.Client{ID: disconnectClientID, ClientIdentifier: "app-3"}, nil).Once()

			datamocks.ExpectRunInTransaction(database, ceilingLockTx)
			expectAdministratorsLock(database, ceilingLockTx)
			database.On("GetClientsByIDs", mock.Anything, ceilingLockTx, []int64{disconnectClientID}).
				Return([]record.Client{disconnectLogoutClient}, nil).Once()
			database.On("GetUserByID", mock.Anything, ceilingLockTx, targetUserID).
				Return(&record.User{ID: targetUserID, Subject: "subject-of-52"}, nil).Once()
			database.On("GetConsentByUserIDAndClientIDForUpdate", mock.Anything, ceilingLockTx, targetUserID, disconnectClientID).
				Return((*record.UserConsent)(nil), nil).Once()
			database.On("RevokeUnusedCodesByUserIDAndClientID", mock.Anything, ceilingLockTx, targetUserID, disconnectClientID).
				Return(int64(0), nil).Once()
			database.On("GetRefreshTokensByUserIDAndClientID", mock.Anything, ceilingLockTx, targetUserID, disconnectClientID).
				Return([]*record.RefreshToken{{ID: 31, RefreshTokenJTI: "rt-k1", FirstRefreshTokenJTI: "rt-kfirst"}}, nil).Once()
			database.On("RecordRefreshTokenFamilyRevoked", mock.Anything, ceilingLockTx, "rt-kfirst", revocation.ReasonClientDisconnected).
				Return(true, nil).Once()
			database.On("MarkRefreshTokenAsRevoked", mock.Anything, ceilingLockTx, int64(31)).Return(true, nil).Once()
			auditLogger.On("Log", mock.Anything, audit.EventDisconnectedClient, mock.Anything).Return().Once()

			rr := specs[2].serve(t, database, auditLogger, logoutTokens, "authserver:manage")

			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			assert.Equal(t, "AcquireManagePermissionRow", firstCallOn(database, ceilingLockTx))
			assertNotAttemptedOnClientDatabase(t, database,
				"DeleteUserConsent", "GetUserPermissionsByUserID", "GetUserRolesByUserID", "GetUserGroupsByUserID")
			assert.Equal(t, [][]backchannel.Delivery{specs[2].wantDeliveries}, logoutTokens.sent)
			database.AssertExpectations(t)
			auditLogger.AssertExpectations(t)
		})
	})

	t.Run("granular caller on ordinary user re-checks under lock and commits on tx", func(t *testing.T) {
		for _, spec := range specs {
			t.Run(spec.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				logoutTokens := &recordingLogoutTokens{}

				spec.expectPreReads(database)
				expectHoldsNothing(database, targetUserID)
				datamocks.ExpectRunInTransaction(database, ceilingLockTx)
				expectAdministratorsLock(database, ceilingLockTx)
				if spec.expectBeforePolicy != nil {
					spec.expectBeforePolicy(database, ceilingLockTx)
				}
				expectHoldsNothingOn(database, ceilingLockTx, targetUserID)
				spec.expectSuccessTxOps(database, ceilingLockTx)
				spec.expectAuditEvents(auditLogger)

				rr := spec.serve(t, database, auditLogger, logoutTokens, granularScopeOfTarget)

				require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
				txCalls := callsOn(database, ceilingLockTx)
				require.GreaterOrEqual(t, len(txCalls), len(spec.wantRefusalPrefix)+len(spec.wantGranularTail))
				assert.Equal(t, spec.wantRefusalPrefix, txCalls[:len(spec.wantRefusalPrefix)])
				assert.Equal(t, spec.wantGranularTail, txCalls[len(txCalls)-len(spec.wantGranularTail):])
				assert.NotContains(t, txCalls, "GetUserByIDForUpdate")
				assert.Equal(t, [][]backchannel.Delivery{spec.wantDeliveries}, logoutTokens.sent)
				database.AssertExpectations(t)
				auditLogger.AssertExpectations(t)
			})
		}

		t.Run("DELETE /users/{id}/connected-clients/{clientId} with nothing to end still locks and returns 404", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			logoutTokens := &recordingLogoutTokens{}

			expectTargetUser(database, nil)
			database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), disconnectClientID).
				Return(&record.Client{ID: disconnectClientID, ClientIdentifier: "app-3"}, nil).Once()
			expectHoldsNothing(database, targetUserID)

			datamocks.ExpectRunInTransaction(database, ceilingLockTx)
			expectAdministratorsLock(database, ceilingLockTx)
			expectHoldsNothingOn(database, ceilingLockTx, targetUserID)
			database.On("GetClientsByIDs", mock.Anything, ceilingLockTx, []int64{disconnectClientID}).
				Return([]record.Client{disconnectLogoutClient}, nil).Once()
			database.On("GetUserByID", mock.Anything, ceilingLockTx, targetUserID).
				Return(&record.User{ID: targetUserID, Subject: "subject-of-52"}, nil).Once()
			database.On("GetConsentByUserIDAndClientIDForUpdate", mock.Anything, ceilingLockTx, targetUserID, disconnectClientID).
				Return((*record.UserConsent)(nil), nil).Once()
			database.On("RevokeUnusedCodesByUserIDAndClientID", mock.Anything, ceilingLockTx, targetUserID, disconnectClientID).
				Return(int64(0), nil).Once()
			database.On("GetRefreshTokensByUserIDAndClientID", mock.Anything, ceilingLockTx, targetUserID, disconnectClientID).
				Return([]*record.RefreshToken{}, nil).Once()

			rr := specs[2].serve(t, database, auditLogger, logoutTokens, granularScopeOfTarget)

			require.Equal(t, http.StatusNotFound, rr.Code, rr.Body.String())
			assert.Equal(t, "NOT_FOUND", decodeAPIError(t, rr))
			assert.Equal(t, "AcquireManagePermissionRow", firstCallOn(database, ceilingLockTx))
			assert.Empty(t, logoutTokens.sent)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
			database.AssertExpectations(t)
		})
	})

	t.Run("lock and tx policy read failures fail closed with 500", func(t *testing.T) {
		for _, spec := range specs {
			t.Run(spec.name+"/AcquireManagePermissionRow fails", func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				logoutTokens := &recordingLogoutTokens{}

				spec.expectPreReads(database)
				expectHoldsNothing(database, targetUserID)
				stub := datamocks.ExpectRunInTransaction(database, ceilingLockTx)
				database.On("AcquireManagePermissionRow", mock.Anything, ceilingLockTx).
					Return(int64(0), errors.New("lock timeout")).Once()

				rr := spec.serve(t, database, auditLogger, logoutTokens, granularScopeOfTarget)

				require.Equal(t, http.StatusInternalServerError, rr.Code, rr.Body.String())
				require.Error(t, stub.BodyErr)
				for _, m := range spec.forbiddenTxCalls {
					assert.NotContains(t, callsOn(database, ceilingLockTx), m)
				}
				assert.Empty(t, logoutTokens.sent)
				auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
				database.AssertExpectations(t)
			})

			t.Run(spec.name+"/tx policy read fails", func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				logoutTokens := &recordingLogoutTokens{}

				spec.expectPreReads(database)
				expectHoldsNothing(database, targetUserID)
				stub := datamocks.ExpectRunInTransaction(database, ceilingLockTx)
				expectAdministratorsLock(database, ceilingLockTx)
				if spec.expectBeforePolicy != nil {
					spec.expectBeforePolicy(database, ceilingLockTx)
				}
				database.On("GetUserPermissionsByUserID", mock.Anything, ceilingLockTx, targetUserID).
					Return(nil, errors.New("policy read failed")).Once()

				rr := spec.serve(t, database, auditLogger, logoutTokens, granularScopeOfTarget)

				require.Equal(t, http.StatusInternalServerError, rr.Code, rr.Body.String())
				require.Error(t, stub.BodyErr)
				for _, m := range spec.forbiddenTxCalls {
					assert.NotContains(t, callsOn(database, ceilingLockTx), m)
				}
				assert.Empty(t, logoutTokens.sent)
				auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
				database.AssertExpectations(t)
			})
		}

		t.Run("DELETE /user-sessions/{id}/AcquireUserSessionRow fails before policy check", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			logoutTokens := &recordingLogoutTokens{}

			specs[0].expectPreReads(database)
			expectHoldsNothing(database, targetUserID)
			stub := datamocks.ExpectRunInTransaction(database, ceilingLockTx)
			expectAdministratorsLock(database, ceilingLockTx)
			database.On("AcquireUserSessionRow", mock.Anything, ceilingLockTx, "sid-91").
				Return(false, errors.New("session lock failed")).Once()

			rr := specs[0].serve(t, database, auditLogger, logoutTokens, granularScopeOfTarget)

			require.Equal(t, http.StatusInternalServerError, rr.Code, rr.Body.String())
			require.Error(t, stub.BodyErr)
			assert.Equal(t, []string{"AcquireManagePermissionRow", "AcquireUserSessionRow"}, callsOn(database, ceilingLockTx))
			assert.Empty(t, logoutTokens.sent)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
			database.AssertExpectations(t)
		})
	})

	t.Run("conflict retry refuses on promotion and discards earlier attempt state", func(t *testing.T) {
		t.Run("DELETE /user-sessions/{id} refuses when user promoted before retry", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			logoutTokens := &recordingLogoutTokens{}
			tx1, tx2 := &sql.Tx{}, &sql.Tx{}
			session := sessionOfTarget()

			specs[0].expectPreReads(database)
			expectHoldsNothing(database, targetUserID)

			datamocks.ExpectRunInTransaction(database, tx1)
			expectAdministratorsLock(database, tx1)
			database.On("AcquireUserSessionRow", mock.Anything, tx1, session.SessionIdentifier).Return(true, nil).Once()
			expectHoldsNothingOn(database, tx1, targetUserID)
			database.On("GetCommittedUserSessionClients", mock.Anything, tx1, session.ID).
				Return([]record.UserSessionClient{
					{ID: 1, UserSessionID: session.ID, ClientID: toldClient.ID, Client: toldClient},
				}, nil).Once()
			database.On("DeleteUserSession", mock.Anything, tx1, session.ID).Return(nil).Once()
			database.On("RevokeCodesBySessionIdentifier", mock.Anything, tx1, session.SessionIdentifier).Return(int64(1), nil).Once()
			database.On("GetRefreshTokensBySessionIdentifier", mock.Anything, tx1, session.SessionIdentifier).
				Return([]*record.RefreshToken{{ID: 11, RefreshTokenJTI: "rt-1", FirstRefreshTokenJTI: "rt-first"}}, nil).Once()
			database.On("RecordRefreshTokenFamilyRevoked", mock.Anything, tx1, "rt-first", revocation.ReasonSessionTerminated).
				Return(false, data.ErrUniqueViolation).Once()

			stub2 := datamocks.ExpectRunInTransaction(database, tx2)
			expectAdministratorsLock(database, tx2)
			database.On("AcquireUserSessionRow", mock.Anything, tx2, session.SessionIdentifier).Return(true, nil).Once()
			expectUserAdminThroughRoleOn(database, tx2, targetUserID)
			records := recordLoggedEvents(auditLogger)

			rr := specs[0].serve(t, database, auditLogger, logoutTokens, granularScopeOfTarget)

			code, description := decodeErrorEnvelope(t, rr)
			assertManageScopeRequired(t, rr, rr.Code, code, description)
			require.Error(t, stub2.BodyErr)
			assert.Equal(t, []string{
				"AcquireManagePermissionRow", "AcquireUserSessionRow",
				"GetUserPermissionsByUserID", "GetUserRolesByUserID", "GetUserGroupsByUserID",
				"GetRolePermissionsByRoleIDs", "GetResourceByResourceIdentifier", "GetPermissionsByResourceID",
			}, callsOn(database, tx2))
			assert.Empty(t, logoutTokens.sent)
			require.Len(t, *records, 1)
			assert.Equal(t, audit.EventAdministratorChangeRefused, (*records)[0].event)
			assert.Equal(t, []int64{heldAdminRoleID}, (*records)[0].details["role_ids"])
			database.AssertExpectations(t)
		})

		t.Run("DELETE /user-consents/{id} refuses when user promoted before retry", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			logoutTokens := &recordingLogoutTokens{}
			tx1, tx2 := &sql.Tx{}, &sql.Tx{}

			specs[1].expectPreReads(database)
			expectHoldsNothing(database, targetUserID)

			datamocks.ExpectRunInTransaction(database, tx1)
			expectAdministratorsLock(database, tx1)
			expectHoldsNothingOn(database, tx1, targetUserID)
			database.On("GetClientsByIDs", mock.Anything, tx1, []int64{disconnectClientID}).
				Return([]record.Client{disconnectLogoutClient}, nil).Once()
			database.On("GetUserByID", mock.Anything, tx1, targetUserID).
				Return(&record.User{ID: targetUserID, Subject: "subject-of-52"}, nil).Once()
			database.On("DeleteUserConsent", mock.Anything, tx1, targetConsentID).Return(true, nil).Once()
			database.On("RevokeUnusedCodesByUserIDAndClientID", mock.Anything, tx1, targetUserID, disconnectClientID).Return(int64(1), nil).Once()
			database.On("GetRefreshTokensByUserIDAndClientID", mock.Anything, tx1, targetUserID, disconnectClientID).
				Return([]*record.RefreshToken{{ID: 21, RefreshTokenJTI: "rt-c1", FirstRefreshTokenJTI: "rt-cfirst"}}, nil).Once()
			database.On("RecordRefreshTokenFamilyRevoked", mock.Anything, tx1, "rt-cfirst", revocation.ReasonClientDisconnected).
				Return(false, data.ErrUniqueViolation).Once()

			stub2 := datamocks.ExpectRunInTransaction(database, tx2)
			expectAdministratorsLock(database, tx2)
			expectUserAdminDirectlyOn(database, tx2, targetUserID)
			records := recordLoggedEvents(auditLogger)

			rr := specs[1].serve(t, database, auditLogger, logoutTokens, granularScopeOfTarget)

			code, description := decodeErrorEnvelope(t, rr)
			assertManageScopeRequired(t, rr, rr.Code, code, description)
			require.Error(t, stub2.BodyErr)
			assert.Equal(t, []string{
				"AcquireManagePermissionRow", "GetUserPermissionsByUserID", "GetUserRolesByUserID",
				"GetUserGroupsByUserID", "GetResourceByResourceIdentifier", "GetPermissionsByResourceID",
			}, callsOn(database, tx2))
			assert.Empty(t, logoutTokens.sent)
			require.Len(t, *records, 1)
			assert.Equal(t, audit.EventAdministratorChangeRefused, (*records)[0].event)
			database.AssertExpectations(t)
		})

		t.Run("DELETE /users/{id}/connected-clients/{clientId} refuses on retry and resets consent state", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			logoutTokens := &recordingLogoutTokens{}
			tx1, tx2 := &sql.Tx{}, &sql.Tx{}

			specs[2].expectPreReads(database)
			expectHoldsNothing(database, targetUserID)

			datamocks.ExpectRunInTransaction(database, tx1)
			expectAdministratorsLock(database, tx1)
			expectHoldsNothingOn(database, tx1, targetUserID)
			database.On("GetClientsByIDs", mock.Anything, tx1, []int64{disconnectClientID}).
				Return([]record.Client{disconnectLogoutClient}, nil).Once()
			database.On("GetUserByID", mock.Anything, tx1, targetUserID).
				Return(&record.User{ID: targetUserID, Subject: "subject-of-52"}, nil).Once()
			database.On("GetConsentByUserIDAndClientIDForUpdate", mock.Anything, tx1, targetUserID, disconnectClientID).
				Return(&record.UserConsent{ID: connectedConsentID, UserID: targetUserID, ClientID: disconnectClientID}, nil).Once()
			database.On("DeleteUserConsent", mock.Anything, tx1, connectedConsentID).Return(true, nil).Once()
			database.On("RevokeUnusedCodesByUserIDAndClientID", mock.Anything, tx1, targetUserID, disconnectClientID).Return(int64(0), nil).Once()
			database.On("GetRefreshTokensByUserIDAndClientID", mock.Anything, tx1, targetUserID, disconnectClientID).
				Return([]*record.RefreshToken{{ID: 31, RefreshTokenJTI: "rt-k1", FirstRefreshTokenJTI: "rt-kfirst"}}, nil).Once()
			database.On("RecordRefreshTokenFamilyRevoked", mock.Anything, tx1, "rt-kfirst", revocation.ReasonClientDisconnected).
				Return(false, data.ErrUniqueViolation).Once()

			stub2 := datamocks.ExpectRunInTransaction(database, tx2)
			expectAdministratorsLock(database, tx2)
			expectUserAdminThroughGroupOn(database, tx2, targetUserID)
			records := recordLoggedEvents(auditLogger)

			rr := specs[2].serve(t, database, auditLogger, logoutTokens, granularScopeOfTarget)

			code, description := decodeErrorEnvelope(t, rr)
			assertManageScopeRequired(t, rr, rr.Code, code, description)
			require.Error(t, stub2.BodyErr)
			assert.Equal(t, []string{
				"AcquireManagePermissionRow", "GetUserPermissionsByUserID", "GetUserRolesByUserID",
				"GetUserGroupsByUserID", "GetGroupPermissionsByGroupIDs", "GetGroupRolesByGroupIDs",
				"GetResourceByResourceIdentifier", "GetPermissionsByResourceID",
			}, callsOn(database, tx2))
			assert.Empty(t, logoutTokens.sent)
			require.Len(t, *records, 1)
			assert.Equal(t, audit.EventAdministratorChangeRefused, (*records)[0].event)
			database.AssertExpectations(t)
		})

		t.Run("DELETE /users/{id}/connected-clients/{clientId} retry uses committing attempt consent state", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			logoutTokens := &recordingLogoutTokens{}
			tx1, tx2 := &sql.Tx{}, &sql.Tx{}

			specs[2].expectPreReads(database)
			datamocks.ExpectRunInTransaction(database, tx1)
			expectAdministratorsLock(database, tx1)
			database.On("GetClientsByIDs", mock.Anything, tx1, []int64{disconnectClientID}).
				Return([]record.Client{disconnectLogoutClient}, nil).Once()
			database.On("GetUserByID", mock.Anything, tx1, targetUserID).
				Return(&record.User{ID: targetUserID, Subject: "subject-of-52"}, nil).Once()
			database.On("GetConsentByUserIDAndClientIDForUpdate", mock.Anything, tx1, targetUserID, disconnectClientID).
				Return(&record.UserConsent{ID: connectedConsentID, UserID: targetUserID, ClientID: disconnectClientID}, nil).Once()
			database.On("DeleteUserConsent", mock.Anything, tx1, connectedConsentID).Return(true, nil).Once()
			database.On("RevokeUnusedCodesByUserIDAndClientID", mock.Anything, tx1, targetUserID, disconnectClientID).Return(int64(0), nil).Once()
			database.On("GetRefreshTokensByUserIDAndClientID", mock.Anything, tx1, targetUserID, disconnectClientID).
				Return([]*record.RefreshToken{{ID: 31, RefreshTokenJTI: "rt-k1", FirstRefreshTokenJTI: "rt-kfirst"}}, nil).Once()
			database.On("RecordRefreshTokenFamilyRevoked", mock.Anything, tx1, "rt-kfirst", revocation.ReasonClientDisconnected).
				Return(false, data.ErrUniqueViolation).Once()

			datamocks.ExpectRunInTransaction(database, tx2)
			expectAdministratorsLock(database, tx2)
			database.On("GetClientsByIDs", mock.Anything, tx2, []int64{disconnectClientID}).
				Return([]record.Client{disconnectLogoutClient}, nil).Once()
			database.On("GetUserByID", mock.Anything, tx2, targetUserID).
				Return(&record.User{ID: targetUserID, Subject: "subject-of-52"}, nil).Once()
			database.On("GetConsentByUserIDAndClientIDForUpdate", mock.Anything, tx2, targetUserID, disconnectClientID).
				Return((*record.UserConsent)(nil), nil).Once()
			database.On("RevokeUnusedCodesByUserIDAndClientID", mock.Anything, tx2, targetUserID, disconnectClientID).Return(int64(0), nil).Once()
			database.On("GetRefreshTokensByUserIDAndClientID", mock.Anything, tx2, targetUserID, disconnectClientID).
				Return([]*record.RefreshToken{{ID: 31, RefreshTokenJTI: "rt-k1", FirstRefreshTokenJTI: "rt-kfirst"}}, nil).Once()
			database.On("RecordRefreshTokenFamilyRevoked", mock.Anything, tx2, "rt-kfirst", revocation.ReasonClientDisconnected).
				Return(false, nil).Once()
			database.On("MarkRefreshTokenAsRevoked", mock.Anything, tx2, int64(31)).Return(true, nil).Once()

			auditLogger.On("Log", mock.Anything, audit.EventDisconnectedClient, mock.Anything).Return().Once()

			rr := specs[2].serve(t, database, auditLogger, logoutTokens, "authserver:manage")

			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			assert.Equal(t, [][]backchannel.Delivery{specs[2].wantDeliveries}, logoutTokens.sent)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, audit.EventDeletedUserConsent, mock.Anything)
			assert.Equal(t, []string{
				"AcquireManagePermissionRow", "GetClientsByIDs", "GetUserByID",
				"GetConsentByUserIDAndClientIDForUpdate", "RevokeUnusedCodesByUserIDAndClientID",
				"GetRefreshTokensByUserIDAndClientID", "RecordRefreshTokenFamilyRevoked", "MarkRefreshTokenAsRevoked",
			}, callsOn(database, tx2))
			database.AssertExpectations(t)
			auditLogger.AssertExpectations(t)
		})
	})

	t.Run("self-service account connected-client disconnect stays unguarded", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		logoutTokens := &recordingLogoutTokens{}

		const subject = "self-service-user"
		database.On("GetUserBySubject", mock.Anything, (*sql.Tx)(nil), subject).
			Return(&record.User{ID: targetUserID, Subject: subject, Enabled: true}, nil).Once()
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), disconnectClientID).
			Return(&record.Client{ID: disconnectClientID, ClientIdentifier: "app-3"}, nil).Once()

		datamocks.ExpectRunInTransaction(database, ceilingLockTx)
		database.On("GetClientsByIDs", mock.Anything, ceilingLockTx, []int64{disconnectClientID}).
			Return([]record.Client{disconnectLogoutClient}, nil).Once()
		database.On("GetUserByID", mock.Anything, ceilingLockTx, targetUserID).
			Return(&record.User{ID: targetUserID, Subject: subject}, nil).Once()
		database.On("GetConsentByUserIDAndClientIDForUpdate", mock.Anything, ceilingLockTx, targetUserID, disconnectClientID).
			Return(&record.UserConsent{ID: connectedConsentID, UserID: targetUserID, ClientID: disconnectClientID}, nil).Once()
		database.On("DeleteUserConsent", mock.Anything, ceilingLockTx, connectedConsentID).Return(true, nil).Once()
		database.On("RevokeUnusedCodesByUserIDAndClientID", mock.Anything, ceilingLockTx, targetUserID, disconnectClientID).
			Return(int64(0), nil).Once()
		database.On("GetRefreshTokensByUserIDAndClientID", mock.Anything, ceilingLockTx, targetUserID, disconnectClientID).
			Return([]*record.RefreshToken{}, nil).Once()

		auditLogger.On("Log", mock.Anything, audit.EventDeletedOwnUserConsent, mock.Anything).Return().Once()
		auditLogger.On("Log", mock.Anything, audit.EventDisconnectedClient, mock.Anything).Return().Once()

		r := httptest.NewRequest(http.MethodDelete, "/api/v1/account/connected-clients/3", nil)
		r.SetPathValue("clientId", "3")
		r = withSessionSettings(setTokenContextWithClaims(r, map[string]interface{}{"sub": subject}))
		rr := httptest.NewRecorder()
		HandleAccountConnectedClientDelete(database, auditLogger, logoutTokens).ServeHTTP(rr, r)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assert.Equal(t, "GetClientsByIDs", firstCallOn(database, ceilingLockTx))
		assertNotAttemptedOnClientDatabase(t, database,
			"AcquireManagePermissionRow", "GetUserPermissionsByUserID", "GetUserRolesByUserID", "GetUserGroupsByUserID")
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})
}

// Client settings (PUT /api/v1/admin/clients/{id}) and token settings
// (PUT /api/v1/admin/clients/{id}/tokens) take AcquireManagePermissionRow first on every attempt
// for every caller (including authserver:manage), then AcquireClientRow and GetClientByID inside
// the shared client writer (and rename transaction for settings), returning 404 NOT_FOUND without
// audit when the client disappeared, re-checking the client target ceiling for callers below
// authserver:manage before any identifier validation or writes, skipping target-policy reads for
// authserver:manage, and keeping attempt-local state across retries (#1135 decisions 2, 3, 4 and 5).
func TestCeilingUnderLock_ClientSettingsAndTokens(t *testing.T) {
	expectClientOrdinaryOn := func(database *datamocks.Database, tx *sql.Tx, clientID int64) {
		database.On("GetClientPermissionsByClientID", mock.Anything, tx, clientID).Return([]record.ClientPermission{}, nil).Once()
		database.On("GetClientRolesByClientID", mock.Anything, tx, clientID).Return([]record.ClientRole{}, nil).Once()
		database.On("GetClientGroupsByClientID", mock.Anything, tx, clientID).Return([]record.ClientGroup{}, nil).Once()
	}

	type clientWriteSpec struct {
		name              string
		serve             func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder
		auditEvent        string
		forbiddenCalls    []string
		expectTxWrites    func(database *datamocks.Database, tx *sql.Tx)
		wantManageTxCalls []string
		wantGranularTail  []string
	}

	specs := []clientWriteSpec{
		{
			name: "PUT /clients/{id}",
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
				r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58",
					withExpectedClientSettingsJSON(`{"clientIdentifier":"target-client","description":"changed","enabled":true}`,
						&record.Client{ID: targetClientID, ClientIdentifier: "target-client"}),
					scope)
				rr := httptest.NewRecorder()
				HandleClientUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, r)
				return rr
			},
			auditEvent:     audit.EventUpdatedClientSettings,
			forbiddenCalls: []string{"SetClientIdentifier", "SetClientRememberConsent", "UpdateClient", "RevokeCodesByClientID"},
			expectTxWrites: func(database *datamocks.Database, tx *sql.Tx) {
				database.On("SetClientIdentifier", mock.Anything, tx, targetClientID, "target-client").Return(false, nil).Once()
				database.On("UpdateClient", mock.Anything, tx, mock.Anything).Return(nil).Once()
			},
			wantManageTxCalls: []string{"AcquireManagePermissionRow", "AcquireClientRow", "GetClientByID", "SetClientIdentifier", "UpdateClient"},
			wantGranularTail:  []string{"SetClientIdentifier", "UpdateClient"},
		},
		{
			name: "PUT /clients/{id}/tokens",
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
				r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/tokens",
					`{"tokenExpirationInSeconds":900,"refreshTokenOfflineIdleTimeoutInSeconds":0,"refreshTokenOfflineMaxLifetimeInSeconds":0,"includeOpenIDConnectClaimsInAccessToken":"on","includeOpenIDConnectClaimsInIdToken":"default"}`, scope)
				r = r.WithContext(reqctx.WithSettings(r.Context(), &record.Settings{}))
				rr := httptest.NewRecorder()
				HandleClientTokensPut(database, auditLogger).ServeHTTP(rr, r)
				return rr
			},
			auditEvent:     audit.EventUpdatedClientTokens,
			forbiddenCalls: []string{"UpdateClient"},
			expectTxWrites: func(database *datamocks.Database, tx *sql.Tx) {
				database.On("UpdateClient", mock.Anything, tx, mock.Anything).Return(nil).Once()
			},
			wantManageTxCalls: []string{"AcquireManagePermissionRow", "AcquireClientRow", "GetClientByID", "UpdateClient"},
			wantGranularTail:  []string{"UpdateClient"},
		},
	}

	t.Run("role-derived promotion under lock names causing role_ids", func(t *testing.T) {
		for _, spec := range specs {
			t.Run(spec.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
					Return(&record.Client{ID: targetClientID, ClientIdentifier: "target-client"}, nil).Once()
				expectClientOrdinaryBeforeTx(database, targetClientID, false)

				stub := datamocks.ExpectRunInTransaction(database, ceilingLockTx)
				expectAdministratorsLock(database, ceilingLockTx)
				database.On("AcquireClientRow", mock.Anything, ceilingLockTx, targetClientID).Return(nil).Once()
				database.On("GetClientByID", mock.Anything, ceilingLockTx, targetClientID).
					Return(&record.Client{ID: targetClientID, ClientIdentifier: "target-client"}, nil).Once()
				database.On("GetClientPermissionsByClientID", mock.Anything, ceilingLockTx, targetClientID).
					Return([]record.ClientPermission{}, nil).Once()
				database.On("GetClientRolesByClientID", mock.Anything, ceilingLockTx, targetClientID).
					Return([]record.ClientRole{{ClientID: targetClientID, RoleID: heldAdminRoleID}}, nil).Once()
				database.On("GetClientGroupsByClientID", mock.Anything, ceilingLockTx, targetClientID).
					Return([]record.ClientGroup{}, nil).Once()
				database.On("GetRolePermissionsByRoleIDs", mock.Anything, ceilingLockTx, []int64{heldAdminRoleID}).
					Return([]record.RolePermission{{RoleID: heldAdminRoleID, PermissionID: permManage}}, nil).Once()
				expectAuthServerPermissionsOn(database, ceilingLockTx)
				records := recordLoggedEvents(auditLogger)

				rr := spec.serve(t, database, auditLogger, granularScopeOfClients)

				code, description := decodeErrorEnvelope(t, rr)
				assertManageScopeRequired(t, rr, rr.Code, code, description)
				require.Error(t, stub.BodyErr)
				assert.Equal(t, []string{"AcquireManagePermissionRow", "AcquireClientRow", "GetClientByID"}, callsOn(database, ceilingLockTx)[:3])
				assertNotAttemptedOnClientDatabase(t, database, spec.forbiddenCalls...)
				require.Len(t, *records, 1)
				refusal := (*records)[0]
				assert.Equal(t, audit.EventAdministratorChangeRefused, refusal.event)
				assert.Equal(t, grantCaller, refusal.details["logged_in_user"])
				assert.Equal(t, ceilingTarget, refusal.details["ceiling"])
				assert.Equal(t, targetKindClient, refusal.details["target_kind"])
				assert.Equal(t, targetClientID, refusal.details["target_id"])
				assert.Equal(t, []int64{heldAdminRoleID}, refusal.details["role_ids"])
				assert.NotContains(t, refusal.details, "user_id")
				database.AssertExpectations(t)
			})
		}
	})

	t.Run("target refusal takes priority over rename identifier conflict", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
			Return(&record.Client{ID: targetClientID, ClientIdentifier: "target-client"}, nil).Once()
		expectClientOrdinaryBeforeTx(database, targetClientID, false)

		stub := datamocks.ExpectRunInTransaction(database, ceilingLockTx)
		expectAdministratorsLock(database, ceilingLockTx)
		database.On("AcquireClientRow", mock.Anything, ceilingLockTx, targetClientID).Return(nil).Once()
		// Promoted to administrator via administrative scopes allowance under the lock, while the
		// submitted rename "ab" would fail identifier validation if checked first.
		database.On("GetClientByID", mock.Anything, ceilingLockTx, targetClientID).
			Return(&record.Client{ID: targetClientID, ClientIdentifier: "target-client", AdministrativeScopesAllowed: true}, nil).Once()
		records := recordLoggedEvents(auditLogger)

		r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58",
			withExpectedClientSettingsJSON(`{"clientIdentifier":"ab","description":"changed","enabled":true}`,
				&record.Client{ID: targetClientID, ClientIdentifier: "target-client"}),
			granularScopeOfClients)
		rr := httptest.NewRecorder()
		HandleClientUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, r)

		code, description := decodeErrorEnvelope(t, rr)
		assertManageScopeRequired(t, rr, rr.Code, code, description)
		require.Error(t, stub.BodyErr)
		assert.Equal(t, []string{"AcquireManagePermissionRow", "AcquireClientRow", "GetClientByID"}, callsOn(database, ceilingLockTx))
		assertNotAttemptedOnClientDatabase(t, database, "GetClientByClientIdentifier", "GetResourceByResourceIdentifier", "SetClientIdentifier", "UpdateClient")
		require.Len(t, *records, 1)
		assert.Equal(t, audit.EventAdministratorChangeRefused, (*records)[0].event)
		database.AssertExpectations(t)
	})

	t.Run("authserver:manage takes lock first and skips target-policy reads", func(t *testing.T) {
		for _, spec := range specs {
			t.Run(spec.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
					Return(&record.Client{ID: targetClientID, ClientIdentifier: "target-client"}, nil).Once()
				datamocks.ExpectRunInTransaction(database, ceilingLockTx)
				expectAdministratorsLock(database, ceilingLockTx)
				database.On("AcquireClientRow", mock.Anything, ceilingLockTx, targetClientID).Return(nil).Once()
				database.On("GetClientByID", mock.Anything, ceilingLockTx, targetClientID).
					Return(&record.Client{ID: targetClientID, ClientIdentifier: "target-client"}, nil).Once()
				spec.expectTxWrites(database, ceilingLockTx)
				stubClientResponseLoads(database)
				auditLogger.On("Log", mock.Anything, spec.auditEvent, mock.Anything).Return().Once()

				rr := spec.serve(t, database, auditLogger, "authserver:manage")

				require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
				assert.Equal(t, spec.wantManageTxCalls, callsOn(database, ceilingLockTx))
				assertNotAttemptedOnClientDatabase(t, database,
					"GetClientPermissionsByClientID", "GetClientRolesByClientID", "GetClientGroupsByClientID")
				database.AssertExpectations(t)
				auditLogger.AssertExpectations(t)
			})
		}
	})

	t.Run("granular caller succeeds on ordinary client under lock", func(t *testing.T) {
		for _, spec := range specs {
			t.Run(spec.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
					Return(&record.Client{ID: targetClientID, ClientIdentifier: "target-client"}, nil).Once()
				expectClientOrdinaryBeforeTx(database, targetClientID, false)

				datamocks.ExpectRunInTransaction(database, ceilingLockTx)
				expectAdministratorsLock(database, ceilingLockTx)
				database.On("AcquireClientRow", mock.Anything, ceilingLockTx, targetClientID).Return(nil).Once()
				database.On("GetClientByID", mock.Anything, ceilingLockTx, targetClientID).
					Return(&record.Client{ID: targetClientID, ClientIdentifier: "target-client"}, nil).Once()
				expectClientOrdinaryOn(database, ceilingLockTx, targetClientID)
				spec.expectTxWrites(database, ceilingLockTx)
				stubClientResponseLoads(database)
				auditLogger.On("Log", mock.Anything, spec.auditEvent, mock.Anything).Return().Once()

				rr := spec.serve(t, database, auditLogger, granularScopeOfClients)

				require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
				txCalls := callsOn(database, ceilingLockTx)
				require.GreaterOrEqual(t, len(txCalls), 3+len(spec.wantGranularTail))
				assert.Equal(t, []string{"AcquireManagePermissionRow", "AcquireClientRow", "GetClientByID"}, txCalls[:3])
				assert.Equal(t, spec.wantGranularTail, txCalls[len(txCalls)-len(spec.wantGranularTail):])
				database.AssertExpectations(t)
				auditLogger.AssertExpectations(t)
			})
		}
	})

	t.Run("missing client under lock returns 404 NOT_FOUND without audit", func(t *testing.T) {
		for _, scope := range []string{granularScopeOfClients, "authserver:manage"} {
			for _, spec := range specs {
				t.Run(spec.name+"/"+scope, func(t *testing.T) {
					database := datamocks.NewDatabase(t)
					auditLogger := handlersmocks.NewAuditLogger(t)

					database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
						Return(&record.Client{ID: targetClientID, ClientIdentifier: "target-client"}, nil).Once()
					if scope != "authserver:manage" {
						expectClientOrdinaryBeforeTx(database, targetClientID, false)
					}

					stub := datamocks.ExpectRunInTransaction(database, ceilingLockTx)
					expectAdministratorsLock(database, ceilingLockTx)
					database.On("AcquireClientRow", mock.Anything, ceilingLockTx, targetClientID).Return(nil).Once()
					database.On("GetClientByID", mock.Anything, ceilingLockTx, targetClientID).Return(nil, nil).Once()

					rr := spec.serve(t, database, auditLogger, scope)

					require.Equal(t, http.StatusNotFound, rr.Code, rr.Body.String())
					code, _ := decodeErrorEnvelope(t, rr)
					assert.Equal(t, "NOT_FOUND", code)
					require.ErrorIs(t, stub.BodyErr, errClientNotFound)
					assert.Equal(t, []string{"AcquireManagePermissionRow", "AcquireClientRow", "GetClientByID"}, callsOn(database, ceilingLockTx))
					assertNotAttemptedOnClientDatabase(t, database, spec.forbiddenCalls...)
					auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
					database.AssertExpectations(t)
				})
			}
		}
	})

	t.Run("failed lock or policy read under lock fails closed with 500", func(t *testing.T) {
		for _, spec := range specs {
			t.Run(spec.name+"/AcquireManagePermissionRow fails", func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
					Return(&record.Client{ID: targetClientID, ClientIdentifier: "target-client"}, nil).Once()
				expectClientOrdinaryBeforeTx(database, targetClientID, false)

				stub := datamocks.ExpectRunInTransaction(database, ceilingLockTx)
				database.On("AcquireManagePermissionRow", mock.Anything, ceilingLockTx).
					Return(int64(0), errors.New("lock timeout")).Once()

				rr := spec.serve(t, database, auditLogger, granularScopeOfClients)

				assert.Equal(t, http.StatusInternalServerError, rr.Code, rr.Body.String())
				require.Error(t, stub.BodyErr)
				assertNotAttemptedOnClientDatabase(t, database, append([]string{"AcquireClientRow"}, spec.forbiddenCalls...)...)
				auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
				database.AssertExpectations(t)
			})

			t.Run(spec.name+"/policy read fails", func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
					Return(&record.Client{ID: targetClientID, ClientIdentifier: "target-client"}, nil).Once()
				expectClientOrdinaryBeforeTx(database, targetClientID, false)

				stub := datamocks.ExpectRunInTransaction(database, ceilingLockTx)
				expectAdministratorsLock(database, ceilingLockTx)
				database.On("AcquireClientRow", mock.Anything, ceilingLockTx, targetClientID).Return(nil).Once()
				database.On("GetClientByID", mock.Anything, ceilingLockTx, targetClientID).
					Return(&record.Client{ID: targetClientID, ClientIdentifier: "target-client"}, nil).Once()
				database.On("GetClientPermissionsByClientID", mock.Anything, ceilingLockTx, targetClientID).
					Return(nil, errors.New("policy db down")).Once()

				rr := spec.serve(t, database, auditLogger, granularScopeOfClients)

				assert.Equal(t, http.StatusInternalServerError, rr.Code, rr.Body.String())
				require.Error(t, stub.BodyErr)
				assertNotAttemptedOnClientDatabase(t, database, spec.forbiddenCalls...)
				auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
				database.AssertExpectations(t)
			})
		}
	})

	t.Run("retries recheck under lock and discard rolled-back attempt state", func(t *testing.T) {
		t.Run("PUT /clients/{id} conflict retry refuses when client became administrator", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			tx1, tx2 := &sql.Tx{}, &sql.Tx{}

			database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
				Return(&record.Client{ID: targetClientID, ClientIdentifier: "old-name"}, nil).Once()
			expectClientOrdinaryBeforeTx(database, targetClientID, false)

			// Attempt 1: renames, then family record hits ErrUniqueViolation so RevokeClientGrantsTx retries.
			datamocks.ExpectRunInTransaction(database, tx1)
			expectAdministratorsLock(database, tx1)
			database.On("AcquireClientRow", mock.Anything, tx1, targetClientID).Return(nil).Once()
			database.On("GetClientByID", mock.Anything, tx1, targetClientID).
				Return(&record.Client{ID: targetClientID, ClientIdentifier: "old-name"}, nil).Once()
			expectClientOrdinaryOn(database, tx1, targetClientID)
			database.On("GetClientByClientIdentifier", mock.Anything, tx1, "new-name").Return(nil, nil).Once()
			database.On("GetResourceByResourceIdentifier", mock.Anything, tx1, "new-name").Return(nil, nil).Once()
			database.On("SetClientIdentifier", mock.Anything, tx1, targetClientID, "new-name").Return(true, nil).Once()
			database.On("UpdateClient", mock.Anything, tx1, mock.Anything).Return(nil).Once()
			database.On("RevokeCodesByClientID", mock.Anything, tx1, targetClientID).Return(int64(0), nil).Once()
			database.On("GetRefreshTokensByClientID", mock.Anything, tx1, targetClientID).
				Return([]*record.RefreshToken{{ID: 1, RefreshTokenJTI: "rt-1", FirstRefreshTokenJTI: "fam-1"}}, nil).Once()
			database.On("RecordRefreshTokenFamilyRevoked", mock.Anything, tx1, "fam-1", revocation.ReasonClientIdentifierChanged).
				Return(false, data.ErrUniqueViolation).Once()

			// Attempt 2: client became an administrator before tx2 took the lock.
			stub2 := datamocks.ExpectRunInTransaction(database, tx2)
			expectAdministratorsLock(database, tx2)
			database.On("AcquireClientRow", mock.Anything, tx2, targetClientID).Return(nil).Once()
			database.On("GetClientByID", mock.Anything, tx2, targetClientID).
				Return(&record.Client{ID: targetClientID, ClientIdentifier: "old-name", AdministrativeScopesAllowed: true}, nil).Once()
			records := recordLoggedEvents(auditLogger)

			r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58",
				withExpectedClientSettingsJSON(`{"clientIdentifier":"new-name","description":"changed","enabled":true}`,
					&record.Client{ID: targetClientID, ClientIdentifier: "old-name"}),
				granularScopeOfClients)
			rr := httptest.NewRecorder()
			HandleClientUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, r)

			code, description := decodeErrorEnvelope(t, rr)
			assertManageScopeRequired(t, rr, rr.Code, code, description)
			require.Error(t, stub2.BodyErr)
			assert.Equal(t, []string{"AcquireManagePermissionRow", "AcquireClientRow", "GetClientByID"}, callsOn(database, tx2))
			require.Len(t, *records, 1, "only the target refusal is audited, never a revocation or settings update")
			assert.Equal(t, audit.EventAdministratorChangeRefused, (*records)[0].event)
			database.AssertExpectations(t)
		})

		t.Run("PUT /clients/{id} conflict retry discards attempt 1 rename flag when attempt 2 makes no rename", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			tx1, tx2 := &sql.Tx{}, &sql.Tx{}

			database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
				Return(&record.Client{ID: targetClientID, ClientIdentifier: "old-name"}, nil).Once()

			// Attempt 1: SetClientIdentifier reports true, then revocation hits ErrUniqueViolation.
			datamocks.ExpectRunInTransaction(database, tx1)
			expectAdministratorsLock(database, tx1)
			database.On("AcquireClientRow", mock.Anything, tx1, targetClientID).Return(nil).Once()
			database.On("GetClientByID", mock.Anything, tx1, targetClientID).
				Return(&record.Client{ID: targetClientID, ClientIdentifier: "old-name"}, nil).Once()
			database.On("GetClientByClientIdentifier", mock.Anything, tx1, "new-name").Return(nil, nil).Once()
			database.On("GetResourceByResourceIdentifier", mock.Anything, tx1, "new-name").Return(nil, nil).Once()
			database.On("SetClientIdentifier", mock.Anything, tx1, targetClientID, "new-name").Return(true, nil).Once()
			database.On("UpdateClient", mock.Anything, tx1, mock.Anything).Return(nil).Once()
			database.On("RevokeCodesByClientID", mock.Anything, tx1, targetClientID).Return(int64(0), nil).Once()
			database.On("GetRefreshTokensByClientID", mock.Anything, tx1, targetClientID).
				Return([]*record.RefreshToken{{ID: 1, RefreshTokenJTI: "rt-1", FirstRefreshTokenJTI: "fam-1"}}, nil).Once()
			database.On("RecordRefreshTokenFamilyRevoked", mock.Anything, tx1, "fam-1", revocation.ReasonClientIdentifierChanged).
				Return(false, data.ErrUniqueViolation).Once()

			// Attempt 2: row still matches expectedSettings, and SetClientIdentifier reports false;
			// no revocation runs and revoked_client_grants must not be audited.
			datamocks.ExpectRunInTransaction(database, tx2)
			expectAdministratorsLock(database, tx2)
			database.On("AcquireClientRow", mock.Anything, tx2, targetClientID).Return(nil).Once()
			database.On("GetClientByID", mock.Anything, tx2, targetClientID).
				Return(&record.Client{ID: targetClientID, ClientIdentifier: "old-name"}, nil).Once()
			database.On("GetClientByClientIdentifier", mock.Anything, tx2, "new-name").Return(nil, nil).Once()
			database.On("GetResourceByResourceIdentifier", mock.Anything, tx2, "new-name").Return(nil, nil).Once()
			database.On("SetClientIdentifier", mock.Anything, tx2, targetClientID, "new-name").Return(false, nil).Once()
			database.On("UpdateClient", mock.Anything, tx2, mock.Anything).Return(nil).Once()
			stubClientResponseLoads(database)
			records := recordLoggedEvents(auditLogger)

			r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58",
				withExpectedClientSettingsJSON(`{"clientIdentifier":"new-name","description":"changed","enabled":true}`,
					&record.Client{ID: targetClientID, ClientIdentifier: "old-name"}),
				"authserver:manage")
			rr := httptest.NewRecorder()
			HandleClientUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, r)

			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			require.Len(t, *records, 1, "discarded attempt 1 must not leak revoked_client_grants")
			assert.Equal(t, audit.EventUpdatedClientSettings, (*records)[0].event)
			assert.Equal(t, []string{"AcquireManagePermissionRow", "AcquireClientRow", "GetClientByID", "GetClientByClientIdentifier", "GetResourceByResourceIdentifier", "SetClientIdentifier", "UpdateClient"}, callsOn(database, tx2))
			database.AssertExpectations(t)
		})

		t.Run("PUT /clients/{id}/tokens retry discards attempt 1 public-invariant mutations", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			tx1, tx2 := &sql.Tx{}, &sql.Tx{}

			pkceOff := false
			database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
				Return(&record.Client{
					ID:                       targetClientID,
					ClientIdentifier:         "target-client",
					IsPublic:                 false,
					ClientCredentialsEnabled: false,
					PKCERequired:             nil,
				}, nil).Once()

			// Simulate a deadlock retry where RunInTransaction invokes the body twice on tx1 then tx2.
			database.On("RunInTransaction", mock.Anything, mock.Anything).
				Run(func(args mock.Arguments) {
					fn := args.Get(1).(func(*sql.Tx) error)
					firstErr := fn(tx1)
					require.Error(t, firstErr)
					secondErr := fn(tx2)
					require.NoError(t, secondErr)
				}).Return(nil).Once()

			// Attempt 1 sees IsPublic=true (which applies public invariants on the attempt copy)
			// and fails at UpdateClient.
			expectAdministratorsLock(database, tx1)
			database.On("AcquireClientRow", mock.Anything, tx1, targetClientID).Return(nil).Once()
			database.On("GetClientByID", mock.Anything, tx1, targetClientID).
				Return(&record.Client{ID: targetClientID, ClientIdentifier: "target-client", IsPublic: true}, nil).Once()
			database.On("UpdateClient", mock.Anything, tx1, mock.Anything).Return(errors.New("deadlock")).Once()

			// Attempt 2 sees IsPublic=false (confidential); the written client must keep
			// ClientCredentialsEnabled=true and PKCERequired=false from attempt 2's locked row,
			// neither attempt 1's forced public invariants nor the stale pre-transaction snapshot.
			expectAdministratorsLock(database, tx2)
			database.On("AcquireClientRow", mock.Anything, tx2, targetClientID).Return(nil).Once()
			database.On("GetClientByID", mock.Anything, tx2, targetClientID).
				Return(&record.Client{
					ID:                       targetClientID,
					ClientIdentifier:         "target-client",
					IsPublic:                 false,
					ClientSecretEncrypted:    []byte("sec"),
					ClientCredentialsEnabled: true,
					PKCERequired:             &pkceOff,
				}, nil).Once()
			var written *record.Client
			database.On("UpdateClient", mock.Anything, tx2, mock.Anything).
				Run(func(args mock.Arguments) {
					cp := *args.Get(2).(*record.Client)
					written = &cp
				}).Return(nil).Once()
			stubClientResponseLoads(database)
			auditLogger.On("Log", mock.Anything, audit.EventUpdatedClientTokens, mock.Anything).Return().Once()

			r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/tokens",
				`{"tokenExpirationInSeconds":900,"refreshTokenOfflineIdleTimeoutInSeconds":0,"refreshTokenOfflineMaxLifetimeInSeconds":0,"includeOpenIDConnectClaimsInAccessToken":"on","includeOpenIDConnectClaimsInIdToken":"default"}`,
				"authserver:manage")
			r = r.WithContext(reqctx.WithSettings(r.Context(), &record.Settings{}))
			rr := httptest.NewRecorder()
			HandleClientTokensPut(database, auditLogger).ServeHTTP(rr, r)

			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			require.NotNil(t, written)
			assert.False(t, written.IsPublic)
			assert.True(t, written.ClientCredentialsEnabled, "attempt 1 public invariants must not leak into attempt 2")
			require.NotNil(t, written.PKCERequired)
			assert.False(t, *written.PKCERequired, "attempt 1 PKCE override must not leak into attempt 2")
			assert.Equal(t, []string{"AcquireManagePermissionRow", "AcquireClientRow", "GetClientByID", "UpdateClient"}, callsOn(database, tx2))
			database.AssertExpectations(t)
			auditLogger.AssertExpectations(t)
		})
	})
}

// Client brand (PUT /api/v1/admin/clients/{id}/brand), DPoP (PUT /api/v1/admin/clients/{id}/dpop)
// and back-channel logout (PUT /api/v1/admin/clients/{id}/backchannel-logout) take
// AcquireManagePermissionRow first on every attempt for every caller (#1135 decisions 2, 3, 4, 5
// and 12). Brand assignment then locks settings row 1 and reads the client with
// GetClientByIDForUpdate before any ordinary read, preserving settings-before-clients order and
// leaving updated_at untouched on an unchanged assignment; DPoP and back-channel logout take
// AcquireClientRow then GetClientByID. All three return 404 NOT_FOUND without audit if the client
// disappeared before the locked read.
func TestCeilingUnderLock_ClientBrandDPoPAndBackchannelLogout(t *testing.T) {
	t.Run("brand assignment locks administrators, settings, then client via GetClientByIDForUpdate and refuses promoted client", func(t *testing.T) {
		reasons := []struct {
			name              string
			lockedRow         func() *record.Client
			expectPolicyReads func(database *datamocks.Database)
			wantRoleIDs       []int64
		}{
			{
				name: "administrative scopes switched on",
				lockedRow: func() *record.Client {
					return &record.Client{ID: targetClientID, ClientIdentifier: "target-client", AdministrativeScopesAllowed: true}
				},
			},
			{
				name: "administrative permission granted",
				lockedRow: func() *record.Client {
					return &record.Client{ID: targetClientID, ClientIdentifier: "target-client"}
				},
				expectPolicyReads: func(database *datamocks.Database) {
					database.On("GetClientPermissionsByClientID", mock.Anything, ceilingLockTx, targetClientID).
						Return([]record.ClientPermission{{ClientID: targetClientID, PermissionID: permManage}}, nil).Once()
					database.On("GetClientRolesByClientID", mock.Anything, ceilingLockTx, targetClientID).
						Return([]record.ClientRole{}, nil).Once()
					database.On("GetClientGroupsByClientID", mock.Anything, ceilingLockTx, targetClientID).
						Return([]record.ClientGroup{}, nil).Once()
					expectAuthServerPermissionsOn(database, ceilingLockTx)
				},
			},
			{
				name: "administrative role granted",
				lockedRow: func() *record.Client {
					return &record.Client{ID: targetClientID, ClientIdentifier: "target-client"}
				},
				expectPolicyReads: func(database *datamocks.Database) {
					database.On("GetClientPermissionsByClientID", mock.Anything, ceilingLockTx, targetClientID).
						Return([]record.ClientPermission{}, nil).Once()
					database.On("GetClientRolesByClientID", mock.Anything, ceilingLockTx, targetClientID).
						Return([]record.ClientRole{{ClientID: targetClientID, RoleID: heldAdminRoleID}}, nil).Once()
					database.On("GetClientGroupsByClientID", mock.Anything, ceilingLockTx, targetClientID).
						Return([]record.ClientGroup{}, nil).Once()
					database.On("GetRolePermissionsByRoleIDs", mock.Anything, ceilingLockTx, []int64{heldAdminRoleID}).
						Return([]record.RolePermission{{RoleID: heldAdminRoleID, PermissionID: permManage}}, nil).Once()
					expectAuthServerPermissionsOn(database, ceilingLockTx)
				},
				wantRoleIDs: []int64{heldAdminRoleID},
			},
			{
				name: "administrative group role joined",
				lockedRow: func() *record.Client {
					return &record.Client{ID: targetClientID, ClientIdentifier: "target-client"}
				},
				expectPolicyReads: func(database *datamocks.Database) {
					database.On("GetClientPermissionsByClientID", mock.Anything, ceilingLockTx, targetClientID).
						Return([]record.ClientPermission{}, nil).Once()
					database.On("GetClientRolesByClientID", mock.Anything, ceilingLockTx, targetClientID).
						Return([]record.ClientRole{}, nil).Once()
					database.On("GetClientGroupsByClientID", mock.Anything, ceilingLockTx, targetClientID).
						Return([]record.ClientGroup{{ClientID: targetClientID, GroupID: heldAdminRoleGroupID}}, nil).Once()
					database.On("GetGroupPermissionsByGroupIDs", mock.Anything, ceilingLockTx, []int64{heldAdminRoleGroupID}).
						Return([]record.GroupPermission{}, nil).Once()
					database.On("GetGroupRolesByGroupIDs", mock.Anything, ceilingLockTx, []int64{heldAdminRoleGroupID}).
						Return([]record.GroupRole{{GroupID: heldAdminRoleGroupID, RoleID: heldGroupAdminRoleID}}, nil).Once()
					database.On("GetRolePermissionsByRoleIDs", mock.Anything, ceilingLockTx, []int64{heldGroupAdminRoleID}).
						Return([]record.RolePermission{{RoleID: heldGroupAdminRoleID, PermissionID: permManage}}, nil).Once()
					expectAuthServerPermissionsOn(database, ceilingLockTx)
				},
				wantRoleIDs: []int64{heldGroupAdminRoleID},
			},
		}

		for _, reason := range reasons {
			t.Run(reason.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
					Return(&record.Client{ID: targetClientID, ClientIdentifier: "target-client"}, nil).Once()
				expectClientOrdinaryBeforeTx(database, targetClientID, false)

				stub := datamocks.ExpectRunInTransaction(database, ceilingLockTx)
				expectAdministratorsLock(database, ceilingLockTx)
				database.On("AcquireSettingsRow", mock.Anything, ceilingLockTx, int64(1)).Return(nil).Once()
				database.On("GetClientByIDForUpdate", mock.Anything, ceilingLockTx, targetClientID).
					Return(reason.lockedRow(), nil).Once()
				if reason.expectPolicyReads != nil {
					reason.expectPolicyReads(database)
				}
				records := recordLoggedEvents(auditLogger)

				r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/brand", `{"brandId":7}`, granularScopeOfClients)
				rr := httptest.NewRecorder()
				HandleClientBrandPut(database, auditLogger).ServeHTTP(rr, r)

				code, description := decodeErrorEnvelope(t, rr)
				assertManageScopeRequired(t, rr, rr.Code, code, description)
				require.Error(t, stub.BodyErr, "the transaction must roll back")
				txCalls := callsOn(database, ceilingLockTx)
				require.GreaterOrEqual(t, len(txCalls), 3)
				assert.Equal(t, []string{"AcquireManagePermissionRow", "AcquireSettingsRow", "GetClientByIDForUpdate"}, txCalls[:3],
					"lock order: administrators' lock first, settings row second, locking client read third")
				assertNotAttemptedOnClientDatabase(t, database, "AcquireClientRow", "SetClientBrand", "GetBrandByID")
				require.Len(t, *records, 1)
				refusal := (*records)[0]
				assert.Equal(t, audit.EventAdministratorChangeRefused, refusal.event)
				assert.Equal(t, ceilingTarget, refusal.details["ceiling"])
				assert.Equal(t, targetKindClient, refusal.details["target_kind"])
				assert.Equal(t, targetClientID, refusal.details["target_id"])
				if len(reason.wantRoleIDs) > 0 {
					assert.Equal(t, reason.wantRoleIDs, refusal.details["role_ids"])
				} else {
					assert.NotContains(t, refusal.details, "role_ids")
				}
				database.AssertExpectations(t)
			})
		}
	})

	t.Run("brand assignment allowed callers lock in order, skip policy reads for manage, and keep unchanged brand quiet", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			scope       string
			changed     bool
			expectAudit bool
		}{
			{name: "manage-clients changed", scope: granularScopeOfClients, changed: true, expectAudit: true},
			{name: "manage-clients unchanged", scope: granularScopeOfClients, changed: false, expectAudit: false},
			{name: "manage changed skips policy reads", scope: "authserver:manage", changed: true, expectAudit: true},
			{name: "manage unchanged skips policy reads", scope: "authserver:manage", changed: false, expectAudit: false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				var order []string
				note := func(edge string) { order = append(order, edge) }

				database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
					Return(&record.Client{ID: targetClientID, ClientIdentifier: "target-client"}, nil).Once()
				if tc.scope != "authserver:manage" {
					expectClientOrdinaryBeforeTx(database, targetClientID, false)
				}

				stub := datamocks.ExpectRunInTransaction(database, ceilingLockTx, note)
				database.On("AcquireManagePermissionRow", mock.Anything, ceilingLockTx).
					Run(func(mock.Arguments) { note("lock-manage") }).Return(permManage, nil).Once()
				database.On("AcquireSettingsRow", mock.Anything, ceilingLockTx, int64(1)).
					Run(func(mock.Arguments) { note("lock-settings") }).Return(nil).Once()
				database.On("GetClientByIDForUpdate", mock.Anything, ceilingLockTx, targetClientID).
					Run(func(mock.Arguments) { note("lock-client") }).
					Return(&record.Client{ID: targetClientID, ClientIdentifier: "target-client"}, nil).Once()
				if tc.scope != "authserver:manage" {
					expectClientHoldsNothingOn(database, ceilingLockTx, targetClientID)
				}
				database.On("SetClientBrand", mock.Anything, ceilingLockTx, targetClientID, sql.NullInt64{Int64: 7, Valid: true}).
					Run(func(mock.Arguments) { note("set-brand") }).Return(tc.changed, nil).Once()
				if tc.changed {
					database.On("GetBrandByID", mock.Anything, ceilingLockTx, int64(7)).
						Return(&record.Brand{ID: 7, Name: "Acme"}, nil).Once()
				}
				answered := &record.Client{ID: targetClientID, ClientIdentifier: "target-client", BrandID: sql.NullInt64{Int64: 7, Valid: true}}
				database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).Return(answered, nil).Once()
				stubClientResponseLoads(database)
				if tc.expectAudit {
					auditLogger.On("Log", mock.Anything, audit.EventUpdatedClientBrand, map[string]interface{}{
						"client_id":         targetClientID,
						"client_identifier": "target-client",
						"logged_in_user":    grantCaller,
						"brand_id":          int64(7),
						"brand_name":        "Acme",
					}).Run(func(mock.Arguments) { note("audit") }).Return().Once()
				}

				r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/brand", `{"brandId":7}`, tc.scope)
				rr := httptest.NewRecorder()
				HandleClientBrandPut(database, auditLogger).ServeHTTP(rr, r)

				require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
				require.NoError(t, stub.BodyErr)
				wantOrder := []string{"begin", "lock-manage", "lock-settings", "lock-client", "set-brand", "commit"}
				if tc.expectAudit {
					wantOrder = append(wantOrder, "audit")
				}
				assert.Equal(t, wantOrder, order)
				assertNotAttemptedOnClientDatabase(t, database, "AcquireClientRow")
				if tc.scope == "authserver:manage" {
					assertNotAttemptedOnClientDatabase(t, database,
						"GetClientPermissionsByClientID", "GetClientRolesByClientID", "GetClientGroupsByClientID", "GetResourceByResourceIdentifier")
				}
				if !tc.expectAudit {
					auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
					database.AssertNotCalled(t, "GetBrandByID", mock.Anything, mock.Anything, mock.Anything)
				}
				database.AssertExpectations(t)
				auditLogger.AssertExpectations(t)
			})
		}
	})

	t.Run("DPoP allowed narrower caller locks administrators then client and rechecks ceiling on tx", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		var order []string
		note := func(edge string) { order = append(order, edge) }

		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
			Return(&record.Client{ID: targetClientID, ClientIdentifier: "target-client"}, nil).Once()
		expectClientOrdinaryBeforeTx(database, targetClientID, false)

		stub := datamocks.ExpectRunInTransaction(database, ceilingLockTx, note)
		database.On("AcquireManagePermissionRow", mock.Anything, ceilingLockTx).
			Run(func(mock.Arguments) { note("lock-manage") }).Return(permManage, nil).Once()
		database.On("AcquireClientRow", mock.Anything, ceilingLockTx, targetClientID).
			Run(func(mock.Arguments) { note("acquire") }).Return(nil).Once()
		database.On("GetClientByID", mock.Anything, ceilingLockTx, targetClientID).
			Run(func(mock.Arguments) { note("read") }).
			Return(&record.Client{ID: targetClientID, ClientIdentifier: "target-client"}, nil).Once()
		expectClientHoldsNothingOn(database, ceilingLockTx, targetClientID)
		database.On("SetClientDPoPBoundAccessTokens", mock.Anything, ceilingLockTx, targetClientID, true).
			Run(func(mock.Arguments) { note("write") }).Return(nil).Once()
		answered := &record.Client{ID: targetClientID, ClientIdentifier: "target-client", DPoPBoundAccessTokens: true}
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).Return(answered, nil).Once()
		stubClientResponseLoads(database)
		auditLogger.On("Log", mock.Anything, audit.EventUpdatedClientDPoP, map[string]interface{}{
			"client_id":                targetClientID,
			"client_identifier":        "target-client",
			"dpop_bound_access_tokens": true,
			"logged_in_user":           grantCaller,
		}).Run(func(mock.Arguments) { note("audit") }).Return().Once()

		r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/dpop", `{"dpopBoundAccessTokens":true}`, granularScopeOfClients)
		rr := httptest.NewRecorder()
		HandleClientDPoPPut(database, auditLogger).ServeHTTP(rr, r)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		require.NoError(t, stub.BodyErr)
		assert.Equal(t, []string{"begin", "lock-manage", "acquire", "read", "write", "commit", "audit"}, order)
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	t.Run("missing client on locked reload returns 404 without audit", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			expectLocks func(database *datamocks.Database)
			serve       func(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) *httptest.ResponseRecorder
			forbidden   []string
		}{
			{
				name: "PUT /clients/{id}/brand",
				expectLocks: func(database *datamocks.Database) {
					expectAdministratorsLock(database, ceilingLockTx)
					database.On("AcquireSettingsRow", mock.Anything, ceilingLockTx, int64(1)).Return(nil).Once()
					database.On("GetClientByIDForUpdate", mock.Anything, ceilingLockTx, targetClientID).Return(nil, nil).Once()
				},
				serve: func(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
					r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/brand", `{"brandId":7}`, "authserver:manage")
					rr := httptest.NewRecorder()
					HandleClientBrandPut(database, auditLogger).ServeHTTP(rr, r)
					return rr
				},
				forbidden: []string{"SetClientBrand", "GetBrandByID"},
			},
			{
				name: "PUT /clients/{id}/dpop",
				expectLocks: func(database *datamocks.Database) {
					expectAdministratorsLock(database, ceilingLockTx)
					database.On("AcquireClientRow", mock.Anything, ceilingLockTx, targetClientID).Return(nil).Once()
					database.On("GetClientByID", mock.Anything, ceilingLockTx, targetClientID).Return(nil, nil).Once()
				},
				serve: func(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
					r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/dpop", `{"dpopBoundAccessTokens":true}`, "authserver:manage")
					rr := httptest.NewRecorder()
					HandleClientDPoPPut(database, auditLogger).ServeHTTP(rr, r)
					return rr
				},
				forbidden: []string{"SetClientDPoPBoundAccessTokens"},
			},
			{
				name: "PUT /clients/{id}/backchannel-logout",
				expectLocks: func(database *datamocks.Database) {
					expectAdministratorsLock(database, ceilingLockTx)
					database.On("AcquireClientRow", mock.Anything, ceilingLockTx, targetClientID).Return(nil).Once()
					database.On("GetClientByID", mock.Anything, ceilingLockTx, targetClientID).Return(nil, nil).Once()
				},
				serve: func(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
					r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/backchannel-logout",
						`{"backchannelLogoutUri":"","backchannelLogoutSessionRequired":true}`, "authserver:manage")
					r = r.WithContext(reqctx.WithSettings(r.Context(), &record.Settings{}))
					rr := httptest.NewRecorder()
					HandleClientBackchannelLogoutPut(database, auditLogger).ServeHTTP(rr, r)
					return rr
				},
				forbidden: []string{"SetClientBackchannelLogout"},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
					Return(&record.Client{ID: targetClientID, ClientIdentifier: "target-client"}, nil).Once()
				stub := datamocks.ExpectRunInTransaction(database, ceilingLockTx)
				tc.expectLocks(database)

				rr := tc.serve(database, auditLogger)

				assert.Equal(t, http.StatusNotFound, rr.Code)
				code, _ := decodeErrorEnvelope(t, rr)
				assert.Equal(t, "NOT_FOUND", code)
				require.Error(t, stub.BodyErr)
				assertNotAttemptedOnClientDatabase(t, database, tc.forbidden...)
				auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
				database.AssertExpectations(t)
			})
		}
	})

	t.Run("back-channel logout target promotion takes priority over concurrent URI change and public flip", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			loadedURI string
			locked    *record.Client
		}{
			{
				name:      "promoted and URI changed concurrently",
				loadedURI: "https://app.example.com/bcl",
				locked: &record.Client{
					ID:                          targetClientID,
					ClientIdentifier:            "target-client",
					AuthorizationCodeEnabled:    true,
					BackchannelLogoutURI:        "https://other.example.com/bcl",
					AdministrativeScopesAllowed: true,
				},
			},
			{
				name:      "promoted and made public with http URI concurrently",
				loadedURI: "http://app.internal:3000/bcl",
				locked: &record.Client{
					ID:                          targetClientID,
					ClientIdentifier:            "target-client",
					AuthorizationCodeEnabled:    true,
					IsPublic:                    true,
					BackchannelLogoutURI:        "http://app.internal:3000/bcl",
					AdministrativeScopesAllowed: true,
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				loaded := &record.Client{
					ID:                       targetClientID,
					ClientIdentifier:         "target-client",
					AuthorizationCodeEnabled: true,
					BackchannelLogoutURI:     tc.loadedURI,
				}
				database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).Return(loaded, nil).Once()
				expectClientOrdinaryBeforeTx(database, targetClientID, false)

				stub := datamocks.ExpectRunInTransaction(database, ceilingLockTx)
				expectAdministratorsLock(database, ceilingLockTx)
				database.On("AcquireClientRow", mock.Anything, ceilingLockTx, targetClientID).Return(nil).Once()
				database.On("GetClientByID", mock.Anything, ceilingLockTx, targetClientID).Return(tc.locked, nil).Once()
				records := recordLoggedEvents(auditLogger)

				r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/backchannel-logout",
					backchannelLogoutBody(t, tc.loadedURI, true), granularScopeOfClients)
				r = r.WithContext(reqctx.WithSettings(r.Context(), &record.Settings{}))
				rr := httptest.NewRecorder()
				HandleClientBackchannelLogoutPut(database, auditLogger).ServeHTTP(rr, r)

				code, description := decodeErrorEnvelope(t, rr)
				assertManageScopeRequired(t, rr, rr.Code, code, description)
				require.Error(t, stub.BodyErr)
				require.Len(t, *records, 1)
				assert.Equal(t, audit.EventAdministratorChangeRefused, (*records)[0].event)
				assert.Equal(t, ceilingTarget, (*records)[0].details["ceiling"])
				assertNotAttemptedOnClientDatabase(t, database, "SetClientBackchannelLogout")
				database.AssertExpectations(t)
			})
		}
	})

	t.Run("lock and policy read failures fail closed as 500 without audit", func(t *testing.T) {
		t.Run("brand AcquireManagePermissionRow fails", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
				Return(&record.Client{ID: targetClientID, ClientIdentifier: "target-client"}, nil).Once()
			datamocks.ExpectRunInTransaction(database, ceilingLockTx)
			database.On("AcquireManagePermissionRow", mock.Anything, ceilingLockTx).Return(int64(0), errors.New("lock error")).Once()

			r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/brand", `{"brandId":7}`, "authserver:manage")
			rr := httptest.NewRecorder()
			HandleClientBrandPut(database, auditLogger).ServeHTTP(rr, r)

			assert.Equal(t, http.StatusInternalServerError, rr.Code)
			assertNotAttemptedOnClientDatabase(t, database, "AcquireSettingsRow", "GetClientByIDForUpdate", "SetClientBrand")
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})

		t.Run("brand AcquireSettingsRow fails", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
				Return(&record.Client{ID: targetClientID, ClientIdentifier: "target-client"}, nil).Once()
			datamocks.ExpectRunInTransaction(database, ceilingLockTx)
			expectAdministratorsLock(database, ceilingLockTx)
			database.On("AcquireSettingsRow", mock.Anything, ceilingLockTx, int64(1)).Return(errors.New("settings lock error")).Once()

			r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/brand", `{"brandId":7}`, "authserver:manage")
			rr := httptest.NewRecorder()
			HandleClientBrandPut(database, auditLogger).ServeHTTP(rr, r)

			assert.Equal(t, http.StatusInternalServerError, rr.Code)
			assertNotAttemptedOnClientDatabase(t, database, "GetClientByIDForUpdate", "SetClientBrand")
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})

		t.Run("brand policy read fails", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
				Return(&record.Client{ID: targetClientID, ClientIdentifier: "target-client"}, nil).Once()
			expectClientOrdinaryBeforeTx(database, targetClientID, false)
			datamocks.ExpectRunInTransaction(database, ceilingLockTx)
			expectAdministratorsLock(database, ceilingLockTx)
			database.On("AcquireSettingsRow", mock.Anything, ceilingLockTx, int64(1)).Return(nil).Once()
			database.On("GetClientByIDForUpdate", mock.Anything, ceilingLockTx, targetClientID).
				Return(&record.Client{ID: targetClientID, ClientIdentifier: "target-client"}, nil).Once()
			database.On("GetClientPermissionsByClientID", mock.Anything, ceilingLockTx, targetClientID).
				Return(nil, errors.New("policy read error")).Once()

			r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/brand", `{"brandId":7}`, granularScopeOfClients)
			rr := httptest.NewRecorder()
			HandleClientBrandPut(database, auditLogger).ServeHTTP(rr, r)

			assert.Equal(t, http.StatusInternalServerError, rr.Code)
			assertNotAttemptedOnClientDatabase(t, database, "SetClientBrand")
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})

		t.Run("brand deleted for allowed narrower caller returns 400 without audit", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
				Return(&record.Client{ID: targetClientID, ClientIdentifier: "target-client"}, nil).Once()
			expectClientOrdinaryBeforeTx(database, targetClientID, false)
			datamocks.ExpectRunInTransaction(database, ceilingLockTx)
			expectAdministratorsLock(database, ceilingLockTx)
			database.On("AcquireSettingsRow", mock.Anything, ceilingLockTx, int64(1)).Return(nil).Once()
			database.On("GetClientByIDForUpdate", mock.Anything, ceilingLockTx, targetClientID).
				Return(&record.Client{ID: targetClientID, ClientIdentifier: "target-client"}, nil).Once()
			expectClientHoldsNothingOn(database, ceilingLockTx, targetClientID)
			database.On("SetClientBrand", mock.Anything, ceilingLockTx, targetClientID, sql.NullInt64{Int64: 7, Valid: true}).
				Return(false, data.ErrBrandNotFound).Once()

			r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/brand", `{"brandId":7}`, granularScopeOfClients)
			rr := httptest.NewRecorder()
			HandleClientBrandPut(database, auditLogger).ServeHTTP(rr, r)

			assert.Equal(t, http.StatusBadRequest, rr.Code)
			code, _ := decodeErrorEnvelope(t, rr)
			assert.Equal(t, "handler.client_brand.brand_not_found", code)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})

		t.Run("DPoP AcquireManagePermissionRow fails", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
				Return(&record.Client{ID: targetClientID, ClientIdentifier: "target-client"}, nil).Once()
			datamocks.ExpectRunInTransaction(database, ceilingLockTx)
			database.On("AcquireManagePermissionRow", mock.Anything, ceilingLockTx).Return(int64(0), errors.New("lock error")).Once()

			r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/dpop", `{"dpopBoundAccessTokens":true}`, "authserver:manage")
			rr := httptest.NewRecorder()
			HandleClientDPoPPut(database, auditLogger).ServeHTTP(rr, r)

			assert.Equal(t, http.StatusInternalServerError, rr.Code)
			assertNotAttemptedOnClientDatabase(t, database, "AcquireClientRow", "SetClientDPoPBoundAccessTokens")
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})

		t.Run("back-channel logout AcquireManagePermissionRow fails", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
				Return(&record.Client{ID: targetClientID, ClientIdentifier: "target-client"}, nil).Once()
			datamocks.ExpectRunInTransaction(database, ceilingLockTx)
			database.On("AcquireManagePermissionRow", mock.Anything, ceilingLockTx).Return(int64(0), errors.New("lock error")).Once()

			r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/backchannel-logout",
				`{"backchannelLogoutUri":"","backchannelLogoutSessionRequired":true}`, "authserver:manage")
			r = r.WithContext(reqctx.WithSettings(r.Context(), &record.Settings{}))
			rr := httptest.NewRecorder()
			HandleClientBackchannelLogoutPut(database, auditLogger).ServeHTTP(rr, r)

			assert.Equal(t, http.StatusInternalServerError, rr.Code)
			assertNotAttemptedOnClientDatabase(t, database, "AcquireClientRow", "SetClientBackchannelLogout")
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	})

	t.Run("retries repeat locking and recheck and discard rolled-back attempt state", func(t *testing.T) {
		t.Run("brand retry refuses when client is promoted on attempt 2", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			tx1, tx2 := &sql.Tx{}, &sql.Tx{}

			database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
				Return(&record.Client{ID: targetClientID, ClientIdentifier: "target-client"}, nil).Once()
			expectClientOrdinaryBeforeTx(database, targetClientID, false)

			var secondErr error
			database.On("RunInTransaction", mock.Anything, mock.Anything).
				Run(func(args mock.Arguments) {
					fn := args.Get(1).(func(*sql.Tx) error)
					require.Error(t, fn(tx1))
					secondErr = fn(tx2)
				}).Return(func(_ context.Context, _ func(*sql.Tx) error) error {
				return secondErr
			}).Once()

			// Attempt 1 writes and fails at GetBrandByID (simulating deadlock rollback).
			expectAdministratorsLock(database, tx1)
			database.On("AcquireSettingsRow", mock.Anything, tx1, int64(1)).Return(nil).Once()
			database.On("GetClientByIDForUpdate", mock.Anything, tx1, targetClientID).
				Return(&record.Client{ID: targetClientID, ClientIdentifier: "target-client"}, nil).Once()
			expectClientHoldsNothingOn(database, tx1, targetClientID)
			database.On("SetClientBrand", mock.Anything, tx1, targetClientID, sql.NullInt64{Int64: 7, Valid: true}).
				Return(true, nil).Once()
			database.On("GetBrandByID", mock.Anything, tx1, int64(7)).Return(nil, errors.New("deadlock")).Once()

			// Attempt 2 sees the client promoted and refuses.
			expectAdministratorsLock(database, tx2)
			database.On("AcquireSettingsRow", mock.Anything, tx2, int64(1)).Return(nil).Once()
			database.On("GetClientByIDForUpdate", mock.Anything, tx2, targetClientID).
				Return(&record.Client{ID: targetClientID, ClientIdentifier: "target-client", AdministrativeScopesAllowed: true}, nil).Once()
			records := recordLoggedEvents(auditLogger)

			r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/brand", `{"brandId":7}`, granularScopeOfClients)
			rr := httptest.NewRecorder()
			HandleClientBrandPut(database, auditLogger).ServeHTTP(rr, r)

			code, description := decodeErrorEnvelope(t, rr)
			assertManageScopeRequired(t, rr, rr.Code, code, description)
			require.Len(t, *records, 1, "must record only the refusal, never updated_client_brand from attempt 1")
			assert.Equal(t, audit.EventAdministratorChangeRefused, (*records)[0].event)
			assert.Equal(t, []string{"AcquireManagePermissionRow", "AcquireSettingsRow", "GetClientByIDForUpdate"}, callsOn(database, tx2))
			database.AssertExpectations(t)
		})

		t.Run("brand retry discards attempt 1 changed=true when attempt 2 is a no-op", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			tx1, tx2 := &sql.Tx{}, &sql.Tx{}

			database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
				Return(&record.Client{ID: targetClientID, ClientIdentifier: "target-client"}, nil).Once()

			database.On("RunInTransaction", mock.Anything, mock.Anything).
				Run(func(args mock.Arguments) {
					fn := args.Get(1).(func(*sql.Tx) error)
					require.Error(t, fn(tx1))
					require.NoError(t, fn(tx2))
				}).Return(nil).Once()

			// Attempt 1 sets changed=true, then GetBrandByID fails as a deadlock victim inside the body.
			expectAdministratorsLock(database, tx1)
			database.On("AcquireSettingsRow", mock.Anything, tx1, int64(1)).Return(nil).Once()
			database.On("GetClientByIDForUpdate", mock.Anything, tx1, targetClientID).
				Return(&record.Client{ID: targetClientID, ClientIdentifier: "target-client"}, nil).Once()
			database.On("SetClientBrand", mock.Anything, tx1, targetClientID, sql.NullInt64{Int64: 7, Valid: true}).
				Return(true, nil).Once()
			database.On("GetBrandByID", mock.Anything, tx1, int64(7)).Return(nil, errors.New("deadlock")).Once()

			// Attempt 2 sees brand 7 already set, returns changed=false.
			expectAdministratorsLock(database, tx2)
			database.On("AcquireSettingsRow", mock.Anything, tx2, int64(1)).Return(nil).Once()
			database.On("GetClientByIDForUpdate", mock.Anything, tx2, targetClientID).
				Return(&record.Client{ID: targetClientID, ClientIdentifier: "target-client", BrandID: sql.NullInt64{Int64: 7, Valid: true}}, nil).Once()
			database.On("SetClientBrand", mock.Anything, tx2, targetClientID, sql.NullInt64{Int64: 7, Valid: true}).
				Return(false, nil).Once()
			answered := &record.Client{ID: targetClientID, ClientIdentifier: "target-client", BrandID: sql.NullInt64{Int64: 7, Valid: true}}
			database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).Return(answered, nil).Once()
			stubClientResponseLoads(database)

			r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/brand", `{"brandId":7}`, "authserver:manage")
			rr := httptest.NewRecorder()
			HandleClientBrandPut(database, auditLogger).ServeHTTP(rr, r)

			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
			assert.Equal(t, []string{"AcquireManagePermissionRow", "AcquireSettingsRow", "GetClientByIDForUpdate", "SetClientBrand"}, callsOn(database, tx2))
			database.AssertExpectations(t)
		})

		t.Run("DPoP retry refuses when client is promoted on attempt 2", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			tx1, tx2 := &sql.Tx{}, &sql.Tx{}

			database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
				Return(&record.Client{ID: targetClientID, ClientIdentifier: "target-client"}, nil).Once()
			expectClientOrdinaryBeforeTx(database, targetClientID, false)

			var secondErr error
			database.On("RunInTransaction", mock.Anything, mock.Anything).
				Run(func(args mock.Arguments) {
					fn := args.Get(1).(func(*sql.Tx) error)
					require.Error(t, fn(tx1))
					secondErr = fn(tx2)
				}).Return(func(_ context.Context, _ func(*sql.Tx) error) error {
				return secondErr
			}).Once()

			expectAdministratorsLock(database, tx1)
			database.On("AcquireClientRow", mock.Anything, tx1, targetClientID).Return(nil).Once()
			database.On("GetClientByID", mock.Anything, tx1, targetClientID).
				Return(&record.Client{ID: targetClientID, ClientIdentifier: "target-client"}, nil).Once()
			expectClientHoldsNothingOn(database, tx1, targetClientID)
			database.On("SetClientDPoPBoundAccessTokens", mock.Anything, tx1, targetClientID, true).
				Return(errors.New("deadlock")).Once()

			expectAdministratorsLock(database, tx2)
			database.On("AcquireClientRow", mock.Anything, tx2, targetClientID).Return(nil).Once()
			database.On("GetClientByID", mock.Anything, tx2, targetClientID).
				Return(&record.Client{ID: targetClientID, ClientIdentifier: "target-client", AdministrativeScopesAllowed: true}, nil).Once()
			records := recordLoggedEvents(auditLogger)

			r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/dpop", `{"dpopBoundAccessTokens":true}`, granularScopeOfClients)
			rr := httptest.NewRecorder()
			HandleClientDPoPPut(database, auditLogger).ServeHTTP(rr, r)

			code, description := decodeErrorEnvelope(t, rr)
			assertManageScopeRequired(t, rr, rr.Code, code, description)
			require.Len(t, *records, 1)
			assert.Equal(t, audit.EventAdministratorChangeRefused, (*records)[0].event)
			assert.Equal(t, []string{"AcquireManagePermissionRow", "AcquireClientRow", "GetClientByID"}, callsOn(database, tx2))
			database.AssertExpectations(t)
		})

		t.Run("back-channel logout retry refuses when client is promoted on attempt 2", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			tx1, tx2 := &sql.Tx{}, &sql.Tx{}

			database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
				Return(&record.Client{ID: targetClientID, ClientIdentifier: "target-client"}, nil).Once()
			expectClientOrdinaryBeforeTx(database, targetClientID, false)

			var secondErr error
			database.On("RunInTransaction", mock.Anything, mock.Anything).
				Run(func(args mock.Arguments) {
					fn := args.Get(1).(func(*sql.Tx) error)
					require.Error(t, fn(tx1))
					secondErr = fn(tx2)
				}).Return(func(_ context.Context, _ func(*sql.Tx) error) error {
				return secondErr
			}).Once()

			expectAdministratorsLock(database, tx1)
			database.On("AcquireClientRow", mock.Anything, tx1, targetClientID).Return(nil).Once()
			database.On("GetClientByID", mock.Anything, tx1, targetClientID).
				Return(&record.Client{ID: targetClientID, ClientIdentifier: "target-client"}, nil).Once()
			expectClientHoldsNothingOn(database, tx1, targetClientID)
			database.On("SetClientBackchannelLogout", mock.Anything, tx1, targetClientID, "", true).
				Return(errors.New("deadlock")).Once()

			expectAdministratorsLock(database, tx2)
			database.On("AcquireClientRow", mock.Anything, tx2, targetClientID).Return(nil).Once()
			database.On("GetClientByID", mock.Anything, tx2, targetClientID).
				Return(&record.Client{ID: targetClientID, ClientIdentifier: "target-client", AdministrativeScopesAllowed: true}, nil).Once()
			records := recordLoggedEvents(auditLogger)

			r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/backchannel-logout",
				`{"backchannelLogoutUri":"","backchannelLogoutSessionRequired":true}`, granularScopeOfClients)
			r = r.WithContext(reqctx.WithSettings(r.Context(), &record.Settings{}))
			rr := httptest.NewRecorder()
			HandleClientBackchannelLogoutPut(database, auditLogger).ServeHTTP(rr, r)

			code, description := decodeErrorEnvelope(t, rr)
			assertManageScopeRequired(t, rr, rr.Code, code, description)
			require.Len(t, *records, 1)
			assert.Equal(t, audit.EventAdministratorChangeRefused, (*records)[0].event)
			assert.Equal(t, []string{"AcquireManagePermissionRow", "AcquireClientRow", "GetClientByID"}, callsOn(database, tx2))
			database.AssertExpectations(t)
		})
	})
}

// Client logo upload and removal (POST/DELETE /api/v1/admin/clients/{id}/logo), client permissions
// (PUT /api/v1/admin/clients/{id}/permissions), redirect URIs
// (PUT /api/v1/admin/clients/{id}/redirect-uris), sign-out redirect URIs
// (PUT /api/v1/admin/clients/{id}/post-logout-redirect-uris), web origins
// (PUT /api/v1/admin/clients/{id}/web-origins) and introspection resources
// (PUT /api/v1/admin/clients/{id}/introspection-resources) take AcquireManagePermissionRow first
// on every attempt for every caller, reload the client under that lock (with GetClientByIDForUpdate
// before ordinary reads for introspection resources, returning 404 NOT_FOUND without audit if the
// client disappeared), re-check the client target ceiling for callers below authserver:manage
// ahead of list comparisons or writes (so a promotion refusal takes priority over a stale list
// conflict), skip target-policy reads for authserver:manage, and keep AcquireClientRow timestamp
// writes on introspection resources only for additions (#1135 decisions 2, 3, 4, 5 and 13).
func TestCeilingUnderLock_ClientLogosPermissionsAndLists(t *testing.T) {
	const ordinaryPermID = int64(5)
	const ordinaryResID = int64(3)

	baseClient := func() *record.Client {
		return &record.Client{
			ID:                       targetClientID,
			ClientIdentifier:         "target-client",
			AuthorizationCodeEnabled: true,
			ClientCredentialsEnabled: true,
		}
	}

	type slice8Spec struct {
		name               string
		reloadMethod       string
		serve              func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder
		expectPreTxExtra   func(database *datamocks.Database)
		expectSuccessTx    func(database *datamocks.Database, tx *sql.Tx, note func(string))
		expectPostCommit   func(database *datamocks.Database)
		auditEvent         string
		forbiddenOnRefusal []string
		wantRefusalTxCalls []string
		wantManageTxCalls  []string
		wantGranularTail   []string
	}

	specs := []slice8Spec{
		{
			name:         "POST /clients/{id}/logo (create)",
			reloadMethod: "GetClientByID",
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
				r, err := createMultipartRequest(http.MethodPost, "/api/v1/admin/clients/58/logo", "picture", createTestPNG(100, 100))
				require.NoError(t, err)
				r.SetPathValue("id", "58")
				r = setTokenContextWithClaims(r, map[string]interface{}{"scope": scope, "sub": grantCaller})
				rr := httptest.NewRecorder()
				HandleClientLogoPost(database, auditLogger, testBaseURL, testMaxUploadBytes).ServeHTTP(rr, r)
				return rr
			},
			expectSuccessTx: func(database *datamocks.Database, tx *sql.Tx, note func(string)) {
				database.On("GetClientLogoByClientID", mock.Anything, tx, targetClientID).
					Run(func(mock.Arguments) { note("read-logo") }).Return(nil, nil).Once()
				database.On("CreateClientLogo", mock.Anything, tx, mock.MatchedBy(func(cl *record.ClientLogo) bool {
					return cl.ClientID == targetClientID && cl.ContentType == "image/png"
				})).Run(func(mock.Arguments) { note("create-logo") }).Return(nil).Once()
			},
			auditEvent:         audit.EventUpdatedClientLogo,
			forbiddenOnRefusal: []string{"GetClientLogoByClientID", "CreateClientLogo", "UpdateClientLogo"},
			wantManageTxCalls:  []string{"AcquireManagePermissionRow", "GetClientByID", "GetClientLogoByClientID", "CreateClientLogo"},
			wantGranularTail:   []string{"GetClientLogoByClientID", "CreateClientLogo"},
		},
		{
			name:         "POST /clients/{id}/logo (replace)",
			reloadMethod: "GetClientByID",
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
				r, err := createMultipartRequest(http.MethodPost, "/api/v1/admin/clients/58/logo", "picture", createTestPNG(100, 100))
				require.NoError(t, err)
				r.SetPathValue("id", "58")
				r = setTokenContextWithClaims(r, map[string]interface{}{"scope": scope, "sub": grantCaller})
				rr := httptest.NewRecorder()
				HandleClientLogoPost(database, auditLogger, testBaseURL, testMaxUploadBytes).ServeHTTP(rr, r)
				return rr
			},
			expectSuccessTx: func(database *datamocks.Database, tx *sql.Tx, note func(string)) {
				database.On("GetClientLogoByClientID", mock.Anything, tx, targetClientID).
					Run(func(mock.Arguments) { note("read-logo") }).
					Return(&record.ClientLogo{ID: 9, ClientID: targetClientID, Logo: []byte("old"), ContentType: "image/jpeg"}, nil).Once()
				database.On("UpdateClientLogo", mock.Anything, tx, mock.MatchedBy(func(cl *record.ClientLogo) bool {
					return cl.ID == 9 && cl.ClientID == targetClientID && cl.ContentType == "image/png"
				})).Run(func(mock.Arguments) { note("update-logo") }).Return(nil).Once()
			},
			auditEvent:         audit.EventUpdatedClientLogo,
			forbiddenOnRefusal: []string{"GetClientLogoByClientID", "CreateClientLogo", "UpdateClientLogo"},
			wantManageTxCalls:  []string{"AcquireManagePermissionRow", "GetClientByID", "GetClientLogoByClientID", "UpdateClientLogo"},
			wantGranularTail:   []string{"GetClientLogoByClientID", "UpdateClientLogo"},
		},
		{
			name:         "DELETE /clients/{id}/logo",
			reloadMethod: "GetClientByID",
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
				r := clientRequest(http.MethodDelete, "/api/v1/admin/clients/58/logo", "", scope)
				rr := httptest.NewRecorder()
				HandleClientLogoDelete(database, auditLogger).ServeHTTP(rr, r)
				return rr
			},
			expectSuccessTx: func(database *datamocks.Database, tx *sql.Tx, note func(string)) {
				database.On("DeleteClientLogo", mock.Anything, tx, targetClientID).
					Run(func(mock.Arguments) { note("delete-logo") }).Return(nil).Once()
			},
			auditEvent:         audit.EventDeletedClientLogo,
			forbiddenOnRefusal: []string{"DeleteClientLogo"},
			wantManageTxCalls:  []string{"AcquireManagePermissionRow", "GetClientByID", "DeleteClientLogo"},
			wantGranularTail:   []string{"DeleteClientLogo"},
		},
		{
			name:         "PUT /clients/{id}/permissions",
			reloadMethod: "GetClientByID",
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
				r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/permissions",
					`{"permissionIds":[5],"expectedPermissionIds":[]}`, scope)
				rr := httptest.NewRecorder()
				HandleClientPermissionsPut(database, auditLogger).ServeHTTP(rr, r)
				return rr
			},
			expectPreTxExtra: func(database *datamocks.Database) {
				expectPermissionsExist(database, ordinaryPermID)
				expectAuthServerPermissions(database)
			},
			expectSuccessTx: func(database *datamocks.Database, tx *sql.Tx, note func(string)) {
				database.On("GetClientPermissionsByClientID", mock.Anything, tx, targetClientID).
					Run(func(mock.Arguments) { note("load-perms") }).Return([]record.ClientPermission{}, nil).Once()
				database.On("CreateClientPermission", mock.Anything, tx, &record.ClientPermission{
					ClientID: targetClientID, PermissionID: ordinaryPermID,
				}).Run(func(mock.Arguments) { note("create-perm") }).Return(nil).Once()
			},
			auditEvent:         audit.EventUpdatedClientPermissions,
			forbiddenOnRefusal: []string{"CreateClientPermission", "DeleteClientPermission"},
			// Direct grant of permManage commits meanwhile: expectedPermissionIds=[] is now stale too,
			// yet checkClientTargetCeilingTx runs before the list-diff read so the caller receives
			// 403 MANAGE_SCOPE_REQUIRED with an audit record instead of 409 CONCURRENT_UPDATE, and
			// GetClientPermissionsByClientID is called only once on tx (never a second time for sameSet).
			wantRefusalTxCalls: []string{
				"AcquireManagePermissionRow",
				"GetClientByID",
				"GetClientPermissionsByClientID",
				"GetClientRolesByClientID",
				"GetClientGroupsByClientID",
				"GetResourceByResourceIdentifier",
				"GetPermissionsByResourceID",
			},
			wantManageTxCalls: []string{"AcquireManagePermissionRow", "GetClientByID", "GetClientPermissionsByClientID", "CreateClientPermission"},
			wantGranularTail:  []string{"GetClientPermissionsByClientID", "CreateClientPermission"},
		},
		{
			name:         "PUT /clients/{id}/redirect-uris",
			reloadMethod: "GetClientByID",
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
				r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/redirect-uris",
					`{"redirectURIs":["https://app.example.com/cb"],"expectedRedirectURIs":[]}`, scope)
				r = r.WithContext(reqctx.WithSettings(r.Context(), &record.Settings{}))
				rr := httptest.NewRecorder()
				HandleClientRedirectURIsPut(database, auditLogger).ServeHTTP(rr, r)
				return rr
			},
			expectSuccessTx: func(database *datamocks.Database, tx *sql.Tx, note func(string)) {
				database.On("ClientLoadRedirectURIs", mock.Anything, tx, mock.Anything).
					Run(func(mock.Arguments) { note("load-uris") }).Return(nil).Once()
				database.On("CreateRedirectURI", mock.Anything, tx, &record.RedirectURI{
					ClientID: targetClientID, URI: "https://app.example.com/cb",
				}).Run(func(mock.Arguments) { note("create-uri") }).Return(nil).Once()
			},
			expectPostCommit:   stubClientResponseLoads,
			auditEvent:         audit.EventUpdatedRedirectURIs,
			forbiddenOnRefusal: []string{"ClientLoadRedirectURIs", "CreateRedirectURI", "DeleteRedirectURI"},
			wantManageTxCalls:  []string{"AcquireManagePermissionRow", "GetClientByID", "ClientLoadRedirectURIs", "CreateRedirectURI"},
			wantGranularTail:   []string{"ClientLoadRedirectURIs", "CreateRedirectURI"},
		},
		{
			name:         "PUT /clients/{id}/post-logout-redirect-uris",
			reloadMethod: "GetClientByID",
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
				r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/post-logout-redirect-uris",
					`{"postLogoutRedirectURIs":["https://app.example.com/bye"],"expectedPostLogoutRedirectURIs":[]}`, scope)
				r = r.WithContext(reqctx.WithSettings(r.Context(), &record.Settings{}))
				rr := httptest.NewRecorder()
				HandleClientPostLogoutRedirectURIsPut(database, auditLogger).ServeHTTP(rr, r)
				return rr
			},
			expectSuccessTx: func(database *datamocks.Database, tx *sql.Tx, note func(string)) {
				database.On("ClientLoadPostLogoutRedirectURIs", mock.Anything, tx, mock.Anything).
					Run(func(mock.Arguments) { note("load-signout") }).Return(nil).Once()
				database.On("CreatePostLogoutRedirectURI", mock.Anything, tx, &record.PostLogoutRedirectURI{
					ClientID: targetClientID, URI: "https://app.example.com/bye",
				}).Run(func(mock.Arguments) { note("create-signout") }).Return(nil).Once()
			},
			expectPostCommit:   stubClientResponseLoads,
			auditEvent:         audit.EventUpdatedPostLogoutRedirectURIs,
			forbiddenOnRefusal: []string{"ClientLoadPostLogoutRedirectURIs", "CreatePostLogoutRedirectURI", "DeletePostLogoutRedirectURI"},
			wantManageTxCalls:  []string{"AcquireManagePermissionRow", "GetClientByID", "ClientLoadPostLogoutRedirectURIs", "CreatePostLogoutRedirectURI"},
			wantGranularTail:   []string{"ClientLoadPostLogoutRedirectURIs", "CreatePostLogoutRedirectURI"},
		},
		{
			name:         "PUT /clients/{id}/account-return-uris",
			reloadMethod: "GetClientByID",
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
				r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/account-return-uris",
					`{"accountReturnURIs":["https://app.example.com/settings"],"expectedAccountReturnURIs":[]}`, scope)
				r = r.WithContext(reqctx.WithSettings(r.Context(), &record.Settings{}))
				rr := httptest.NewRecorder()
				HandleClientAccountReturnURIsPut(database, auditLogger).ServeHTTP(rr, r)
				return rr
			},
			expectSuccessTx: func(database *datamocks.Database, tx *sql.Tx, note func(string)) {
				database.On("ClientLoadAccountReturnURIs", mock.Anything, tx, mock.Anything).
					Run(func(mock.Arguments) { note("load-account-return") }).Return(nil).Once()
				database.On("CreateAccountReturnURI", mock.Anything, tx, &record.AccountReturnURI{
					ClientID: targetClientID, URI: "https://app.example.com/settings",
				}).Run(func(mock.Arguments) { note("create-account-return") }).Return(nil).Once()
			},
			expectPostCommit:   stubClientResponseLoads,
			auditEvent:         audit.EventUpdatedAccountReturnURIs,
			forbiddenOnRefusal: []string{"ClientLoadAccountReturnURIs", "CreateAccountReturnURI", "DeleteAccountReturnURI"},
			wantManageTxCalls:  []string{"AcquireManagePermissionRow", "GetClientByID", "ClientLoadAccountReturnURIs", "CreateAccountReturnURI"},
			wantGranularTail:   []string{"ClientLoadAccountReturnURIs", "CreateAccountReturnURI"},
		},
		{
			name:         "PUT /clients/{id}/web-origins",
			reloadMethod: "GetClientByID",
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
				r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/web-origins",
					`{"webOrigins":["https://app.example.com"],"expectedWebOrigins":[]}`, scope)
				rr := httptest.NewRecorder()
				HandleClientWebOriginsPut(database, auditLogger).ServeHTTP(rr, r)
				return rr
			},
			expectSuccessTx: func(database *datamocks.Database, tx *sql.Tx, note func(string)) {
				database.On("ClientLoadWebOrigins", mock.Anything, tx, mock.Anything).
					Run(func(mock.Arguments) { note("load-origins") }).Return(nil).Once()
				database.On("CreateWebOrigin", mock.Anything, tx, &record.WebOrigin{
					ClientID: targetClientID, Origin: "https://app.example.com",
				}).Run(func(mock.Arguments) { note("create-origin") }).Return(nil).Once()
			},
			expectPostCommit:   stubClientResponseLoads,
			auditEvent:         audit.EventUpdatedWebOrigins,
			forbiddenOnRefusal: []string{"ClientLoadWebOrigins", "CreateWebOrigin", "DeleteWebOrigin"},
			wantManageTxCalls:  []string{"AcquireManagePermissionRow", "GetClientByID", "ClientLoadWebOrigins", "CreateWebOrigin"},
			wantGranularTail:   []string{"ClientLoadWebOrigins", "CreateWebOrigin"},
		},
		{
			name:         "PUT /clients/{id}/introspection-resources (add)",
			reloadMethod: "GetClientByIDForUpdate",
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
				r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/introspection-resources",
					`{"resourceIds":[3],"expectedResourceIds":[]}`, scope)
				rr := httptest.NewRecorder()
				HandleClientIntrospectionResourcesPut(database, auditLogger).ServeHTTP(rr, r)
				return rr
			},
			expectPreTxExtra: func(database *datamocks.Database) {
				database.On("GetResourceByID", mock.Anything, (*sql.Tx)(nil), ordinaryResID).
					Return(&record.Resource{ID: ordinaryResID, ResourceIdentifier: "product-api"}, nil).Once()
			},
			expectSuccessTx: func(database *datamocks.Database, tx *sql.Tx, note func(string)) {
				database.On("GetClientIntrospectionResourcesByClientID", mock.Anything, tx, targetClientID).
					Run(func(mock.Arguments) { note("load-introspection") }).
					Return([]record.ClientIntrospectionResource{}, nil).Once()
				database.On("AcquireClientRow", mock.Anything, tx, targetClientID).
					Run(func(mock.Arguments) { note("acquire-client") }).Return(nil).Once()
				database.On("CreateClientIntrospectionResource", mock.Anything, tx, &record.ClientIntrospectionResource{
					ClientID: targetClientID, ResourceID: ordinaryResID,
				}).Run(func(mock.Arguments) { note("create-introspection") }).Return(nil).Once()
			},
			auditEvent:         audit.EventUpdatedClientIntrospectionResources,
			forbiddenOnRefusal: []string{"GetClientIntrospectionResourcesByClientID", "AcquireClientRow", "CreateClientIntrospectionResource", "DeleteClientIntrospectionResource"},
			wantManageTxCalls:  []string{"AcquireManagePermissionRow", "GetClientByIDForUpdate", "GetClientIntrospectionResourcesByClientID", "AcquireClientRow", "CreateClientIntrospectionResource"},
			wantGranularTail:   []string{"GetClientIntrospectionResourcesByClientID", "AcquireClientRow", "CreateClientIntrospectionResource"},
		},
		{
			name:         "PUT /clients/{id}/introspection-resources (remove without timestamp write)",
			reloadMethod: "GetClientByIDForUpdate",
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string) *httptest.ResponseRecorder {
				r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/introspection-resources",
					`{"resourceIds":[],"expectedResourceIds":[3]}`, scope)
				rr := httptest.NewRecorder()
				HandleClientIntrospectionResourcesPut(database, auditLogger).ServeHTTP(rr, r)
				return rr
			},
			expectSuccessTx: func(database *datamocks.Database, tx *sql.Tx, note func(string)) {
				database.On("GetClientIntrospectionResourcesByClientID", mock.Anything, tx, targetClientID).
					Run(func(mock.Arguments) { note("load-introspection") }).
					Return([]record.ClientIntrospectionResource{{ID: 90, ClientID: targetClientID, ResourceID: ordinaryResID}}, nil).Once()
				database.On("DeleteClientIntrospectionResource", mock.Anything, tx, int64(90)).
					Run(func(mock.Arguments) { note("delete-introspection") }).Return(nil).Once()
			},
			auditEvent:         audit.EventUpdatedClientIntrospectionResources,
			forbiddenOnRefusal: []string{"GetClientIntrospectionResourcesByClientID", "AcquireClientRow", "CreateClientIntrospectionResource", "DeleteClientIntrospectionResource"},
			wantManageTxCalls:  []string{"AcquireManagePermissionRow", "GetClientByIDForUpdate", "GetClientIntrospectionResourcesByClientID", "DeleteClientIntrospectionResource"},
			wantGranularTail:   []string{"GetClientIntrospectionResourcesByClientID", "DeleteClientIntrospectionResource"},
		},
	}

	type promotionReason struct {
		name              string
		lockedRow         func() *record.Client
		expectPolicyReads func(database *datamocks.Database, tx *sql.Tx)
		wantRoleIDs       []int64
	}

	directManagePromotion := promotionReason{
		name:      "direct manage permission",
		lockedRow: baseClient,
		expectPolicyReads: func(database *datamocks.Database, tx *sql.Tx) {
			database.On("GetClientPermissionsByClientID", mock.Anything, tx, targetClientID).
				Return([]record.ClientPermission{{ClientID: targetClientID, PermissionID: permManage}}, nil).Once()
			database.On("GetClientRolesByClientID", mock.Anything, tx, targetClientID).
				Return([]record.ClientRole{}, nil).Once()
			database.On("GetClientGroupsByClientID", mock.Anything, tx, targetClientID).
				Return([]record.ClientGroup{}, nil).Once()
			expectAuthServerPermissionsOn(database, tx)
		},
	}
	directRolePromotion := promotionReason{
		name:      "direct administrative role",
		lockedRow: baseClient,
		expectPolicyReads: func(database *datamocks.Database, tx *sql.Tx) {
			database.On("GetClientPermissionsByClientID", mock.Anything, tx, targetClientID).
				Return([]record.ClientPermission{}, nil).Once()
			database.On("GetClientRolesByClientID", mock.Anything, tx, targetClientID).
				Return([]record.ClientRole{{ClientID: targetClientID, RoleID: heldAdminRoleID}}, nil).Once()
			database.On("GetClientGroupsByClientID", mock.Anything, tx, targetClientID).
				Return([]record.ClientGroup{}, nil).Once()
			database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{heldAdminRoleID}).
				Return([]record.RolePermission{{RoleID: heldAdminRoleID, PermissionID: permManage}}, nil).Once()
			expectAuthServerPermissionsOn(database, tx)
		},
		wantRoleIDs: []int64{heldAdminRoleID},
	}
	groupPermissionPromotion := promotionReason{
		name:      "inherited administrative group permission",
		lockedRow: baseClient,
		expectPolicyReads: func(database *datamocks.Database, tx *sql.Tx) {
			database.On("GetClientPermissionsByClientID", mock.Anything, tx, targetClientID).
				Return([]record.ClientPermission{}, nil).Once()
			database.On("GetClientRolesByClientID", mock.Anything, tx, targetClientID).
				Return([]record.ClientRole{}, nil).Once()
			database.On("GetClientGroupsByClientID", mock.Anything, tx, targetClientID).
				Return([]record.ClientGroup{{ClientID: targetClientID, GroupID: heldAdminGroupID}}, nil).Once()
			database.On("GetGroupPermissionsByGroupIDs", mock.Anything, tx, []int64{heldAdminGroupID}).
				Return([]record.GroupPermission{{GroupID: heldAdminGroupID, PermissionID: permBrowserSessions}}, nil).Once()
			database.On("GetGroupRolesByGroupIDs", mock.Anything, tx, []int64{heldAdminGroupID}).
				Return([]record.GroupRole{}, nil).Once()
			expectAuthServerPermissionsOn(database, tx)
		},
	}
	groupRolePromotion := promotionReason{
		name:      "inherited administrative group role",
		lockedRow: baseClient,
		expectPolicyReads: func(database *datamocks.Database, tx *sql.Tx) {
			database.On("GetClientPermissionsByClientID", mock.Anything, tx, targetClientID).
				Return([]record.ClientPermission{}, nil).Once()
			database.On("GetClientRolesByClientID", mock.Anything, tx, targetClientID).
				Return([]record.ClientRole{}, nil).Once()
			database.On("GetClientGroupsByClientID", mock.Anything, tx, targetClientID).
				Return([]record.ClientGroup{{ClientID: targetClientID, GroupID: heldAdminRoleGroupID}}, nil).Once()
			database.On("GetGroupPermissionsByGroupIDs", mock.Anything, tx, []int64{heldAdminRoleGroupID}).
				Return([]record.GroupPermission{}, nil).Once()
			database.On("GetGroupRolesByGroupIDs", mock.Anything, tx, []int64{heldAdminRoleGroupID}).
				Return([]record.GroupRole{{GroupID: heldAdminRoleGroupID, RoleID: heldGroupAdminRoleID}}, nil).Once()
			database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{heldGroupAdminRoleID}).
				Return([]record.RolePermission{{RoleID: heldGroupAdminRoleID, PermissionID: permManage}}, nil).Once()
			expectAuthServerPermissionsOn(database, tx)
		},
		wantRoleIDs: []int64{heldGroupAdminRoleID},
	}
	allowancePromotion := promotionReason{
		name: "administrative scopes allowance switched on",
		lockedRow: func() *record.Client {
			c := baseClient()
			c.AdministrativeScopesAllowed = true
			return c
		},
	}

	// Spread direct, inherited group, direct role, group role, and client allowance across the paths.
	promotionsBySpec := []promotionReason{
		directManagePromotion,    // POST /logo (create)
		directRolePromotion,      // POST /logo (replace)
		groupPermissionPromotion, // DELETE /logo
		directManagePromotion,    // PUT /permissions (also tests simultaneous promotion + stale expectedPermissionIds)
		groupRolePromotion,       // PUT /redirect-uris
		allowancePromotion,       // PUT /post-logout-redirect-uris
		directManagePromotion,    // PUT /account-return-uris
		directRolePromotion,      // PUT /web-origins
		groupPermissionPromotion, // PUT /introspection-resources (add)
		groupRolePromotion,       // PUT /introspection-resources (remove)
	}

	t.Run("promoted client under lock is refused 403 across all seven paths", func(t *testing.T) {
		for i, spec := range specs {
			reason := promotionsBySpec[i]
			t.Run(spec.name+"/"+reason.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
					Return(baseClient(), nil).Once()
				if spec.expectPreTxExtra != nil {
					spec.expectPreTxExtra(database)
				}
				expectClientOrdinaryBeforeTx(database, targetClientID, false)

				stub := datamocks.ExpectRunInTransaction(database, ceilingLockTx)
				expectAdministratorsLock(database, ceilingLockTx)
				database.On(spec.reloadMethod, mock.Anything, ceilingLockTx, targetClientID).
					Return(reason.lockedRow(), nil).Once()
				if reason.expectPolicyReads != nil {
					reason.expectPolicyReads(database, ceilingLockTx)
				}
				records := recordLoggedEvents(auditLogger)

				rr := spec.serve(t, database, auditLogger, granularScopeOfClients)

				code, description := decodeErrorEnvelope(t, rr)
				assertManageScopeRequired(t, rr, rr.Code, code, description)
				require.Error(t, stub.BodyErr, "the transaction must roll back")
				txCalls := callsOn(database, ceilingLockTx)
				if len(spec.wantRefusalTxCalls) > 0 {
					assert.Equal(t, spec.wantRefusalTxCalls, txCalls)
				} else {
					require.GreaterOrEqual(t, len(txCalls), 2)
					assert.Equal(t, []string{"AcquireManagePermissionRow", spec.reloadMethod}, txCalls[:2])
				}
				assertNotAttemptedOnClientDatabase(t, database, spec.forbiddenOnRefusal...)
				require.Len(t, *records, 1)
				refusal := (*records)[0]
				assert.Equal(t, audit.EventAdministratorChangeRefused, refusal.event)
				assert.Equal(t, grantCaller, refusal.details["logged_in_user"])
				assert.Equal(t, ceilingTarget, refusal.details["ceiling"])
				assert.Equal(t, targetKindClient, refusal.details["target_kind"])
				assert.Equal(t, targetClientID, refusal.details["target_id"])
				assert.NotContains(t, refusal.details, "user_id")
				if len(reason.wantRoleIDs) > 0 {
					assert.Equal(t, reason.wantRoleIDs, refusal.details["role_ids"])
				} else {
					assert.NotContains(t, refusal.details, "role_ids")
				}
				database.AssertExpectations(t)
			})
		}
	})

	t.Run("target refusal takes priority over stale list conflict when promotion also changes the list", func(t *testing.T) {
		t.Run("PUT /clients/{id}/introspection-resources promotion takes priority over stale list and public flip", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
				Return(baseClient(), nil).Once()
			database.On("GetResourceByID", mock.Anything, (*sql.Tx)(nil), ordinaryResID).
				Return(&record.Resource{ID: ordinaryResID, ResourceIdentifier: "product-api"}, nil).Once()
			expectClientOrdinaryBeforeTx(database, targetClientID, false)

			stub := datamocks.ExpectRunInTransaction(database, ceilingLockTx)
			expectAdministratorsLock(database, ceilingLockTx)
			// Promoted and made public concurrently, while list would also be stale if read first.
			locked := baseClient()
			locked.IsPublic = true
			locked.AdministrativeScopesAllowed = true
			database.On("GetClientByIDForUpdate", mock.Anything, ceilingLockTx, targetClientID).
				Return(locked, nil).Once()
			records := recordLoggedEvents(auditLogger)

			r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/introspection-resources",
				`{"resourceIds":[3],"expectedResourceIds":[99]}`, granularScopeOfClients)
			rr := httptest.NewRecorder()
			HandleClientIntrospectionResourcesPut(database, auditLogger).ServeHTTP(rr, r)

			code, description := decodeErrorEnvelope(t, rr)
			assertManageScopeRequired(t, rr, rr.Code, code, description)
			require.Error(t, stub.BodyErr)
			assert.Equal(t, []string{"AcquireManagePermissionRow", "GetClientByIDForUpdate"}, callsOn(database, ceilingLockTx))
			assertNotAttemptedOnClientDatabase(t, database, "GetClientIntrospectionResourcesByClientID", "AcquireClientRow", "CreateClientIntrospectionResource")
			require.Len(t, *records, 1)
			assert.Equal(t, audit.EventAdministratorChangeRefused, (*records)[0].event)
			database.AssertExpectations(t)
		})
	})

	t.Run("authserver:manage takes lock first, skips target-policy reads, and commits on tx", func(t *testing.T) {
		for _, spec := range specs {
			t.Run(spec.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				var order []string
				note := func(step string) { order = append(order, step) }

				database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
					Return(baseClient(), nil).Once()
				if spec.expectPreTxExtra != nil {
					spec.expectPreTxExtra(database)
				}

				stub := datamocks.ExpectRunInTransaction(database, ceilingLockTx, note)
				expectAdministratorsLock(database, ceilingLockTx)
				database.On(spec.reloadMethod, mock.Anything, ceilingLockTx, targetClientID).
					Return(baseClient(), nil).Once()
				spec.expectSuccessTx(database, ceilingLockTx, note)
				if spec.expectPostCommit != nil {
					spec.expectPostCommit(database)
				}
				auditLogger.On("Log", mock.Anything, spec.auditEvent, mock.Anything).
					Run(func(mock.Arguments) { note("audit") }).Return().Once()

				rr := spec.serve(t, database, auditLogger, "authserver:manage")

				require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
				require.NoError(t, stub.BodyErr)
				assert.Equal(t, spec.wantManageTxCalls, callsOn(database, ceilingLockTx))
				assertNotAttemptedOnClientDatabase(t, database, "GetClientRolesByClientID", "GetClientGroupsByClientID")
				assert.Equal(t, "audit", order[len(order)-1], "audit follows commit")
				database.AssertExpectations(t)
				auditLogger.AssertExpectations(t)
			})
		}
	})

	t.Run("granular caller succeeds on ordinary client under lock", func(t *testing.T) {
		for _, spec := range specs {
			t.Run(spec.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				var order []string
				note := func(step string) { order = append(order, step) }

				database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
					Return(baseClient(), nil).Once()
				if spec.expectPreTxExtra != nil {
					spec.expectPreTxExtra(database)
				}
				expectClientOrdinaryBeforeTx(database, targetClientID, false)

				stub := datamocks.ExpectRunInTransaction(database, ceilingLockTx, note)
				expectAdministratorsLock(database, ceilingLockTx)
				database.On(spec.reloadMethod, mock.Anything, ceilingLockTx, targetClientID).
					Return(baseClient(), nil).Once()
				expectClientHoldsNothingOn(database, ceilingLockTx, targetClientID)
				spec.expectSuccessTx(database, ceilingLockTx, note)
				if spec.expectPostCommit != nil {
					spec.expectPostCommit(database)
				}
				auditLogger.On("Log", mock.Anything, spec.auditEvent, mock.Anything).
					Run(func(mock.Arguments) { note("audit") }).Return().Once()

				rr := spec.serve(t, database, auditLogger, granularScopeOfClients)

				require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
				require.NoError(t, stub.BodyErr)
				txCalls := callsOn(database, ceilingLockTx)
				require.GreaterOrEqual(t, len(txCalls), 2+len(spec.wantGranularTail))
				assert.Equal(t, []string{"AcquireManagePermissionRow", spec.reloadMethod}, txCalls[:2])
				assert.Equal(t, spec.wantGranularTail, txCalls[len(txCalls)-len(spec.wantGranularTail):])
				database.AssertExpectations(t)
				auditLogger.AssertExpectations(t)
			})
		}
	})

	t.Run("missing client reload under lock returns 404 NOT_FOUND without audit", func(t *testing.T) {
		for _, scope := range []string{granularScopeOfClients, "authserver:manage"} {
			for _, spec := range specs {
				if spec.name == "POST /clients/{id}/logo (replace)" || spec.name == "PUT /clients/{id}/introspection-resources (remove without timestamp write)" {
					continue
				}
				t.Run(spec.name+"/"+scope, func(t *testing.T) {
					database := datamocks.NewDatabase(t)
					auditLogger := handlersmocks.NewAuditLogger(t)

					database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
						Return(baseClient(), nil).Once()
					if spec.expectPreTxExtra != nil {
						spec.expectPreTxExtra(database)
					}
					if scope != "authserver:manage" {
						expectClientOrdinaryBeforeTx(database, targetClientID, false)
					}

					stub := datamocks.ExpectRunInTransaction(database, ceilingLockTx)
					expectAdministratorsLock(database, ceilingLockTx)
					database.On(spec.reloadMethod, mock.Anything, ceilingLockTx, targetClientID).
						Return(nil, nil).Once()

					rr := spec.serve(t, database, auditLogger, scope)

					require.Equal(t, http.StatusNotFound, rr.Code, rr.Body.String())
					code, _ := decodeErrorEnvelope(t, rr)
					assert.Equal(t, "NOT_FOUND", code)
					require.ErrorIs(t, stub.BodyErr, errClientNotFound)
					assert.Equal(t, []string{"AcquireManagePermissionRow", spec.reloadMethod}, callsOn(database, ceilingLockTx))
					assertNotAttemptedOnClientDatabase(t, database, spec.forbiddenOnRefusal...)
					auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
					database.AssertExpectations(t)
				})
			}
		}
	})

	t.Run("lock, reload and policy read failures fail closed with 500 without audit", func(t *testing.T) {
		for _, spec := range specs {
			if spec.name == "POST /clients/{id}/logo (replace)" || spec.name == "PUT /clients/{id}/introspection-resources (remove without timestamp write)" {
				continue
			}
			t.Run(spec.name+"/AcquireManagePermissionRow fails", func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
					Return(baseClient(), nil).Once()
				if spec.expectPreTxExtra != nil {
					spec.expectPreTxExtra(database)
				}
				expectClientOrdinaryBeforeTx(database, targetClientID, false)

				stub := datamocks.ExpectRunInTransaction(database, ceilingLockTx)
				database.On("AcquireManagePermissionRow", mock.Anything, ceilingLockTx).
					Return(int64(0), errors.New("lock error")).Once()

				rr := spec.serve(t, database, auditLogger, granularScopeOfClients)

				assert.Equal(t, http.StatusInternalServerError, rr.Code, rr.Body.String())
				require.Error(t, stub.BodyErr)
				assertNotAttemptedOnClientDatabase(t, database, spec.forbiddenOnRefusal...)
				auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
				database.AssertExpectations(t)
			})

			t.Run(spec.name+"/client reload fails", func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
					Return(baseClient(), nil).Once()
				if spec.expectPreTxExtra != nil {
					spec.expectPreTxExtra(database)
				}
				stub := datamocks.ExpectRunInTransaction(database, ceilingLockTx)
				expectAdministratorsLock(database, ceilingLockTx)
				database.On(spec.reloadMethod, mock.Anything, ceilingLockTx, targetClientID).
					Return(nil, errors.New("reload failed")).Once()

				rr := spec.serve(t, database, auditLogger, "authserver:manage")

				assert.Equal(t, http.StatusInternalServerError, rr.Code, rr.Body.String())
				require.Error(t, stub.BodyErr)
				assertNotAttemptedOnClientDatabase(t, database, spec.forbiddenOnRefusal...)
				auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
				database.AssertExpectations(t)
			})

			t.Run(spec.name+"/policy read fails", func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
					Return(baseClient(), nil).Once()
				if spec.expectPreTxExtra != nil {
					spec.expectPreTxExtra(database)
				}
				expectClientOrdinaryBeforeTx(database, targetClientID, false)

				stub := datamocks.ExpectRunInTransaction(database, ceilingLockTx)
				expectAdministratorsLock(database, ceilingLockTx)
				database.On(spec.reloadMethod, mock.Anything, ceilingLockTx, targetClientID).
					Return(baseClient(), nil).Once()
				database.On("GetClientPermissionsByClientID", mock.Anything, ceilingLockTx, targetClientID).
					Return(nil, errors.New("policy db down")).Once()

				rr := spec.serve(t, database, auditLogger, granularScopeOfClients)

				assert.Equal(t, http.StatusInternalServerError, rr.Code, rr.Body.String())
				require.Error(t, stub.BodyErr)
				assertNotAttemptedOnClientDatabase(t, database, spec.forbiddenOnRefusal...)
				auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
				database.AssertExpectations(t)
			})
		}
	})

	t.Run("retries repeat locking and recheck and discard rolled-back attempt state", func(t *testing.T) {
		t.Run("logo upload retry refuses when client is promoted on attempt 2", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			tx1, tx2 := &sql.Tx{}, &sql.Tx{}

			database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
				Return(baseClient(), nil).Once()
			expectClientOrdinaryBeforeTx(database, targetClientID, false)

			var secondErr error
			database.On("RunInTransaction", mock.Anything, mock.Anything).
				Run(func(args mock.Arguments) {
					fn := args.Get(1).(func(*sql.Tx) error)
					require.Error(t, fn(tx1))
					secondErr = fn(tx2)
				}).Return(func(_ context.Context, _ func(*sql.Tx) error) error {
				return secondErr
			}).Once()

			// Attempt 1: sees ordinary client, tries CreateClientLogo, hits deadlock.
			expectAdministratorsLock(database, tx1)
			database.On("GetClientByID", mock.Anything, tx1, targetClientID).Return(baseClient(), nil).Once()
			expectClientHoldsNothingOn(database, tx1, targetClientID)
			database.On("GetClientLogoByClientID", mock.Anything, tx1, targetClientID).Return(nil, nil).Once()
			database.On("CreateClientLogo", mock.Anything, tx1, mock.Anything).Return(errors.New("deadlock")).Once()

			// Attempt 2: client became an administrator.
			expectAdministratorsLock(database, tx2)
			promoted := baseClient()
			promoted.AdministrativeScopesAllowed = true
			database.On("GetClientByID", mock.Anything, tx2, targetClientID).Return(promoted, nil).Once()
			records := recordLoggedEvents(auditLogger)

			r, err := createMultipartRequest(http.MethodPost, "/api/v1/admin/clients/58/logo", "picture", createTestPNG(100, 100))
			require.NoError(t, err)
			r.SetPathValue("id", "58")
			r = setTokenContextWithClaims(r, map[string]interface{}{"scope": granularScopeOfClients, "sub": grantCaller})
			rr := httptest.NewRecorder()
			HandleClientLogoPost(database, auditLogger, testBaseURL, testMaxUploadBytes).ServeHTTP(rr, r)

			code, description := decodeErrorEnvelope(t, rr)
			assertManageScopeRequired(t, rr, rr.Code, code, description)
			require.Len(t, *records, 1)
			assert.Equal(t, audit.EventAdministratorChangeRefused, (*records)[0].event)
			assert.Equal(t, []string{"AcquireManagePermissionRow", "GetClientByID"}, callsOn(database, tx2))
			database.AssertExpectations(t)
		})

		t.Run("logo upload retry re-decides create vs replace on attempt 2 using latest identifier", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			tx1, tx2 := &sql.Tx{}, &sql.Tx{}

			database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
				Return(baseClient(), nil).Once()

			database.On("RunInTransaction", mock.Anything, mock.Anything).
				Run(func(args mock.Arguments) {
					fn := args.Get(1).(func(*sql.Tx) error)
					require.Error(t, fn(tx1))
					require.NoError(t, fn(tx2))
				}).Return(nil).Once()

			// Attempt 1 sees no logo and fails on CreateClientLogo.
			expectAdministratorsLock(database, tx1)
			database.On("GetClientByID", mock.Anything, tx1, targetClientID).Return(baseClient(), nil).Once()
			database.On("GetClientLogoByClientID", mock.Anything, tx1, targetClientID).Return(nil, nil).Once()
			database.On("CreateClientLogo", mock.Anything, tx1, mock.Anything).Return(errors.New("deadlock")).Once()

			// Attempt 2 sees an existing logo and renamed identifier, so it updates instead of creating.
			expectAdministratorsLock(database, tx2)
			renamed := baseClient()
			renamed.ClientIdentifier = "renamed-client"
			database.On("GetClientByID", mock.Anything, tx2, targetClientID).Return(renamed, nil).Once()
			existing := &record.ClientLogo{ID: 15, ClientID: targetClientID, Logo: []byte("old"), ContentType: "image/jpeg"}
			database.On("GetClientLogoByClientID", mock.Anything, tx2, targetClientID).Return(existing, nil).Once()
			database.On("UpdateClientLogo", mock.Anything, tx2, mock.MatchedBy(func(cl *record.ClientLogo) bool {
				return cl.ID == 15 && cl.ContentType == "image/png"
			})).Return(nil).Once()
			auditLogger.On("Log", mock.Anything, audit.EventUpdatedClientLogo, mock.Anything).Return().Once()

			r, err := createMultipartRequest(http.MethodPost, "/api/v1/admin/clients/58/logo", "picture", createTestPNG(100, 100))
			require.NoError(t, err)
			r.SetPathValue("id", "58")
			r = setTokenContextWithClaims(r, map[string]interface{}{"scope": "authserver:manage", "sub": grantCaller})
			rr := httptest.NewRecorder()
			HandleClientLogoPost(database, auditLogger, testBaseURL, testMaxUploadBytes).ServeHTTP(rr, r)

			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			assert.JSONEq(t, `{"success":true,"pictureUrl":"`+testBaseURL+`/client/logo/renamed-client"}`, rr.Body.String())
			assert.Equal(t, "image/jpeg", existing.ContentType, "attempt 2 must not mutate the pointer returned by GetClientLogoByClientID")
			assert.Equal(t, []string{"AcquireManagePermissionRow", "GetClientByID", "GetClientLogoByClientID", "UpdateClientLogo"}, callsOn(database, tx2))
			database.AssertExpectations(t)
			auditLogger.AssertExpectations(t)
		})

		t.Run("introspection resources retry refuses when client is promoted on attempt 2", func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			tx1, tx2 := &sql.Tx{}, &sql.Tx{}

			database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
				Return(baseClient(), nil).Once()
			database.On("GetResourceByID", mock.Anything, (*sql.Tx)(nil), ordinaryResID).
				Return(&record.Resource{ID: ordinaryResID, ResourceIdentifier: "product-api"}, nil).Once()
			expectClientOrdinaryBeforeTx(database, targetClientID, false)

			var secondErr error
			database.On("RunInTransaction", mock.Anything, mock.Anything).
				Run(func(args mock.Arguments) {
					fn := args.Get(1).(func(*sql.Tx) error)
					require.Error(t, fn(tx1))
					secondErr = fn(tx2)
				}).Return(func(_ context.Context, _ func(*sql.Tx) error) error {
				return secondErr
			}).Once()

			expectAdministratorsLock(database, tx1)
			database.On("GetClientByIDForUpdate", mock.Anything, tx1, targetClientID).Return(baseClient(), nil).Once()
			expectClientHoldsNothingOn(database, tx1, targetClientID)
			database.On("GetClientIntrospectionResourcesByClientID", mock.Anything, tx1, targetClientID).
				Return([]record.ClientIntrospectionResource{}, nil).Once()
			database.On("AcquireClientRow", mock.Anything, tx1, targetClientID).Return(nil).Once()
			database.On("CreateClientIntrospectionResource", mock.Anything, tx1, mock.Anything).
				Return(errors.New("deadlock")).Once()

			expectAdministratorsLock(database, tx2)
			promoted := baseClient()
			promoted.AdministrativeScopesAllowed = true
			database.On("GetClientByIDForUpdate", mock.Anything, tx2, targetClientID).Return(promoted, nil).Once()
			records := recordLoggedEvents(auditLogger)

			r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/introspection-resources",
				`{"resourceIds":[3],"expectedResourceIds":[]}`, granularScopeOfClients)
			rr := httptest.NewRecorder()
			HandleClientIntrospectionResourcesPut(database, auditLogger).ServeHTTP(rr, r)

			code, description := decodeErrorEnvelope(t, rr)
			assertManageScopeRequired(t, rr, rr.Code, code, description)
			require.Len(t, *records, 1)
			assert.Equal(t, audit.EventAdministratorChangeRefused, (*records)[0].event)
			assert.Equal(t, []string{"AcquireManagePermissionRow", "GetClientByIDForUpdate"}, callsOn(database, tx2))
			database.AssertExpectations(t)
		})
	})
}
