package apihandlers

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/accountvalidation"
	"github.com/leodip/goiabada/authserver/internal/audit"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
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
// ordinary client with no grants or roles.
func expectClientOrdinaryBeforeTx(database *datamocks.Database, clientID int64, credentials bool) {
	database.On("GetClientPermissionsByClientID", mock.Anything, (*sql.Tx)(nil), clientID).
		Return([]record.ClientPermission{}, nil).Once()
	database.On("GetClientRolesByClientID", mock.Anything, (*sql.Tx)(nil), clientID).
		Return([]record.ClientRole{}, nil).Once()
	if credentials {
		database.On("GetClientIntrospectionResourcesByClientID", mock.Anything, (*sql.Tx)(nil), clientID).
			Return([]record.ClientIntrospectionResource{}, nil).Once()
	}
}

func TestCeilingUnderLock_ClientPermissionSaveAndAllowanceSwitchTakeAdministratorsLock(t *testing.T) {
	t.Run("PUT /clients/{id}/permissions takes AcquireManagePermissionRow first", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), targetClientID).
			Return(&record.Client{ID: targetClientID, ClientIdentifier: "svc", ClientCredentialsEnabled: true}, nil).Once()
		expectPermissionsExist(database, 5)
		expectAuthServerPermissions(database)
		datamocks.ExpectRunInTransaction(database, ceilingLockTx)
		expectAdministratorsLock(database, ceilingLockTx)
		database.On("GetClientPermissionsByClientID", mock.Anything, ceilingLockTx, targetClientID).
			Return([]record.ClientPermission{}, nil).Once()
		database.On("CreateClientPermission", mock.Anything, ceilingLockTx, mock.Anything).Return(nil).Once()
		auditLogger.On("Log", mock.Anything, audit.EventUpdatedClientPermissions, mock.Anything).Return().Once()

		r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/permissions",
			`{"permissionIds":[5],"expectedPermissionIds":[]}`, "authserver:manage")
		rr := httptest.NewRecorder()
		HandleClientPermissionsPut(database, auditLogger).ServeHTTP(rr, r)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assert.Equal(t, "AcquireManagePermissionRow", firstCallOn(database, ceilingLockTx))
		database.AssertExpectations(t)
	})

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
		database.On("ClientLoadWebOrigins", mock.Anything, (*sql.Tx)(nil), updated).Return(nil).Once()

		r := clientRequest(http.MethodPut, "/api/v1/admin/clients/58/administrative-scopes", `{"allowed":true}`, "authserver:manage")
		rr := httptest.NewRecorder()
		HandleClientAdministrativeScopesPut(database, auditLogger).ServeHTTP(rr, r)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assert.Equal(t, []string{"AcquireManagePermissionRow", "SetClientAdministrativeScopesAllowed"}, callsOn(database, ceilingLockTx))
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
				if change.targetKind == targetKindUser {
					expectHoldsNothing(database, ceilingMemberID)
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

// Each user write that re-checks the target ceiling inside its transaction takes
// AcquireManagePermissionRow first, then GetUserByIDForUpdate, then re-reads userIsAdministrator
// on the transaction; if the user became an administrator meanwhile, the transaction rolls back
// with nothing written and answers 403 MANAGE_SCOPE_REQUIRED with administrator_change_refused.
func TestCeilingUnderLock_UserWritesRefusedWhenUserBecomesAdministratorUnderLock(t *testing.T) {
	cases := []struct {
		name           string
		serve          func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) *httptest.ResponseRecorder
		expectPreReads func(database *datamocks.Database)
		lockedUser     *record.User
		forbiddenCalls []string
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
			forbiddenCalls: []string{"TryRemoveUserOTP"},
		},
		{
			name: "PUT /users/{id}/email",
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				r := targetRequest(http.MethodPut, "/api/v1/admin/users/52/email",
					`{"email":"taken-over@example.com","emailVerified":true}`, granularScopeOfTarget, map[string]string{"id": "52"})
				rr := httptest.NewRecorder()
				HandleUserEmailPut(database, accountvalidation.NewEmailValidator(database), auditLogger).ServeHTTP(rr, r)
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
			forbiddenCalls: []string{"DeleteUser"},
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
			expectUserAdminDirectlyOn(database, ceilingLockTx, targetUserID)
			records := recordLoggedEvents(auditLogger)

			rr := tc.serve(t, database, auditLogger)

			code, description := decodeErrorEnvelope(t, rr)
			assertManageScopeRequired(t, rr, rr.Code, code, description)
			require.Error(t, stub.BodyErr, "the transaction must roll back")
			txCalls := callsOn(database, ceilingLockTx)
			require.GreaterOrEqual(t, len(txCalls), 2)
			assert.Equal(t, []string{"AcquireManagePermissionRow", "GetUserByIDForUpdate"}, txCalls[:2],
				"lock order: administrators' lock first, user's row second before ordinary reads")
			assertNotAttemptedOnClientDatabase(t, database, tc.forbiddenCalls...)
			require.Len(t, *records, 1)
			refusal := (*records)[0]
			assert.Equal(t, audit.EventAdministratorChangeRefused, refusal.event)
			assert.Equal(t, ceilingTarget, refusal.details["ceiling"])
			assert.Equal(t, targetKindUser, refusal.details["target_kind"])
			assert.Equal(t, targetUserID, refusal.details["target_id"])
			assert.Equal(t, targetUserID, refusal.details["user_id"])
			database.AssertExpectations(t)
		})
	}
}

// Each client write that re-checks its ceiling inside its transaction takes
// AcquireManagePermissionRow first, then AcquireClientRow, then reads the client row and re-checks
// the ceiling; if the client became an administrator (by grant, role, or the administrative-scopes
// switch) or, for rotating its secret, was listed for the authserver resource's tokens, the
// transaction rolls back with nothing written and answers 403 MANAGE_SCOPE_REQUIRED.
func TestCeilingUnderLock_ClientWritesRefusedWhenClientBecomesAdministratorUnderLock(t *testing.T) {
	cases := []struct {
		name           string
		credentials    bool
		serve          func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) *httptest.ResponseRecorder
		forbiddenCalls []string
	}{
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
					`{"authorizationCodeEnabled":true,"clientCredentialsEnabled":true}`, granularScopeOfClients)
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
