package apihandlers

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/dpop"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func assertClientMembersScopeRefused(t *testing.T, rr *httptest.ResponseRecorder, wantSchemePrefix string) string {
	t.Helper()
	require.Equal(t, http.StatusForbidden, rr.Code, rr.Body.String())
	code, description := decodeErrorEnvelope(t, rr)
	assert.Equal(t, "INSUFFICIENT_SCOPE", code)
	assert.NotEmpty(t, description)
	assert.NotEqual(t, manageScopeRequiredDescription, description, "client-members refusal must be distinct from MANAGE_SCOPE_REQUIRED")
	challenge := rr.Header().Get("WWW-Authenticate")
	assert.Contains(t, challenge, wantSchemePrefix)
	assert.Contains(t, challenge, `error="insufficient_scope"`)
	assert.Contains(t, challenge, `scope="authserver:manage-clients"`)
	return description
}

// Once a group has any client member, changing its permissions or role assignments (from either
// side) or deleting it requires authserver:manage-clients in addition to the route's users/grant
// authority (or full authserver:manage). A caller without manage-clients is refused 403
// INSUFFICIENT_SCOPE with a specific reason and scope="authserver:manage-clients" challenge,
// writing nothing and emitting no audit events (#1120 decisions 6 and 9).
func TestGroupClientMembersGuard_RefusesBeforeTransactionWithoutManageClients(t *testing.T) {
	t.Parallel()

	const groupID = int64(57)
	const roleID = int64(9)
	const ordinaryPermID = int64(5)

	cases := []struct {
		name        string
		scope       string
		expectReads func(database *datamocks.Database)
		serve       func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope string, lang string, useDPoP bool) *httptest.ResponseRecorder
	}{
		{
			name:  "PUT /groups/{id}/permissions",
			scope: "authserver:grant-permissions",
			expectReads: func(database *datamocks.Database) {
				database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), groupID).
					Return(&record.Group{ID: groupID, GroupIdentifier: "ops"}, nil).Once()
				database.On("GetPermissionByID", mock.Anything, (*sql.Tx)(nil), ordinaryPermID).
					Return(&record.Permission{ID: ordinaryPermID}, nil).Once()
				expectAuthServerPermissions(database)
				database.On("GetGroupPermissionsByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{groupID}).
					Return(([]record.GroupPermission)(nil), nil).Once()
				database.On("GetGroupRolesByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{groupID}).
					Return(([]record.GroupRole)(nil), nil).Once()
				database.On("CountGroupClientMembers", mock.Anything, (*sql.Tx)(nil), groupID).
					Return(2, nil).Once()
			},
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope, lang string, useDPoP bool) *httptest.ResponseRecorder {
				r := targetRequest(http.MethodPut, "/api/v1/admin/groups/57/permissions",
					`{"permissionIds":[5],"expectedPermissionIds":[]}`, scope, map[string]string{"id": "57"})
				if lang != "" {
					r = inRequestLanguage(r, lang)
				}
				if useDPoP {
					r = r.WithContext(reqctx.WithDPoPProof(r.Context(), &dpop.Proof{}))
				}
				rr := httptest.NewRecorder()
				HandleGroupPermissionsPut(database, auditLogger).ServeHTTP(rr, r)
				return rr
			},
		},
		{
			name:  "PUT /groups/{id}/roles",
			scope: "authserver:grant-permissions",
			expectReads: func(database *datamocks.Database) {
				database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), groupID).
					Return(&record.Group{ID: groupID, GroupIdentifier: "ops"}, nil).Once()
				database.On("GetRolesByIDs", mock.Anything, (*sql.Tx)(nil), []int64{roleID}).
					Return([]record.Role{{ID: roleID}}, nil).Once()
				database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{roleID}).
					Return(([]record.RolePermission)(nil), nil).Once()
				database.On("GetGroupPermissionsByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{groupID}).
					Return(([]record.GroupPermission)(nil), nil).Once()
				database.On("GetGroupRolesByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{groupID}).
					Return(([]record.GroupRole)(nil), nil).Once()
				database.On("CountGroupClientMembers", mock.Anything, (*sql.Tx)(nil), groupID).
					Return(1, nil).Once()
			},
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope, lang string, useDPoP bool) *httptest.ResponseRecorder {
				r := newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/groups/57/roles",
					api.UpdateGroupRolesRequest{RoleIDs: []int64{roleID}, ExpectedRoleIDs: []int64{}}, scope, map[string]string{"id": "57"})
				if lang != "" {
					r = inRequestLanguage(r, lang)
				}
				if useDPoP {
					r = r.WithContext(reqctx.WithDPoPProof(r.Context(), &dpop.Proof{}))
				}
				rr := httptest.NewRecorder()
				HandleGroupRolesPut(database, auditLogger).ServeHTTP(rr, r)
				return rr
			},
		},
		{
			name:  "POST /roles/{id}/groups",
			scope: "authserver:manage-users",
			expectReads: func(database *datamocks.Database) {
				database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), roleID).
					Return(&record.Role{ID: roleID}, nil).Once()
				database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), groupID).
					Return(&record.Group{ID: groupID, GroupIdentifier: "ops"}, nil).Once()
				database.On("GetGroupRoleByGroupIDAndRoleID", mock.Anything, (*sql.Tx)(nil), groupID, roleID).
					Return((*record.GroupRole)(nil), nil).Once()
				database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{roleID}).
					Return(([]record.RolePermission)(nil), nil).Once()
				database.On("GetGroupPermissionsByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{groupID}).
					Return(([]record.GroupPermission)(nil), nil).Once()
				database.On("GetGroupRolesByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{groupID}).
					Return(([]record.GroupRole)(nil), nil).Once()
				database.On("CountGroupClientMembers", mock.Anything, (*sql.Tx)(nil), groupID).
					Return(1, nil).Once()
			},
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope, lang string, useDPoP bool) *httptest.ResponseRecorder {
				r := newRoleAPIRequest(t, http.MethodPost, "/api/v1/admin/roles/9/groups",
					api.AddRoleGroupRequest{GroupID: groupID}, scope, map[string]string{"id": "9"})
				if lang != "" {
					r = inRequestLanguage(r, lang)
				}
				if useDPoP {
					r = r.WithContext(reqctx.WithDPoPProof(r.Context(), &dpop.Proof{}))
				}
				rr := httptest.NewRecorder()
				HandleRoleGroupAddPost(database, auditLogger).ServeHTTP(rr, r)
				return rr
			},
		},
		{
			name:  "DELETE /roles/{id}/groups/{groupId}",
			scope: "authserver:grant-permissions",
			expectReads: func(database *datamocks.Database) {
				database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), roleID).
					Return(&record.Role{ID: roleID}, nil).Once()
				database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), groupID).
					Return(&record.Group{ID: groupID, GroupIdentifier: "ops"}, nil).Once()
				database.On("GetGroupRoleByGroupIDAndRoleID", mock.Anything, (*sql.Tx)(nil), groupID, roleID).
					Return(&record.GroupRole{ID: 88, GroupID: groupID, RoleID: roleID}, nil).Once()
				database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{roleID}).
					Return(([]record.RolePermission)(nil), nil).Once()
				database.On("GetGroupPermissionsByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{groupID}).
					Return(([]record.GroupPermission)(nil), nil).Once()
				database.On("GetGroupRolesByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{groupID}).
					Return(([]record.GroupRole)(nil), nil).Once()
				database.On("CountGroupClientMembers", mock.Anything, (*sql.Tx)(nil), groupID).
					Return(1, nil).Once()
			},
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope, lang string, useDPoP bool) *httptest.ResponseRecorder {
				r := newRoleAPIRequest(t, http.MethodDelete, "/api/v1/admin/roles/9/groups/57",
					nil, scope, map[string]string{"id": "9", "groupId": "57"})
				if lang != "" {
					r = inRequestLanguage(r, lang)
				}
				if useDPoP {
					r = r.WithContext(reqctx.WithDPoPProof(r.Context(), &dpop.Proof{}))
				}
				rr := httptest.NewRecorder()
				HandleRoleGroupDelete(database, auditLogger).ServeHTTP(rr, r)
				return rr
			},
		},
		{
			name:  "DELETE /groups/{id}",
			scope: "authserver:manage-users",
			expectReads: func(database *datamocks.Database) {
				database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), groupID).
					Return(&record.Group{ID: groupID, GroupIdentifier: "ops"}, nil).Once()
				database.On("GetGroupPermissionsByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{groupID}).
					Return(([]record.GroupPermission)(nil), nil).Once()
				database.On("GetGroupRolesByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{groupID}).
					Return(([]record.GroupRole)(nil), nil).Once()
				database.On("CountGroupClientMembers", mock.Anything, (*sql.Tx)(nil), groupID).
					Return(1, nil).Once()
			},
			serve: func(t *testing.T, database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, scope, lang string, useDPoP bool) *httptest.ResponseRecorder {
				r := targetRequest(http.MethodDelete, "/api/v1/admin/groups/57", "", scope, map[string]string{"id": "57"})
				if lang != "" {
					r = inRequestLanguage(r, lang)
				}
				if useDPoP {
					r = r.WithContext(reqctx.WithDPoPProof(r.Context(), &dpop.Proof{}))
				}
				rr := httptest.NewRecorder()
				HandleGroupDelete(database, auditLogger).ServeHTTP(rr, r)
				return rr
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name+"/bearer", func(t *testing.T) {
			t.Parallel()
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			tc.expectReads(database)

			rr := tc.serve(t, database, auditLogger, tc.scope, "", false)

			enDesc := assertClientMembersScopeRefused(t, rr, `Bearer realm="goiabada"`)
			assert.Contains(t, enDesc, "authserver:manage-clients")
			database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
			database.AssertExpectations(t)
		})

		t.Run(tc.name+"/dpop", func(t *testing.T) {
			t.Parallel()
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			tc.expectReads(database)

			rr := tc.serve(t, database, auditLogger, tc.scope, "", true)

			assertClientMembersScopeRefused(t, rr, `DPoP realm="goiabada"`)
			database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
			database.AssertExpectations(t)
		})

		t.Run(tc.name+"/localized pt-BR", func(t *testing.T) {
			t.Parallel()
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			tc.expectReads(database)

			rr := tc.serve(t, database, auditLogger, tc.scope, "pt-BR", false)

			ptDesc := assertClientMembersScopeRefused(t, rr, `Bearer realm="goiabada"`)
			assert.Contains(t, ptDesc, "authserver:manage-clients")
			assert.NotEqual(t, "This group has client members, so this operation also requires the authserver:manage-clients scope.", ptDesc)
			database.AssertExpectations(t)
		})
	}
}

// When a client joins an ordinary group between the pre-transaction check and
// AcquireManagePermissionRow, each guarded write re-checks CountGroupClientMembers under the lock,
// rolls back with nothing written, emits no audit events and answers 403 INSUFFICIENT_SCOPE
// (#1120 decision 9).
func TestGroupClientMembersGuard_RefusesUnderLockWhenClientJoinsConcurrently(t *testing.T) {
	t.Parallel()

	const groupID = int64(57)
	const roleID = int64(9)
	const ordinaryPermID = int64(5)

	t.Run("PUT /groups/{id}/permissions", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), groupID).
			Return(&record.Group{ID: groupID, GroupIdentifier: "ops"}, nil).Once()
		database.On("GetPermissionByID", mock.Anything, (*sql.Tx)(nil), ordinaryPermID).
			Return(&record.Permission{ID: ordinaryPermID}, nil).Once()
		expectAuthServerPermissions(database)
		database.On("GetGroupPermissionsByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{groupID}).
			Return(([]record.GroupPermission)(nil), nil).Once()
		database.On("GetGroupRolesByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{groupID}).
			Return(([]record.GroupRole)(nil), nil).Once()
		// Pre-tx: no client members yet.
		database.On("CountGroupClientMembers", mock.Anything, (*sql.Tx)(nil), groupID).
			Return(0, nil).Once()

		tx := &sql.Tx{}
		stub := datamocks.ExpectRunInTransaction(database, tx)
		expectAdministratorsLock(database, tx)
		database.On("GetGroupByID", mock.Anything, tx, groupID).
			Return(&record.Group{ID: groupID, GroupIdentifier: "ops"}, nil).Once()
		database.On("GetGroupPermissionsByGroupID", mock.Anything, tx, groupID).
			Return(([]record.GroupPermission)(nil), nil).Once()
		database.On("GetGroupPermissionsByGroupIDs", mock.Anything, tx, []int64{groupID}).
			Return(([]record.GroupPermission)(nil), nil).Once()
		database.On("GetGroupRolesByGroupIDs", mock.Anything, tx, []int64{groupID}).
			Return(([]record.GroupRole)(nil), nil).Once()
		// Under lock: a client joined concurrently.
		database.On("CountGroupClientMembers", mock.Anything, tx, groupID).
			Return(1, nil).Once()

		r := targetRequest(http.MethodPut, "/api/v1/admin/groups/57/permissions",
			`{"permissionIds":[5],"expectedPermissionIds":[]}`, "authserver:manage-users", map[string]string{"id": "57"})
		rr := httptest.NewRecorder()
		HandleGroupPermissionsPut(database, auditLogger).ServeHTTP(rr, r)

		assertClientMembersScopeRefused(t, rr, `Bearer realm="goiabada"`)
		require.Error(t, stub.BodyErr, "transaction must roll back")
		assert.Equal(t, "AcquireManagePermissionRow", firstCallOn(database, tx))
		database.AssertNotCalled(t, "CreateGroupPermission", mock.Anything, mock.Anything, mock.Anything)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		database.AssertExpectations(t)
	})

	t.Run("PUT /groups/{id}/roles", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), groupID).
			Return(&record.Group{ID: groupID, GroupIdentifier: "ops"}, nil).Once()
		database.On("GetRolesByIDs", mock.Anything, (*sql.Tx)(nil), []int64{roleID}).
			Return([]record.Role{{ID: roleID}}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{roleID}).
			Return(([]record.RolePermission)(nil), nil).Once()
		database.On("GetGroupPermissionsByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{groupID}).
			Return(([]record.GroupPermission)(nil), nil).Once()
		database.On("GetGroupRolesByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{groupID}).
			Return(([]record.GroupRole)(nil), nil).Once()
		database.On("CountGroupClientMembers", mock.Anything, (*sql.Tx)(nil), groupID).
			Return(0, nil).Once()

		tx := &sql.Tx{}
		stub := datamocks.ExpectRunInTransaction(database, tx)
		expectAdministratorsLock(database, tx)
		database.On("GetGroupByID", mock.Anything, tx, groupID).
			Return(&record.Group{ID: groupID, GroupIdentifier: "ops"}, nil).Once()
		database.On("GetGroupRolesByGroupID", mock.Anything, tx, groupID).
			Return(([]record.GroupRole)(nil), nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{roleID}).
			Return(([]record.RolePermission)(nil), nil).Once()
		database.On("GetGroupPermissionsByGroupIDs", mock.Anything, tx, []int64{groupID}).
			Return(([]record.GroupPermission)(nil), nil).Once()
		database.On("GetGroupRolesByGroupIDs", mock.Anything, tx, []int64{groupID}).
			Return(([]record.GroupRole)(nil), nil).Once()
		database.On("CountGroupClientMembers", mock.Anything, tx, groupID).
			Return(1, nil).Once()

		r := newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/groups/57/roles",
			api.UpdateGroupRolesRequest{RoleIDs: []int64{roleID}, ExpectedRoleIDs: []int64{}}, "authserver:grant-permissions", map[string]string{"id": "57"})
		rr := httptest.NewRecorder()
		HandleGroupRolesPut(database, auditLogger).ServeHTTP(rr, r)

		assertClientMembersScopeRefused(t, rr, `Bearer realm="goiabada"`)
		require.Error(t, stub.BodyErr)
		assert.Equal(t, "AcquireManagePermissionRow", firstCallOn(database, tx))
		database.AssertNotCalled(t, "CreateGroupRole", mock.Anything, mock.Anything, mock.Anything)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		database.AssertExpectations(t)
	})

	t.Run("POST /roles/{id}/groups", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), roleID).
			Return(&record.Role{ID: roleID}, nil).Once()
		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), groupID).
			Return(&record.Group{ID: groupID, GroupIdentifier: "ops"}, nil).Once()
		database.On("GetGroupRoleByGroupIDAndRoleID", mock.Anything, (*sql.Tx)(nil), groupID, roleID).
			Return((*record.GroupRole)(nil), nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{roleID}).
			Return(([]record.RolePermission)(nil), nil).Once()
		database.On("GetGroupPermissionsByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{groupID}).
			Return(([]record.GroupPermission)(nil), nil).Once()
		database.On("GetGroupRolesByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{groupID}).
			Return(([]record.GroupRole)(nil), nil).Once()
		database.On("CountGroupClientMembers", mock.Anything, (*sql.Tx)(nil), groupID).
			Return(0, nil).Once()

		tx := &sql.Tx{}
		stub := datamocks.ExpectRunInTransaction(database, tx)
		expectAdministratorsLock(database, tx)
		database.On("GetRoleByID", mock.Anything, tx, roleID).Return(&record.Role{ID: roleID}, nil).Once()
		database.On("GetGroupByID", mock.Anything, tx, groupID).Return(&record.Group{ID: groupID}, nil).Once()
		database.On("GetGroupRoleByGroupIDAndRoleID", mock.Anything, tx, groupID, roleID).
			Return((*record.GroupRole)(nil), nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{roleID}).
			Return(([]record.RolePermission)(nil), nil).Once()
		database.On("GetGroupPermissionsByGroupIDs", mock.Anything, tx, []int64{groupID}).
			Return(([]record.GroupPermission)(nil), nil).Once()
		database.On("GetGroupRolesByGroupIDs", mock.Anything, tx, []int64{groupID}).
			Return(([]record.GroupRole)(nil), nil).Once()
		database.On("CountGroupClientMembers", mock.Anything, tx, groupID).
			Return(1, nil).Once()

		r := newRoleAPIRequest(t, http.MethodPost, "/api/v1/admin/roles/9/groups",
			api.AddRoleGroupRequest{GroupID: groupID}, "authserver:manage-users", map[string]string{"id": "9"})
		rr := httptest.NewRecorder()
		HandleRoleGroupAddPost(database, auditLogger).ServeHTTP(rr, r)

		assertClientMembersScopeRefused(t, rr, `Bearer realm="goiabada"`)
		require.Error(t, stub.BodyErr)
		assert.Equal(t, "AcquireManagePermissionRow", firstCallOn(database, tx))
		database.AssertNotCalled(t, "CreateGroupRole", mock.Anything, mock.Anything, mock.Anything)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		database.AssertExpectations(t)
	})

	t.Run("DELETE /roles/{id}/groups/{groupId}", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), roleID).
			Return(&record.Role{ID: roleID}, nil).Once()
		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), groupID).
			Return(&record.Group{ID: groupID, GroupIdentifier: "ops"}, nil).Once()
		database.On("GetGroupRoleByGroupIDAndRoleID", mock.Anything, (*sql.Tx)(nil), groupID, roleID).
			Return(&record.GroupRole{ID: 88, GroupID: groupID, RoleID: roleID}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, (*sql.Tx)(nil), []int64{roleID}).
			Return(([]record.RolePermission)(nil), nil).Once()
		database.On("GetGroupPermissionsByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{groupID}).
			Return(([]record.GroupPermission)(nil), nil).Once()
		database.On("GetGroupRolesByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{groupID}).
			Return(([]record.GroupRole)(nil), nil).Once()
		database.On("CountGroupClientMembers", mock.Anything, (*sql.Tx)(nil), groupID).
			Return(0, nil).Once()

		tx := &sql.Tx{}
		stub := datamocks.ExpectRunInTransaction(database, tx)
		expectAdministratorsLock(database, tx)
		database.On("GetGroupRoleByGroupIDAndRoleID", mock.Anything, tx, groupID, roleID).
			Return(&record.GroupRole{ID: 88, GroupID: groupID, RoleID: roleID}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{roleID}).
			Return(([]record.RolePermission)(nil), nil).Once()
		database.On("GetGroupPermissionsByGroupIDs", mock.Anything, tx, []int64{groupID}).
			Return(([]record.GroupPermission)(nil), nil).Once()
		database.On("GetGroupRolesByGroupIDs", mock.Anything, tx, []int64{groupID}).
			Return(([]record.GroupRole)(nil), nil).Once()
		database.On("CountGroupClientMembers", mock.Anything, tx, groupID).
			Return(1, nil).Once()

		r := newRoleAPIRequest(t, http.MethodDelete, "/api/v1/admin/roles/9/groups/57",
			nil, "authserver:grant-permissions", map[string]string{"id": "9", "groupId": "57"})
		rr := httptest.NewRecorder()
		HandleRoleGroupDelete(database, auditLogger).ServeHTTP(rr, r)

		assertClientMembersScopeRefused(t, rr, `Bearer realm="goiabada"`)
		require.Error(t, stub.BodyErr)
		assert.Equal(t, "AcquireManagePermissionRow", firstCallOn(database, tx))
		database.AssertNotCalled(t, "DeleteGroupRole", mock.Anything, mock.Anything, mock.Anything)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		database.AssertExpectations(t)
	})

	t.Run("DELETE /groups/{id}", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), groupID).
			Return(&record.Group{ID: groupID, GroupIdentifier: "ops"}, nil).Once()
		database.On("GetGroupPermissionsByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{groupID}).
			Return(([]record.GroupPermission)(nil), nil).Once()
		database.On("GetGroupRolesByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{groupID}).
			Return(([]record.GroupRole)(nil), nil).Once()
		database.On("CountGroupClientMembers", mock.Anything, (*sql.Tx)(nil), groupID).
			Return(0, nil).Once()

		tx := &sql.Tx{}
		stub := datamocks.ExpectRunInTransaction(database, tx)
		expectAdministratorsLock(database, tx)
		database.On("GetGroupByID", mock.Anything, tx, groupID).
			Return(&record.Group{ID: groupID, GroupIdentifier: "ops"}, nil).Once()
		database.On("GetGroupPermissionsByGroupIDs", mock.Anything, tx, []int64{groupID}).
			Return(([]record.GroupPermission)(nil), nil).Once()
		database.On("GetGroupRolesByGroupIDs", mock.Anything, tx, []int64{groupID}).
			Return(([]record.GroupRole)(nil), nil).Once()
		database.On("CountGroupClientMembers", mock.Anything, tx, groupID).
			Return(1, nil).Once()

		r := targetRequest(http.MethodDelete, "/api/v1/admin/groups/57", "", "authserver:manage-users", map[string]string{"id": "57"})
		rr := httptest.NewRecorder()
		HandleGroupDelete(database, auditLogger).ServeHTTP(rr, r)

		assertClientMembersScopeRefused(t, rr, `Bearer realm="goiabada"`)
		require.Error(t, stub.BodyErr)
		assert.Equal(t, "AcquireManagePermissionRow", firstCallOn(database, tx))
		database.AssertNotCalled(t, "DeleteGroup", mock.Anything, mock.Anything, mock.Anything)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		database.AssertExpectations(t)
	})
}

// A retry inside RunInTransaction re-checks CountGroupClientMembers on the new transaction: if a
// client joined before the rerun attempt, the rerun is refused 403 INSUFFICIENT_SCOPE with nothing
// written and no audit events (#1120 decision 9).
func TestGroupClientMembersGuard_RechecksOnTransactionRetry(t *testing.T) {
	t.Parallel()

	const groupID = int64(57)
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), groupID).
		Return(&record.Group{ID: groupID, GroupIdentifier: "ops"}, nil).Once()
	database.On("GetGroupPermissionsByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{groupID}).
		Return(([]record.GroupPermission)(nil), nil).Once()
	database.On("GetGroupRolesByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{groupID}).
		Return(([]record.GroupRole)(nil), nil).Once()
	database.On("CountGroupClientMembers", mock.Anything, (*sql.Tx)(nil), groupID).
		Return(0, nil).Once()

	tx1, tx2 := &sql.Tx{}, &sql.Tx{}
	expectAdministratorsLock(database, tx1)
	database.On("GetGroupByID", mock.Anything, tx1, groupID).
		Return(&record.Group{ID: groupID, GroupIdentifier: "ops"}, nil).Once()
	database.On("GetGroupPermissionsByGroupIDs", mock.Anything, tx1, []int64{groupID}).
		Return(([]record.GroupPermission)(nil), nil).Once()
	database.On("GetGroupRolesByGroupIDs", mock.Anything, tx1, []int64{groupID}).
		Return(([]record.GroupRole)(nil), nil).Once()
	database.On("CountGroupClientMembers", mock.Anything, tx1, groupID).
		Return(0, nil).Once()
	database.On("DeleteGroup", mock.Anything, tx1, groupID).Return(nil).Once()

	expectAdministratorsLock(database, tx2)
	database.On("GetGroupByID", mock.Anything, tx2, groupID).
		Return(&record.Group{ID: groupID, GroupIdentifier: "ops"}, nil).Once()
	database.On("GetGroupPermissionsByGroupIDs", mock.Anything, tx2, []int64{groupID}).
		Return(([]record.GroupPermission)(nil), nil).Once()
	database.On("GetGroupRolesByGroupIDs", mock.Anything, tx2, []int64{groupID}).
		Return(([]record.GroupRole)(nil), nil).Once()
	database.On("CountGroupClientMembers", mock.Anything, tx2, groupID).
		Return(1, nil).Once()

	var attempt2Err error
	database.On("RunInTransaction", mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
		fn := args.Get(1).(func(*sql.Tx) error)
		require.NoError(t, fn(tx1))
		attempt2Err = fn(tx2)
	}).Return(func(_ context.Context, _ func(*sql.Tx) error) error {
		return attempt2Err
	}).Once()

	r := targetRequest(http.MethodDelete, "/api/v1/admin/groups/57", "", "authserver:manage-users", map[string]string{"id": "57"})
	rr := httptest.NewRecorder()
	HandleGroupDelete(database, auditLogger).ServeHTTP(rr, r)

	assertClientMembersScopeRefused(t, rr, `Bearer realm="goiabada"`)
	database.AssertNumberOfCalls(t, "DeleteGroup", 1)
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	database.AssertExpectations(t)
}

// A rerun attempt inside RunInTransaction records only the committed attempt's counts and emits
// deleted_group and administrative_permission_changed once (#1120 decision 15).
func TestGroupAdministrativeAudit_RerunEmitsCommittedAttemptCountsOnce(t *testing.T) {
	t.Parallel()

	const groupID = int64(57)
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), groupID).
		Return(&record.Group{ID: groupID, GroupIdentifier: "ops-admins"}, nil).Once()

	tx1, tx2 := &sql.Tx{}, &sql.Tx{}
	expectAdministratorsLock(database, tx1)
	database.On("GetGroupByID", mock.Anything, tx1, groupID).
		Return(&record.Group{ID: groupID, GroupIdentifier: "ops-admins"}, nil).Once()
	database.On("GetGroupPermissionsByGroupIDs", mock.Anything, tx1, []int64{groupID}).
		Return([]record.GroupPermission{{GroupID: groupID, PermissionID: permAdminRead}}, nil).Once()
	database.On("GetGroupRolesByGroupIDs", mock.Anything, tx1, []int64{groupID}).
		Return(([]record.GroupRole)(nil), nil).Once()
	expectAuthServerPermissionsOn(database, tx1)
	database.On("CountGroupMembers", mock.Anything, tx1, groupID).Return(1, nil).Once()
	database.On("CountGroupClientMembers", mock.Anything, tx1, groupID).Return(0, nil).Once()
	database.On("DeleteGroup", mock.Anything, tx1, groupID).Return(nil).Once()

	expectAdministratorsLock(database, tx2)
	database.On("GetGroupByID", mock.Anything, tx2, groupID).
		Return(&record.Group{ID: groupID, GroupIdentifier: "ops-admins"}, nil).Once()
	database.On("GetGroupPermissionsByGroupIDs", mock.Anything, tx2, []int64{groupID}).
		Return([]record.GroupPermission{{GroupID: groupID, PermissionID: permAdminRead}}, nil).Once()
	database.On("GetGroupRolesByGroupIDs", mock.Anything, tx2, []int64{groupID}).
		Return(([]record.GroupRole)(nil), nil).Once()
	expectAuthServerPermissionsOn(database, tx2)
	database.On("CountGroupMembers", mock.Anything, tx2, groupID).Return(5, nil).Once()
	database.On("CountGroupClientMembers", mock.Anything, tx2, groupID).Return(3, nil).Once()
	database.On("DeleteGroup", mock.Anything, tx2, groupID).Return(nil).Once()

	database.On("RunInTransaction", mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
		fn := args.Get(1).(func(*sql.Tx) error)
		require.NoError(t, fn(tx1))
		require.NoError(t, fn(tx2))
	}).Return(nil).Once()

	records := recordLoggedEvents(auditLogger)

	r := targetRequest(http.MethodDelete, "/api/v1/admin/groups/57", "", manageScope, map[string]string{"id": "57"})
	rr := httptest.NewRecorder()
	HandleGroupDelete(database, auditLogger).ServeHTTP(rr, r)

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	require.Equal(t, []string{audit.EventDeletedGroup, audit.EventAdministrativePermissionChanged}, eventNames(*records))
	assert.Equal(t, []map[string]interface{}{{
		"change":                 "revoked",
		"target_kind":            "group",
		"target_id":              groupID,
		"permission_identifiers": []string{"authserver:admin-read"},
		"user_count":             5,
		"client_count":           3,
		"logged_in_user":         grantCaller,
	}}, administrativeChanges(*records))
	database.AssertExpectations(t)
}

// POST and DELETE on /roles/{id}/groups carry user_count and client_count collected under lock on
// group-target administrative_permission_changed events (#1120 decision 15).
func TestGroupAdministrativeAudit_RoleHoldersCarryMemberCounts(t *testing.T) {
	t.Parallel()

	const groupID = int64(57)
	const roleID = int64(9)

	t.Run("POST /roles/{id}/groups", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), roleID).Return(&record.Role{ID: roleID}, nil).Once()
		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), groupID).Return(&record.Group{ID: groupID}, nil).Once()
		database.On("GetGroupRoleByGroupIDAndRoleID", mock.Anything, (*sql.Tx)(nil), groupID, roleID).Return((*record.GroupRole)(nil), nil).Once()

		tx := &sql.Tx{}
		datamocks.ExpectRunInTransaction(database, tx)
		expectAdministratorsLock(database, tx)
		database.On("GetRoleByID", mock.Anything, tx, roleID).Return(&record.Role{ID: roleID}, nil).Once()
		database.On("GetGroupByID", mock.Anything, tx, groupID).Return(&record.Group{ID: groupID}, nil).Once()
		database.On("GetGroupRoleByGroupIDAndRoleID", mock.Anything, tx, groupID, roleID).Return((*record.GroupRole)(nil), nil).Once()
		database.On("CreateGroupRole", mock.Anything, tx, mock.Anything).Return(nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{roleID}).
			Return([]record.RolePermission{{RoleID: roleID, PermissionID: permAdminRead}}, nil).Once()
		expectAuthServerPermissionsOn(database, tx)
		database.On("IsGroupInNewUserDefaults", mock.Anything, tx, groupID).Return(false, nil).Once()
		database.On("CountGroupMembers", mock.Anything, tx, groupID).Return(6, nil).Once()
		database.On("CountGroupClientMembers", mock.Anything, tx, groupID).Return(4, nil).Once()

		records := recordLoggedEvents(auditLogger)

		rr := httptest.NewRecorder()
		HandleRoleGroupAddPost(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodPost, "/api/v1/admin/roles/9/groups",
			api.AddRoleGroupRequest{GroupID: groupID}, manageScope, map[string]string{"id": "9"}))

		require.Equal(t, http.StatusCreated, rr.Code, rr.Body.String())
		require.Equal(t, []string{audit.EventAddedGroupRole, audit.EventAdministrativePermissionChanged}, eventNames(*records))
		assert.Equal(t, []map[string]interface{}{{
			"change":                 "granted",
			"target_kind":            "group",
			"target_id":              groupID,
			"role_id":                roleID,
			"permission_identifiers": []string{"authserver:admin-read"},
			"user_count":             6,
			"client_count":           4,
			"logged_in_user":         "admin-sub",
		}}, administrativeChanges(*records))
		database.AssertExpectations(t)
	})

	t.Run("DELETE /roles/{id}/groups/{groupId}", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), roleID).Return(&record.Role{ID: roleID}, nil).Once()
		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), groupID).Return(&record.Group{ID: groupID}, nil).Once()
		database.On("GetGroupRoleByGroupIDAndRoleID", mock.Anything, (*sql.Tx)(nil), groupID, roleID).
			Return(&record.GroupRole{ID: 88, GroupID: groupID, RoleID: roleID}, nil).Once()

		tx := &sql.Tx{}
		datamocks.ExpectRunInTransaction(database, tx)
		expectAdministratorsLock(database, tx)
		database.On("GetGroupRoleByGroupIDAndRoleID", mock.Anything, tx, groupID, roleID).
			Return(&record.GroupRole{ID: 88, GroupID: groupID, RoleID: roleID}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{roleID}).
			Return([]record.RolePermission{{RoleID: roleID, PermissionID: permAdminRead}}, nil).Twice()
		database.On("DeleteGroupRole", mock.Anything, tx, int64(88)).Return(nil).Once()
		expectAuthServerPermissionsOn(database, tx)
		database.On("CountGroupMembers", mock.Anything, tx, groupID).Return(2, nil).Once()
		database.On("CountGroupClientMembers", mock.Anything, tx, groupID).Return(3, nil).Once()

		records := recordLoggedEvents(auditLogger)

		rr := httptest.NewRecorder()
		HandleRoleGroupDelete(database, auditLogger).ServeHTTP(rr, newRoleAPIRequest(t, http.MethodDelete, "/api/v1/admin/roles/9/groups/57",
			nil, manageScope, map[string]string{"id": "9", "groupId": "57"}))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		require.Equal(t, []string{audit.EventDeletedGroupRole, audit.EventAdministrativePermissionChanged}, eventNames(*records))
		assert.Equal(t, []map[string]interface{}{{
			"change":                 "revoked",
			"target_kind":            "group",
			"target_id":              groupID,
			"role_id":                roleID,
			"permission_identifiers": []string{"authserver:admin-read"},
			"user_count":             2,
			"client_count":           3,
			"logged_in_user":         "admin-sub",
		}}, administrativeChanges(*records))
		database.AssertExpectations(t)
	})
}

// Distinct callerCan actions (change, changeHoldings, delete) on GET /groups/{id} and GET /groups
// (#1120 decision 11).
func TestHandleGroupCallerCan_DistinctActionsAcrossScopesAndClientMembers(t *testing.T) {
	t.Parallel()

	wantKeys := []string{"change", "changeHoldings", "delete"}

	cases := []struct {
		name               string
		scope              string
		holding            targetHolding
		clientCount        int
		wantChange         bool
		wantChangeHoldings bool
		wantDelete         bool
	}{
		{
			name:               "manage on admin group with clients",
			scope:              "authserver:manage",
			holding:            administrativeTargetGroup,
			clientCount:        3,
			wantChange:         true,
			wantChangeHoldings: true,
			wantDelete:         true,
		},
		{
			name:               "manage-users on ordinary group without clients",
			scope:              "authserver:manage-users",
			holding:            ordinaryTargetGroup,
			clientCount:        0,
			wantChange:         true,
			wantChangeHoldings: true,
			wantDelete:         true,
		},
		{
			name:               "manage-users on ordinary group with clients",
			scope:              "authserver:manage-users",
			holding:            ordinaryTargetGroup,
			clientCount:        2,
			wantChange:         true,
			wantChangeHoldings: false,
			wantDelete:         false,
		},
		{
			name:               "manage-users and manage-clients on ordinary group with clients",
			scope:              "authserver:manage-users authserver:manage-clients",
			holding:            ordinaryTargetGroup,
			clientCount:        2,
			wantChange:         true,
			wantChangeHoldings: true,
			wantDelete:         true,
		},
		{
			name:               "manage-users and manage-clients on admin group with clients",
			scope:              "authserver:manage-users authserver:manage-clients",
			holding:            administrativeTargetGroup,
			clientCount:        2,
			wantChange:         false,
			wantChangeHoldings: false,
			wantDelete:         false,
		},
		{
			name:               "grant-permissions on ordinary group without clients",
			scope:              "authserver:grant-permissions",
			holding:            ordinaryTargetGroup,
			clientCount:        0,
			wantChange:         true,
			wantChangeHoldings: true,
			wantDelete:         false,
		},
		{
			name:               "grant-permissions on ordinary group with clients",
			scope:              "authserver:grant-permissions",
			holding:            ordinaryTargetGroup,
			clientCount:        1,
			wantChange:         true,
			wantChangeHoldings: false,
			wantDelete:         false,
		},
		{
			name:               "grant-permissions and manage-clients on ordinary group with clients",
			scope:              "authserver:grant-permissions authserver:manage-clients",
			holding:            ordinaryTargetGroup,
			clientCount:        1,
			wantChange:         true,
			wantChangeHoldings: true,
			wantDelete:         false,
		},
		{
			name:               "read-users on ordinary group without clients",
			scope:              "authserver:read-users",
			holding:            ordinaryTargetGroup,
			clientCount:        0,
			wantChange:         true,
			wantChangeHoldings: false,
			wantDelete:         false,
		},
	}

	for _, tc := range cases {
		t.Run("detail/"+tc.name, func(t *testing.T) {
			t.Parallel()
			database := datamocks.NewDatabase(t)
			database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), targetGroupID).
				Return(&record.Group{ID: targetGroupID, GroupIdentifier: "team"}, nil).Once()
			database.On("CountGroupMembers", mock.Anything, (*sql.Tx)(nil), targetGroupID).
				Return(4, nil).Once()
			clientCounts := map[int64]int{}
			if tc.clientCount > 0 {
				clientCounts[targetGroupID] = tc.clientCount
			}
			database.On("CountGroupClientMembersByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{targetGroupID}).
				Return(clientCounts, nil).Once()
			if tc.scope != "authserver:manage" {
				expectGroupHolding(database, tc.holding)
			}

			req := targetRequest(http.MethodGet, "/api/v1/admin/groups/57", "", tc.scope, map[string]string{"id": strconv.FormatInt(targetGroupID, 10)})
			rr := httptest.NewRecorder()
			HandleGroupGet(database).ServeHTTP(rr, req)

			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			got := decodeCallerCan(t, rr.Body.Bytes(), wantKeys)
			assert.Equal(t, map[string]bool{
				"change":         tc.wantChange,
				"changeHoldings": tc.wantChangeHoldings,
				"delete":         tc.wantDelete,
			}, got)
			database.AssertExpectations(t)
		})
	}
}

// Group-target administrative_permission_changed events carry user_count and client_count collected
// under the lock, and deleting an administrative group emits deleted_group followed by one
// group-target revocation event with pre-deletion counts, unique permission identifiers and
// contributing role_ids (#1120 decision 15).
func TestGroupAdministrativeAudit_CountsAndDeletionRevocation(t *testing.T) {
	t.Parallel()

	t.Run("DELETE /groups/{id} emits deleted_group then revocation with counts and role_ids", func(t *testing.T) {
		t.Parallel()
		const groupID = int64(57)
		const roleID = int64(99)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), groupID).
			Return(&record.Group{ID: groupID, GroupIdentifier: "ops-admins"}, nil).Once()

		tx := &sql.Tx{}
		datamocks.ExpectRunInTransaction(database, tx)
		expectAdministratorsLock(database, tx)
		database.On("GetGroupByID", mock.Anything, tx, groupID).
			Return(&record.Group{ID: groupID, GroupIdentifier: "ops-admins"}, nil).Once()
		// Group holds manage directly AND manage + admin-read via role 99: unique identifiers must
		// list each once, with role_ids: [99].
		database.On("GetGroupPermissionsByGroupIDs", mock.Anything, tx, []int64{groupID}).
			Return([]record.GroupPermission{{GroupID: groupID, PermissionID: permManage}}, nil).Once()
		database.On("GetGroupRolesByGroupIDs", mock.Anything, tx, []int64{groupID}).
			Return([]record.GroupRole{{GroupID: groupID, RoleID: roleID}}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{roleID}).
			Return([]record.RolePermission{
				{RoleID: roleID, PermissionID: permManage},
				{RoleID: roleID, PermissionID: permAdminRead},
			}, nil).Once()
		expectAuthServerPermissionsOn(database, tx)
		database.On("CountEnabledUsersHoldingPermission", mock.Anything, tx, permManage).Return(2, nil).Once()
		database.On("CountGroupMembers", mock.Anything, tx, groupID).Return(3, nil).Once()
		database.On("CountGroupClientMembers", mock.Anything, tx, groupID).Return(2, nil).Once()
		database.On("DeleteGroup", mock.Anything, tx, groupID).Return(nil).Once()
		database.On("CountEnabledUsersHoldingPermission", mock.Anything, tx, permManage).Return(1, nil).Once()

		records := recordLoggedEvents(auditLogger)

		r := targetRequest(http.MethodDelete, "/api/v1/admin/groups/57", "", builtin.AuthServerResourceIdentifier+":"+builtin.ManagePermissionIdentifier, map[string]string{"id": "57"})
		rr := httptest.NewRecorder()
		HandleGroupDelete(database, auditLogger).ServeHTTP(rr, r)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		require.Equal(t, []string{audit.EventDeletedGroup, audit.EventAdministrativePermissionChanged}, eventNames(*records))
		assert.Equal(t, []map[string]interface{}{{
			"change":                 "revoked",
			"target_kind":            "group",
			"target_id":              groupID,
			"permission_identifiers": []string{"authserver:manage", "authserver:admin-read"},
			"role_ids":               []int64{roleID},
			"user_count":             3,
			"client_count":           2,
			"logged_in_user":         grantCaller,
		}}, administrativeChanges(*records))
		database.AssertExpectations(t)
	})

	t.Run("DELETE /groups/{id} on users-only administrative group with direct permission omits role_ids and still revokes", func(t *testing.T) {
		t.Parallel()
		const groupID = int64(57)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), groupID).
			Return(&record.Group{ID: groupID, GroupIdentifier: "readers"}, nil).Once()

		tx := &sql.Tx{}
		datamocks.ExpectRunInTransaction(database, tx)
		expectAdministratorsLock(database, tx)
		database.On("GetGroupByID", mock.Anything, tx, groupID).
			Return(&record.Group{ID: groupID, GroupIdentifier: "readers"}, nil).Once()
		database.On("GetGroupPermissionsByGroupIDs", mock.Anything, tx, []int64{groupID}).
			Return([]record.GroupPermission{{GroupID: groupID, PermissionID: permAdminRead}}, nil).Once()
		database.On("GetGroupRolesByGroupIDs", mock.Anything, tx, []int64{groupID}).
			Return(([]record.GroupRole)(nil), nil).Once()
		expectAuthServerPermissionsOn(database, tx)
		database.On("CountGroupMembers", mock.Anything, tx, groupID).Return(4, nil).Once()
		database.On("CountGroupClientMembers", mock.Anything, tx, groupID).Return(0, nil).Once()
		database.On("DeleteGroup", mock.Anything, tx, groupID).Return(nil).Once()

		records := recordLoggedEvents(auditLogger)

		r := targetRequest(http.MethodDelete, "/api/v1/admin/groups/57", "", manageScope, map[string]string{"id": "57"})
		rr := httptest.NewRecorder()
		HandleGroupDelete(database, auditLogger).ServeHTTP(rr, r)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		require.Equal(t, []string{audit.EventDeletedGroup, audit.EventAdministrativePermissionChanged}, eventNames(*records))
		assert.Equal(t, []map[string]interface{}{{
			"change":                 "revoked",
			"target_kind":            "group",
			"target_id":              groupID,
			"permission_identifiers": []string{"authserver:admin-read"},
			"user_count":             4,
			"client_count":           0,
			"logged_in_user":         grantCaller,
		}}, administrativeChanges(*records))
		database.AssertExpectations(t)
	})

	t.Run("DELETE /groups/{id} count failure rolls back and emits nothing", func(t *testing.T) {
		t.Parallel()
		const groupID = int64(57)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), groupID).
			Return(&record.Group{ID: groupID, GroupIdentifier: "readers"}, nil).Once()

		tx := &sql.Tx{}
		stub := datamocks.ExpectRunInTransaction(database, tx)
		expectAdministratorsLock(database, tx)
		database.On("GetGroupByID", mock.Anything, tx, groupID).
			Return(&record.Group{ID: groupID, GroupIdentifier: "readers"}, nil).Once()
		database.On("GetGroupPermissionsByGroupIDs", mock.Anything, tx, []int64{groupID}).
			Return([]record.GroupPermission{{GroupID: groupID, PermissionID: permAdminRead}}, nil).Once()
		database.On("GetGroupRolesByGroupIDs", mock.Anything, tx, []int64{groupID}).
			Return(([]record.GroupRole)(nil), nil).Once()
		expectAuthServerPermissionsOn(database, tx)
		database.On("CountGroupMembers", mock.Anything, tx, groupID).Return(2, nil).Once()
		database.On("CountGroupClientMembers", mock.Anything, tx, groupID).Return(0, errors.New("count down")).Once()

		r := targetRequest(http.MethodDelete, "/api/v1/admin/groups/57", "", manageScope, map[string]string{"id": "57"})
		rr := httptest.NewRecorder()
		HandleGroupDelete(database, auditLogger).ServeHTTP(rr, r)

		require.Equal(t, http.StatusInternalServerError, rr.Code)
		require.Error(t, stub.BodyErr)
		database.AssertNotCalled(t, "DeleteGroup", mock.Anything, mock.Anything, mock.Anything)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		database.AssertExpectations(t)
	})
}

func TestGroupWrites_GroupDeletedBeforeLockReturns404WithoutEvents(t *testing.T) {
	t.Parallel()

	const groupID = int64(57)

	t.Run("DELETE /groups/{id} returns 404 without events when group vanished before lock", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), groupID).
			Return(&record.Group{ID: groupID, GroupIdentifier: "vanishing"}, nil).Once()

		tx := &sql.Tx{}
		stub := datamocks.ExpectRunInTransaction(database, tx)
		expectAdministratorsLock(database, tx)
		database.On("GetGroupByID", mock.Anything, tx, groupID).Return(nil, nil).Once()

		r := targetRequest(http.MethodDelete, "/api/v1/admin/groups/57", "", manageScope, map[string]string{"id": "57"})
		rr := httptest.NewRecorder()
		HandleGroupDelete(database, auditLogger).ServeHTTP(rr, r)

		assert.Equal(t, http.StatusNotFound, rr.Code, rr.Body.String())
		code, _ := decodeErrorEnvelope(t, rr)
		assert.Equal(t, "NOT_FOUND", code)
		require.ErrorIs(t, stub.BodyErr, errGroupNotFound)
		database.AssertNotCalled(t, "DeleteGroup", mock.Anything, mock.Anything, mock.Anything)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		database.AssertExpectations(t)
	})

	t.Run("PUT /groups/{id}/permissions returns 404 without events when group vanished before lock", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), groupID).
			Return(&record.Group{ID: groupID, GroupIdentifier: "vanishing"}, nil).Once()

		tx := &sql.Tx{}
		stub := datamocks.ExpectRunInTransaction(database, tx)
		expectAdministratorsLock(database, tx)
		database.On("GetGroupByID", mock.Anything, tx, groupID).Return(nil, nil).Once()

		r := targetRequest(http.MethodPut, "/api/v1/admin/groups/57/permissions",
			`{"permissionIds":[],"expectedPermissionIds":[]}`, manageScope, map[string]string{"id": "57"})
		rr := httptest.NewRecorder()
		HandleGroupPermissionsPut(database, auditLogger).ServeHTTP(rr, r)

		assert.Equal(t, http.StatusNotFound, rr.Code, rr.Body.String())
		code, _ := decodeErrorEnvelope(t, rr)
		assert.Equal(t, "NOT_FOUND", code)
		require.ErrorIs(t, stub.BodyErr, errGroupNotFound)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		database.AssertExpectations(t)
	})

	t.Run("PUT /groups/{id}/roles returns 404 without events when group vanished before lock", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), groupID).
			Return(&record.Group{ID: groupID, GroupIdentifier: "vanishing"}, nil).Once()

		tx := &sql.Tx{}
		stub := datamocks.ExpectRunInTransaction(database, tx)
		expectAdministratorsLock(database, tx)
		database.On("GetGroupByID", mock.Anything, tx, groupID).Return(nil, nil).Once()

		r := newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/groups/57/roles",
			api.UpdateGroupRolesRequest{RoleIDs: []int64{}, ExpectedRoleIDs: []int64{}}, manageScope, map[string]string{"id": "57"})
		rr := httptest.NewRecorder()
		HandleGroupRolesPut(database, auditLogger).ServeHTTP(rr, r)

		assert.Equal(t, http.StatusNotFound, rr.Code, rr.Body.String())
		code, _ := decodeErrorEnvelope(t, rr)
		assert.Equal(t, "NOT_FOUND", code)
		require.ErrorIs(t, stub.BodyErr, errGroupNotFound)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		database.AssertExpectations(t)
	})

	t.Run("DELETE /groups/{id} uses locked group identifier in deletion log", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), groupID).
			Return(&record.Group{ID: groupID, GroupIdentifier: "old-name"}, nil).Once()

		tx := &sql.Tx{}
		datamocks.ExpectRunInTransaction(database, tx)
		expectAdministratorsLock(database, tx)
		database.On("GetGroupByID", mock.Anything, tx, groupID).
			Return(&record.Group{ID: groupID, GroupIdentifier: "renamed-under-lock"}, nil).Once()
		database.On("GetGroupPermissionsByGroupIDs", mock.Anything, tx, []int64{groupID}).Return(([]record.GroupPermission)(nil), nil).Once()
		database.On("GetGroupRolesByGroupIDs", mock.Anything, tx, []int64{groupID}).Return(([]record.GroupRole)(nil), nil).Once()
		database.On("DeleteGroup", mock.Anything, tx, groupID).Return(nil).Once()
		records := recordLoggedEvents(auditLogger)

		r := targetRequest(http.MethodDelete, "/api/v1/admin/groups/57", "", manageScope, map[string]string{"id": "57"})
		rr := httptest.NewRecorder()
		HandleGroupDelete(database, auditLogger).ServeHTTP(rr, r)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		require.Len(t, *records, 1)
		assert.Equal(t, audit.EventDeletedGroup, (*records)[0].event)
		assert.Equal(t, "renamed-under-lock", (*records)[0].details["group_identifier"])
		database.AssertExpectations(t)
	})
}
