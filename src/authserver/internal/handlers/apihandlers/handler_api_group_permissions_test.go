package apihandlers

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlermocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// groupperms/count, the fourth swallowing site and the one #425 itself did not list: the group
// shown beside its permissions was published with 0 members on a failed count.
// requireCountFailureAnswered500 is handler_api_groups_test.go's.
//
// The save's cases are in grant_list_saves_test.go, run once for it and once for the user save.
// The two #425 cases that stood here pinned nil results from lookups the save no longer makes: it
// reads the grants once, on its transaction, and deletes by the ids that read returned (#406, #428).
func TestHandleGroupPermissionsGet_AFailedCountAnswers500(t *testing.T) {
	database := datamocks.NewDatabase(t)
	database.On("GetGroupByID", mock.Anything, mock.Anything, int64(5)).
		Return(&record.Group{ID: 5, GroupIdentifier: "admins"}, nil).Once()
	database.On("GroupLoadPermissions", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
	database.On("CountGroupMembers", mock.Anything, mock.Anything, int64(5)).Return(0, errCountFailed).Once()

	capture := logtest.CaptureSlog(t)
	rr := httptest.NewRecorder()
	HandleGroupPermissionsGet(database).ServeHTTP(rr, apiIDRequest("/api/v1/admin/groups/5/permissions", "5"))

	requireCountFailureAnswered500(t, rr, capture, 5)
}

func TestHandleGroupPermissionsPut_NewUserDefaultsGuard(t *testing.T) {
	t.Run("refuses authserver:manage adding administrative permission to a new-user default group under lock", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		tx := &sql.Tx{}

		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.Group{ID: 5, GroupIdentifier: "everyone"}, nil).Once()
		database.On("GetPermissionByID", mock.Anything, (*sql.Tx)(nil), permAdminRead).Return(&record.Permission{ID: permAdminRead}, nil).Once()
		expectAuthServerPermissions(database)

		datamocks.ExpectRunInTransaction(database, tx)
		expectAdministratorsLock(database, tx)
		database.On("GetGroupByID", mock.Anything, tx, int64(5)).Return(&record.Group{ID: 5, GroupIdentifier: "everyone"}, nil).Once()
		database.On("GetGroupPermissionsByGroupID", mock.Anything, tx, int64(5)).Return([]record.GroupPermission{}, nil).Once()
		database.On("IsGroupInNewUserDefaults", mock.Anything, tx, int64(5)).Return(true, nil).Once()

		req := inRequestLanguage(newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/groups/5/permissions", api.UpdateGroupPermissionsRequest{
			PermissionIDs:         []int64{permAdminRead},
			ExpectedPermissionIDs: []int64{},
		}, roleTestManageScope, map[string]string{"id": "5"}), "pt-BR")
		rr := httptest.NewRecorder()
		HandleGroupPermissionsPut(database, auditLogger).ServeHTTP(rr, req)

		require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
		assert.Equal(t, i18n.ErrCodeGroupNewUserDefaultAdministrativePermission, errResp.ErrorCode)
		assert.Contains(t, errResp.ErrorDescription, "novos usuários")
		database.AssertNotCalled(t, "CreateGroupPermission", mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "DeleteGroupPermission", mock.Anything, mock.Anything, mock.Anything)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("database error checking new-user default group under lock answers 500", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlermocks.NewAuditLogger(t)
		tx := &sql.Tx{}

		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.Group{ID: 5, GroupIdentifier: "everyone"}, nil).Once()
		database.On("GetPermissionByID", mock.Anything, (*sql.Tx)(nil), permAdminRead).Return(&record.Permission{ID: permAdminRead}, nil).Once()
		expectAuthServerPermissions(database)

		datamocks.ExpectRunInTransaction(database, tx)
		expectAdministratorsLock(database, tx)
		database.On("GetGroupByID", mock.Anything, tx, int64(5)).Return(&record.Group{ID: 5, GroupIdentifier: "everyone"}, nil).Once()
		database.On("GetGroupPermissionsByGroupID", mock.Anything, tx, int64(5)).Return([]record.GroupPermission{}, nil).Once()
		database.On("IsGroupInNewUserDefaults", mock.Anything, tx, int64(5)).Return(false, errs.New("db failure")).Once()

		req := newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/groups/5/permissions", api.UpdateGroupPermissionsRequest{
			PermissionIDs:         []int64{permAdminRead},
			ExpectedPermissionIDs: []int64{},
		}, roleTestManageScope, map[string]string{"id": "5"})
		rr := httptest.NewRecorder()
		HandleGroupPermissionsPut(database, auditLogger).ServeHTTP(rr, req)

		require.Equal(t, http.StatusInternalServerError, rr.Code, rr.Body.String())
		database.AssertNotCalled(t, "CreateGroupPermission", mock.Anything, mock.Anything, mock.Anything)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})
}
