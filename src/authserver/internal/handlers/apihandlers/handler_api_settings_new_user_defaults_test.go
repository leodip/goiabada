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

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/data"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestHandleSettingsNewUserDefaultsGet_EmptyReturnsEmptyArrays(t *testing.T) {
	database := datamocks.NewDatabase(t)
	datamocks.ExpectRunInTransaction(database, newUserDefaultsTx)
	var order []string
	database.On("AcquireManagePermissionRowForShare", mock.Anything, newUserDefaultsTx).
		Run(func(mock.Arguments) { order = append(order, "lock") }).
		Return(int64(1), nil).Once()
	database.On("GetNewUserDefaults", mock.Anything, newUserDefaultsTx, int64(1)).
		Run(func(mock.Arguments) { order = append(order, "read") }).
		Return(record.NewUserDefaults{}, nil).Once()

	req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/settings/new-user-defaults", nil)
	req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{ID: 1}))
	rr := httptest.NewRecorder()

	HandleSettingsNewUserDefaultsGet(database).ServeHTTP(rr, req)

	require.Equal(t, http.StatusOK, rr.Code)
	assert.JSONEq(t, `{"roles":[],"groups":[]}`, rr.Body.String())
	assert.Equal(t, []string{"lock", "read"}, order)
	database.AssertExpectations(t)
}

func TestHandleSettingsNewUserDefaultsGet_ReturnsSortedIDsAndIdentifiersOnly(t *testing.T) {
	database := datamocks.NewDatabase(t)
	datamocks.ExpectRunInTransaction(database, newUserDefaultsTx)
	database.On("AcquireManagePermissionRowForShare", mock.Anything, newUserDefaultsTx).
		Return(int64(1), nil).Once()
	database.On("GetNewUserDefaults", mock.Anything, newUserDefaultsTx, int64(7)).
		Return(record.NewUserDefaults{
			Roles: []record.NewUserDefaultRoleItem{
				{ID: 20, RoleIdentifier: "member"},
				{ID: 10, RoleIdentifier: "customer"},
			},
			Groups: []record.NewUserDefaultGroupItem{
				{ID: 40, GroupIdentifier: "users"},
				{ID: 30, GroupIdentifier: "everyone"},
			},
		}, nil).Once()

	req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/settings/new-user-defaults", nil)
	req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{ID: 7}))
	rr := httptest.NewRecorder()

	HandleSettingsNewUserDefaultsGet(database).ServeHTTP(rr, req)

	require.Equal(t, http.StatusOK, rr.Code)
	assert.JSONEq(t, `{
		"roles": [
			{"id": 10, "roleIdentifier": "customer"},
			{"id": 20, "roleIdentifier": "member"}
		],
		"groups": [
			{"id": 30, "groupIdentifier": "everyone"},
			{"id": 40, "groupIdentifier": "users"}
		]
	}`, rr.Body.String())

	var decoded api.SettingsNewUserDefaultsResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &decoded))
	assert.Equal(t, []api.NewUserDefaultRoleResponse{
		{ID: 10, RoleIdentifier: "customer"},
		{ID: 20, RoleIdentifier: "member"},
	}, decoded.Roles)
	assert.Equal(t, []api.NewUserDefaultGroupResponse{
		{ID: 30, GroupIdentifier: "everyone"},
		{ID: 40, GroupIdentifier: "users"},
	}, decoded.Groups)
	database.AssertExpectations(t)
}

func TestHandleSettingsNewUserDefaultsGet_WithoutSettingsAnswers500(t *testing.T) {
	capture := logtest.CaptureSlog(t)
	database := datamocks.NewDatabase(t)

	rr := httptest.NewRecorder()
	HandleSettingsNewUserDefaultsGet(database).ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/v1/admin/settings/new-user-defaults", nil))

	require.Equal(t, http.StatusInternalServerError, rr.Code)
	code, description := decodeErrorEnvelope(t, rr)
	assert.Equal(t, "INTERNAL_SERVER_ERROR", code)
	assert.Contains(t, description, "Request ID:")

	attrs := oneErrorRecord(t, capture)
	logged, isError := attrs["error"].(error)
	require.True(t, isError)
	require.ErrorIs(t, logged, reqctx.ErrNoSettings)
}

func TestHandleSettingsNewUserDefaultsGet_DatabaseErrorAnswers500(t *testing.T) {
	t.Run("read failure", func(t *testing.T) {
		capture := logtest.CaptureSlog(t)
		database := datamocks.NewDatabase(t)
		readErr := errors.New("connection lost")
		datamocks.ExpectRunInTransaction(database, newUserDefaultsTx)
		database.On("AcquireManagePermissionRowForShare", mock.Anything, newUserDefaultsTx).
			Return(int64(1), nil).Once()
		database.On("GetNewUserDefaults", mock.Anything, newUserDefaultsTx, int64(1)).
			Return(record.NewUserDefaults{}, readErr).Once()

		req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/settings/new-user-defaults", nil)
		req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{ID: 1}))
		rr := httptest.NewRecorder()

		HandleSettingsNewUserDefaultsGet(database).ServeHTTP(rr, req)

		require.Equal(t, http.StatusInternalServerError, rr.Code)
		code, description := decodeErrorEnvelope(t, rr)
		assert.Equal(t, "INTERNAL_SERVER_ERROR", code)
		assert.Contains(t, description, "Request ID:")

		attrs := oneErrorRecord(t, capture)
		logged, isError := attrs["error"].(error)
		require.True(t, isError)
		require.ErrorIs(t, logged, readErr)
	})

	t.Run("shared lock failure skips read", func(t *testing.T) {
		capture := logtest.CaptureSlog(t)
		database := datamocks.NewDatabase(t)
		lockErr := errors.New("lock timeout")
		datamocks.ExpectRunInTransaction(database, newUserDefaultsTx)
		database.On("AcquireManagePermissionRowForShare", mock.Anything, newUserDefaultsTx).
			Return(int64(0), lockErr).Once()

		req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/settings/new-user-defaults", nil)
		req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{ID: 1}))
		rr := httptest.NewRecorder()

		HandleSettingsNewUserDefaultsGet(database).ServeHTTP(rr, req)

		require.Equal(t, http.StatusInternalServerError, rr.Code)
		code, description := decodeErrorEnvelope(t, rr)
		assert.Equal(t, "INTERNAL_SERVER_ERROR", code)
		assert.Contains(t, description, "Request ID:")

		attrs := oneErrorRecord(t, capture)
		logged, isError := attrs["error"].(error)
		require.True(t, isError)
		require.ErrorIs(t, logged, lockErr)
		database.AssertNotCalled(t, "GetNewUserDefaults", mock.Anything, mock.Anything, mock.Anything)
	})
}

var newUserDefaultsTx = new(sql.Tx)

func serveNewUserDefaultsPut(database settingsNewUserDefaultsDatabase, auditLogger AuditLogger, body, scope, acceptLanguage string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPut, "/api/v1/admin/settings/new-user-defaults", strings.NewReader(body))
	req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{ID: 1}))
	if scope == "" {
		scope = "authserver:manage"
	}
	req = setTokenContextWithClaims(req, map[string]interface{}{"scope": scope, "sub": grantCaller})
	req = inRequestLanguage(req, acceptLanguage)
	rr := httptest.NewRecorder()
	HandleSettingsNewUserDefaultsPut(database, auditLogger).ServeHTTP(rr, req)
	return rr
}

func TestHandleSettingsNewUserDefaultsPut_WithoutSettingsAnswers500(t *testing.T) {
	capture := logtest.CaptureSlog(t)
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	req := httptest.NewRequest(http.MethodPut, "/api/v1/admin/settings/new-user-defaults", strings.NewReader(`{"roleIds":[],"groupIds":[],"expectedRoleIds":[],"expectedGroupIds":[]}`))
	rr := httptest.NewRecorder()
	HandleSettingsNewUserDefaultsPut(database, auditLogger).ServeHTTP(rr, req)

	require.Equal(t, http.StatusInternalServerError, rr.Code)
	code, description := decodeErrorEnvelope(t, rr)
	assert.Equal(t, "INTERNAL_SERVER_ERROR", code)
	assert.Contains(t, description, "Request ID:")

	attrs := oneErrorRecord(t, capture)
	logged, isError := attrs["error"].(error)
	require.True(t, isError)
	require.ErrorIs(t, logged, reqctx.ErrNoSettings)
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
}

func TestHandleSettingsNewUserDefaultsPut_PreTransactionRefusals(t *testing.T) {
	repeatedOverLimit := make([]int64, maxGroupIDsPerRequest+1)
	for i := range repeatedOverLimit {
		repeatedOverLimit[i] = 30 // deduplicates to 1, proving the 1,000-entry bound runs before deduplication
	}
	overLimitBody, err := json.Marshal(api.UpdateSettingsNewUserDefaultsRequest{
		RoleIDs:          []int64{},
		GroupIDs:         repeatedOverLimit,
		ExpectedRoleIDs:  []int64{},
		ExpectedGroupIDs: []int64{},
	})
	require.NoError(t, err)

	cases := []struct {
		name     string
		body     string
		wantCode string
	}{
		{name: "malformed json", body: "{not json", wantCode: "INVALID_REQUEST_BODY"},
		{name: "missing expectedRoleIds", body: `{"roleIds":[],"groupIds":[],"expectedGroupIds":[]}`, wantCode: "VALIDATION_ERROR"},
		{name: "null expectedRoleIds", body: `{"roleIds":[],"groupIds":[],"expectedRoleIds":null,"expectedGroupIds":[]}`, wantCode: "VALIDATION_ERROR"},
		{name: "missing expectedGroupIds", body: `{"roleIds":[],"groupIds":[],"expectedRoleIds":[]}`, wantCode: "VALIDATION_ERROR"},
		{name: "null expectedGroupIds", body: `{"roleIds":[],"groupIds":[],"expectedRoleIds":[],"expectedGroupIds":null}`, wantCode: "VALIDATION_ERROR"},
		{name: "more than 1000 groupIds before deduplication", body: string(overLimitBody), wantCode: i18n.ErrCodeNewUserDefaultsGroupsTooMany},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			rr := serveNewUserDefaultsPut(database, auditLogger, tc.body, "", "")

			require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
			code, description := decodeErrorEnvelope(t, rr)
			assert.Equal(t, tc.wantCode, code)
			assert.NotEmpty(t, description)
			database.AssertExpectations(t)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

func TestHandleSettingsNewUserDefaultsPut_SavesPlanAndAuditsDiffOnceOnRerun(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	deadlock := errors.New("Error 1213: Deadlock found when trying to get lock")
	attempts := 0
	database.EXPECT().RunInTransaction(mock.Anything, mock.Anything).RunAndReturn(func(_ context.Context, fn func(tx *sql.Tx) error) error {
		for {
			attempts++
			err := fn(newUserDefaultsTx)
			if err == nil {
				return nil
			}
			require.ErrorIs(t, err, deadlock)
			require.Less(t, attempts, 3)
		}
	}).Once()

	// Both attempts acquire the administrators' lock first, read both stored sets, validate, and apply diffs.
	database.On("AcquireManagePermissionRow", mock.Anything, newUserDefaultsTx).Return(int64(1), nil).Twice()
	database.On("GetNewUserDefaultRolesBySettingsID", mock.Anything, newUserDefaultsTx, int64(1)).
		Return([]record.NewUserDefaultRole{
			{ID: 101, SettingsID: 1, RoleID: 10},
			{ID: 102, SettingsID: 1, RoleID: 11},
		}, nil).Twice()
	database.On("GetNewUserDefaultGroupsBySettingsID", mock.Anything, newUserDefaultsTx, int64(1)).
		Return([]record.NewUserDefaultGroup{
			{ID: 201, SettingsID: 1, GroupID: 30},
		}, nil).Twice()

	database.On("GetRolesByIDs", mock.Anything, newUserDefaultsTx, mock.MatchedBy(func(ids []int64) bool {
		return assert.ElementsMatch(&testing.T{}, []int64{10, 11, 12}, ids)
	})).Return([]record.Role{
		{ID: 10, RoleIdentifier: "alpha"},
		{ID: 11, RoleIdentifier: "beta"},
		{ID: 12, RoleIdentifier: "gamma"},
	}, nil).Twice()
	database.On("GetGroupsByIDs", mock.Anything, newUserDefaultsTx, mock.MatchedBy(func(ids []int64) bool {
		return assert.ElementsMatch(&testing.T{}, []int64{30, 31}, ids)
	})).Return([]record.Group{
		{ID: 30, GroupIdentifier: "old-group"},
		{ID: 31, GroupIdentifier: "new-group"},
	}, nil).Twice()

	// Eligibility checks under lock: ordinary roles & groups have no permissions.
	database.On("GetRolePermissionsByRoleIDs", mock.Anything, newUserDefaultsTx, []int64{12, 10}).Return([]record.RolePermission{}, nil).Twice()
	database.On("GetGroupPermissionsByGroupIDs", mock.Anything, newUserDefaultsTx, []int64{31}).Return([]record.GroupPermission{}, nil).Twice()
	database.On("GetGroupRolesByGroupIDs", mock.Anything, newUserDefaultsTx, []int64{31}).Return([]record.GroupRole{}, nil).Twice()

	database.On("DeleteNewUserDefaultRole", mock.Anything, newUserDefaultsTx, int64(102)).Return(nil).Twice()
	database.On("CreateNewUserDefaultRole", mock.Anything, newUserDefaultsTx, mock.MatchedBy(func(link *record.NewUserDefaultRole) bool {
		return link.SettingsID == 1 && link.RoleID == 12
	})).Return(nil).Twice()
	database.On("DeleteNewUserDefaultGroup", mock.Anything, newUserDefaultsTx, int64(201)).Return(nil).Twice()
	// First attempt hits deadlock on group insert; second attempt succeeds.
	database.On("CreateNewUserDefaultGroup", mock.Anything, newUserDefaultsTx, mock.MatchedBy(func(link *record.NewUserDefaultGroup) bool {
		return link.SettingsID == 1 && link.GroupID == 31
	})).Return(deadlock).Once()
	database.On("CreateNewUserDefaultGroup", mock.Anything, newUserDefaultsTx, mock.MatchedBy(func(link *record.NewUserDefaultGroup) bool {
		return link.SettingsID == 1 && link.GroupID == 31
	})).Return(nil).Once()

	auditLogger.On("Log", mock.Anything, audit.EventUpdatedNewUserDefaults, map[string]interface{}{
		"logged_in_user": grantCaller,
		"added_roles": []map[string]interface{}{
			{"id": int64(12), "role_identifier": "gamma"},
		},
		"removed_roles": []map[string]interface{}{
			{"id": int64(11), "role_identifier": "beta"},
		},
		"added_groups": []map[string]interface{}{
			{"id": int64(31), "group_identifier": "new-group"},
		},
		"removed_groups": []map[string]interface{}{
			{"id": int64(30), "group_identifier": "old-group"},
		},
	}).Return().Once()

	rr := serveNewUserDefaultsPut(database, auditLogger,
		`{"roleIds":[12,10,12],"groupIds":[31,31],"expectedRoleIds":[11,10,11],"expectedGroupIds":[30]}`,
		"authserver:manage-settings authserver:grant-permissions", "")

	require.Equal(t, 2, attempts)
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	assert.JSONEq(t, `{
		"roles": [
			{"id": 10, "roleIdentifier": "alpha"},
			{"id": 12, "roleIdentifier": "gamma"}
		],
		"groups": [
			{"id": 31, "groupIdentifier": "new-group"}
		]
	}`, rr.Body.String())
	database.AssertExpectations(t)
	auditLogger.AssertExpectations(t)
}

func TestHandleSettingsNewUserDefaultsPut_SetSemantics(t *testing.T) {
	t.Run("empty desired arrays clear both lists", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		datamocks.ExpectRunInTransaction(database, newUserDefaultsTx)
		database.On("AcquireManagePermissionRow", mock.Anything, newUserDefaultsTx).Return(int64(1), nil).Once()
		database.On("GetNewUserDefaultRolesBySettingsID", mock.Anything, newUserDefaultsTx, int64(1)).
			Return([]record.NewUserDefaultRole{{ID: 101, SettingsID: 1, RoleID: 10}}, nil).Once()
		database.On("GetNewUserDefaultGroupsBySettingsID", mock.Anything, newUserDefaultsTx, int64(1)).
			Return([]record.NewUserDefaultGroup{{ID: 201, SettingsID: 1, GroupID: 30}}, nil).Once()
		database.On("GetRolesByIDs", mock.Anything, newUserDefaultsTx, []int64{10}).
			Return([]record.Role{{ID: 10, RoleIdentifier: "customer"}}, nil).Once()
		database.On("GetGroupsByIDs", mock.Anything, newUserDefaultsTx, []int64{30}).
			Return([]record.Group{{ID: 30, GroupIdentifier: "everyone"}}, nil).Once()
		database.On("DeleteNewUserDefaultRole", mock.Anything, newUserDefaultsTx, int64(101)).Return(nil).Once()
		database.On("DeleteNewUserDefaultGroup", mock.Anything, newUserDefaultsTx, int64(201)).Return(nil).Once()
		auditLogger.On("Log", mock.Anything, audit.EventUpdatedNewUserDefaults, map[string]interface{}{
			"logged_in_user": grantCaller,
			"added_roles":    []map[string]interface{}{},
			"removed_roles":  []map[string]interface{}{{"id": int64(10), "role_identifier": "customer"}},
			"added_groups":   []map[string]interface{}{},
			"removed_groups": []map[string]interface{}{{"id": int64(30), "group_identifier": "everyone"}},
		}).Return().Once()

		rr := serveNewUserDefaultsPut(database, auditLogger, `{"roleIds":[],"groupIds":[],"expectedRoleIds":[10],"expectedGroupIds":[30]}`, "", "")

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assert.JSONEq(t, `{"roles":[],"groups":[]}`, rr.Body.String())
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	t.Run("omitted or null desired arrays are refused without writing", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			body      string
			wantField string
		}{
			{"omitted roleIds and groupIds", `{"expectedRoleIds":[10],"expectedGroupIds":[30]}`, "/roleIds"},
			{"null roleIds", `{"roleIds":null,"groupIds":[],"expectedRoleIds":[10],"expectedGroupIds":[30]}`, "/roleIds"},
			{"null groupIds", `{"roleIds":[],"groupIds":null,"expectedRoleIds":[10],"expectedGroupIds":[30]}`, "/groupIds"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				rr := serveNewUserDefaultsPut(database, auditLogger, tc.body, "", "")

				require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
				var refusal api.ErrorResponse
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &refusal))
				assert.Equal(t, "VALIDATION_ERROR", refusal.ErrorCode)
				assert.Equal(t, tc.wantField, refusal.ErrorField)
				database.AssertExpectations(t)
				auditLogger.AssertExpectations(t)
			})
		}
	})

	t.Run("empty expected arrays match empty storage and write no rows", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		datamocks.ExpectRunInTransaction(database, newUserDefaultsTx)
		database.On("AcquireManagePermissionRow", mock.Anything, newUserDefaultsTx).Return(int64(1), nil).Once()
		database.On("GetNewUserDefaultRolesBySettingsID", mock.Anything, newUserDefaultsTx, int64(1)).
			Return([]record.NewUserDefaultRole{}, nil).Once()
		database.On("GetNewUserDefaultGroupsBySettingsID", mock.Anything, newUserDefaultsTx, int64(1)).
			Return([]record.NewUserDefaultGroup{}, nil).Once()
		auditLogger.On("Log", mock.Anything, audit.EventUpdatedNewUserDefaults, map[string]interface{}{
			"logged_in_user": grantCaller,
			"added_roles":    []map[string]interface{}{},
			"removed_roles":  []map[string]interface{}{},
			"added_groups":   []map[string]interface{}{},
			"removed_groups": []map[string]interface{}{},
		}).Return().Once()

		rr := serveNewUserDefaultsPut(database, auditLogger, `{"roleIds":[],"groupIds":[],"expectedRoleIds":[],"expectedGroupIds":[]}`, "", "")

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assert.JSONEq(t, `{"roles":[],"groups":[]}`, rr.Body.String())
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})
}

func TestHandleSettingsNewUserDefaultsPut_ConflictTakesPrecedenceOverMissingIDs(t *testing.T) {
	cases := []struct {
		name         string
		storedRoles  []record.NewUserDefaultRole
		storedGroups []record.NewUserDefaultGroup
		body         string
	}{
		{
			name:         "stale expectedRoleIds even when requested role does not exist",
			storedRoles:  []record.NewUserDefaultRole{}, // role 10 was cascaded away
			storedGroups: []record.NewUserDefaultGroup{{ID: 201, SettingsID: 1, GroupID: 30}},
			body:         `{"roleIds":[10,9999],"groupIds":[30],"expectedRoleIds":[10],"expectedGroupIds":[30]}`,
		},
		{
			name:         "stale expectedGroupIds even when requested group does not exist",
			storedRoles:  []record.NewUserDefaultRole{{ID: 101, SettingsID: 1, RoleID: 10}},
			storedGroups: []record.NewUserDefaultGroup{}, // group 30 was cascaded away
			body:         `{"roleIds":[10],"groupIds":[30,8888],"expectedRoleIds":[10],"expectedGroupIds":[30]}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			stub := datamocks.ExpectRunInTransaction(database, newUserDefaultsTx)
			database.On("AcquireManagePermissionRow", mock.Anything, newUserDefaultsTx).Return(int64(1), nil).Once()
			database.On("GetNewUserDefaultRolesBySettingsID", mock.Anything, newUserDefaultsTx, int64(1)).Return(tc.storedRoles, nil).Once()
			database.On("GetNewUserDefaultGroupsBySettingsID", mock.Anything, newUserDefaultsTx, int64(1)).Return(tc.storedGroups, nil).Once()

			rr := serveNewUserDefaultsPut(database, auditLogger, tc.body, "", "")

			require.Equal(t, http.StatusConflict, rr.Code, rr.Body.String())
			code, description := decodeErrorEnvelope(t, rr)
			assert.Equal(t, "CONCURRENT_UPDATE", code)
			assert.NotEmpty(t, description)
			require.ErrorIs(t, stub.BodyErr, errListChanged)
			// Strict mock verifies GetRolesByIDs / GetGroupsByIDs / writes were never called.
			database.AssertExpectations(t)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	}

	t.Run("unique violation on insert answers 409 CONCURRENT_UPDATE", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		datamocks.ExpectRunInTransaction(database, newUserDefaultsTx)
		database.On("AcquireManagePermissionRow", mock.Anything, newUserDefaultsTx).Return(int64(1), nil).Once()
		database.On("GetNewUserDefaultRolesBySettingsID", mock.Anything, newUserDefaultsTx, int64(1)).Return([]record.NewUserDefaultRole{}, nil).Once()
		database.On("GetNewUserDefaultGroupsBySettingsID", mock.Anything, newUserDefaultsTx, int64(1)).Return([]record.NewUserDefaultGroup{}, nil).Once()
		database.On("GetRolesByIDs", mock.Anything, newUserDefaultsTx, []int64{10}).Return([]record.Role{{ID: 10, RoleIdentifier: "customer"}}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, newUserDefaultsTx, []int64{10}).Return([]record.RolePermission{}, nil).Once()
		database.On("CreateNewUserDefaultRole", mock.Anything, newUserDefaultsTx, mock.Anything).Return(data.ErrUniqueViolation).Once()

		rr := serveNewUserDefaultsPut(database, auditLogger, `{"roleIds":[10],"groupIds":[],"expectedRoleIds":[],"expectedGroupIds":[]}`, "", "")

		require.Equal(t, http.StatusConflict, rr.Code, rr.Body.String())
		code, _ := decodeErrorEnvelope(t, rr)
		assert.Equal(t, "CONCURRENT_UPDATE", code)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})
}

func TestHandleSettingsNewUserDefaultsPut_MissingTargetsAnswerLocalized400(t *testing.T) {
	t.Run("missing role answers localized handler.new_user_defaults.role_not_found", func(t *testing.T) {
		for _, lang := range []string{"", "pt-BR"} {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			datamocks.ExpectRunInTransaction(database, newUserDefaultsTx)
			database.On("AcquireManagePermissionRow", mock.Anything, newUserDefaultsTx).Return(int64(1), nil).Once()
			database.On("GetNewUserDefaultRolesBySettingsID", mock.Anything, newUserDefaultsTx, int64(1)).Return([]record.NewUserDefaultRole{}, nil).Once()
			database.On("GetNewUserDefaultGroupsBySettingsID", mock.Anything, newUserDefaultsTx, int64(1)).Return([]record.NewUserDefaultGroup{}, nil).Once()
			database.On("GetRolesByIDs", mock.Anything, newUserDefaultsTx, []int64{999}).Return([]record.Role{}, nil).Once()

			rr := serveNewUserDefaultsPut(database, auditLogger, `{"roleIds":[999],"groupIds":[],"expectedRoleIds":[],"expectedGroupIds":[]}`, "", lang)

			require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
			code, description := decodeErrorEnvelope(t, rr)
			assert.Equal(t, "handler.new_user_defaults.role_not_found", code)
			assert.NotEmpty(t, description)
			assert.NotEqual(t, "handler.new_user_defaults.role_not_found", description)
			if lang == "pt-BR" {
				assert.NotEqual(t, i18n.NewLocalizedError(i18n.ErrCodeNewUserDefaultsRoleNotFound, nil).Localize(context.Background()), description)
			}
			database.AssertExpectations(t)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		}
	})

	t.Run("missing group answers localized handler.new_user_defaults.group_not_found", func(t *testing.T) {
		for _, lang := range []string{"", "pt-BR"} {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			datamocks.ExpectRunInTransaction(database, newUserDefaultsTx)
			database.On("AcquireManagePermissionRow", mock.Anything, newUserDefaultsTx).Return(int64(1), nil).Once()
			database.On("GetNewUserDefaultRolesBySettingsID", mock.Anything, newUserDefaultsTx, int64(1)).Return([]record.NewUserDefaultRole{}, nil).Once()
			database.On("GetNewUserDefaultGroupsBySettingsID", mock.Anything, newUserDefaultsTx, int64(1)).Return([]record.NewUserDefaultGroup{}, nil).Once()
			database.On("GetGroupsByIDs", mock.Anything, newUserDefaultsTx, []int64{888}).Return([]record.Group{}, nil).Once()

			rr := serveNewUserDefaultsPut(database, auditLogger, `{"roleIds":[],"groupIds":[888],"expectedRoleIds":[],"expectedGroupIds":[]}`, "", lang)

			require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
			code, description := decodeErrorEnvelope(t, rr)
			assert.Equal(t, "handler.new_user_defaults.group_not_found", code)
			assert.NotEmpty(t, description)
			assert.NotEqual(t, "handler.new_user_defaults.group_not_found", description)
			if lang == "pt-BR" {
				assert.NotEqual(t, i18n.NewLocalizedError(i18n.ErrCodeNewUserDefaultsGroupNotFound, nil).Localize(context.Background()), description)
			}
			database.AssertExpectations(t)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		}
	})
}

func TestHandleSettingsNewUserDefaultsPut_AdministrativeRefusals(t *testing.T) {
	expectAuthServerAdminPermsTx := func(database *datamocks.Database) {
		database.On("GetResourceByResourceIdentifier", mock.Anything, newUserDefaultsTx, builtin.AuthServerResourceIdentifier).
			Return(&record.Resource{ID: 1, ResourceIdentifier: builtin.AuthServerResourceIdentifier}, nil).Once()
		database.On("GetPermissionsByResourceID", mock.Anything, newUserDefaultsTx, int64(1)).
			Return([]record.Permission{
				{ID: 1, PermissionIdentifier: builtin.ManageAccountPermissionIdentifier, ResourceID: 1},
				{ID: 2, PermissionIdentifier: builtin.ManagePermissionIdentifier, ResourceID: 1},
				{ID: 3, PermissionIdentifier: builtin.BrowserSessionsPermissionIdentifier, ResourceID: 1},
				{ID: 4, PermissionIdentifier: builtin.AdminReadPermissionIdentifier, ResourceID: 1},
			}, nil).Once()
	}

	t.Run("administrative role refused even for authserver:manage (including browser-sessions)", func(t *testing.T) {
		for _, adminPermID := range []int64{2, 3} {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			datamocks.ExpectRunInTransaction(database, newUserDefaultsTx)
			database.On("AcquireManagePermissionRow", mock.Anything, newUserDefaultsTx).Return(int64(1), nil).Once()
			database.On("GetNewUserDefaultRolesBySettingsID", mock.Anything, newUserDefaultsTx, int64(1)).Return([]record.NewUserDefaultRole{}, nil).Once()
			database.On("GetNewUserDefaultGroupsBySettingsID", mock.Anything, newUserDefaultsTx, int64(1)).Return([]record.NewUserDefaultGroup{}, nil).Once()
			database.On("GetRolesByIDs", mock.Anything, newUserDefaultsTx, []int64{10}).Return([]record.Role{{ID: 10, RoleIdentifier: "admin-role"}}, nil).Once()
			database.On("GetRolePermissionsByRoleIDs", mock.Anything, newUserDefaultsTx, []int64{10}).
				Return([]record.RolePermission{{ID: 1, RoleID: 10, PermissionID: adminPermID}}, nil).Once()
			expectAuthServerAdminPermsTx(database)

			rr := serveNewUserDefaultsPut(database, auditLogger, `{"roleIds":[10],"groupIds":[],"expectedRoleIds":[],"expectedGroupIds":[]}`, "authserver:manage", "")

			require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
			code, description := decodeErrorEnvelope(t, rr)
			assert.Equal(t, i18n.ErrCodeNewUserDefaultsRoleAdministrative, code)
			assert.NotEmpty(t, description)
			assert.NotEqual(t, i18n.ErrCodeNewUserDefaultsRoleAdministrative, description)
			database.AssertExpectations(t)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		}
	})

	t.Run("directly administrative group refused even for authserver:manage", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		datamocks.ExpectRunInTransaction(database, newUserDefaultsTx)
		database.On("AcquireManagePermissionRow", mock.Anything, newUserDefaultsTx).Return(int64(1), nil).Once()
		database.On("GetNewUserDefaultRolesBySettingsID", mock.Anything, newUserDefaultsTx, int64(1)).Return([]record.NewUserDefaultRole{}, nil).Once()
		database.On("GetNewUserDefaultGroupsBySettingsID", mock.Anything, newUserDefaultsTx, int64(1)).Return([]record.NewUserDefaultGroup{}, nil).Once()
		database.On("GetGroupsByIDs", mock.Anything, newUserDefaultsTx, []int64{30}).Return([]record.Group{{ID: 30, GroupIdentifier: "admin-group"}}, nil).Once()
		database.On("GetGroupPermissionsByGroupIDs", mock.Anything, newUserDefaultsTx, []int64{30}).
			Return([]record.GroupPermission{{ID: 1, GroupID: 30, PermissionID: 4}}, nil).Once()
		database.On("GetGroupRolesByGroupIDs", mock.Anything, newUserDefaultsTx, []int64{30}).Return([]record.GroupRole{}, nil).Once()
		expectAuthServerAdminPermsTx(database)

		rr := serveNewUserDefaultsPut(database, auditLogger, `{"roleIds":[],"groupIds":[30],"expectedRoleIds":[],"expectedGroupIds":[]}`, "authserver:manage", "")

		require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
		code, description := decodeErrorEnvelope(t, rr)
		assert.Equal(t, i18n.ErrCodeNewUserDefaultsGroupAdministrative, code)
		assert.NotEmpty(t, description)
		assert.NotEqual(t, i18n.ErrCodeNewUserDefaultsGroupAdministrative, description)
		database.AssertExpectations(t)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("group administrative through a role refused even for authserver:manage", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		datamocks.ExpectRunInTransaction(database, newUserDefaultsTx)
		database.On("AcquireManagePermissionRow", mock.Anything, newUserDefaultsTx).Return(int64(1), nil).Once()
		database.On("GetNewUserDefaultRolesBySettingsID", mock.Anything, newUserDefaultsTx, int64(1)).Return([]record.NewUserDefaultRole{}, nil).Once()
		database.On("GetNewUserDefaultGroupsBySettingsID", mock.Anything, newUserDefaultsTx, int64(1)).Return([]record.NewUserDefaultGroup{}, nil).Once()
		database.On("GetGroupsByIDs", mock.Anything, newUserDefaultsTx, []int64{30}).Return([]record.Group{{ID: 30, GroupIdentifier: "indirect-admin-group"}}, nil).Once()
		database.On("GetGroupPermissionsByGroupIDs", mock.Anything, newUserDefaultsTx, []int64{30}).Return([]record.GroupPermission{}, nil).Once()
		database.On("GetGroupRolesByGroupIDs", mock.Anything, newUserDefaultsTx, []int64{30}).
			Return([]record.GroupRole{{ID: 5, GroupID: 30, RoleID: 55}}, nil).Once()
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, newUserDefaultsTx, []int64{55}).
			Return([]record.RolePermission{{ID: 6, RoleID: 55, PermissionID: 4}}, nil).Once()
		expectAuthServerAdminPermsTx(database)

		rr := serveNewUserDefaultsPut(database, auditLogger, `{"roleIds":[],"groupIds":[30],"expectedRoleIds":[],"expectedGroupIds":[]}`, "authserver:manage", "")

		require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
		code, description := decodeErrorEnvelope(t, rr)
		assert.Equal(t, i18n.ErrCodeNewUserDefaultsGroupAdministrative, code)
		assert.NotEmpty(t, description)
		database.AssertExpectations(t)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("non-administrative permissions (manage-account and other-resource manage) are allowed", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		datamocks.ExpectRunInTransaction(database, newUserDefaultsTx)
		database.On("AcquireManagePermissionRow", mock.Anything, newUserDefaultsTx).Return(int64(1), nil).Once()
		database.On("GetNewUserDefaultRolesBySettingsID", mock.Anything, newUserDefaultsTx, int64(1)).Return([]record.NewUserDefaultRole{}, nil).Once()
		database.On("GetNewUserDefaultGroupsBySettingsID", mock.Anything, newUserDefaultsTx, int64(1)).Return([]record.NewUserDefaultGroup{}, nil).Once()
		database.On("GetRolesByIDs", mock.Anything, newUserDefaultsTx, []int64{10}).Return([]record.Role{{ID: 10, RoleIdentifier: "customer"}}, nil).Once()
		database.On("GetGroupsByIDs", mock.Anything, newUserDefaultsTx, []int64{30}).Return([]record.Group{{ID: 30, GroupIdentifier: "everyone"}}, nil).Once()
		// Role holds authserver:manage-account (id 1) and custom-api:manage (id 99).
		database.On("GetRolePermissionsByRoleIDs", mock.Anything, newUserDefaultsTx, []int64{10}).
			Return([]record.RolePermission{
				{ID: 1, RoleID: 10, PermissionID: 1},
				{ID: 2, RoleID: 10, PermissionID: 99},
			}, nil).Once()
		// Group holds custom-api:manage (id 99) and an ordinary role.
		database.On("GetGroupPermissionsByGroupIDs", mock.Anything, newUserDefaultsTx, []int64{30}).
			Return([]record.GroupPermission{{ID: 3, GroupID: 30, PermissionID: 99}}, nil).Once()
		database.On("GetGroupRolesByGroupIDs", mock.Anything, newUserDefaultsTx, []int64{30}).Return([]record.GroupRole{}, nil).Once()
		database.On("GetResourceByResourceIdentifier", mock.Anything, newUserDefaultsTx, builtin.AuthServerResourceIdentifier).
			Return(&record.Resource{ID: 1, ResourceIdentifier: builtin.AuthServerResourceIdentifier}, nil).Twice()
		database.On("GetPermissionsByResourceID", mock.Anything, newUserDefaultsTx, int64(1)).
			Return([]record.Permission{
				{ID: 1, PermissionIdentifier: builtin.ManageAccountPermissionIdentifier, ResourceID: 1},
				{ID: 2, PermissionIdentifier: builtin.ManagePermissionIdentifier, ResourceID: 1},
			}, nil).Twice()
		database.On("CreateNewUserDefaultRole", mock.Anything, newUserDefaultsTx, mock.Anything).Return(nil).Once()
		database.On("CreateNewUserDefaultGroup", mock.Anything, newUserDefaultsTx, mock.Anything).Return(nil).Once()
		auditLogger.On("Log", mock.Anything, audit.EventUpdatedNewUserDefaults, map[string]interface{}{
			"logged_in_user": grantCaller,
			"added_roles":    []map[string]interface{}{{"id": int64(10), "role_identifier": "customer"}},
			"removed_roles":  []map[string]interface{}{},
			"added_groups":   []map[string]interface{}{{"id": int64(30), "group_identifier": "everyone"}},
			"removed_groups": []map[string]interface{}{},
		}).Return().Once()

		rr := serveNewUserDefaultsPut(database, auditLogger, `{"roleIds":[10],"groupIds":[30],"expectedRoleIds":[],"expectedGroupIds":[]}`, "authserver:manage-settings authserver:manage-users", "")

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assert.JSONEq(t, `{"roles":[{"id":10,"roleIdentifier":"customer"}],"groups":[{"id":30,"groupIdentifier":"everyone"}]}`, rr.Body.String())
		database.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})
}

func TestHandleSettingsNewUserDefaultsPut_FailureRollsBackWithoutAudit(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	writeErr := errors.New("disk full")

	stub := datamocks.ExpectRunInTransaction(database, newUserDefaultsTx)
	database.On("AcquireManagePermissionRow", mock.Anything, newUserDefaultsTx).Return(int64(1), nil).Once()
	database.On("GetNewUserDefaultRolesBySettingsID", mock.Anything, newUserDefaultsTx, int64(1)).Return([]record.NewUserDefaultRole{}, nil).Once()
	database.On("GetNewUserDefaultGroupsBySettingsID", mock.Anything, newUserDefaultsTx, int64(1)).Return([]record.NewUserDefaultGroup{}, nil).Once()
	database.On("GetRolesByIDs", mock.Anything, newUserDefaultsTx, []int64{10}).Return([]record.Role{{ID: 10, RoleIdentifier: "customer"}}, nil).Once()
	database.On("GetRolePermissionsByRoleIDs", mock.Anything, newUserDefaultsTx, []int64{10}).Return([]record.RolePermission{}, nil).Once()
	database.On("CreateNewUserDefaultRole", mock.Anything, newUserDefaultsTx, mock.Anything).Return(writeErr).Once()

	rr := serveNewUserDefaultsPut(database, auditLogger, `{"roleIds":[10],"groupIds":[],"expectedRoleIds":[],"expectedGroupIds":[]}`, "", "")

	require.Equal(t, http.StatusInternalServerError, rr.Code, rr.Body.String())
	code, _ := decodeErrorEnvelope(t, rr)
	assert.Equal(t, "INTERNAL_SERVER_ERROR", code)
	require.ErrorIs(t, stub.BodyErr, writeErr)
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
}
