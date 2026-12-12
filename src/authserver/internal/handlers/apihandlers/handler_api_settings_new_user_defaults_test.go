package apihandlers

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestHandleSettingsNewUserDefaultsGet_EmptyReturnsEmptyArrays(t *testing.T) {
	database := datamocks.NewDatabase(t)
	database.On("GetNewUserDefaults", mock.Anything, (*sql.Tx)(nil), int64(1)).
		Return(record.NewUserDefaults{}, nil).Once()

	req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/settings/new-user-defaults", nil)
	req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{ID: 1}))
	rr := httptest.NewRecorder()

	HandleSettingsNewUserDefaultsGet(database).ServeHTTP(rr, req)

	require.Equal(t, http.StatusOK, rr.Code)
	assert.JSONEq(t, `{"roles":[],"groups":[]}`, rr.Body.String())
}

func TestHandleSettingsNewUserDefaultsGet_ReturnsSortedIDsAndIdentifiersOnly(t *testing.T) {
	database := datamocks.NewDatabase(t)
	database.On("GetNewUserDefaults", mock.Anything, (*sql.Tx)(nil), int64(7)).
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
	assert.ErrorIs(t, logged, reqctx.ErrNoSettings)
}

func TestHandleSettingsNewUserDefaultsGet_DatabaseErrorAnswers500(t *testing.T) {
	capture := logtest.CaptureSlog(t)
	database := datamocks.NewDatabase(t)
	readErr := errors.New("connection lost")
	database.On("GetNewUserDefaults", mock.Anything, (*sql.Tx)(nil), int64(1)).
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
	assert.ErrorIs(t, logged, readErr)
}
