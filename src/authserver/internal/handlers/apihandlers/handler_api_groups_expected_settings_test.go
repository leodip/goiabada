package apihandlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/data"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/inputvalidation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func putGroupRawRequest(body, scope string) *http.Request {
	return targetRequest(http.MethodPut, "/api/v1/admin/groups/5", body, scope, map[string]string{"id": "5"})
}

func decodeGroupErrorEnvelope(t *testing.T, rr *httptest.ResponseRecorder) (code, description, field string) {
	t.Helper()
	var env map[string]any
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &env), "body=%s", rr.Body.String())
	if v, ok := env["error_code"].(string); ok {
		code = v
	}
	if v, ok := env["error_description"].(string); ok {
		description = v
	}
	if v, ok := env["error_field"].(string); ok {
		field = v
	}
	return code, description, field
}

func TestHandleGroupUpdatePut_ExpectedSettingsParsingRefusals(t *testing.T) {
	stored := &record.Group{
		ID:                   5,
		GroupIdentifier:      "sales",
		Description:          "Sales\nSupport",
		IncludeInIDToken:     true,
		IncludeInAccessToken: false,
	}

	validationCases := []struct {
		name      string
		body      string
		wantField string
	}{
		{
			name:      "legacy body missing expectedSettings",
			body:      `{"groupIdentifier":"sales","description":"Updated","includeInIdToken":true,"includeInAccessToken":false}`,
			wantField: "/expectedSettings",
		},
		{
			name:      "expectedSettings is null",
			body:      `{"groupIdentifier":"sales","description":"Updated","includeInIdToken":true,"includeInAccessToken":false,"expectedSettings":null}`,
			wantField: "/expectedSettings",
		},
		{
			name:      "expectedSettings is a string",
			body:      `{"groupIdentifier":"sales","description":"Updated","includeInIdToken":true,"includeInAccessToken":false,"expectedSettings":"sales"}`,
			wantField: "/expectedSettings",
		},
		{
			name:      "expectedSettings is an array",
			body:      `{"groupIdentifier":"sales","description":"Updated","includeInIdToken":true,"includeInAccessToken":false,"expectedSettings":[]}`,
			wantField: "/expectedSettings",
		},
		{
			name:      "expectedSettings is repeated",
			body:      `{"groupIdentifier":"sales","description":"Updated","includeInIdToken":true,"includeInAccessToken":false,"expectedSettings":{"groupIdentifier":"sales","description":"Sales\nSupport","includeInIdToken":true,"includeInAccessToken":false},"expectedSettings":{"groupIdentifier":"sales","description":"Sales\nSupport","includeInIdToken":true,"includeInAccessToken":false}}`,
			wantField: "/expectedSettings",
		},
		{
			name:      "expectedSettings is ambiguously spelled",
			body:      `{"groupIdentifier":"sales","description":"Updated","includeInIdToken":true,"includeInAccessToken":false,"ExpectedSettings":{"groupIdentifier":"sales","description":"Sales\nSupport","includeInIdToken":true,"includeInAccessToken":false}}`,
			wantField: "/expectedSettings",
		},
		{
			name:      "expectedSettings conflicts with differently cased sibling",
			body:      `{"groupIdentifier":"sales","description":"Updated","includeInIdToken":true,"includeInAccessToken":false,"expectedSettings":{"groupIdentifier":"sales","description":"Sales\nSupport","includeInIdToken":true,"includeInAccessToken":false},"ExpectedSettings":{"groupIdentifier":"sales","description":"Sales\nSupport","includeInIdToken":true,"includeInAccessToken":false}}`,
			wantField: "/expectedSettings",
		},
		{
			name:      "empty expectedSettings object",
			body:      `{"groupIdentifier":"sales","description":"Updated","includeInIdToken":true,"includeInAccessToken":false,"expectedSettings":{}}`,
			wantField: "/expectedSettings/groupIdentifier",
		},
		{
			name:      "missing expectedSettings.description",
			body:      `{"groupIdentifier":"sales","description":"Updated","includeInIdToken":true,"includeInAccessToken":false,"expectedSettings":{"groupIdentifier":"sales","includeInIdToken":true,"includeInAccessToken":false}}`,
			wantField: "/expectedSettings/description",
		},
		{
			name:      "missing expectedSettings.includeInIdToken",
			body:      `{"groupIdentifier":"sales","description":"Updated","includeInIdToken":true,"includeInAccessToken":false,"expectedSettings":{"groupIdentifier":"sales","description":"Sales\nSupport","includeInAccessToken":false}}`,
			wantField: "/expectedSettings/includeInIdToken",
		},
		{
			name:      "missing expectedSettings.includeInAccessToken",
			body:      `{"groupIdentifier":"sales","description":"Updated","includeInIdToken":true,"includeInAccessToken":false,"expectedSettings":{"groupIdentifier":"sales","description":"Sales\nSupport","includeInIdToken":true}}`,
			wantField: "/expectedSettings/includeInAccessToken",
		},
		{
			name:      "null expectedSettings.groupIdentifier",
			body:      `{"groupIdentifier":"sales","description":"Updated","includeInIdToken":true,"includeInAccessToken":false,"expectedSettings":{"groupIdentifier":null,"description":"Sales\nSupport","includeInIdToken":true,"includeInAccessToken":false}}`,
			wantField: "/expectedSettings/groupIdentifier",
		},
		{
			name:      "null expectedSettings.description",
			body:      `{"groupIdentifier":"sales","description":"Updated","includeInIdToken":true,"includeInAccessToken":false,"expectedSettings":{"groupIdentifier":"sales","description":null,"includeInIdToken":true,"includeInAccessToken":false}}`,
			wantField: "/expectedSettings/description",
		},
		{
			name:      "null expectedSettings.includeInIdToken",
			body:      `{"groupIdentifier":"sales","description":"Updated","includeInIdToken":true,"includeInAccessToken":false,"expectedSettings":{"groupIdentifier":"sales","description":"Sales\nSupport","includeInIdToken":null,"includeInAccessToken":false}}`,
			wantField: "/expectedSettings/includeInIdToken",
		},
		{
			name:      "wrong type expectedSettings.groupIdentifier",
			body:      `{"groupIdentifier":"sales","description":"Updated","includeInIdToken":true,"includeInAccessToken":false,"expectedSettings":{"groupIdentifier":123,"description":"Sales\nSupport","includeInIdToken":true,"includeInAccessToken":false}}`,
			wantField: "/expectedSettings/groupIdentifier",
		},
		{
			name:      "wrong type expectedSettings.description",
			body:      `{"groupIdentifier":"sales","description":"Updated","includeInIdToken":true,"includeInAccessToken":false,"expectedSettings":{"groupIdentifier":"sales","description":false,"includeInIdToken":true,"includeInAccessToken":false}}`,
			wantField: "/expectedSettings/description",
		},
		{
			name:      "wrong type expectedSettings.includeInIdToken",
			body:      `{"groupIdentifier":"sales","description":"Updated","includeInIdToken":true,"includeInAccessToken":false,"expectedSettings":{"groupIdentifier":"sales","description":"Sales\nSupport","includeInIdToken":"true","includeInAccessToken":false}}`,
			wantField: "/expectedSettings/includeInIdToken",
		},
		{
			name:      "wrong type expectedSettings.includeInAccessToken",
			body:      `{"groupIdentifier":"sales","description":"Updated","includeInIdToken":true,"includeInAccessToken":false,"expectedSettings":{"groupIdentifier":"sales","description":"Sales\nSupport","includeInIdToken":true,"includeInAccessToken":0}}`,
			wantField: "/expectedSettings/includeInAccessToken",
		},
		{
			name:      "repeated key inside expectedSettings",
			body:      `{"groupIdentifier":"sales","description":"Updated","includeInIdToken":true,"includeInAccessToken":false,"expectedSettings":{"groupIdentifier":"sales","description":"Sales\nSupport","description":"Sales\nSupport","includeInIdToken":true,"includeInAccessToken":false}}`,
			wantField: "/expectedSettings/description",
		},
		{
			name:      "ambiguously spelled key inside expectedSettings",
			body:      `{"groupIdentifier":"sales","description":"Updated","includeInIdToken":true,"includeInAccessToken":false,"expectedSettings":{"groupIdentifier":"sales","description":"Sales\nSupport","includeInIDToken":true,"includeInAccessToken":false}}`,
			wantField: "/expectedSettings/includeInIdToken",
		},
		{
			name:      "unsupported extra key inside expectedSettings",
			body:      `{"groupIdentifier":"sales","description":"Updated","includeInIdToken":true,"includeInAccessToken":false,"expectedSettings":{"groupIdentifier":"sales","description":"Sales\nSupport","includeInIdToken":true,"includeInAccessToken":false,"id":5}}`,
			wantField: "/expectedSettings/id",
		},
	}

	for _, tc := range validationCases {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(stored, nil).Once()

			rr := httptest.NewRecorder()
			HandleGroupUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, putGroupRawRequest(tc.body, manageScope))

			require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
			code, desc, field := decodeGroupErrorEnvelope(t, rr)
			assert.Equal(t, "VALIDATION_ERROR", code)
			assert.Equal(t, tc.wantField, field)
			assert.NotEmpty(t, desc)
			database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
			database.AssertNotCalled(t, "UpdateGroup", mock.Anything, mock.Anything, mock.Anything)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	}

	invalidJSONCases := []struct {
		name string
		body string
	}{
		{"malformed JSON", `{"groupIdentifier":"sales",`},
		{"null top-level body", `null`},
		{"array top-level body", `[]`},
		{"trailing JSON object", `{"groupIdentifier":"sales","expectedSettings":{"groupIdentifier":"sales","description":"","includeInIdToken":false,"includeInAccessToken":false}}{}`},
		{"wrong type on desired field", `{"groupIdentifier":123,"expectedSettings":{"groupIdentifier":"sales","description":"","includeInIdToken":false,"includeInAccessToken":false}}`},
	}

	for _, tc := range invalidJSONCases {
		t.Run("invalid JSON: "+tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(stored, nil).Once()

			rr := httptest.NewRecorder()
			HandleGroupUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, putGroupRawRequest(tc.body, manageScope))

			require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
			code, _, _ := decodeGroupErrorEnvelope(t, rr)
			assert.Equal(t, "INVALID_REQUEST_BODY", code)
			database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

func TestHandleGroupUpdatePut_LockedComparisonConflictsAndPrecedence(t *testing.T) {
	t.Run("accepts empty description and false switches when locked row matches", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		tx := &sql.Tx{}
		stored := &record.Group{
			ID:                   5,
			GroupIdentifier:      "sales",
			Description:          "",
			IncludeInIDToken:     false,
			IncludeInAccessToken: false,
		}
		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(stored, nil).Once()
		datamocks.ExpectRunInTransaction(database, tx)
		expectAdministratorsLock(database, tx)
		database.On("GetGroupByID", mock.Anything, tx, int64(5)).Return(stored, nil).Once()
		database.On("GetGroupByGroupIdentifier", mock.Anything, tx, "sales").Return(stored, nil).Once()
		database.On("UpdateGroup", mock.Anything, tx, mock.MatchedBy(func(g *record.Group) bool {
			return g.ID == 5 && g.GroupIdentifier == "sales" && g.Description == "Updated" && g.IncludeInIDToken && !g.IncludeInAccessToken
		})).Return(nil).Once()
		database.On("CountGroupMembers", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(0, nil).Once()
		database.On("CountGroupClientMembersByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{5}).Return(map[int64]int{}, nil).Once()
		auditLogger.On("Log", mock.Anything, audit.EventUpdatedGroup, mock.Anything).Return().Once()

		body := `{"groupIdentifier":"sales","description":"Updated","includeInIdToken":true,"includeInAccessToken":false,"expectedSettings":{"groupIdentifier":"sales","description":"","includeInIdToken":false,"includeInAccessToken":false}}`
		rr := httptest.NewRecorder()
		HandleGroupUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, putGroupRawRequest(body, manageScope))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		var resp api.UpdateGroupResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		assert.Equal(t, "Updated", resp.Group.Description)
		assert.True(t, resp.Group.IncludeInIDToken)
		database.AssertExpectations(t)
	})

	t.Run("exact mismatch on any field returns localized 409 CONCURRENT_UPDATE without leaking current values", func(t *testing.T) {
		cases := []struct {
			name   string
			locked *record.Group
			secret string
		}{
			{
				name:   "identifier changed",
				locked: &record.Group{ID: 5, GroupIdentifier: "secret-renamed", Description: "Sales\nSupport", IncludeInIDToken: true, IncludeInAccessToken: false},
				secret: "secret-renamed",
			},
			{
				name:   "identifier case differs",
				locked: &record.Group{ID: 5, GroupIdentifier: "Sales", Description: "Sales\nSupport", IncludeInIDToken: true, IncludeInAccessToken: false},
				secret: "Sales",
			},
			{
				name:   "description line ending differs LF vs CRLF",
				locked: &record.Group{ID: 5, GroupIdentifier: "sales", Description: "Sales\r\nSupport", IncludeInIDToken: true, IncludeInAccessToken: false},
				secret: "Support",
			},
			{
				name:   "description outer whitespace differs",
				locked: &record.Group{ID: 5, GroupIdentifier: "sales", Description: " Sales\nSupport ", IncludeInIDToken: true, IncludeInAccessToken: false},
				secret: "Support",
			},
			{
				name:   "includeInIdToken changed",
				locked: &record.Group{ID: 5, GroupIdentifier: "sales", Description: "Sales\nSupport", IncludeInIDToken: false, IncludeInAccessToken: false},
				secret: "Support",
			},
			{
				name:   "includeInAccessToken changed",
				locked: &record.Group{ID: 5, GroupIdentifier: "sales", Description: "Sales\nSupport", IncludeInIDToken: true, IncludeInAccessToken: true},
				secret: "Support",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				tx := &sql.Tx{}
				preTx := &record.Group{ID: 5, GroupIdentifier: "sales", Description: "Sales\nSupport", IncludeInIDToken: true, IncludeInAccessToken: false}

				database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(preTx, nil).Once()
				datamocks.ExpectRunInTransaction(database, tx)
				expectAdministratorsLock(database, tx)
				database.On("GetGroupByID", mock.Anything, tx, int64(5)).Return(tc.locked, nil).Once()

				body := `{"groupIdentifier":"sales-new","description":"New desc","includeInIdToken":false,"includeInAccessToken":true,"expectedSettings":{"groupIdentifier":"sales","description":"Sales\nSupport","includeInIdToken":true,"includeInAccessToken":false}}`
				r := inRequestLanguage(putGroupRawRequest(body, manageScope), "pt-BR")
				rr := httptest.NewRecorder()
				HandleGroupUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, r)

				require.Equal(t, http.StatusConflict, rr.Code, rr.Body.String())
				code, desc, _ := decodeGroupErrorEnvelope(t, rr)
				assert.Equal(t, "CONCURRENT_UPDATE", code)
				assert.NotEmpty(t, desc)
				assert.NotContains(t, rr.Body.String(), tc.secret, "conflict response must not leak current stored values")
				database.AssertNotCalled(t, "GetGroupByGroupIdentifier", mock.Anything, mock.Anything, mock.Anything)
				database.AssertNotCalled(t, "UpdateGroup", mock.Anything, mock.Anything, mock.Anything)
				auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
			})
		}
	})

	t.Run("target disappearing before locked reread returns 404 NOT_FOUND with no audit", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		tx := &sql.Tx{}
		preTx := &record.Group{ID: 5, GroupIdentifier: "sales", Description: "Sales", IncludeInIDToken: true, IncludeInAccessToken: false}

		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(preTx, nil).Once()
		datamocks.ExpectRunInTransaction(database, tx)
		expectAdministratorsLock(database, tx)
		database.On("GetGroupByID", mock.Anything, tx, int64(5)).Return(nil, nil).Once()

		body := `{"groupIdentifier":"sales","description":"Updated","includeInIdToken":true,"includeInAccessToken":false,"expectedSettings":{"groupIdentifier":"sales","description":"Sales","includeInIdToken":true,"includeInAccessToken":false}}`
		rr := httptest.NewRecorder()
		HandleGroupUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, putGroupRawRequest(body, manageScope))

		require.Equal(t, http.StatusNotFound, rr.Code, rr.Body.String())
		code, _, _ := decodeGroupErrorEnvelope(t, rr)
		assert.Equal(t, "NOT_FOUND", code)
		database.AssertNotCalled(t, "UpdateGroup", mock.Anything, mock.Anything, mock.Anything)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("target ceiling refusal under lock takes precedence over stale conflict", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		tx := &sql.Tx{}
		preTx := &record.Group{ID: 5, GroupIdentifier: "sales", Description: "Sales", IncludeInIDToken: true, IncludeInAccessToken: false}
		locked := &record.Group{ID: 5, GroupIdentifier: "changed-concurrently", Description: "Other", IncludeInIDToken: false, IncludeInAccessToken: true}

		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(preTx, nil).Once()
		database.On("GetGroupPermissionsByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{5}).Return([]record.GroupPermission{}, nil).Once()
		database.On("GetGroupRolesByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{5}).Return([]record.GroupRole{}, nil).Once()
		datamocks.ExpectRunInTransaction(database, tx)
		expectAdministratorsLock(database, tx)
		database.On("GetGroupByID", mock.Anything, tx, int64(5)).Return(locked, nil).Once()
		database.On("GetGroupPermissionsByGroupIDs", mock.Anything, tx, []int64{5}).Return([]record.GroupPermission{{GroupID: 5, PermissionID: permManage}}, nil).Once()
		database.On("GetGroupRolesByGroupIDs", mock.Anything, tx, []int64{5}).Return([]record.GroupRole{}, nil).Once()
		expectAuthServerPermissionsOn(database, tx)
		auditLogger.On("Log", mock.Anything, audit.EventAdministratorChangeRefused, mock.Anything).Return().Once()

		body := `{"groupIdentifier":"sales","description":"Updated","includeInIdToken":true,"includeInAccessToken":false,"expectedSettings":{"groupIdentifier":"sales","description":"Sales","includeInIdToken":true,"includeInAccessToken":false}}`
		rr := httptest.NewRecorder()
		HandleGroupUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, putGroupRawRequest(body, "authserver:manage-users"))

		require.Equal(t, http.StatusForbidden, rr.Code, rr.Body.String())
		code, _, _ := decodeGroupErrorEnvelope(t, rr)
		assert.Equal(t, "MANAGE_SCOPE_REQUIRED", code)
		database.AssertNotCalled(t, "UpdateGroup", mock.Anything, mock.Anything, mock.Anything)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, audit.EventUpdatedGroup, mock.Anything)
	})

	t.Run("deadlock retry reloads locked row and refuses when concurrent write changed it", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		tx1, tx2 := &sql.Tx{}, &sql.Tx{}
		preTx := &record.Group{ID: 5, GroupIdentifier: "sales", Description: "Sales", IncludeInIDToken: true, IncludeInAccessToken: false}
		changedOnRetry := &record.Group{ID: 5, GroupIdentifier: "sales", Description: "Winner", IncludeInIDToken: true, IncludeInAccessToken: false}

		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(preTx, nil).Once()
		database.On("RunInTransaction", mock.Anything, mock.Anything).
			Run(func(args mock.Arguments) {
				fn := args.Get(1).(func(*sql.Tx) error)
				require.Error(t, fn(tx1))
			}).
			Return(func(_ context.Context, fn func(*sql.Tx) error) error {
				return fn(tx2)
			}).Once()

		expectAdministratorsLock(database, tx1)
		database.On("GetGroupByID", mock.Anything, mock.MatchedBy(func(tx *sql.Tx) bool { return tx == tx1 }), int64(5)).Return(preTx, nil).Once()
		database.On("GetGroupByGroupIdentifier", mock.Anything, mock.MatchedBy(func(tx *sql.Tx) bool { return tx == tx1 }), "sales-new").Return(nil, nil).Once()
		database.On("UpdateGroup", mock.Anything, mock.MatchedBy(func(tx *sql.Tx) bool { return tx == tx1 }), mock.Anything).Return(errs.New("deadlock")).Once()

		expectAdministratorsLock(database, tx2)
		database.On("GetGroupByID", mock.Anything, mock.MatchedBy(func(tx *sql.Tx) bool { return tx == tx2 }), int64(5)).Return(changedOnRetry, nil).Once()

		body := `{"groupIdentifier":"sales-new","description":"Updated","includeInIdToken":true,"includeInAccessToken":false,"expectedSettings":{"groupIdentifier":"sales","description":"Sales","includeInIdToken":true,"includeInAccessToken":false}}`
		rr := httptest.NewRecorder()
		HandleGroupUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, putGroupRawRequest(body, manageScope))

		require.Equal(t, http.StatusConflict, rr.Code, rr.Body.String())
		code, _, _ := decodeGroupErrorEnvelope(t, rr)
		assert.Equal(t, "CONCURRENT_UPDATE", code)
		assert.NotContains(t, rr.Body.String(), "Winner")
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		database.AssertExpectations(t)
	})

	t.Run("unique violation on UpdateGroup maps to 400 handler.group.identifier_in_use", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		tx := &sql.Tx{}
		stored := &record.Group{ID: 5, GroupIdentifier: "sales", Description: "Sales", IncludeInIDToken: true, IncludeInAccessToken: false}

		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(stored, nil).Once()
		datamocks.ExpectRunInTransaction(database, tx)
		expectAdministratorsLock(database, tx)
		database.On("GetGroupByID", mock.Anything, tx, int64(5)).Return(stored, nil).Once()
		database.On("GetGroupByGroupIdentifier", mock.Anything, tx, "taken").Return(nil, nil).Once()
		database.On("UpdateGroup", mock.Anything, tx, mock.Anything).Return(data.ErrUniqueViolation).Once()

		body := `{"groupIdentifier":"taken","description":"Sales","includeInIdToken":true,"includeInAccessToken":false,"expectedSettings":{"groupIdentifier":"sales","description":"Sales","includeInIdToken":true,"includeInAccessToken":false}}`
		rr := httptest.NewRecorder()
		HandleGroupUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, putGroupRawRequest(body, manageScope))

		require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
		code, desc, _ := decodeGroupErrorEnvelope(t, rr)
		assert.Equal(t, "handler.group.identifier_in_use", code)
		assert.Contains(t, desc, "already in use")
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})
}
