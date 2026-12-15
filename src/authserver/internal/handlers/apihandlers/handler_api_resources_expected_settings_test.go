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
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/inputvalidation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func putResourceRawRequest(body, scope string) *http.Request {
	return targetRequest(http.MethodPut, "/api/v1/admin/resources/8", body, scope, map[string]string{"id": "8"})
}

func decodeResourceErrorEnvelope(t *testing.T, rr *httptest.ResponseRecorder) (code, description, field string) {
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

func TestHandleResourceUpdatePut_ExpectedSettingsParsingRefusals(t *testing.T) {
	stored := &record.Resource{
		ID:                 8,
		ResourceIdentifier: "orders-api",
		Description:        "Orders\nBilling",
	}

	validationCases := []struct {
		name      string
		body      string
		wantField string
	}{
		{
			name:      "legacy body missing expectedSettings",
			body:      `{"resourceIdentifier":"orders-api","description":"Updated"}`,
			wantField: "/expectedSettings",
		},
		{
			name:      "expectedSettings is null",
			body:      `{"resourceIdentifier":"orders-api","description":"Updated","expectedSettings":null}`,
			wantField: "/expectedSettings",
		},
		{
			name:      "expectedSettings is a string",
			body:      `{"resourceIdentifier":"orders-api","description":"Updated","expectedSettings":"orders-api"}`,
			wantField: "/expectedSettings",
		},
		{
			name:      "expectedSettings is an array",
			body:      `{"resourceIdentifier":"orders-api","description":"Updated","expectedSettings":[]}`,
			wantField: "/expectedSettings",
		},
		{
			name:      "expectedSettings is repeated",
			body:      `{"resourceIdentifier":"orders-api","description":"Updated","expectedSettings":{"resourceIdentifier":"orders-api","description":"Orders\nBilling"},"expectedSettings":{"resourceIdentifier":"orders-api","description":"Orders\nBilling"}}`,
			wantField: "/expectedSettings",
		},
		{
			name:      "expectedSettings is ambiguously spelled",
			body:      `{"resourceIdentifier":"orders-api","description":"Updated","ExpectedSettings":{"resourceIdentifier":"orders-api","description":"Orders\nBilling"}}`,
			wantField: "/expectedSettings",
		},
		{
			name:      "expectedSettings conflicts with differently cased sibling",
			body:      `{"resourceIdentifier":"orders-api","description":"Updated","expectedSettings":{"resourceIdentifier":"orders-api","description":"Orders\nBilling"},"ExpectedSettings":{"resourceIdentifier":"orders-api","description":"Orders\nBilling"}}`,
			wantField: "/expectedSettings",
		},
		{
			name:      "empty expectedSettings object",
			body:      `{"resourceIdentifier":"orders-api","description":"Updated","expectedSettings":{}}`,
			wantField: "/expectedSettings/resourceIdentifier",
		},
		{
			name:      "missing expectedSettings.description",
			body:      `{"resourceIdentifier":"orders-api","description":"Updated","expectedSettings":{"resourceIdentifier":"orders-api"}}`,
			wantField: "/expectedSettings/description",
		},
		{
			name:      "missing expectedSettings.resourceIdentifier",
			body:      `{"resourceIdentifier":"orders-api","description":"Updated","expectedSettings":{"description":"Orders\nBilling"}}`,
			wantField: "/expectedSettings/resourceIdentifier",
		},
		{
			name:      "null expectedSettings.resourceIdentifier",
			body:      `{"resourceIdentifier":"orders-api","description":"Updated","expectedSettings":{"resourceIdentifier":null,"description":"Orders\nBilling"}}`,
			wantField: "/expectedSettings/resourceIdentifier",
		},
		{
			name:      "null expectedSettings.description",
			body:      `{"resourceIdentifier":"orders-api","description":"Updated","expectedSettings":{"resourceIdentifier":"orders-api","description":null}}`,
			wantField: "/expectedSettings/description",
		},
		{
			name:      "wrong type expectedSettings.resourceIdentifier",
			body:      `{"resourceIdentifier":"orders-api","description":"Updated","expectedSettings":{"resourceIdentifier":123,"description":"Orders\nBilling"}}`,
			wantField: "/expectedSettings/resourceIdentifier",
		},
		{
			name:      "wrong type expectedSettings.description",
			body:      `{"resourceIdentifier":"orders-api","description":"Updated","expectedSettings":{"resourceIdentifier":"orders-api","description":false}}`,
			wantField: "/expectedSettings/description",
		},
		{
			name:      "repeated key inside expectedSettings",
			body:      `{"resourceIdentifier":"orders-api","description":"Updated","expectedSettings":{"resourceIdentifier":"orders-api","description":"Orders\nBilling","description":"Orders\nBilling"}}`,
			wantField: "/expectedSettings/description",
		},
		{
			name:      "ambiguously spelled key inside expectedSettings",
			body:      `{"resourceIdentifier":"orders-api","description":"Updated","expectedSettings":{"ResourceIdentifier":"orders-api","description":"Orders\nBilling"}}`,
			wantField: "/expectedSettings/resourceIdentifier",
		},
		{
			name:      "unsupported extra key id inside expectedSettings",
			body:      `{"resourceIdentifier":"orders-api","description":"Updated","expectedSettings":{"resourceIdentifier":"orders-api","description":"Orders\nBilling","id":8}}`,
			wantField: "/expectedSettings/id",
		},
		{
			name:      "unsupported extra key isSystemLevelResource inside expectedSettings",
			body:      `{"resourceIdentifier":"orders-api","description":"Updated","expectedSettings":{"resourceIdentifier":"orders-api","description":"Orders\nBilling","isSystemLevelResource":false}}`,
			wantField: "/expectedSettings/isSystemLevelResource",
		},
	}

	for _, tc := range validationCases {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			database.On("GetResourceByID", mock.Anything, (*sql.Tx)(nil), int64(8)).Return(stored, nil).Once()

			rr := httptest.NewRecorder()
			HandleResourceUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, putResourceRawRequest(tc.body, manageScope))

			require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
			code, desc, field := decodeResourceErrorEnvelope(t, rr)
			assert.Equal(t, "VALIDATION_ERROR", code)
			assert.Equal(t, tc.wantField, field)
			assert.NotEmpty(t, desc)
			database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
			database.AssertNotCalled(t, "UpdateResource", mock.Anything, mock.Anything, mock.Anything)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	}

	invalidJSONCases := []struct {
		name string
		body string
	}{
		{"malformed JSON", `{"resourceIdentifier":"orders-api",`},
		{"null top-level body", `null`},
		{"array top-level body", `[]`},
		{"trailing JSON object", `{"resourceIdentifier":"orders-api","expectedSettings":{"resourceIdentifier":"orders-api","description":""}}{}`},
		{"wrong type on desired field", `{"resourceIdentifier":123,"expectedSettings":{"resourceIdentifier":"orders-api","description":""}}`},
	}

	for _, tc := range invalidJSONCases {
		t.Run("invalid JSON: "+tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			database.On("GetResourceByID", mock.Anything, (*sql.Tx)(nil), int64(8)).Return(stored, nil).Once()

			rr := httptest.NewRecorder()
			HandleResourceUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, putResourceRawRequest(tc.body, manageScope))

			require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
			code, _, _ := decodeResourceErrorEnvelope(t, rr)
			assert.Equal(t, "INVALID_REQUEST_BODY", code)
			database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

func TestHandleResourceUpdatePut_LockedComparisonConflictsAndPrecedence(t *testing.T) {
	t.Run("accepts empty description when locked row matches and takes GetResourceByIDForUpdate first without administrators lock", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		tx := &sql.Tx{}
		stored := &record.Resource{
			ID:                 8,
			ResourceIdentifier: "orders-api",
			Description:        "",
		}
		var txOrder []string
		database.On("GetResourceByID", mock.Anything, (*sql.Tx)(nil), int64(8)).Return(stored, nil).Once()
		datamocks.ExpectRunInTransaction(database, tx)
		database.On("GetResourceByIDForUpdate", mock.Anything, tx, int64(8)).
			Run(func(mock.Arguments) { txOrder = append(txOrder, "GetResourceByIDForUpdate") }).
			Return(stored, nil).Once()
		database.On("GetResourceByResourceIdentifier", mock.Anything, tx, "orders-api").
			Run(func(mock.Arguments) { txOrder = append(txOrder, "GetResourceByResourceIdentifier") }).
			Return(stored, nil).Once()
		database.On("UpdateResource", mock.Anything, tx, mock.MatchedBy(func(r *record.Resource) bool {
			return r.ID == 8 && r.ResourceIdentifier == "orders-api" && r.Description == "Updated"
		})).
			Run(func(mock.Arguments) { txOrder = append(txOrder, "UpdateResource") }).
			Return(nil).Once()
		auditLogger.On("Log", mock.Anything, audit.EventUpdatedResource, mock.Anything).Return().Once()

		body := `{"resourceIdentifier":"orders-api","description":"Updated","expectedSettings":{"resourceIdentifier":"orders-api","description":""}}`
		rr := httptest.NewRecorder()
		HandleResourceUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, putResourceRawRequest(body, manageScope))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assert.Equal(t, []string{"GetResourceByIDForUpdate", "GetResourceByResourceIdentifier", "UpdateResource"}, txOrder)
		var resp api.UpdateResourceResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		assert.Equal(t, "Updated", resp.Resource.Description)
		database.AssertNotCalled(t, "AcquireManagePermissionRow", mock.Anything, mock.Anything)
		database.AssertExpectations(t)
	})

	t.Run("exact mismatch on any field returns localized 409 CONCURRENT_UPDATE without leaking current values", func(t *testing.T) {
		cases := []struct {
			name   string
			locked *record.Resource
			secret string
		}{
			{
				name:   "identifier changed",
				locked: &record.Resource{ID: 8, ResourceIdentifier: "secret-renamed", Description: "Orders\nBilling"},
				secret: "secret-renamed",
			},
			{
				name:   "identifier case differs",
				locked: &record.Resource{ID: 8, ResourceIdentifier: "Orders-api", Description: "Orders\nBilling"},
				secret: "Orders-api",
			},
			{
				name:   "description line ending differs LF vs CRLF",
				locked: &record.Resource{ID: 8, ResourceIdentifier: "orders-api", Description: "Orders\r\nBilling"},
				secret: "Billing",
			},
			{
				name:   "description line ending differs LF vs lone CR",
				locked: &record.Resource{ID: 8, ResourceIdentifier: "orders-api", Description: "Orders\rBilling"},
				secret: "Billing",
			},
			{
				name:   "description outer whitespace differs",
				locked: &record.Resource{ID: 8, ResourceIdentifier: "orders-api", Description: " Orders\nBilling "},
				secret: "Billing",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				tx := &sql.Tx{}
				preTx := &record.Resource{ID: 8, ResourceIdentifier: "orders-api", Description: "Orders\nBilling"}

				database.On("GetResourceByID", mock.Anything, (*sql.Tx)(nil), int64(8)).Return(preTx, nil).Once()
				datamocks.ExpectRunInTransaction(database, tx)
				database.On("GetResourceByIDForUpdate", mock.Anything, tx, int64(8)).Return(tc.locked, nil).Once()

				body := `{"resourceIdentifier":"orders-new","description":"New desc","expectedSettings":{"resourceIdentifier":"orders-api","description":"Orders\nBilling"}}`
				r := inRequestLanguage(putResourceRawRequest(body, manageScope), "pt-BR")
				rr := httptest.NewRecorder()
				HandleResourceUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, r)

				require.Equal(t, http.StatusConflict, rr.Code, rr.Body.String())
				code, desc, _ := decodeResourceErrorEnvelope(t, rr)
				assert.Equal(t, "CONCURRENT_UPDATE", code)
				assert.NotEmpty(t, desc)
				assert.NotContains(t, rr.Body.String(), tc.secret, "conflict response must not leak current stored values")
				database.AssertNotCalled(t, "GetResourceByResourceIdentifier", mock.Anything, mock.Anything, mock.Anything)
				database.AssertNotCalled(t, "GetClientByClientIdentifier", mock.Anything, mock.Anything, mock.Anything)
				database.AssertNotCalled(t, "UpdateResource", mock.Anything, mock.Anything, mock.Anything)
				auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
			})
		}
	})

	t.Run("target disappearing before locked reread returns 404 NOT_FOUND with no audit", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		tx := &sql.Tx{}
		preTx := &record.Resource{ID: 8, ResourceIdentifier: "orders-api", Description: "Orders"}

		database.On("GetResourceByID", mock.Anything, (*sql.Tx)(nil), int64(8)).Return(preTx, nil).Once()
		datamocks.ExpectRunInTransaction(database, tx)
		database.On("GetResourceByIDForUpdate", mock.Anything, tx, int64(8)).Return(nil, nil).Once()

		body := `{"resourceIdentifier":"orders-api","description":"Updated","expectedSettings":{"resourceIdentifier":"orders-api","description":"Orders"}}`
		rr := httptest.NewRecorder()
		HandleResourceUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, putResourceRawRequest(body, manageScope))

		require.Equal(t, http.StatusNotFound, rr.Code, rr.Body.String())
		code, _, _ := decodeResourceErrorEnvelope(t, rr)
		assert.Equal(t, "NOT_FOUND", code)
		database.AssertNotCalled(t, "UpdateResource", mock.Anything, mock.Anything, mock.Anything)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("system-level resource fixed identifier refusal takes precedence over stale description", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		tx := &sql.Tx{}
		preTx := &record.Resource{ID: 1, ResourceIdentifier: builtin.AuthServerResourceIdentifier, Description: "Old"}
		locked := &record.Resource{ID: 1, ResourceIdentifier: builtin.AuthServerResourceIdentifier, Description: "Changed"}

		database.On("GetResourceByID", mock.Anything, (*sql.Tx)(nil), int64(1)).Return(preTx, nil).Once()
		datamocks.ExpectRunInTransaction(database, tx)
		database.On("GetResourceByIDForUpdate", mock.Anything, tx, int64(1)).Return(locked, nil).Once()

		body := `{"resourceIdentifier":"renamed-system","description":"New","expectedSettings":{"resourceIdentifier":"authserver","description":"Old"}}`
		req := targetRequest(http.MethodPut, "/api/v1/admin/resources/1", body, manageScope, map[string]string{"id": "1"})
		rr := httptest.NewRecorder()
		HandleResourceUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, req)

		require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
		code, _, _ := decodeResourceErrorEnvelope(t, rr)
		assert.Equal(t, "handler.resource.system_level_identifier_fixed", code)
		database.AssertNotCalled(t, "GetResourceByResourceIdentifier", mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "UpdateResource", mock.Anything, mock.Anything, mock.Anything)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("deadlock retry reloads locked row via GetResourceByIDForUpdate and refuses when concurrent write changed it", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		tx1, tx2 := &sql.Tx{}, &sql.Tx{}
		preTx := &record.Resource{ID: 8, ResourceIdentifier: "orders-api", Description: "Orders"}
		changedOnRetry := &record.Resource{ID: 8, ResourceIdentifier: "orders-api", Description: "Winner"}

		database.On("GetResourceByID", mock.Anything, (*sql.Tx)(nil), int64(8)).Return(preTx, nil).Once()
		database.On("RunInTransaction", mock.Anything, mock.Anything).
			Run(func(args mock.Arguments) {
				fn := args.Get(1).(func(*sql.Tx) error)
				require.Error(t, fn(tx1))
			}).
			Return(func(_ context.Context, fn func(*sql.Tx) error) error {
				return fn(tx2)
			}).Once()

		database.On("GetResourceByIDForUpdate", mock.Anything, mock.MatchedBy(func(tx *sql.Tx) bool { return tx == tx1 }), int64(8)).Return(preTx, nil).Once()
		database.On("GetResourceByResourceIdentifier", mock.Anything, mock.MatchedBy(func(tx *sql.Tx) bool { return tx == tx1 }), "orders-new").Return(nil, nil).Once()
		database.On("GetClientByClientIdentifier", mock.Anything, mock.MatchedBy(func(tx *sql.Tx) bool { return tx == tx1 }), "orders-new").Return(nil, nil).Once()
		database.On("UpdateResource", mock.Anything, mock.MatchedBy(func(tx *sql.Tx) bool { return tx == tx1 }), mock.Anything).Return(errs.New("deadlock")).Once()

		database.On("GetResourceByIDForUpdate", mock.Anything, mock.MatchedBy(func(tx *sql.Tx) bool { return tx == tx2 }), int64(8)).Return(changedOnRetry, nil).Once()

		body := `{"resourceIdentifier":"orders-new","description":"Updated","expectedSettings":{"resourceIdentifier":"orders-api","description":"Orders"}}`
		rr := httptest.NewRecorder()
		HandleResourceUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, putResourceRawRequest(body, manageScope))

		require.Equal(t, http.StatusConflict, rr.Code, rr.Body.String())
		code, _, _ := decodeResourceErrorEnvelope(t, rr)
		assert.Equal(t, "CONCURRENT_UPDATE", code)
		assert.NotContains(t, rr.Body.String(), "Winner")
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		database.AssertExpectations(t)
	})

	t.Run("unique violation on UpdateResource maps to 400 handler.resource.identifier_in_use", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		tx := &sql.Tx{}
		stored := &record.Resource{ID: 8, ResourceIdentifier: "orders-api", Description: "Orders"}

		database.On("GetResourceByID", mock.Anything, (*sql.Tx)(nil), int64(8)).Return(stored, nil).Once()
		datamocks.ExpectRunInTransaction(database, tx)
		database.On("GetResourceByIDForUpdate", mock.Anything, tx, int64(8)).Return(stored, nil).Once()
		database.On("GetResourceByResourceIdentifier", mock.Anything, tx, "taken").Return(nil, nil).Once()
		database.On("GetClientByClientIdentifier", mock.Anything, tx, "taken").Return(nil, nil).Once()
		database.On("UpdateResource", mock.Anything, tx, mock.Anything).Return(data.ErrUniqueViolation).Once()

		body := `{"resourceIdentifier":"taken","description":"Orders","expectedSettings":{"resourceIdentifier":"orders-api","description":"Orders"}}`
		rr := httptest.NewRecorder()
		HandleResourceUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, putResourceRawRequest(body, manageScope))

		require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
		code, desc, _ := decodeResourceErrorEnvelope(t, rr)
		assert.Equal(t, "handler.resource.identifier_in_use", code)
		assert.Contains(t, desc, "already in use")
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})
}
