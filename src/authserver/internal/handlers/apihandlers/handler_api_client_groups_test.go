package apihandlers

import (
	"database/sql"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/data"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestHandleClientGroupsGet_ReturnsClientAndSortedNarrowGroups(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)

	t.Run("returns client without secret and sorted narrow groups", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		client := &record.Client{
			ID:                       15,
			ClientIdentifier:         "warehouse-sync",
			Description:              "Warehouse sync worker",
			Enabled:                  true,
			ClientCredentialsEnabled: true,
			ClientSecretEncrypted:    []byte("encrypted-secret"),
		}
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(15)).Return(client, nil).Once()
		database.On("GetClientGroupsByClientID", mock.Anything, (*sql.Tx)(nil), int64(15)).Return([]record.ClientGroup{
			{ID: 1, ClientID: 15, GroupID: 30},
			{ID: 2, ClientID: 15, GroupID: 10},
		}, nil).Once()
		database.On("GetGroupsByIDs", mock.Anything, (*sql.Tx)(nil), []int64{30, 10}).Return([]record.Group{
			{ID: 30, CreatedAt: sql.NullTime{Time: now, Valid: true}, GroupIdentifier: "zebra", Description: "Zebra", IncludeInIDToken: true, IncludeInAccessToken: true},
			{ID: 10, CreatedAt: sql.NullTime{Time: now, Valid: true}, GroupIdentifier: "alpha", Description: "Alpha", IncludeInIDToken: true},
		}, nil).Once()

		req := withPathValue(httptest.NewRequest(http.MethodGet, "/api/v1/admin/clients/15/groups", nil), "id", "15")
		rr := httptest.NewRecorder()
		HandleClientGroupsGet(database).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())

		var raw map[string]any
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &raw))
		assert.Equal(t, []string{"client", "groups"}, slices.Sorted(maps.Keys(raw)))

		clientMap, ok := raw["client"].(map[string]any)
		require.True(t, ok)
		assert.Equal(t, "warehouse-sync", clientMap["clientIdentifier"])
		assert.NotContains(t, clientMap, "clientSecret")
		assert.NotContains(t, clientMap, "clientSecretEncrypted")

		rawGroups, ok := raw["groups"].([]any)
		require.True(t, ok)
		require.Len(t, rawGroups, 2)
		assert.Equal(t, map[string]any{
			"id":              float64(10),
			"groupIdentifier": "alpha",
			"description":     "Alpha",
		}, rawGroups[0])
		assert.Equal(t, map[string]any{
			"id":              float64(30),
			"groupIdentifier": "zebra",
			"description":     "Zebra",
		}, rawGroups[1])
		database.AssertExpectations(t)
	})

	t.Run("client with no groups answers empty array without querying groups", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		client := &record.Client{ID: 15, ClientIdentifier: "lone-client", Enabled: true}
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(15)).Return(client, nil).Once()
		database.On("GetClientGroupsByClientID", mock.Anything, (*sql.Tx)(nil), int64(15)).Return(nil, nil).Once()

		req := withPathValue(httptest.NewRequest(http.MethodGet, "/api/v1/admin/clients/15/groups", nil), "id", "15")
		rr := httptest.NewRecorder()
		HandleClientGroupsGet(database).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		var raw map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &raw))
		assert.Equal(t, "[]", string(raw["groups"]))
		database.AssertExpectations(t)
	})

	t.Run("missing or invalid client id returns 400", func(t *testing.T) {
		t.Parallel()
		for _, id := range []string{"", "abc"} {
			database := datamocks.NewDatabase(t)
			req := withPathValue(httptest.NewRequest(http.MethodGet, "/api/v1/admin/clients/"+id+"/groups", nil), "id", id)
			rr := httptest.NewRecorder()
			HandleClientGroupsGet(database).ServeHTTP(rr, req)
			assert.Equal(t, http.StatusBadRequest, rr.Code)
			database.AssertExpectations(t)
		}
	})

	t.Run("unknown client returns 404", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(404)).Return(nil, nil).Once()

		req := withPathValue(httptest.NewRequest(http.MethodGet, "/api/v1/admin/clients/404/groups", nil), "id", "404")
		rr := httptest.NewRecorder()
		HandleClientGroupsGet(database).ServeHTTP(rr, req)

		assert.Equal(t, http.StatusNotFound, rr.Code)
		database.AssertExpectations(t)
	})

	t.Run("database errors return 500", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		client := &record.Client{ID: 15, ClientIdentifier: "svc"}
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(15)).Return(client, nil).Once()
		database.On("GetClientGroupsByClientID", mock.Anything, (*sql.Tx)(nil), int64(15)).Return(nil, errors.New("db down")).Once()

		req := withPathValue(httptest.NewRequest(http.MethodGet, "/api/v1/admin/clients/15/groups", nil), "id", "15")
		rr := httptest.NewRecorder()
		HandleClientGroupsGet(database).ServeHTTP(rr, req)

		assert.Equal(t, http.StatusInternalServerError, rr.Code)
		database.AssertExpectations(t)
	})
}

var clientGroupsTx = &sql.Tx{}

const clientGroupsOwnerID = int64(15)

func serveClientGroupsPut(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, body string, scope string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPut, "/api/v1/admin/clients/15/groups", strings.NewReader(body))
	req.SetPathValue("id", "15")
	if scope != "" {
		req = setTokenContextWithClaims(req, map[string]interface{}{"scope": scope, "sub": "the-calling-client"})
	}
	rr := httptest.NewRecorder()
	HandleClientGroupsPut(database, auditLogger).ServeHTTP(rr, req)
	return rr
}

func TestHandleClientGroupsPut_ValidationAndNotFound(t *testing.T) {
	t.Parallel()

	t.Run("missing or invalid client id returns 400", func(t *testing.T) {
		t.Parallel()
		for _, id := range []string{"", "abc"} {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			req := withPathValue(httptest.NewRequest(http.MethodPut, "/api/v1/admin/clients/"+id+"/groups", strings.NewReader(`{"groupIds":[],"expectedGroupIds":[]}`)), "id", id)
			rr := httptest.NewRecorder()
			HandleClientGroupsPut(database, auditLogger).ServeHTTP(rr, req)
			assert.Equal(t, http.StatusBadRequest, rr.Code)
			code, _ := decodeErrorEnvelope(t, rr)
			assert.Equal(t, "VALIDATION_ERROR", code)
			database.AssertExpectations(t)
		}
	})

	t.Run("malformed JSON body returns 400 INVALID_REQUEST_BODY", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		rr := serveClientGroupsPut(database, auditLogger, "{not-json", "authserver:manage")
		assert.Equal(t, http.StatusBadRequest, rr.Code)
		code, _ := decodeErrorEnvelope(t, rr)
		assert.Equal(t, "INVALID_REQUEST_BODY", code)
		database.AssertExpectations(t)
	})

	t.Run("more than 1000 submitted group ids returns 400 before deduplication or DB reads", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		// 1001 duplicates of the same id still exceed the submitted limit.
		ids := make([]string, maxGroupIDsPerRequest+1)
		for i := range ids {
			ids[i] = "1"
		}
		body := `{"groupIds":[` + strings.Join(ids, ",") + `],"expectedGroupIds":[]}`
		rr := serveClientGroupsPut(database, auditLogger, body, "authserver:manage")
		assert.Equal(t, http.StatusBadRequest, rr.Code)
		code, _ := decodeErrorEnvelope(t, rr)
		assert.Equal(t, i18n.ErrCodeClientGroupsTooMany, code)
		database.AssertExpectations(t)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("absent or null expectedGroupIds returns 400 VALIDATION_ERROR", func(t *testing.T) {
		t.Parallel()
		for _, body := range []string{`{"groupIds":[1]}`, `{"groupIds":[1],"expectedGroupIds":null}`} {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			rr := serveClientGroupsPut(database, auditLogger, body, "authserver:manage")
			assert.Equal(t, http.StatusBadRequest, rr.Code)
			code, _ := decodeErrorEnvelope(t, rr)
			assert.Equal(t, "VALIDATION_ERROR", code)
			database.AssertExpectations(t)
		}
	})

	t.Run("unknown client returns 404 NOT_FOUND", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), clientGroupsOwnerID).Return(nil, nil).Once()

		rr := serveClientGroupsPut(database, auditLogger, `{"groupIds":[],"expectedGroupIds":[]}`, "authserver:manage")
		assert.Equal(t, http.StatusNotFound, rr.Code)
		code, _ := decodeErrorEnvelope(t, rr)
		assert.Equal(t, "NOT_FOUND", code)
		database.AssertExpectations(t)
	})

	t.Run("unknown requested group id returns 400 handler.client_groups.not_found", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), clientGroupsOwnerID).
			Return(&record.Client{ID: clientGroupsOwnerID, ClientIdentifier: "svc"}, nil).Once()
		database.On("GetGroupsByIDs", mock.Anything, (*sql.Tx)(nil), []int64{10, 999}).
			Return([]record.Group{{ID: 10, GroupIdentifier: "ops"}}, nil).Once()

		rr := serveClientGroupsPut(database, auditLogger, `{"groupIds":[10,999],"expectedGroupIds":[]}`, "authserver:manage")
		assert.Equal(t, http.StatusBadRequest, rr.Code)
		code, _ := decodeErrorEnvelope(t, rr)
		assert.Equal(t, i18n.ErrCodeClientGroupsNotFound, code)
		database.AssertExpectations(t)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})
}

func TestHandleClientGroupsPut_ReplaceAtomicConflictAndRerun(t *testing.T) {
	t.Parallel()

	t.Run("replaces atomically, deduplicates submitted ids, returns sorted narrow list and audits per pair", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		client := &record.Client{
			ID:                    clientGroupsOwnerID,
			ClientIdentifier:      "public-flow-off",
			IsPublic:              true,
			ClientSecretEncrypted: []byte("never-leaked"),
		}
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), clientGroupsOwnerID).Return(client, nil).Once()
		database.On("GetGroupsByIDs", mock.Anything, (*sql.Tx)(nil), []int64{30, 10}).Return([]record.Group{
			{ID: 30, GroupIdentifier: "zebra", Description: "Zebra"},
			{ID: 10, GroupIdentifier: "alpha", Description: "Alpha"},
		}, nil).Once()

		datamocks.ExpectRunInTransaction(database, clientGroupsTx)
		expectAdministratorsLock(database, clientGroupsTx)
		database.On("GetClientByID", mock.Anything, clientGroupsTx, clientGroupsOwnerID).Return(client, nil).Once()
		database.On("GetClientGroupsByClientID", mock.Anything, clientGroupsTx, clientGroupsOwnerID).Return([]record.ClientGroup{
			{ID: 101, ClientID: clientGroupsOwnerID, GroupID: 10},
			{ID: 102, ClientID: clientGroupsOwnerID, GroupID: 20},
		}, nil).Once()
		database.On("GetGroupsByIDs", mock.Anything, clientGroupsTx, []int64{30}).Return([]record.Group{
			{ID: 30, GroupIdentifier: "zebra", Description: "Zebra"},
		}, nil).Once()
		database.On("DeleteClientGroup", mock.Anything, clientGroupsTx, int64(102)).Return(nil).Once()
		database.On("CreateClientGroup", mock.Anything, clientGroupsTx, mock.MatchedBy(func(cg *record.ClientGroup) bool {
			return cg.ClientID == clientGroupsOwnerID && cg.GroupID == 30
		})).Return(nil).Once()
		database.On("GetGroupPermissionsByGroupIDs", mock.Anything, clientGroupsTx, []int64{30, 20}).Return([]record.GroupPermission{}, nil).Once()
		database.On("GetGroupRolesByGroupIDs", mock.Anything, clientGroupsTx, []int64{30, 20}).Return([]record.GroupRole{}, nil).Once()

		records := recordLoggedEvents(auditLogger)

		database.On("GetClientGroupsByClientID", mock.Anything, (*sql.Tx)(nil), clientGroupsOwnerID).Return([]record.ClientGroup{
			{ID: 101, ClientID: clientGroupsOwnerID, GroupID: 10},
			{ID: 103, ClientID: clientGroupsOwnerID, GroupID: 30},
		}, nil).Once()
		database.On("GetGroupsByIDs", mock.Anything, (*sql.Tx)(nil), []int64{10, 30}).Return([]record.Group{
			{ID: 30, GroupIdentifier: "zebra", Description: "Zebra", IncludeInIDToken: true},
			{ID: 10, GroupIdentifier: "alpha", Description: "Alpha"},
		}, nil).Once()

		// Duplicate 30 in submitted groupIds collapses to one membership.
		rr := serveClientGroupsPut(database, auditLogger, `{"groupIds":[30,10,30],"expectedGroupIds":[10,20]}`, "authserver:manage")
		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())

		var raw map[string]any
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &raw))
		assert.Equal(t, []string{"client", "groups"}, slices.Sorted(maps.Keys(raw)))
		clientMap := raw["client"].(map[string]any)
		assert.NotContains(t, clientMap, "clientSecret")
		assert.NotContains(t, clientMap, "clientSecretEncrypted")
		rawGroups := raw["groups"].([]any)
		require.Len(t, rawGroups, 2)
		assert.Equal(t, map[string]any{"id": float64(10), "groupIdentifier": "alpha", "description": "Alpha"}, rawGroups[0])
		assert.Equal(t, map[string]any{"id": float64(30), "groupIdentifier": "zebra", "description": "Zebra"}, rawGroups[1])

		require.Len(t, *records, 2)
		assert.Equal(t, audit.EventClientAddedToGroup, (*records)[0].event)
		assert.Equal(t, map[string]interface{}{
			"client_id":      clientGroupsOwnerID,
			"group_id":       int64(30),
			"logged_in_user": "the-calling-client",
		}, (*records)[0].details)
		assert.Equal(t, audit.EventClientRemovedFromGroup, (*records)[1].event)
		assert.Equal(t, map[string]interface{}{
			"client_id":      clientGroupsOwnerID,
			"group_id":       int64(20),
			"logged_in_user": "the-calling-client",
		}, (*records)[1].details)
		database.AssertExpectations(t)
	})

	t.Run("no-op save writes nothing and emits no audit events", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		client := &record.Client{ID: clientGroupsOwnerID, ClientIdentifier: "svc"}
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), clientGroupsOwnerID).Return(client, nil).Once()
		database.On("GetGroupsByIDs", mock.Anything, (*sql.Tx)(nil), []int64{10}).Return([]record.Group{{ID: 10, GroupIdentifier: "ops"}}, nil).Once()

		datamocks.ExpectRunInTransaction(database, clientGroupsTx)
		expectAdministratorsLock(database, clientGroupsTx)
		database.On("GetClientByID", mock.Anything, clientGroupsTx, clientGroupsOwnerID).Return(client, nil).Once()
		database.On("GetClientGroupsByClientID", mock.Anything, clientGroupsTx, clientGroupsOwnerID).Return([]record.ClientGroup{
			{ID: 101, ClientID: clientGroupsOwnerID, GroupID: 10},
		}, nil).Once()

		database.On("GetClientGroupsByClientID", mock.Anything, (*sql.Tx)(nil), clientGroupsOwnerID).Return([]record.ClientGroup{
			{ID: 101, ClientID: clientGroupsOwnerID, GroupID: 10},
		}, nil).Once()
		database.On("GetGroupsByIDs", mock.Anything, (*sql.Tx)(nil), []int64{10}).Return([]record.Group{{ID: 10, GroupIdentifier: "ops"}}, nil).Once()

		rr := serveClientGroupsPut(database, auditLogger, `{"groupIds":[10],"expectedGroupIds":[10]}`, "authserver:manage")
		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assertNotAttemptedOnClientDatabase(t, database, "CreateClientGroup", "DeleteClientGroup")
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		database.AssertExpectations(t)
	})

	t.Run("stale expectedGroupIds rolls back with 409 CONCURRENT_UPDATE and no audit", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		client := &record.Client{ID: clientGroupsOwnerID, ClientIdentifier: "svc"}
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), clientGroupsOwnerID).Return(client, nil).Once()
		database.On("GetGroupsByIDs", mock.Anything, (*sql.Tx)(nil), []int64{10}).Return([]record.Group{{ID: 10, GroupIdentifier: "ops"}}, nil).Once()

		stub := datamocks.ExpectRunInTransaction(database, clientGroupsTx)
		expectAdministratorsLock(database, clientGroupsTx)
		database.On("GetClientByID", mock.Anything, clientGroupsTx, clientGroupsOwnerID).Return(client, nil).Once()
		database.On("GetClientGroupsByClientID", mock.Anything, clientGroupsTx, clientGroupsOwnerID).Return([]record.ClientGroup{
			{ID: 102, ClientID: clientGroupsOwnerID, GroupID: 20},
		}, nil).Once()

		rr := serveClientGroupsPut(database, auditLogger, `{"groupIds":[10],"expectedGroupIds":[]}`, "authserver:manage")
		assert.Equal(t, http.StatusConflict, rr.Code, rr.Body.String())
		code, _ := decodeErrorEnvelope(t, rr)
		assert.Equal(t, "CONCURRENT_UPDATE", code)
		require.ErrorIs(t, stub.BodyErr, errListChanged)
		assertNotAttemptedOnClientDatabase(t, database, "CreateClientGroup", "DeleteClientGroup")
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		database.AssertExpectations(t)
	})

	// Concurrent Admin API saves serialize under AcquireManagePermissionRow, so an otherwise
	// permitted save whose expected set differs on reread hits errListChanged; this case injects
	// data.ErrUniqueViolation to verify writeListSaveFailure's mapping.
	t.Run("injected unique-key conflict inside transaction answers 409 CONCURRENT_UPDATE and no audit", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		client := &record.Client{ID: clientGroupsOwnerID, ClientIdentifier: "svc"}
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), clientGroupsOwnerID).Return(client, nil).Once()
		database.On("GetGroupsByIDs", mock.Anything, (*sql.Tx)(nil), []int64{10}).Return([]record.Group{{ID: 10, GroupIdentifier: "ops"}}, nil).Once()

		stub := datamocks.ExpectRunInTransaction(database, clientGroupsTx)
		expectAdministratorsLock(database, clientGroupsTx)
		database.On("GetClientByID", mock.Anything, clientGroupsTx, clientGroupsOwnerID).Return(client, nil).Once()
		database.On("GetClientGroupsByClientID", mock.Anything, clientGroupsTx, clientGroupsOwnerID).Return([]record.ClientGroup{}, nil).Once()
		database.On("GetGroupsByIDs", mock.Anything, clientGroupsTx, []int64{10}).Return([]record.Group{{ID: 10, GroupIdentifier: "ops"}}, nil).Once()
		database.On("CreateClientGroup", mock.Anything, clientGroupsTx, mock.Anything).Return(data.ErrUniqueViolation).Once()

		rr := serveClientGroupsPut(database, auditLogger, `{"groupIds":[10],"expectedGroupIds":[]}`, "authserver:manage")
		assert.Equal(t, http.StatusConflict, rr.Code, rr.Body.String())
		code, _ := decodeErrorEnvelope(t, rr)
		assert.Equal(t, "CONCURRENT_UPDATE", code)
		require.ErrorIs(t, stub.BodyErr, data.ErrUniqueViolation)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		database.AssertExpectations(t)
	})

	t.Run("rerun attempt answers and audits once from the committed attempt", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		client := &record.Client{ID: clientGroupsOwnerID, ClientIdentifier: "svc"}
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), clientGroupsOwnerID).Return(client, nil).Once()
		database.On("GetGroupsByIDs", mock.Anything, (*sql.Tx)(nil), []int64{30}).Return([]record.Group{{ID: 30, GroupIdentifier: "zebra"}}, nil).Once()

		firstTx := &sql.Tx{}
		secondTx := &sql.Tx{}
		database.On("RunInTransaction", mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
			fn := args.Get(1).(func(*sql.Tx) error)
			_ = fn(firstTx)
			require.NoError(t, fn(secondTx))
		}).Return(nil).Once()

		// Attempt 1 fails mid-way after inserting; attempt 2 commits cleanly.
		expectAdministratorsLock(database, firstTx)
		database.On("GetClientByID", mock.Anything, firstTx, clientGroupsOwnerID).Return(client, nil).Once()
		database.On("GetClientGroupsByClientID", mock.Anything, firstTx, clientGroupsOwnerID).Return([]record.ClientGroup{
			{ID: 102, ClientID: clientGroupsOwnerID, GroupID: 20},
		}, nil).Once()
		database.On("GetGroupsByIDs", mock.Anything, firstTx, []int64{30}).Return([]record.Group{{ID: 30, GroupIdentifier: "zebra"}}, nil).Once()
		database.On("DeleteClientGroup", mock.Anything, firstTx, int64(102)).Return(nil).Once()
		database.On("CreateClientGroup", mock.Anything, firstTx, mock.Anything).Return(errors.New("deadlock")).Once()

		expectAdministratorsLock(database, secondTx)
		database.On("GetClientByID", mock.Anything, secondTx, clientGroupsOwnerID).Return(client, nil).Once()
		database.On("GetClientGroupsByClientID", mock.Anything, secondTx, clientGroupsOwnerID).Return([]record.ClientGroup{
			{ID: 102, ClientID: clientGroupsOwnerID, GroupID: 20},
		}, nil).Once()
		database.On("GetGroupsByIDs", mock.Anything, secondTx, []int64{30}).Return([]record.Group{{ID: 30, GroupIdentifier: "zebra"}}, nil).Once()
		database.On("DeleteClientGroup", mock.Anything, secondTx, int64(102)).Return(nil).Once()
		database.On("CreateClientGroup", mock.Anything, secondTx, mock.Anything).Return(nil).Once()
		database.On("GetGroupPermissionsByGroupIDs", mock.Anything, secondTx, []int64{30, 20}).Return([]record.GroupPermission{}, nil).Once()
		database.On("GetGroupRolesByGroupIDs", mock.Anything, secondTx, []int64{30, 20}).Return([]record.GroupRole{}, nil).Once()

		records := recordLoggedEvents(auditLogger)

		database.On("GetClientGroupsByClientID", mock.Anything, (*sql.Tx)(nil), clientGroupsOwnerID).Return([]record.ClientGroup{
			{ID: 103, ClientID: clientGroupsOwnerID, GroupID: 30},
		}, nil).Once()
		database.On("GetGroupsByIDs", mock.Anything, (*sql.Tx)(nil), []int64{30}).Return([]record.Group{{ID: 30, GroupIdentifier: "zebra"}}, nil).Once()

		rr := serveClientGroupsPut(database, auditLogger, `{"groupIds":[30],"expectedGroupIds":[20]}`, "authserver:manage")
		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assert.Equal(t, []string{audit.EventClientAddedToGroup, audit.EventClientRemovedFromGroup}, eventNames(*records), "one event per change, not per attempt")
		database.AssertExpectations(t)
	})

	t.Run("client deleted before lock returns 404 NOT_FOUND for full manage without events", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		client := &record.Client{ID: clientGroupsOwnerID, ClientIdentifier: "svc"}
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), clientGroupsOwnerID).Return(client, nil).Once()

		stub := datamocks.ExpectRunInTransaction(database, clientGroupsTx)
		expectAdministratorsLock(database, clientGroupsTx)
		database.On("GetClientByID", mock.Anything, clientGroupsTx, clientGroupsOwnerID).Return(nil, nil).Once()

		rr := serveClientGroupsPut(database, auditLogger, `{"groupIds":[],"expectedGroupIds":[]}`, "authserver:manage")
		assert.Equal(t, http.StatusNotFound, rr.Code, rr.Body.String())
		code, _ := decodeErrorEnvelope(t, rr)
		assert.Equal(t, "NOT_FOUND", code)
		require.ErrorIs(t, stub.BodyErr, errClientNotFound)
		assertNotAttemptedOnClientDatabase(t, database, "CreateClientGroup", "DeleteClientGroup")
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		database.AssertExpectations(t)
	})

	t.Run("requested group deleted before lock returns 400 validation error without mutating rows or emitting events", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		client := &record.Client{ID: clientGroupsOwnerID, ClientIdentifier: "svc"}
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), clientGroupsOwnerID).Return(client, nil).Once()
		database.On("GetGroupsByIDs", mock.Anything, (*sql.Tx)(nil), []int64{30}).Return([]record.Group{{ID: 30, GroupIdentifier: "zebra"}}, nil).Once()

		stub := datamocks.ExpectRunInTransaction(database, clientGroupsTx)
		expectAdministratorsLock(database, clientGroupsTx)
		database.On("GetClientByID", mock.Anything, clientGroupsTx, clientGroupsOwnerID).Return(client, nil).Once()
		database.On("GetClientGroupsByClientID", mock.Anything, clientGroupsTx, clientGroupsOwnerID).Return([]record.ClientGroup{}, nil).Once()
		database.On("GetGroupsByIDs", mock.Anything, clientGroupsTx, []int64{30}).Return([]record.Group{}, nil).Once()

		rr := serveClientGroupsPut(database, auditLogger, `{"groupIds":[30],"expectedGroupIds":[]}`, "authserver:manage")
		assert.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
		code, _ := decodeErrorEnvelope(t, rr)
		assert.Equal(t, i18n.ErrCodeClientGroupsNotFound, code)
		require.ErrorIs(t, stub.BodyErr, errClientGroupsNotFound)
		assertNotAttemptedOnClientDatabase(t, database, "CreateClientGroup", "DeleteClientGroup")
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		database.AssertExpectations(t)
	})
}
