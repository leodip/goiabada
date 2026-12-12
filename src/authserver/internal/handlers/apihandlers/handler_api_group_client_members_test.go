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

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/data"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestHandleGroupClientMembersGet_PaginatesWithoutSecrets(t *testing.T) {
	t.Parallel()

	t.Run("default pagination and no secrets in response", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		group := &record.Group{ID: 7, GroupIdentifier: "ops"}
		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(group, nil).Once()
		database.On("GetGroupClientMembersPaginated", mock.Anything, (*sql.Tx)(nil), int64(7), 1, 10).Return([]record.Client{
			{ID: 1, ClientIdentifier: "alpha-svc", Description: "Alpha", Enabled: true, ClientSecretEncrypted: []byte("secret-a")},
			{ID: 2, ClientIdentifier: "bravo-svc", Description: "Bravo", Enabled: true, IsPublic: true},
		}, 2, nil).Once()

		req := withPathValue(httptest.NewRequest(http.MethodGet, "/api/v1/admin/groups/7/client-members", nil), "id", "7")
		rr := httptest.NewRecorder()
		HandleGroupClientMembersGet(database).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())

		var raw map[string]any
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &raw))
		assert.Equal(t, []string{"members", "page", "size", "total"}, slices.Sorted(maps.Keys(raw)))

		var decoded api.GetGroupClientMembersResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &decoded))
		assert.Equal(t, 2, decoded.Total)
		assert.Equal(t, 1, decoded.Page)
		assert.Equal(t, 10, decoded.Size)
		require.Len(t, decoded.Members, 2)

		members, ok := raw["members"].([]any)
		require.True(t, ok)
		require.Len(t, members, 2)
		for _, item := range members {
			m := item.(map[string]any)
			assert.NotContains(t, m, "clientSecret")
			assert.NotContains(t, m, "clientSecretEncrypted")
		}
		database.AssertExpectations(t)
	})

	t.Run("honors explicit page and size up to 200 and falls back on out-of-range values", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			query    string
			wantPage int
			wantSize int
		}{
			{query: "?page=2&size=25", wantPage: 2, wantSize: 25},
			{query: "?page=3&size=200", wantPage: 3, wantSize: 200},
			{query: "?page=0&size=201", wantPage: 1, wantSize: 10},
			{query: "?page=-1&size=-5", wantPage: 1, wantSize: 10},
			{query: "?page=abc&size=xyz", wantPage: 1, wantSize: 10},
		}
		for _, tc := range cases {
			database := datamocks.NewDatabase(t)
			group := &record.Group{ID: 7, GroupIdentifier: "ops"}
			database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(group, nil).Once()
			database.On("GetGroupClientMembersPaginated", mock.Anything, (*sql.Tx)(nil), int64(7), tc.wantPage, tc.wantSize).
				Return(nil, 0, nil).Once()

			req := withPathValue(httptest.NewRequest(http.MethodGet, "/api/v1/admin/groups/7/client-members"+tc.query, nil), "id", "7")
			rr := httptest.NewRecorder()
			HandleGroupClientMembersGet(database).ServeHTTP(rr, req)

			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			var body struct {
				Members []json.RawMessage `json:"members"`
				Total   int               `json:"total"`
				Page    int               `json:"page"`
				Size    int               `json:"size"`
			}
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
			assert.NotNil(t, body.Members)
			assert.Empty(t, body.Members)
			assert.Equal(t, tc.wantPage, body.Page)
			assert.Equal(t, tc.wantSize, body.Size)
			database.AssertExpectations(t)
		}
	})

	t.Run("missing or invalid group id returns 400", func(t *testing.T) {
		t.Parallel()
		for _, id := range []string{"", "bad"} {
			database := datamocks.NewDatabase(t)
			req := withPathValue(httptest.NewRequest(http.MethodGet, "/api/v1/admin/groups/"+id+"/client-members", nil), "id", id)
			rr := httptest.NewRecorder()
			HandleGroupClientMembersGet(database).ServeHTTP(rr, req)
			assert.Equal(t, http.StatusBadRequest, rr.Code)
			database.AssertExpectations(t)
		}
	})

	t.Run("unknown group returns 404", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(99)).Return(nil, nil).Once()

		req := withPathValue(httptest.NewRequest(http.MethodGet, "/api/v1/admin/groups/99/client-members", nil), "id", "99")
		rr := httptest.NewRecorder()
		HandleGroupClientMembersGet(database).ServeHTTP(rr, req)

		assert.Equal(t, http.StatusNotFound, rr.Code)
		database.AssertExpectations(t)
	})

	t.Run("database error returns 500", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		group := &record.Group{ID: 7, GroupIdentifier: "ops"}
		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(group, nil).Once()
		database.On("GetGroupClientMembersPaginated", mock.Anything, (*sql.Tx)(nil), int64(7), 1, 10).
			Return(nil, 0, errors.New("db down")).Once()

		req := withPathValue(httptest.NewRequest(http.MethodGet, "/api/v1/admin/groups/7/client-members", nil), "id", "7")
		rr := httptest.NewRecorder()
		HandleGroupClientMembersGet(database).ServeHTTP(rr, req)

		assert.Equal(t, http.StatusInternalServerError, rr.Code)
		database.AssertExpectations(t)
	})
}

var groupClientMembersTx = &sql.Tx{}

func TestHandleGroupClientMemberAddPost(t *testing.T) {
	t.Parallel()

	t.Run("missing or invalid group id returns 400", func(t *testing.T) {
		t.Parallel()
		for _, id := range []string{"", "bad"} {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			req := withPathValue(httptest.NewRequest(http.MethodPost, "/api/v1/admin/groups/"+id+"/client-members", strings.NewReader(`{"clientId":58}`)), "id", id)
			rr := httptest.NewRecorder()
			HandleGroupClientMemberAddPost(database, auditLogger).ServeHTTP(rr, req)
			assert.Equal(t, http.StatusBadRequest, rr.Code)
			database.AssertExpectations(t)
		}
	})

	t.Run("malformed JSON body returns 400 INVALID_REQUEST_BODY", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		req := withPathValue(httptest.NewRequest(http.MethodPost, "/api/v1/admin/groups/8/client-members", strings.NewReader("{bad")), "id", "8")
		rr := httptest.NewRecorder()
		HandleGroupClientMemberAddPost(database, auditLogger).ServeHTTP(rr, req)
		assert.Equal(t, http.StatusBadRequest, rr.Code)
		code, _ := decodeErrorEnvelope(t, rr)
		assert.Equal(t, "INVALID_REQUEST_BODY", code)
		database.AssertExpectations(t)
	})

	t.Run("missing group or client returns 404", func(t *testing.T) {
		t.Parallel()
		t.Run("missing group", func(t *testing.T) {
			t.Parallel()
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(8)).Return(nil, nil).Once()
			req := membershipRequest(http.MethodPost, "/api/v1/admin/groups/8/client-members", `{"clientId":58}`, "authserver:manage", map[string]string{"id": "8"})
			rr := httptest.NewRecorder()
			HandleGroupClientMemberAddPost(database, auditLogger).ServeHTTP(rr, req)
			assert.Equal(t, http.StatusNotFound, rr.Code)
			database.AssertExpectations(t)
		})
		t.Run("missing client", func(t *testing.T) {
			t.Parallel()
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(8)).Return(&record.Group{ID: 8, GroupIdentifier: "ops"}, nil).Once()
			database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(58)).Return(nil, nil).Once()
			req := membershipRequest(http.MethodPost, "/api/v1/admin/groups/8/client-members", `{"clientId":58}`, "authserver:manage", map[string]string{"id": "8"})
			rr := httptest.NewRecorder()
			HandleGroupClientMemberAddPost(database, auditLogger).ServeHTTP(rr, req)
			assert.Equal(t, http.StatusNotFound, rr.Code)
			database.AssertExpectations(t)
		})
	})

	t.Run("already a member pre-tx returns 400 handler.group_client_member.already_member", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(8)).Return(&record.Group{ID: 8, GroupIdentifier: "ops"}, nil).Once()
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(58)).Return(&record.Client{ID: 58, ClientIdentifier: "svc"}, nil).Once()
		database.On("GetClientGroupByClientIDAndGroupID", mock.Anything, (*sql.Tx)(nil), int64(58), int64(8)).
			Return(&record.ClientGroup{ID: 11, ClientID: 58, GroupID: 8}, nil).Once()

		req := membershipRequest(http.MethodPost, "/api/v1/admin/groups/8/client-members", `{"clientId":58}`, "authserver:manage-clients", map[string]string{"id": "8"})
		rr := httptest.NewRecorder()
		HandleGroupClientMemberAddPost(database, auditLogger).ServeHTTP(rr, req)

		assert.Equal(t, http.StatusBadRequest, rr.Code)
		code, _ := decodeErrorEnvelope(t, rr)
		assert.Equal(t, i18n.ErrCodeGroupClientMemberAlreadyMember, code)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		database.AssertExpectations(t)
	})

	t.Run("unique violation on insert answers 400 handler.group_client_member.already_member without audit", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		group := &record.Group{ID: 8, GroupIdentifier: "ops"}
		client := &record.Client{ID: 58, ClientIdentifier: "svc"}
		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(8)).Return(group, nil).Once()
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(58)).Return(client, nil).Once()
		database.On("GetClientGroupByClientIDAndGroupID", mock.Anything, (*sql.Tx)(nil), int64(58), int64(8)).Return(nil, nil).Once()

		stub := datamocks.ExpectRunInTransaction(database, groupClientMembersTx)
		expectAdministratorsLock(database, groupClientMembersTx)
		database.On("GetGroupByID", mock.Anything, groupClientMembersTx, int64(8)).Return(group, nil).Once()
		database.On("GetClientByID", mock.Anything, groupClientMembersTx, int64(58)).Return(client, nil).Once()
		database.On("GetClientGroupByClientIDAndGroupID", mock.Anything, groupClientMembersTx, int64(58), int64(8)).Return(nil, nil).Once()
		database.On("CreateClientGroup", mock.Anything, groupClientMembersTx, mock.Anything).Return(data.ErrUniqueViolation).Once()

		req := membershipRequest(http.MethodPost, "/api/v1/admin/groups/8/client-members", `{"clientId":58}`, "authserver:manage", map[string]string{"id": "8"})
		rr := httptest.NewRecorder()
		HandleGroupClientMemberAddPost(database, auditLogger).ServeHTTP(rr, req)

		assert.Equal(t, http.StatusBadRequest, rr.Code)
		code, _ := decodeErrorEnvelope(t, rr)
		assert.Equal(t, i18n.ErrCodeGroupClientMemberAlreadyMember, code)
		require.Error(t, stub.BodyErr)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		database.AssertExpectations(t)
	})

	t.Run("adds public client with flow off, returns 201 and audits client_added_to_group", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		group := &record.Group{ID: 8, GroupIdentifier: "ops"}
		client := &record.Client{ID: 58, ClientIdentifier: "public-app", IsPublic: true, ClientCredentialsEnabled: false}
		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(8)).Return(group, nil).Once()
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(58)).Return(client, nil).Once()
		database.On("GetClientGroupByClientIDAndGroupID", mock.Anything, (*sql.Tx)(nil), int64(58), int64(8)).Return(nil, nil).Once()

		datamocks.ExpectRunInTransaction(database, groupClientMembersTx)
		expectAdministratorsLock(database, groupClientMembersTx)
		database.On("GetGroupByID", mock.Anything, groupClientMembersTx, int64(8)).Return(group, nil).Once()
		database.On("GetClientByID", mock.Anything, groupClientMembersTx, int64(58)).Return(client, nil).Once()
		database.On("GetClientGroupByClientIDAndGroupID", mock.Anything, groupClientMembersTx, int64(58), int64(8)).Return(nil, nil).Once()
		database.On("CreateClientGroup", mock.Anything, groupClientMembersTx, mock.MatchedBy(func(cg *record.ClientGroup) bool {
			return cg.ClientID == 58 && cg.GroupID == 8
		})).Return(nil).Once()
		database.On("GetGroupPermissionsByGroupIDs", mock.Anything, groupClientMembersTx, []int64{8}).Return([]record.GroupPermission{}, nil).Once()
		database.On("GetGroupRolesByGroupIDs", mock.Anything, groupClientMembersTx, []int64{8}).Return([]record.GroupRole{}, nil).Once()

		records := recordLoggedEvents(auditLogger)

		req := membershipRequest(http.MethodPost, "/api/v1/admin/groups/8/client-members", `{"clientId":58}`, "authserver:manage", map[string]string{"id": "8"})
		rr := httptest.NewRecorder()
		HandleGroupClientMemberAddPost(database, auditLogger).ServeHTTP(rr, req)

		require.Equal(t, http.StatusCreated, rr.Code, rr.Body.String())
		var resp api.SuccessResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		assert.True(t, resp.Success)
		require.Len(t, *records, 1)
		assert.Equal(t, audit.EventClientAddedToGroup, (*records)[0].event)
		assert.Equal(t, map[string]interface{}{
			"client_id":      int64(58),
			"group_id":       int64(8),
			"logged_in_user": grantCaller,
		}, (*records)[0].details)
		database.AssertExpectations(t)
	})
}

func TestHandleGroupClientMemberDelete(t *testing.T) {
	t.Parallel()

	t.Run("missing or invalid ids return 400", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct{ groupID, clientID string }{
			{"", "58"}, {"bad", "58"}, {"8", ""}, {"8", "bad"},
		} {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			req := httptest.NewRequest(http.MethodDelete, "/api/v1/admin/groups/8/client-members/58", nil)
			req.SetPathValue("id", tc.groupID)
			req.SetPathValue("clientId", tc.clientID)
			rr := httptest.NewRecorder()
			HandleGroupClientMemberDelete(database, auditLogger).ServeHTTP(rr, req)
			assert.Equal(t, http.StatusBadRequest, rr.Code)
			database.AssertExpectations(t)
		}
	})

	t.Run("not a member pre-tx returns 400 handler.group_client_member.not_member", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(8)).Return(&record.Group{ID: 8, GroupIdentifier: "ops"}, nil).Once()
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(58)).Return(&record.Client{ID: 58, ClientIdentifier: "svc"}, nil).Once()
		database.On("GetClientGroupByClientIDAndGroupID", mock.Anything, (*sql.Tx)(nil), int64(58), int64(8)).Return(nil, nil).Once()

		req := membershipRequest(http.MethodDelete, "/api/v1/admin/groups/8/client-members/58", "", "authserver:manage-clients",
			map[string]string{"id": "8", "clientId": "58"})
		rr := httptest.NewRecorder()
		HandleGroupClientMemberDelete(database, auditLogger).ServeHTTP(rr, req)

		assert.Equal(t, http.StatusBadRequest, rr.Code)
		code, _ := decodeErrorEnvelope(t, rr)
		assert.Equal(t, i18n.ErrCodeGroupClientMemberNotMember, code)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		database.AssertExpectations(t)
	})

	t.Run("removing a client from an administrative group holding manage does not invoke last-administrator guard", func(t *testing.T) {
		t.Parallel()
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		group := &record.Group{ID: administrativeGroupID, GroupIdentifier: "admins"}
		client := &record.Client{ID: 58, ClientIdentifier: "svc"}
		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), administrativeGroupID).Return(group, nil).Once()
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(58)).Return(client, nil).Once()
		database.On("GetClientGroupByClientIDAndGroupID", mock.Anything, (*sql.Tx)(nil), int64(58), administrativeGroupID).
			Return(&record.ClientGroup{ID: 11, ClientID: 58, GroupID: administrativeGroupID}, nil).Once()

		datamocks.ExpectRunInTransaction(database, groupClientMembersTx)
		expectAdministratorsLock(database, groupClientMembersTx)
		database.On("GetClientGroupByClientIDAndGroupID", mock.Anything, groupClientMembersTx, int64(58), administrativeGroupID).
			Return(&record.ClientGroup{ID: 11, ClientID: 58, GroupID: administrativeGroupID}, nil).Once()
		database.On("DeleteClientGroup", mock.Anything, groupClientMembersTx, int64(11)).Return(nil).Once()
		expectGroupPermissionsOn(database, groupClientMembersTx, administrativeGroupID)
		expectAuthServerPermissionsOn(database, groupClientMembersTx)

		records := recordLoggedEvents(auditLogger)

		req := membershipRequest(http.MethodDelete, "/api/v1/admin/groups/7/client-members/58", "", "authserver:manage",
			map[string]string{"id": "7", "clientId": "58"})
		rr := httptest.NewRecorder()
		HandleGroupClientMemberDelete(database, auditLogger).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assertNotAttemptedOnClientDatabase(t, database, "CountEnabledUsersHoldingPermission")
		assert.Equal(t, []string{audit.EventClientRemovedFromGroup, audit.EventAdministrativePermissionChanged}, eventNames(*records))
		assert.Equal(t, map[string]interface{}{
			"change":                 "revoked",
			"target_kind":            "client",
			"target_id":              int64(58),
			"group_id":               administrativeGroupID,
			"permission_identifiers": []string{"authserver:manage"},
			"logged_in_user":         grantCaller,
		}, (*records)[1].details)
		database.AssertExpectations(t)
	})
}
