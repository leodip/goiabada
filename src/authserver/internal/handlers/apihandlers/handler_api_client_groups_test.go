package apihandlers

import (
	"database/sql"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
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
