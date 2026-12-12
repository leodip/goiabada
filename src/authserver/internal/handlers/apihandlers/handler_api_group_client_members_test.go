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

	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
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
