package apihandlers

import (
	"database/sql"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestHandleLookupResourcesGet_SortsByIdentifierAndAnswersExactFields(t *testing.T) {
	t.Parallel()

	database := datamocks.NewDatabase(t)
	database.On("GetAllResources", mock.Anything, (*sql.Tx)(nil)).Return([]record.Resource{
		{ID: 30, ResourceIdentifier: "zebra-api", Description: "Zebra API"},
		{ID: 1, ResourceIdentifier: builtin.AuthServerResourceIdentifier, Description: "Goiabada"},
		{ID: 20, ResourceIdentifier: "alpha-api", Description: "Alpha API"},
	}, nil).Once()

	req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/lookups/resources", nil)
	rr := httptest.NewRecorder()
	HandleLookupResourcesGet(database).ServeHTTP(rr, req)

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())

	var body map[string]any
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
	assert.Equal(t, []string{"resources"}, slices.Sorted(maps.Keys(body)))

	rawItems, ok := body["resources"].([]any)
	require.True(t, ok)
	require.Len(t, rawItems, 3)

	want := []map[string]any{
		{"id": float64(20), "resourceIdentifier": "alpha-api", "description": "Alpha API"},
		{"id": float64(1), "resourceIdentifier": builtin.AuthServerResourceIdentifier, "description": "Goiabada"},
		{"id": float64(30), "resourceIdentifier": "zebra-api", "description": "Zebra API"},
	}
	for i, item := range rawItems {
		entry, isMap := item.(map[string]any)
		require.True(t, isMap)
		assert.Equal(t, want[i], entry)
	}
	database.AssertExpectations(t)
}

func TestHandleLookupResourcePermissionsGet_SortsByIdentifierAndEmptyForUnknown(t *testing.T) {
	t.Parallel()

	t.Run("sorts by permissionIdentifier with exact fields", func(t *testing.T) {
		t.Parallel()

		database := datamocks.NewDatabase(t)
		database.On("GetPermissionsByResourceID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return([]record.Permission{
			{ID: 300, PermissionIdentifier: "write", Description: "Write items", ResourceID: 7},
			{ID: 100, PermissionIdentifier: "admin", Description: "Administer items", ResourceID: 7},
			{ID: 200, PermissionIdentifier: "read", Description: "Read items", ResourceID: 7},
		}, nil).Once()

		req := withPathValue(httptest.NewRequest(http.MethodGet, "/api/v1/admin/lookups/resources/7/permissions", nil), "id", "7")
		rr := httptest.NewRecorder()
		HandleLookupResourcePermissionsGet(database).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())

		var body map[string]any
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
		assert.Equal(t, []string{"permissions"}, slices.Sorted(maps.Keys(body)))

		rawItems, ok := body["permissions"].([]any)
		require.True(t, ok)
		require.Len(t, rawItems, 3)

		want := []map[string]any{
			{"id": float64(100), "permissionIdentifier": "admin", "description": "Administer items"},
			{"id": float64(200), "permissionIdentifier": "read", "description": "Read items"},
			{"id": float64(300), "permissionIdentifier": "write", "description": "Write items"},
		}
		for i, item := range rawItems {
			entry, isMap := item.(map[string]any)
			require.True(t, isMap)
			assert.Equal(t, want[i], entry)
		}
		database.AssertExpectations(t)
	})

	t.Run("unknown resource answers an empty list", func(t *testing.T) {
		t.Parallel()

		database := datamocks.NewDatabase(t)
		database.On("GetPermissionsByResourceID", mock.Anything, (*sql.Tx)(nil), int64(99999)).Return(nil, nil).Once()

		req := withPathValue(httptest.NewRequest(http.MethodGet, "/api/v1/admin/lookups/resources/99999/permissions", nil), "id", "99999")
		rr := httptest.NewRecorder()
		HandleLookupResourcePermissionsGet(database).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assert.JSONEq(t, `{"permissions":[]}`, rr.Body.String())
		database.AssertExpectations(t)
	})

	t.Run("malformed resource id returns 400 VALIDATION_ERROR", func(t *testing.T) {
		t.Parallel()

		database := datamocks.NewDatabase(t)
		req := withPathValue(httptest.NewRequest(http.MethodGet, "/api/v1/admin/lookups/resources/abc/permissions", nil), "id", "abc")
		rr := httptest.NewRecorder()
		HandleLookupResourcePermissionsGet(database).ServeHTTP(rr, req)

		require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
		assert.Equal(t, "VALIDATION_ERROR", errResp.ErrorCode)
		assert.Equal(t, "Invalid resource ID format", errResp.ErrorDescription)
		database.AssertExpectations(t)
	})

	t.Run("missing resource id returns 400 VALIDATION_ERROR", func(t *testing.T) {
		t.Parallel()

		database := datamocks.NewDatabase(t)
		req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/lookups/resources//permissions", nil)
		rr := httptest.NewRecorder()
		HandleLookupResourcePermissionsGet(database).ServeHTTP(rr, req)

		require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
		assert.Equal(t, "VALIDATION_ERROR", errResp.ErrorCode)
		assert.Equal(t, "Resource ID is required", errResp.ErrorDescription)
		database.AssertExpectations(t)
	})
}

func TestHandleLookupClientsGet_SortsByIdentifierAndMarksConsoleClient(t *testing.T) {
	t.Parallel()

	database := datamocks.NewDatabase(t)
	database.On("GetAllClients", mock.Anything, (*sql.Tx)(nil)).Return([]record.Client{
		{ID: 3, ClientIdentifier: "z-app", Description: "Z App", WebsiteURL: "https://z.example"},
		{ID: 1, ClientIdentifier: builtin.AdminConsoleClientIdentifier, Description: "Admin console"},
		{ID: 2, ClientIdentifier: "a-app", Description: "A App", WebsiteURL: "https://a.example"},
	}, nil).Once()

	req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/lookups/clients", nil)
	rr := httptest.NewRecorder()
	HandleLookupClientsGet(database).ServeHTTP(rr, req)

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())

	var body map[string]any
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
	assert.Equal(t, []string{"clients"}, slices.Sorted(maps.Keys(body)))

	rawItems, ok := body["clients"].([]any)
	require.True(t, ok)
	require.Len(t, rawItems, 3)

	want := []map[string]any{
		{"id": float64(2), "clientIdentifier": "a-app", "description": "A App", "isSystemLevelClient": false},
		{"id": float64(1), "clientIdentifier": builtin.AdminConsoleClientIdentifier, "description": "Admin console", "isSystemLevelClient": true},
		{"id": float64(3), "clientIdentifier": "z-app", "description": "Z App", "isSystemLevelClient": false},
	}
	for i, item := range rawItems {
		entry, isMap := item.(map[string]any)
		require.True(t, isMap)
		assert.Equal(t, want[i], entry)
	}
	database.AssertExpectations(t)
}

func TestHandleLookupBrandsGet_SortsByNameAndMarksDefault(t *testing.T) {
	t.Parallel()

	t.Run("sorts by name and marks default brand", func(t *testing.T) {
		t.Parallel()

		database := datamocks.NewDatabase(t)
		database.On("GetAllBrands", mock.Anything, (*sql.Tx)(nil)).Return([]record.Brand{
			{ID: 30, Name: "Zeta", Theme: "plum"},
			{ID: 10, Name: "Alpha", Theme: "guava"},
			{ID: 20, Name: "Middle", Theme: "slate"},
		}, nil).Once()
		database.On("GetDefaultBrand", mock.Anything, (*sql.Tx)(nil)).Return(&record.Brand{ID: 20, Name: "Middle"}, nil).Once()

		req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/lookups/brands", nil)
		rr := httptest.NewRecorder()
		HandleLookupBrandsGet(database).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())

		var body map[string]any
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
		assert.Equal(t, []string{"brands"}, slices.Sorted(maps.Keys(body)))

		rawItems, ok := body["brands"].([]any)
		require.True(t, ok)
		require.Len(t, rawItems, 3)

		want := []map[string]any{
			{"id": float64(10), "name": "Alpha", "isDefault": false},
			{"id": float64(20), "name": "Middle", "isDefault": true},
			{"id": float64(30), "name": "Zeta", "isDefault": false},
		}
		for i, item := range rawItems {
			entry, isMap := item.(map[string]any)
			require.True(t, isMap)
			assert.Equal(t, want[i], entry)
		}
		database.AssertExpectations(t)
	})

	t.Run("no default brand marks every entry false", func(t *testing.T) {
		t.Parallel()

		database := datamocks.NewDatabase(t)
		database.On("GetAllBrands", mock.Anything, (*sql.Tx)(nil)).Return([]record.Brand{
			{ID: 2, Name: "Bravo"},
			{ID: 1, Name: "Alpha"},
		}, nil).Once()
		database.On("GetDefaultBrand", mock.Anything, (*sql.Tx)(nil)).Return(nil, nil).Once()

		req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/lookups/brands", nil)
		rr := httptest.NewRecorder()
		HandleLookupBrandsGet(database).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())

		var body map[string]any
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
		rawItems, ok := body["brands"].([]any)
		require.True(t, ok)
		require.Len(t, rawItems, 2)
		assert.Equal(t, map[string]any{"id": float64(1), "name": "Alpha", "isDefault": false}, rawItems[0])
		assert.Equal(t, map[string]any{"id": float64(2), "name": "Bravo", "isDefault": false}, rawItems[1])
		database.AssertExpectations(t)
	})
}

func TestHandleLookupGroupsGet_SortsByIdentifierAndAnswersExactFields(t *testing.T) {
	t.Parallel()

	t.Run("sorts by groupIdentifier and omits settings, counts, and timestamps", func(t *testing.T) {
		t.Parallel()

		database := datamocks.NewDatabase(t)
		database.On("GetAllGroups", mock.Anything, (*sql.Tx)(nil)).Return([]record.Group{
			{ID: 30, GroupIdentifier: "zebra-team", Description: "Zebra team", IncludeInIDToken: true, IncludeInAccessToken: true},
			{ID: 10, GroupIdentifier: "alpha-team", Description: "Alpha team", IncludeInIDToken: true},
			{ID: 20, GroupIdentifier: "middle-team", Description: "Middle team"},
		}, nil).Once()

		req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/lookups/groups", nil)
		rr := httptest.NewRecorder()
		HandleLookupGroupsGet(database).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())

		var body map[string]any
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
		assert.Equal(t, []string{"groups"}, slices.Sorted(maps.Keys(body)))

		rawItems, ok := body["groups"].([]any)
		require.True(t, ok)
		require.Len(t, rawItems, 3)

		want := []map[string]any{
			{"id": float64(10), "groupIdentifier": "alpha-team", "description": "Alpha team"},
			{"id": float64(20), "groupIdentifier": "middle-team", "description": "Middle team"},
			{"id": float64(30), "groupIdentifier": "zebra-team", "description": "Zebra team"},
		}
		for i, item := range rawItems {
			entry, isMap := item.(map[string]any)
			require.True(t, isMap)
			assert.Equal(t, want[i], entry)
		}
		database.AssertExpectations(t)
	})

	t.Run("empty list marshals as empty JSON array", func(t *testing.T) {
		t.Parallel()

		database := datamocks.NewDatabase(t)
		database.On("GetAllGroups", mock.Anything, (*sql.Tx)(nil)).Return(nil, nil).Once()

		req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/lookups/groups", nil)
		rr := httptest.NewRecorder()
		HandleLookupGroupsGet(database).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assert.JSONEq(t, `{"groups":[]}`, rr.Body.String())
		database.AssertExpectations(t)
	})
}
