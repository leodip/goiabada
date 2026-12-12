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
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestHandleUserPermissionsGet(t *testing.T) {
	t.Run("batches resources once across shared and distinct resource IDs", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		ordersRes := record.Resource{ID: 10, ResourceIdentifier: "orders-api", Description: "Orders API"}
		blogRes := record.Resource{ID: 20, ResourceIdentifier: "blog-api", Description: "Blog API"}
		resourcesByID := map[int64]record.Resource{
			ordersRes.ID: ordersRes,
			blogRes.ID:   blogRes,
		}

		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(5)).
			Return(&record.User{ID: 5, Email: "ana@example.com"}, nil).Once()
		database.On("UserLoadPermissions", mock.Anything, (*sql.Tx)(nil), mock.Anything).
			Run(func(args mock.Arguments) {
				args.Get(2).(*record.User).Permissions = []record.Permission{
					{ID: 101, PermissionIdentifier: "read", Description: "Read orders", ResourceID: ordersRes.ID},
					{ID: 102, PermissionIdentifier: "write", Description: "Write orders", ResourceID: ordersRes.ID},
					{ID: 103, PermissionIdentifier: "publish", Description: "Publish posts", ResourceID: blogRes.ID},
				}
			}).Return(nil).Once()
		database.On("PermissionsLoadResources", mock.Anything, (*sql.Tx)(nil), mock.MatchedBy(func(perms []record.Permission) bool {
			return len(perms) == 3 &&
				perms[0].ID == 101 && perms[0].ResourceID == ordersRes.ID &&
				perms[1].ID == 102 && perms[1].ResourceID == ordersRes.ID &&
				perms[2].ID == 103 && perms[2].ResourceID == blogRes.ID
		})).Run(func(args mock.Arguments) {
			perms := args.Get(2).([]record.Permission)
			for i := range perms {
				perms[i].Resource = resourcesByID[perms[i].ResourceID]
			}
		}).Return(nil).Once()

		req := withPathValue(httptest.NewRequest(http.MethodGet, "/api/v1/admin/users/5/permissions", nil), "id", "5")
		rr := httptest.NewRecorder()
		HandleUserPermissionsGet(database).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		var resp api.GetUserPermissionsResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		assert.Equal(t, int64(5), resp.User.ID)
		assert.Equal(t, "ana@example.com", resp.User.Email)
		require.Len(t, resp.Permissions, 3)

		assert.Equal(t, int64(101), resp.Permissions[0].ID)
		assert.Equal(t, "read", resp.Permissions[0].PermissionIdentifier)
		assert.Equal(t, "Read orders", resp.Permissions[0].Description)
		assert.Equal(t, ordersRes.ID, resp.Permissions[0].ResourceID)
		assert.Equal(t, "orders-api", resp.Permissions[0].Resource.ResourceIdentifier)
		assert.Equal(t, "Orders API", resp.Permissions[0].Resource.Description)

		assert.Equal(t, int64(102), resp.Permissions[1].ID)
		assert.Equal(t, "write", resp.Permissions[1].PermissionIdentifier)
		assert.Equal(t, "Write orders", resp.Permissions[1].Description)
		assert.Equal(t, ordersRes.ID, resp.Permissions[1].ResourceID)
		assert.Equal(t, "orders-api", resp.Permissions[1].Resource.ResourceIdentifier)
		assert.Equal(t, "Orders API", resp.Permissions[1].Resource.Description)

		assert.Equal(t, int64(103), resp.Permissions[2].ID)
		assert.Equal(t, "publish", resp.Permissions[2].PermissionIdentifier)
		assert.Equal(t, "Publish posts", resp.Permissions[2].Description)
		assert.Equal(t, blogRes.ID, resp.Permissions[2].ResourceID)
		assert.Equal(t, "blog-api", resp.Permissions[2].Resource.ResourceIdentifier)
		assert.Equal(t, "Blog API", resp.Permissions[2].Resource.Description)

		database.AssertNotCalled(t, "GetResourceByID", mock.Anything, mock.Anything, mock.Anything)
		database.AssertExpectations(t)
	})

	t.Run("returns 500 without partial response when loading resources fails", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(5)).
			Return(&record.User{ID: 5, Email: "ana@example.com"}, nil).Once()
		database.On("UserLoadPermissions", mock.Anything, (*sql.Tx)(nil), mock.Anything).
			Run(func(args mock.Arguments) {
				args.Get(2).(*record.User).Permissions = []record.Permission{
					{ID: 101, PermissionIdentifier: "read", ResourceID: 10},
					{ID: 103, PermissionIdentifier: "publish", ResourceID: 20},
				}
			}).Return(nil).Once()
		database.On("PermissionsLoadResources", mock.Anything, (*sql.Tx)(nil), mock.Anything).
			Return(errors.New("resource batch read failed")).Once()

		capture := logtest.CaptureSlog(t)
		req := withPathValue(httptest.NewRequest(http.MethodGet, "/api/v1/admin/users/5/permissions", nil), "id", "5")
		rr := httptest.NewRecorder()
		HandleUserPermissionsGet(database).ServeHTTP(rr, req)

		require.Equal(t, http.StatusInternalServerError, rr.Code)
		rawBody := append([]byte(nil), rr.Body.Bytes()...)
		code, _ := decodeErrorEnvelope(t, rr)
		assert.Equal(t, "INTERNAL_SERVER_ERROR", code)
		var raw map[string]any
		require.NoError(t, json.Unmarshal(rawBody, &raw))
		assert.NotContains(t, raw, "permissions")
		assert.NotContains(t, raw, "user")
		assert.NotEmpty(t, capture.Records())
		database.AssertNotCalled(t, "GetResourceByID", mock.Anything, mock.Anything, mock.Anything)
		database.AssertExpectations(t)
	})

	t.Run("skips resource batch lookup when user has no direct permissions", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(5)).
			Return(&record.User{ID: 5, Email: "ana@example.com"}, nil).Once()
		database.On("UserLoadPermissions", mock.Anything, (*sql.Tx)(nil), mock.Anything).
			Return(nil).Once()

		req := withPathValue(httptest.NewRequest(http.MethodGet, "/api/v1/admin/users/5/permissions", nil), "id", "5")
		rr := httptest.NewRecorder()
		HandleUserPermissionsGet(database).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		var resp api.GetUserPermissionsResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		assert.Equal(t, int64(5), resp.User.ID)
		assert.Empty(t, resp.Permissions)
		database.AssertNotCalled(t, "PermissionsLoadResources", mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "GetResourceByID", mock.Anything, mock.Anything, mock.Anything)
		database.AssertExpectations(t)
	})
}
