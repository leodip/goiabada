package apiclient

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/leodip/goiabada/core/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const roleBodyFields = `
	"id": 9,
	"createdAt": "2026-03-04T05:06:07Z",
	"updatedAt": null,
	"roleIdentifier": "order-managers",
	"description": "Manage customer orders",
	"userCount": 4,
	"groupCount": 2,
	"clientCount": 1`

func TestAuthServerClient_GetRoleByIDDecodesEveryFieldTheRolePagesBind(t *testing.T) {
	client, recorded := serves(t, `{"role":{`+roleBodyFields+`}}`)

	role, err := client.GetRoleByID(context.Background(), "an-access-token", 9)
	require.NoError(t, err)
	require.NotNil(t, role)

	gotPath, gotAuthorization := recorded()
	assert.Equal(t, "/api/v1/admin/roles/9", gotPath)
	assert.Equal(t, "Bearer an-access-token", gotAuthorization)

	assert.Equal(t, int64(9), role.ID)
	assert.Equal(t, "order-managers", role.RoleIdentifier)
	assert.Equal(t, "Manage customer orders", role.Description)
	assert.Equal(t, 4, role.UserCount)
	assert.Equal(t, 2, role.GroupCount)
	assert.Equal(t, 1, role.ClientCount)

	require.NotNil(t, role.CreatedAt)
	assert.Equal(t, time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC), role.CreatedAt.UTC())
	assert.Nil(t, role.UpdatedAt)
}

func TestAuthServerClient_GetAllRolesDecodesEachRowsFields(t *testing.T) {
	client, recorded := serves(t, `{"roles":[{`+roleBodyFields+`},`+
		`{"id":10,"roleIdentifier":"billing-viewers","description":"View invoices","userCount":0,"groupCount":1,"clientCount":0}]}`)

	roles, err := client.GetAllRoles(context.Background(), "an-access-token")
	require.NoError(t, err)

	gotPath, _ := recorded()
	assert.Equal(t, "/api/v1/admin/roles", gotPath)

	require.Len(t, roles, 2)
	assert.Equal(t, "order-managers", roles[0].RoleIdentifier)
	assert.Equal(t, 4, roles[0].UserCount)
	assert.Equal(t, 2, roles[0].GroupCount)
	assert.Equal(t, 1, roles[0].ClientCount)
	assert.Equal(t, int64(10), roles[1].ID)
	assert.Equal(t, "billing-viewers", roles[1].RoleIdentifier)
	assert.Equal(t, "View invoices", roles[1].Description)
	assert.Equal(t, 0, roles[1].UserCount)
	assert.Equal(t, 1, roles[1].GroupCount)
	assert.Equal(t, 0, roles[1].ClientCount)
}

func TestAuthServerClient_CreateAndUpdateRoleReturnTheSavedRole(t *testing.T) {
	t.Run("create", func(t *testing.T) {
		client, recorded := servesStatus(t, http.StatusCreated, `{"role":{`+roleBodyFields+`}}`)

		role, err := client.CreateRole(context.Background(), "an-access-token", &api.CreateRoleRequest{
			RoleIdentifier: "order-managers",
			Description:    "Manage customer orders",
		})
		require.NoError(t, err)
		require.NotNil(t, role)

		gotPath, _ := recorded()
		assert.Equal(t, "/api/v1/admin/roles", gotPath)
		assert.Equal(t, int64(9), role.ID)
		assert.Equal(t, "order-managers", role.RoleIdentifier)
	})

	t.Run("update", func(t *testing.T) {
		client, recorded := serves(t, `{"role":{`+roleBodyFields+`}}`)

		role, err := client.UpdateRole(context.Background(), "an-access-token", 9, &api.UpdateRoleRequest{
			RoleIdentifier: "order-managers",
			Description:    "Manage customer orders",
		})
		require.NoError(t, err)
		require.NotNil(t, role)

		gotPath, _ := recorded()
		assert.Equal(t, "/api/v1/admin/roles/9", gotPath)
		assert.Equal(t, int64(9), role.ID)
		assert.Equal(t, "order-managers", role.RoleIdentifier)
	})
}

// On the real wire path, a 409 ROLE_HOLDERS_CHANGED answer carries the role's current direct holder
// counts in its error envelope. A count of zero must arrive as a non-nil pointer to 0, distinct
// from an omitted count arriving as nil.
func TestAuthServerClient_RoleHoldersChangedKeepsZeroDistinctFromAbsent(t *testing.T) {
	t.Run("zero and non-zero counts arrive as non-nil pointers", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, http.MethodDelete, r.Method)
			assert.Equal(t, "/api/v1/admin/roles/9", r.URL.Path)
			assert.Equal(t, "expectedUserCount=1&expectedGroupCount=0&expectedClientCount=2", r.URL.RawQuery)

			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"error_code":"ROLE_HOLDERS_CHANGED","error_description":"Holders changed.","userCount":0,"groupCount":3,"clientCount":0}`))
		}))
		t.Cleanup(server.Close)

		client := NewAuthServerClient(server.URL, nil, nil)
		err := client.DeleteRole(context.Background(), "an-access-token", 9, 1, 0, 2)
		require.Error(t, err)

		var apiErr *APIError
		require.ErrorAs(t, err, &apiErr)
		assert.Equal(t, http.StatusConflict, apiErr.StatusCode)
		assert.Equal(t, "ROLE_HOLDERS_CHANGED", apiErr.Code)
		assert.Equal(t, "Holders changed.", apiErr.Message)
		require.NotNil(t, apiErr.UserCount, "an explicit 0 userCount must be non-nil")
		assert.Equal(t, 0, *apiErr.UserCount)
		require.NotNil(t, apiErr.GroupCount, "groupCount must be non-nil")
		assert.Equal(t, 3, *apiErr.GroupCount)
		require.NotNil(t, apiErr.ClientCount, "an explicit 0 clientCount must be non-nil")
		assert.Equal(t, 0, *apiErr.ClientCount)
	})

	t.Run("omitted counts arrive as nil", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"error_code":"ROLE_HOLDERS_CHANGED","error_description":"Holders changed."}`))
		}))
		t.Cleanup(server.Close)

		client := NewAuthServerClient(server.URL, nil, nil)
		err := client.DeleteRole(context.Background(), "an-access-token", 9, 1, 0, 2)
		require.Error(t, err)

		var apiErr *APIError
		require.ErrorAs(t, err, &apiErr)
		assert.Equal(t, "ROLE_HOLDERS_CHANGED", apiErr.Code)
		assert.Nil(t, apiErr.UserCount, "an omitted userCount must be nil, not 0")
		assert.Nil(t, apiErr.GroupCount, "an omitted groupCount must be nil, not 0")
		assert.Nil(t, apiErr.ClientCount, "an omitted clientCount must be nil, not 0")
	})

	t.Run("partial counts keep present zero apart from omitted fields", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"error_code":"ROLE_HOLDERS_CHANGED","error_description":"Holders changed.","userCount":0}`))
		}))
		t.Cleanup(server.Close)

		client := NewAuthServerClient(server.URL, nil, nil)
		err := client.DeleteRole(context.Background(), "an-access-token", 9, 1, 0, 2)
		require.Error(t, err)

		var apiErr *APIError
		require.ErrorAs(t, err, &apiErr)
		require.NotNil(t, apiErr.UserCount)
		assert.Equal(t, 0, *apiErr.UserCount)
		assert.Nil(t, apiErr.GroupCount)
		assert.Nil(t, apiErr.ClientCount)
	})
}

func TestAuthServerClient_RoleUserEndpointsAndRefusals(t *testing.T) {
	t.Run("GetRoleUsers decodes users and total", func(t *testing.T) {
		client, recorded := serves(t, `{"users":[{"id":7,"email":"ana@example.com","subject":"sub-7"}],"total":12,"page":2,"size":10}`)

		users, total, err := client.GetRoleUsers(context.Background(), "an-access-token", 9, 2, 10)
		require.NoError(t, err)

		gotPath, gotAuthorization := recorded()
		assert.Equal(t, "/api/v1/admin/roles/9/users", gotPath)
		assert.Equal(t, "Bearer an-access-token", gotAuthorization)
		assert.Equal(t, 12, total)
		require.Len(t, users, 1)
		assert.Equal(t, int64(7), users[0].ID)
		assert.Equal(t, "ana@example.com", users[0].Email)
		assert.Equal(t, "sub-7", users[0].Subject)
	})

	t.Run("GetUserRoles decodes user and direct roles", func(t *testing.T) {
		client, recorded := serves(t, `{"user":{"id":7,"email":"ana@example.com"},"roles":[{`+roleBodyFields+`}]}`)

		user, roles, err := client.GetUserRoles(context.Background(), "an-access-token", 7)
		require.NoError(t, err)

		gotPath, _ := recorded()
		assert.Equal(t, "/api/v1/admin/users/7/roles", gotPath)
		require.NotNil(t, user)
		assert.Equal(t, int64(7), user.ID)
		require.Len(t, roles, 1)
		assert.Equal(t, int64(9), roles[0].ID)
		assert.Equal(t, "order-managers", roles[0].RoleIdentifier)
	})

	t.Run("AddRoleUser forwards already-holds refusal", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, http.MethodPost, r.Method)
			assert.Equal(t, "/api/v1/admin/roles/9/users", r.URL.Path)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error_code":"handler.role_user.already_holds","error_description":"User already holds this role."}`))
		}))
		t.Cleanup(server.Close)

		client := NewAuthServerClient(server.URL, nil, nil)
		err := client.AddRoleUser(context.Background(), "an-access-token", 9, 7)
		require.Error(t, err)

		var apiErr *APIError
		require.ErrorAs(t, err, &apiErr)
		assert.Equal(t, http.StatusBadRequest, apiErr.StatusCode)
		assert.Equal(t, "handler.role_user.already_holds", apiErr.Code)
		assert.Equal(t, "User already holds this role.", apiErr.Message)
	})

	t.Run("RemoveRoleUser forwards not-holder refusal", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, http.MethodDelete, r.Method)
			assert.Equal(t, "/api/v1/admin/roles/9/users/7", r.URL.Path)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error_code":"handler.role_user.not_holder","error_description":"User does not hold this role."}`))
		}))
		t.Cleanup(server.Close)

		client := NewAuthServerClient(server.URL, nil, nil)
		err := client.RemoveRoleUser(context.Background(), "an-access-token", 9, 7)
		require.Error(t, err)

		var apiErr *APIError
		require.ErrorAs(t, err, &apiErr)
		assert.Equal(t, http.StatusBadRequest, apiErr.StatusCode)
		assert.Equal(t, "handler.role_user.not_holder", apiErr.Code)
		assert.Equal(t, "User does not hold this role.", apiErr.Message)
	})
}

func TestAuthServerClient_RoleGroupAndClientEndpointsAndRefusals(t *testing.T) {
	t.Run("GetRoleGroups decodes groups and total", func(t *testing.T) {
		client, recorded := serves(t, `{"groups":[{"id":11,"groupIdentifier":"editors","description":"Content editors","memberCount":6}],"total":205,"page":2,"size":200}`)

		groups, total, err := client.GetRoleGroups(context.Background(), "an-access-token", 9, 2, 200)
		require.NoError(t, err)

		gotPath, gotAuthorization := recorded()
		assert.Equal(t, "/api/v1/admin/roles/9/groups", gotPath)
		assert.Equal(t, "Bearer an-access-token", gotAuthorization)
		assert.Equal(t, 205, total)
		require.Len(t, groups, 1)
		assert.Equal(t, int64(11), groups[0].ID)
		assert.Equal(t, "editors", groups[0].GroupIdentifier)
		assert.Equal(t, "Content editors", groups[0].Description)
		assert.Equal(t, 6, groups[0].MemberCount)
	})

	t.Run("AddRoleGroup forwards already-holds refusal", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, http.MethodPost, r.Method)
			assert.Equal(t, "/api/v1/admin/roles/9/groups", r.URL.Path)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error_code":"handler.role_group.already_holds","error_description":"Group already holds this role."}`))
		}))
		t.Cleanup(server.Close)

		client := NewAuthServerClient(server.URL, nil, nil)
		err := client.AddRoleGroup(context.Background(), "an-access-token", 9, 11)
		require.Error(t, err)

		var apiErr *APIError
		require.ErrorAs(t, err, &apiErr)
		assert.Equal(t, http.StatusBadRequest, apiErr.StatusCode)
		assert.Equal(t, "handler.role_group.already_holds", apiErr.Code)
		assert.Equal(t, "Group already holds this role.", apiErr.Message)
	})

	t.Run("RemoveRoleGroup forwards not-holder refusal", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, http.MethodDelete, r.Method)
			assert.Equal(t, "/api/v1/admin/roles/9/groups/11", r.URL.Path)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error_code":"handler.role_group.not_holder","error_description":"Group does not hold this role."}`))
		}))
		t.Cleanup(server.Close)

		client := NewAuthServerClient(server.URL, nil, nil)
		err := client.RemoveRoleGroup(context.Background(), "an-access-token", 9, 11)
		require.Error(t, err)

		var apiErr *APIError
		require.ErrorAs(t, err, &apiErr)
		assert.Equal(t, http.StatusBadRequest, apiErr.StatusCode)
		assert.Equal(t, "handler.role_group.not_holder", apiErr.Code)
		assert.Equal(t, "Group does not hold this role.", apiErr.Message)
	})

	t.Run("GetRoleClients decodes clients and total", func(t *testing.T) {
		client, recorded := serves(t, `{"clients":[{"id":21,"clientIdentifier":"orders-api","description":"Orders service","enabled":true,"isPublic":false}],"total":203,"page":2,"size":200}`)

		clients, total, err := client.GetRoleClients(context.Background(), "an-access-token", 9, 2, 200)
		require.NoError(t, err)

		gotPath, gotAuthorization := recorded()
		assert.Equal(t, "/api/v1/admin/roles/9/clients", gotPath)
		assert.Equal(t, "Bearer an-access-token", gotAuthorization)
		assert.Equal(t, 203, total)
		require.Len(t, clients, 1)
		assert.Equal(t, int64(21), clients[0].ID)
		assert.Equal(t, "orders-api", clients[0].ClientIdentifier)
		assert.Equal(t, "Orders service", clients[0].Description)
		assert.True(t, clients[0].Enabled)
		assert.False(t, clients[0].IsPublic)
	})

	t.Run("AddRoleClient forwards already-holds refusal", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, http.MethodPost, r.Method)
			assert.Equal(t, "/api/v1/admin/roles/9/clients", r.URL.Path)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error_code":"handler.role_client.already_holds","error_description":"Client already holds this role."}`))
		}))
		t.Cleanup(server.Close)

		client := NewAuthServerClient(server.URL, nil, nil)
		err := client.AddRoleClient(context.Background(), "an-access-token", 9, 21)
		require.Error(t, err)

		var apiErr *APIError
		require.ErrorAs(t, err, &apiErr)
		assert.Equal(t, http.StatusBadRequest, apiErr.StatusCode)
		assert.Equal(t, "handler.role_client.already_holds", apiErr.Code)
		assert.Equal(t, "Client already holds this role.", apiErr.Message)
	})

	t.Run("RemoveRoleClient forwards not-holder refusal", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, http.MethodDelete, r.Method)
			assert.Equal(t, "/api/v1/admin/roles/9/clients/21", r.URL.Path)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error_code":"handler.role_client.not_holder","error_description":"Client does not hold this role."}`))
		}))
		t.Cleanup(server.Close)

		client := NewAuthServerClient(server.URL, nil, nil)
		err := client.RemoveRoleClient(context.Background(), "an-access-token", 9, 21)
		require.Error(t, err)

		var apiErr *APIError
		require.ErrorAs(t, err, &apiErr)
		assert.Equal(t, http.StatusBadRequest, apiErr.StatusCode)
		assert.Equal(t, "handler.role_client.not_holder", apiErr.Code)
		assert.Equal(t, "Client does not hold this role.", apiErr.Message)
	})
}
