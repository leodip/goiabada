package apiclient

import (
	"context"
	"encoding/json"
	"io"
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
	"includeInIdToken": true,
	"includeInAccessToken": false,
	"visibleToAllClients": false,
	"clientIds": [10, 30],
	"userCount": 4,
	"groupCount": 2,
	"clientCount": 1`

func TestAuthServerClient_GetRoleByIDDecodesEveryFieldTheRolePagesBind(t *testing.T) {
	client, recorded := serves(t, `{"role":{`+roleBodyFields+`},"callerCan":{"change":true},"visibleClients":[{"id":10,"clientIdentifier":"alpha-app"},{"id":30,"clientIdentifier":"payroll-web"}]}`)

	role, err := client.GetRoleByID(context.Background(), "an-access-token", 9)
	require.NoError(t, err)
	require.NotNil(t, role)

	gotPath, gotAuthorization := recorded()
	assert.Equal(t, "/api/v1/admin/roles/9", gotPath)
	assert.Equal(t, "Bearer an-access-token", gotAuthorization)

	assert.Equal(t, int64(9), role.ID)
	assert.Equal(t, "order-managers", role.RoleIdentifier)
	assert.Equal(t, "Manage customer orders", role.Description)
	assert.True(t, role.IncludeInIDToken)
	assert.False(t, role.IncludeInAccessToken)
	assert.False(t, role.VisibleToAllClients)
	assert.Equal(t, []int64{10, 30}, role.ClientIDs)
	assert.Equal(t, 4, role.UserCount)
	assert.Equal(t, 2, role.GroupCount)
	assert.Equal(t, 1, role.ClientCount)

	require.NotNil(t, role.CreatedAt)
	assert.Equal(t, time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC), role.CreatedAt.UTC())
	assert.Nil(t, role.UpdatedAt)
}

func TestAuthServerClient_GetRoleDecodesVisibleClientsAndCallerCan(t *testing.T) {
	client, recorded := serves(t, `{"role":{`+roleBodyFields+`},"callerCan":{"change":false},"visibleClients":[{"id":10,"clientIdentifier":"alpha-app"},{"id":30,"clientIdentifier":"payroll-web"}]}`)

	resp, err := client.GetRole(context.Background(), "an-access-token", 9)
	require.NoError(t, err)
	require.NotNil(t, resp)

	gotPath, gotAuthorization := recorded()
	assert.Equal(t, "/api/v1/admin/roles/9", gotPath)
	assert.Equal(t, "Bearer an-access-token", gotAuthorization)

	assert.Equal(t, int64(9), resp.Role.ID)
	assert.True(t, resp.Role.IncludeInIDToken)
	assert.False(t, resp.Role.IncludeInAccessToken)
	assert.False(t, resp.Role.VisibleToAllClients)
	assert.Equal(t, []int64{10, 30}, resp.Role.ClientIDs)
	assert.False(t, resp.CallerCan.Change)
	assert.Equal(t, []api.RoleVisibleClientResponse{
		{ID: 10, ClientIdentifier: "alpha-app"},
		{ID: 30, ClientIdentifier: "payroll-web"},
	}, resp.VisibleClients)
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

func TestAuthServerClient_GetRolesDecodesEachRowsCallerCan(t *testing.T) {
	client, recorded := serves(t, `{"roles":[{`+roleBodyFields+`,"callerCan":{"change":true},"eligibleForNewUserDefaults":true},`+
		`{"id":10,"roleIdentifier":"settings-reader","description":"Reads settings","userCount":0,"groupCount":1,"clientCount":0,"callerCan":{"change":true},"eligibleForNewUserDefaults":false}]}`)

	roles, err := client.GetRoles(context.Background(), "an-access-token")
	require.NoError(t, err)

	gotPath, _ := recorded()
	assert.Equal(t, "/api/v1/admin/roles", gotPath)

	require.Len(t, roles, 2)
	assert.Equal(t, "order-managers", roles[0].RoleIdentifier)
	assert.True(t, roles[0].CallerCan.Change)
	assert.True(t, roles[0].EligibleForNewUserDefaults)
	assert.Equal(t, "settings-reader", roles[1].RoleIdentifier)
	assert.True(t, roles[1].CallerCan.Change)
	assert.False(t, roles[1].EligibleForNewUserDefaults)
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

		desc := "Manage customer orders"
		expectedDesc := "Old description"
		role, err := client.UpdateRole(context.Background(), "an-access-token", 9, &api.UpdateRoleRequest{
			RoleIdentifier:         "order-managers",
			ExpectedRoleIdentifier: "order-managers",
			Description:            &desc,
			ExpectedDescription:    &expectedDesc,
		})
		require.NoError(t, err)
		require.NotNil(t, role)

		gotPath, _ := recorded()
		assert.Equal(t, "/api/v1/admin/roles/9", gotPath)
		assert.Equal(t, int64(9), role.ID)
		assert.Equal(t, "order-managers", role.RoleIdentifier)
		assert.True(t, role.IncludeInIDToken)
		assert.False(t, role.IncludeInAccessToken)
		assert.False(t, role.VisibleToAllClients)
		assert.Equal(t, []int64{10, 30}, role.ClientIDs)
	})

	t.Run("update encodes explicit empty strings, false and empty slices while omitting absent optional fields", func(t *testing.T) {
		var sentBodies []string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, readErr := io.ReadAll(r.Body)
			assert.NoError(t, readErr)
			sentBodies = append(sentBodies, string(raw))
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"role":{` + roleBodyFields + `}}`))
		}))
		t.Cleanup(server.Close)

		client := NewAuthServerClient(server.URL, nil, nil)

		// Omitted description and disclosure fields must not put null keys on the wire.
		_, err := client.UpdateRole(context.Background(), "an-access-token", 9, &api.UpdateRoleRequest{
			RoleIdentifier:         "order-managers",
			ExpectedRoleIdentifier: "order-managers",
		})
		require.NoError(t, err)

		// Explicit empty description strings, false switches, false expected switches, and empty arrays must remain present on the wire.
		emptyDesc := ""
		expectedDesc := "Old"
		f := false
		empty := []int64{}
		expected := []int64{}
		_, err = client.UpdateRole(context.Background(), "an-access-token", 9, &api.UpdateRoleRequest{
			RoleIdentifier:               "order-managers",
			ExpectedRoleIdentifier:       "old-order-managers",
			Description:                  &emptyDesc,
			ExpectedDescription:          &expectedDesc,
			IncludeInIDToken:             &f,
			ExpectedIncludeInIDToken:     &f,
			IncludeInAccessToken:         &f,
			ExpectedIncludeInAccessToken: &f,
			VisibleToAllClients:          &f,
			ClientIDs:                    &empty,
			ExpectedVisibleToAllClients:  &f,
			ExpectedClientIDs:            &expected,
		})
		require.NoError(t, err)

		require.Len(t, sentBodies, 2)
		assert.Equal(t,
			`{"roleIdentifier":"order-managers","expectedRoleIdentifier":"order-managers"}`,
			sentBodies[0],
		)
		var omitted map[string]any
		require.NoError(t, json.Unmarshal([]byte(sentBodies[0]), &omitted))
		assert.NotContains(t, omitted, "description")
		assert.NotContains(t, omitted, "expectedDescription")
		assert.NotContains(t, omitted, "includeInIdToken")
		assert.NotContains(t, omitted, "expectedIncludeInIdToken")
		assert.NotContains(t, omitted, "includeInAccessToken")
		assert.NotContains(t, omitted, "expectedIncludeInAccessToken")
		assert.NotContains(t, omitted, "visibleToAllClients")
		assert.NotContains(t, omitted, "clientIds")
		assert.NotContains(t, omitted, "expectedVisibleToAllClients")
		assert.NotContains(t, omitted, "expectedClientIds")

		assert.Equal(t,
			`{"roleIdentifier":"order-managers","expectedRoleIdentifier":"old-order-managers","description":"","expectedDescription":"Old","includeInIdToken":false,"expectedIncludeInIdToken":false,"includeInAccessToken":false,"expectedIncludeInAccessToken":false,"visibleToAllClients":false,"clientIds":[],"expectedVisibleToAllClients":false,"expectedClientIds":[]}`,
			sentBodies[1],
		)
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

func TestAuthServerClient_RolePermissionsAndReachEndpoints(t *testing.T) {
	t.Run("GetRolePermissions decodes role counts and permissions with resources", func(t *testing.T) {
		client, recorded := serves(t, `{"role":{`+roleBodyFields+`},"permissions":[{"id":15,"permissionIdentifier":"read","description":"Read orders","resourceId":3,"resource":{"id":3,"resourceIdentifier":"orders-api"}}]}`)

		role, permissions, err := client.GetRolePermissions(context.Background(), "an-access-token", 9)
		require.NoError(t, err)
		require.NotNil(t, role)

		gotPath, gotAuthorization := recorded()
		assert.Equal(t, "/api/v1/admin/roles/9/permissions", gotPath)
		assert.Equal(t, "Bearer an-access-token", gotAuthorization)
		assert.Equal(t, int64(9), role.ID)
		assert.Equal(t, "order-managers", role.RoleIdentifier)
		assert.Equal(t, 4, role.UserCount)
		assert.Equal(t, 2, role.GroupCount)
		assert.Equal(t, 1, role.ClientCount)
		require.Len(t, permissions, 1)
		assert.Equal(t, int64(15), permissions[0].ID)
		assert.Equal(t, "read", permissions[0].PermissionIdentifier)
		assert.Equal(t, "orders-api", permissions[0].Resource.ResourceIdentifier)
	})

	t.Run("UpdateRolePermissions sends expected counts and fingerprint and keeps ROLE_HOLDERS_CHANGED counts", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, http.MethodPut, r.Method)
			assert.Equal(t, "/api/v1/admin/roles/9/permissions", r.URL.Path)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"error_code":"ROLE_HOLDERS_CHANGED","error_description":"Holders changed.","userCount":1,"groupCount":2,"clientCount":0}`))
		}))
		t.Cleanup(server.Close)

		u, g, cl := 0, 1, 0
		client := NewAuthServerClient(server.URL, nil, nil)
		err := client.UpdateRolePermissions(context.Background(), "an-access-token", 9, &api.UpdateRolePermissionsRequest{
			PermissionIDs:            []int64{15, 16},
			ExpectedPermissionIDs:    []int64{15},
			ExpectedUserCount:        &u,
			ExpectedGroupCount:       &g,
			ExpectedClientCount:      &cl,
			ExpectedReachFingerprint: "fp-abc",
		})
		require.Error(t, err)

		var apiErr *APIError
		require.ErrorAs(t, err, &apiErr)
		assert.Equal(t, http.StatusConflict, apiErr.StatusCode)
		assert.Equal(t, "ROLE_HOLDERS_CHANGED", apiErr.Code)
		require.NotNil(t, apiErr.UserCount)
		assert.Equal(t, 1, *apiErr.UserCount)
		require.NotNil(t, apiErr.GroupCount)
		assert.Equal(t, 2, *apiErr.GroupCount)
		require.NotNil(t, apiErr.ClientCount)
		assert.Equal(t, 0, *apiErr.ClientCount)
	})

	t.Run("GetRoleReach decodes users, clients, administrator marks, totals and fingerprint", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, http.MethodGet, r.Method)
			assert.Equal(t, "/api/v1/admin/roles/9/reach", r.URL.Path)
			assert.Equal(t, "page=2&size=200", r.URL.RawQuery)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{
				"users":[{"id":7,"email":"ana@example.com","givenName":"Ana","familyName":"Silva","isAdministrator":false},{"id":8,"email":"root@example.com","isAdministrator":true}],
				"userTotal":202,
				"clients":[{"id":21,"clientIdentifier":"orders-api","description":"Orders","isAdministrator":false}],
				"clientTotal":1,
				"page":2,
				"size":200,
				"fingerprint":"abc123def456"
			}`))
		}))
		t.Cleanup(server.Close)

		client := NewAuthServerClient(server.URL, nil, nil)
		reach, err := client.GetRoleReach(context.Background(), "an-access-token", 9, 2, 200)
		require.NoError(t, err)
		require.NotNil(t, reach)
		assert.Equal(t, 202, reach.UserTotal)
		assert.Equal(t, 1, reach.ClientTotal)
		assert.Equal(t, 2, reach.Page)
		assert.Equal(t, 200, reach.Size)
		assert.Equal(t, "abc123def456", reach.Fingerprint)
		require.Len(t, reach.Users, 2)
		assert.Equal(t, "ana@example.com", reach.Users[0].Email)
		assert.False(t, reach.Users[0].IsAdministrator)
		assert.True(t, reach.Users[1].IsAdministrator)
		require.Len(t, reach.Clients, 1)
		assert.Equal(t, "orders-api", reach.Clients[0].ClientIdentifier)
		assert.False(t, reach.Clients[0].IsAdministrator)
	})

	t.Run("GetRoleHolders sends explicit page, clientsPage and size and decodes full and partial responses", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, http.MethodGet, r.Method)
			assert.Equal(t, "/api/v1/admin/roles/9/holders", r.URL.Path)
			assert.Equal(t, "page=3&clientsPage=1&size=10", r.URL.RawQuery)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{
				"usersAndGroups":{
					"holders":[
						{"kind":"user","id":7,"email":"ana@example.com","givenName":"Ana","familyName":"Silva","enabled":false,"routes":[{"kind":"direct"},{"kind":"group","groupId":40,"groupIdentifier":"fulfilment"}]},
						{"kind":"group","id":40,"groupIdentifier":"fulfilment","description":"Fulfilment team","routes":[{"kind":"direct"}]}
					],
					"total":12,"page":3,"size":10
				},
				"clients":{
					"holders":[
						{"kind":"client","id":21,"clientIdentifier":"warehouse-sync","description":"Sync","enabled":true,"isPublic":false,"clientCredentialsEnabled":false,"routes":[{"kind":"group","groupId":40,"groupIdentifier":"fulfilment"}]}
					],
					"total":1,"page":1,"size":10
				}
			}`))
		}))
		t.Cleanup(server.Close)

		client := NewAuthServerClient(server.URL, nil, nil)
		resp, err := client.GetRoleHolders(context.Background(), "an-access-token", 9, 3, 1, 10)
		require.NoError(t, err)
		require.NotNil(t, resp)
		require.NotNil(t, resp.UsersAndGroups)
		assert.Equal(t, 12, resp.UsersAndGroups.Total)
		assert.Equal(t, 3, resp.UsersAndGroups.Page)
		assert.Equal(t, 10, resp.UsersAndGroups.Size)
		require.Len(t, resp.UsersAndGroups.Holders, 2)
		assert.Equal(t, api.HolderKindUser, resp.UsersAndGroups.Holders[0].Kind)
		assert.Equal(t, "ana@example.com", resp.UsersAndGroups.Holders[0].Email)
		require.NotNil(t, resp.UsersAndGroups.Holders[0].Enabled)
		assert.False(t, *resp.UsersAndGroups.Holders[0].Enabled)
		assert.Equal(t, api.HolderKindGroup, resp.UsersAndGroups.Holders[1].Kind)
		assert.Equal(t, "fulfilment", resp.UsersAndGroups.Holders[1].GroupIdentifier)
		assert.Nil(t, resp.UsersAndGroups.Holders[1].Enabled)

		require.NotNil(t, resp.Clients)
		assert.Equal(t, 1, resp.Clients.Total)
		assert.Equal(t, 1, resp.Clients.Page)
		require.Len(t, resp.Clients.Holders, 1)
		assert.Equal(t, "warehouse-sync", resp.Clients.Holders[0].ClientIdentifier)
		require.NotNil(t, resp.Clients.Holders[0].ClientCredentialsEnabled)
		assert.False(t, *resp.Clients.Holders[0].ClientCredentialsEnabled)
	})

	t.Run("GetRoleHolders decodes partial response with omitted part as nil", func(t *testing.T) {
		client, recorded := serves(t, `{"clients":{"holders":[],"total":0,"page":1,"size":10}}`)
		resp, err := client.GetRoleHolders(context.Background(), "an-access-token", 9, 1, 2, 10)
		require.NoError(t, err)
		gotPath, _ := recorded()
		assert.Equal(t, "/api/v1/admin/roles/9/holders", gotPath)
		assert.Nil(t, resp.UsersAndGroups)
		require.NotNil(t, resp.Clients)
		assert.Empty(t, resp.Clients.Holders)
		assert.Equal(t, 0, resp.Clients.Total)
	})
}
