package apiclient

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// permissionBodyFields is one permission, carrying the resource it belongs to, which is
// resources_test.go's resourceBodyFields: the permission family decodes the resource family's
// shape in the nested position, so both read the same bytes (#350).
const permissionBodyFields = `"id":9,"permissionIdentifier":"read","description":"Read it",` +
	`"resourceId":2,"resource":{` + resourceBodyFields + `}`

// The permission methods all decode the same nested shape, and every one of them carried its own
// copy of the rebuild loop. The nested resource is what the loops truncated hardest: they copied
// three of its fields and dropped the flag, so a permission's resource arrived looking ordinary
// however the server had described it.
func TestAuthServerClient_GetPermissionsByResourceDecodesTheNestedResource(t *testing.T) {
	client, recorded := serves(t, `{"permissions":[{`+permissionBodyFields+`}]}`)

	permissions, err := client.GetPermissionsByResource(context.Background(), "an-access-token", 2)
	require.NoError(t, err)

	gotPath, _ := recorded()
	assert.Equal(t, "/api/v1/admin/resources/2/permissions", gotPath)

	require.Len(t, permissions, 1)
	assert.Equal(t, int64(9), permissions[0].ID)
	assert.Equal(t, "read", permissions[0].PermissionIdentifier)
	assert.Equal(t, "Read it", permissions[0].Description)
	assert.Equal(t, int64(2), permissions[0].ResourceID)
	assert.Equal(t, "api", permissions[0].Resource.ResourceIdentifier)
	assert.True(t, permissions[0].Resource.IsSystemLevelResource,
		"the flag survives the nested position too, which the rebuild loop could not carry at all")
	assert.Empty(t, permissions[0].RenamedFrom)
	assert.Nil(t, permissions[0].RenamedAt)
}

func TestAuthServerClient_GetPermissionsByResourceDecodesRenameMetadata(t *testing.T) {
	client, recorded := serves(t, `{"permissions":[`+
		`{`+permissionBodyFields+`},`+
		`{"id":10,"permissionIdentifier":"read-users-custom","description":"Custom",`+
		`"resourceId":1,"resource":{"id":1,"resourceIdentifier":"authserver","description":"Auth","isSystemLevelResource":true},`+
		`"renamedFrom":"read-users","renamedAt":"2026-12-10T15:30:00Z"}`+
		`]}`)

	permissions, err := client.GetPermissionsByResource(context.Background(), "an-access-token", 1)
	require.NoError(t, err)

	gotPath, _ := recorded()
	assert.Equal(t, "/api/v1/admin/resources/1/permissions", gotPath)

	require.Len(t, permissions, 2)
	assert.Empty(t, permissions[0].RenamedFrom)
	assert.Nil(t, permissions[0].RenamedAt)

	assert.Equal(t, "read-users-custom", permissions[1].PermissionIdentifier)
	assert.Equal(t, "read-users", permissions[1].RenamedFrom)
	wantTime := time.Date(2026, 12, 10, 15, 30, 0, 0, time.UTC)
	require.NotNil(t, permissions[1].RenamedAt)
	assert.True(t, wantTime.Equal(*permissions[1].RenamedAt))
}

func TestAuthServerClient_GetUserPermissionsReturnsTheUserBesideThePermissions(t *testing.T) {
	client, recorded := serves(t, `{"user":{"id":42,"username":"jdoe"},`+
		`"permissions":[{`+permissionBodyFields+`}]}`)

	user, permissions, err := client.GetUserPermissions(context.Background(), "an-access-token", 42)
	require.NoError(t, err)
	require.NotNil(t, user)

	gotPath, _ := recorded()
	assert.Equal(t, "/api/v1/admin/users/42/permissions", gotPath)

	assert.Equal(t, int64(42), user.ID)
	assert.Equal(t, "jdoe", user.Username)
	require.Len(t, permissions, 1)
	assert.Equal(t, "read", permissions[0].PermissionIdentifier)
}

func TestAuthServerClient_GetUserEffectivePermissionsDecodesPagedRoutes(t *testing.T) {
	var gotPath, gotQuery, gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotQuery = r.URL.RawQuery
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"permissions": [{
				"id": 101,
				"permissionIdentifier": "refund",
				"description": "Refund orders",
				"resourceId": 10,
				"resourceIdentifier": "orders-api",
				"routes": [
					{"kind": "direct"},
					{"kind": "role", "roleId": 20, "roleIdentifier": "blog-editor"},
					{"kind": "group", "groupId": 30, "groupIdentifier": "fulfilment"},
					{"kind": "group_role", "roleId": 21, "roleIdentifier": "order-manager", "groupId": 30, "groupIdentifier": "fulfilment"}
				]
			}],
			"total": 12,
			"page": 2,
			"size": 10
		}`))
	}))
	defer srv.Close()

	client := NewAuthServerClient(srv.URL, nil, nil)
	resp, err := client.GetUserEffectivePermissions(context.Background(), "an-access-token", 42, 2, 10)
	require.NoError(t, err)
	require.NotNil(t, resp)

	assert.Equal(t, "/api/v1/admin/users/42/effective-permissions", gotPath)
	assert.Equal(t, "page=2&size=10", gotQuery)
	assert.Equal(t, "Bearer an-access-token", gotAuth)

	assert.Equal(t, 12, resp.Total)
	assert.Equal(t, 2, resp.Page)
	assert.Equal(t, 10, resp.Size)
	require.Len(t, resp.Permissions, 1)
	perm := resp.Permissions[0]
	assert.Equal(t, int64(101), perm.ID)
	assert.Equal(t, "refund", perm.PermissionIdentifier)
	assert.Equal(t, "Refund orders", perm.Description)
	assert.Equal(t, int64(10), perm.ResourceID)
	assert.Equal(t, "orders-api", perm.ResourceIdentifier)
	require.Len(t, perm.Routes, 4)
	assert.Equal(t, "direct", perm.Routes[0].Kind)
	assert.Equal(t, "role", perm.Routes[1].Kind)
	assert.Equal(t, int64(20), perm.Routes[1].RoleID)
	assert.Equal(t, "blog-editor", perm.Routes[1].RoleIdentifier)
	assert.Equal(t, "group", perm.Routes[2].Kind)
	assert.Equal(t, int64(30), perm.Routes[2].GroupID)
	assert.Equal(t, "fulfilment", perm.Routes[2].GroupIdentifier)
	assert.Equal(t, "group_role", perm.Routes[3].Kind)
	assert.Equal(t, int64(21), perm.Routes[3].RoleID)
	assert.Equal(t, "order-manager", perm.Routes[3].RoleIdentifier)
	assert.Equal(t, int64(30), perm.Routes[3].GroupID)
	assert.Equal(t, "fulfilment", perm.Routes[3].GroupIdentifier)
}

func TestAuthServerClient_GetPermissionHoldersDecodesPartsAndSendsBothPages(t *testing.T) {
	var gotPath, gotQuery, gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotQuery = r.URL.RawQuery
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"usersAndGroups": {
				"holders": [
					{
						"kind": "user",
						"id": 7,
						"email": "ana@example.com",
						"username": "ana",
						"givenName": "Ana",
						"familyName": "Silva",
						"enabled": false,
						"routes": [
							{"kind": "direct"},
							{"kind": "group_role", "roleId": 12, "roleIdentifier": "order-manager", "groupId": 40, "groupIdentifier": "fulfilment"}
						]
					},
					{
						"kind": "group",
						"id": 40,
						"groupIdentifier": "fulfilment",
						"description": "Fulfilment team",
						"routes": [
							{"kind": "role", "roleId": 12, "roleIdentifier": "order-manager"}
						]
					}
				],
				"total": 14,
				"page": 3,
				"size": 10
			},
			"clients": {
				"holders": [
					{
						"kind": "client",
						"id": 21,
						"clientIdentifier": "warehouse-sync",
						"description": "Sync worker",
						"enabled": true,
						"isPublic": false,
						"clientCredentialsEnabled": false,
						"routes": [
							{"kind": "group_role", "roleId": 12, "roleIdentifier": "order-manager", "groupId": 40, "groupIdentifier": "fulfilment"}
						]
					}
				],
				"total": 4,
				"page": 1,
				"size": 10
			}
		}`))
	}))
	defer srv.Close()

	client := NewAuthServerClient(srv.URL, nil, nil)
	resp, err := client.GetPermissionHolders(context.Background(), "an-access-token", 15, 3, 1, 10)
	require.NoError(t, err)
	require.NotNil(t, resp)

	assert.Equal(t, "/api/v1/admin/permissions/15/holders", gotPath)
	assert.Equal(t, "page=3&clientsPage=1&size=10", gotQuery)
	assert.Equal(t, "Bearer an-access-token", gotAuth)

	require.NotNil(t, resp.UsersAndGroups)
	assert.Equal(t, 14, resp.UsersAndGroups.Total)
	assert.Equal(t, 3, resp.UsersAndGroups.Page)
	assert.Equal(t, 10, resp.UsersAndGroups.Size)
	require.Len(t, resp.UsersAndGroups.Holders, 2)
	assert.Equal(t, "ana@example.com", resp.UsersAndGroups.Holders[0].Email)
	require.NotNil(t, resp.UsersAndGroups.Holders[0].Enabled)
	assert.False(t, *resp.UsersAndGroups.Holders[0].Enabled)
	require.Len(t, resp.UsersAndGroups.Holders[0].Routes, 2)
	assert.Equal(t, "group", resp.UsersAndGroups.Holders[1].Kind)
	assert.Equal(t, "fulfilment", resp.UsersAndGroups.Holders[1].GroupIdentifier)
	require.Len(t, resp.UsersAndGroups.Holders[1].Routes, 1)
	assert.Equal(t, "role", resp.UsersAndGroups.Holders[1].Routes[0].Kind)

	require.NotNil(t, resp.Clients)
	assert.Equal(t, 4, resp.Clients.Total)
	assert.Equal(t, 1, resp.Clients.Page)
	require.Len(t, resp.Clients.Holders, 1)
	assert.Equal(t, "warehouse-sync", resp.Clients.Holders[0].ClientIdentifier)
	require.NotNil(t, resp.Clients.Holders[0].ClientCredentialsEnabled)
	assert.False(t, *resp.Clients.Holders[0].ClientCredentialsEnabled)
}
