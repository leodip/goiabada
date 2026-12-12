package apiclient

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAuthServerClient_GetClientPermissionsReturnsTheClientBesideThePermissions(t *testing.T) {
	client, recorded := serves(t, `{"client":{"id":7,"clientIdentifier":"portal"},`+
		`"permissions":[{`+permissionBodyFields+`}]}`)

	clientResp, permissions, err := client.GetClientPermissions(context.Background(), "an-access-token", 7)
	require.NoError(t, err)
	require.NotNil(t, clientResp)

	gotPath, _ := recorded()
	assert.Equal(t, "/api/v1/admin/clients/7/permissions", gotPath)

	assert.Equal(t, int64(7), clientResp.ID)
	assert.Equal(t, "portal", clientResp.ClientIdentifier)
	require.Len(t, permissions, 1)
	assert.Equal(t, int64(9), permissions[0].ID)
}

func TestAuthServerClient_GetClientEffectivePermissionsDecodesPagedRoutes(t *testing.T) {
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
					{"kind": "role", "roleId": 20, "roleIdentifier": "sync-worker"},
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
	resp, err := client.GetClientEffectivePermissions(context.Background(), "an-access-token", 7, 2, 10)
	require.NoError(t, err)
	require.NotNil(t, resp)

	assert.Equal(t, "/api/v1/admin/clients/7/effective-permissions", gotPath)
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
	assert.Equal(t, "sync-worker", perm.Routes[1].RoleIdentifier)
	assert.Equal(t, "group", perm.Routes[2].Kind)
	assert.Equal(t, int64(30), perm.Routes[2].GroupID)
	assert.Equal(t, "fulfilment", perm.Routes[2].GroupIdentifier)
	assert.Equal(t, "group_role", perm.Routes[3].Kind)
	assert.Equal(t, int64(21), perm.Routes[3].RoleID)
	assert.Equal(t, "order-manager", perm.Routes[3].RoleIdentifier)
	assert.Equal(t, int64(30), perm.Routes[3].GroupID)
	assert.Equal(t, "fulfilment", perm.Routes[3].GroupIdentifier)
}
