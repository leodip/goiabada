package commondb

import (
	"context"
	"database/sql/driver"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// GetUserEffectivePermissionsPaginated must fetch the page's distinct permissions, the total
// count, and all routes (including role and group identifiers) in one set-based query per page
// rather than issuing a lookup per permission row (#1121 decision 9).
func TestGetUserEffectivePermissionsPaginated_SetBasedRetrievalOnAllEngines(t *testing.T) {
	for _, dialect := range allDialects {
		t.Run(string(dialect)+"/non-empty page issues one routes query with all permission ids", func(t *testing.T) {
			drv := &scriptedDriver{
				rows: []*scriptedRows{
					{
						cols: []string{"id", "permission_identifier", "description", "resource_id", "resource_identifier"},
						values: [][]driver.Value{
							{int64(11), "read", "Read orders", int64(1), "orders-api"},
							{int64(12), "refund", "Refund orders", int64(1), "orders-api"},
							{int64(21), "write", "Write blog", int64(2), "blog-api"},
						},
					},
					{
						cols:   []string{"count"},
						values: [][]driver.Value{{int64(5)}},
					},
					{
						cols: []string{"permission_id", "route_kind", "role_id", "role_identifier", "group_id", "group_identifier"},
						values: [][]driver.Value{
							{int64(12), "group_role", int64(30), "order-manager", int64(40), "fulfilment"},
							{int64(12), "direct", nil, nil, nil, nil},
							{int64(11), "group", nil, nil, int64(40), "fulfilment"},
							{int64(21), "role", int64(31), "blog-editor", nil, nil},
						},
					},
				},
			}
			db := scriptedDBFor(t, drv, dialect)

			perms, total, err := db.GetUserEffectivePermissionsPaginated(context.Background(), nil, 7, 1, 3)
			require.NoError(t, err)
			assert.Equal(t, 5, total)
			require.Len(t, perms, 3)

			// Exactly 3 queries for 3 permissions with 4 routes: page + count + one set-based routes query.
			require.Equal(t, 3, drv.queryCount, "expected one page query, one count query, and one set-based routes query")
			require.Len(t, drv.statements, 3)
			routesQuery := drv.statements[2]
			assert.Contains(t, strings.ToUpper(routesQuery), " IN (")
			assert.Contains(t, routesQuery, "role_identifier")
			assert.Contains(t, routesQuery, "group_identifier")

			// Routes are attached to their permission and sorted consistently (direct before group_role).
			assert.Equal(t, []record.PermissionRoute{
				{Kind: record.PermissionRouteKindGroup, GroupID: 40, GroupIdentifier: "fulfilment"},
			}, perms[0].Routes)
			assert.Equal(t, []record.PermissionRoute{
				{Kind: record.PermissionRouteKindDirect},
				{Kind: record.PermissionRouteKindGroupRole, RoleID: 30, RoleIdentifier: "order-manager", GroupID: 40, GroupIdentifier: "fulfilment"},
			}, perms[1].Routes)
			assert.Equal(t, []record.PermissionRoute{
				{Kind: record.PermissionRouteKindRole, RoleID: 31, RoleIdentifier: "blog-editor"},
			}, perms[2].Routes)
		})

		t.Run(string(dialect)+"/empty page skips routes query", func(t *testing.T) {
			drv := &scriptedDriver{
				rows: []*scriptedRows{
					{cols: []string{"id", "permission_identifier", "description", "resource_id", "resource_identifier"}},
					{cols: []string{"count"}, values: [][]driver.Value{{int64(5)}}},
				},
			}
			db := scriptedDBFor(t, drv, dialect)

			perms, total, err := db.GetUserEffectivePermissionsPaginated(context.Background(), nil, 7, 9, 3)
			require.NoError(t, err)
			assert.Equal(t, 5, total)
			assert.Empty(t, perms)
			assert.Equal(t, 2, drv.queryCount, "an empty page must not issue a routes query")
		})
	}
}

// GetClientEffectivePermissionsPaginated must fetch the page's distinct permissions, the total
// count, and all routes (including role and group identifiers) in one set-based query per page
// rather than issuing a lookup per permission row (#1121 decision 9).
func TestGetClientEffectivePermissionsPaginated_SetBasedRetrievalOnAllEngines(t *testing.T) {
	for _, dialect := range allDialects {
		t.Run(string(dialect)+"/non-empty page issues one routes query with all permission ids", func(t *testing.T) {
			drv := &scriptedDriver{
				rows: []*scriptedRows{
					{
						cols: []string{"id", "permission_identifier", "description", "resource_id", "resource_identifier"},
						values: [][]driver.Value{
							{int64(11), "read", "Read stock", int64(1), "stock-api"},
							{int64(12), "refund", "Refund orders", int64(2), "orders-api"},
							{int64(21), "sync", "Sync warehouse", int64(3), "warehouse-api"},
						},
					},
					{
						cols:   []string{"count"},
						values: [][]driver.Value{{int64(5)}},
					},
					{
						cols: []string{"permission_id", "route_kind", "role_id", "role_identifier", "group_id", "group_identifier"},
						values: [][]driver.Value{
							{int64(12), "group_role", int64(30), "order-manager", int64(40), "fulfilment"},
							{int64(12), "direct", nil, nil, nil, nil},
							{int64(11), "group", nil, nil, int64(40), "fulfilment"},
							{int64(21), "role", int64(31), "warehouse-syncer", nil, nil},
						},
					},
				},
			}
			db := scriptedDBFor(t, drv, dialect)

			perms, total, err := db.GetClientEffectivePermissionsPaginated(context.Background(), nil, 7, 1, 3)
			require.NoError(t, err)
			assert.Equal(t, 5, total)
			require.Len(t, perms, 3)

			require.Equal(t, 3, drv.queryCount, "expected one page query, one count query, and one set-based routes query")
			require.Len(t, drv.statements, 3)
			routesQuery := drv.statements[2]
			assert.Contains(t, strings.ToUpper(routesQuery), " IN (")
			assert.Contains(t, routesQuery, "role_identifier")
			assert.Contains(t, routesQuery, "group_identifier")

			assert.Equal(t, []record.PermissionRoute{
				{Kind: record.PermissionRouteKindGroup, GroupID: 40, GroupIdentifier: "fulfilment"},
			}, perms[0].Routes)
			assert.Equal(t, []record.PermissionRoute{
				{Kind: record.PermissionRouteKindDirect},
				{Kind: record.PermissionRouteKindGroupRole, RoleID: 30, RoleIdentifier: "order-manager", GroupID: 40, GroupIdentifier: "fulfilment"},
			}, perms[1].Routes)
			assert.Equal(t, []record.PermissionRoute{
				{Kind: record.PermissionRouteKindRole, RoleID: 31, RoleIdentifier: "warehouse-syncer"},
			}, perms[2].Routes)
		})

		t.Run(string(dialect)+"/empty page skips routes query", func(t *testing.T) {
			drv := &scriptedDriver{
				rows: []*scriptedRows{
					{cols: []string{"id", "permission_identifier", "description", "resource_id", "resource_identifier"}},
					{cols: []string{"count"}, values: [][]driver.Value{{int64(5)}}},
				},
			}
			db := scriptedDBFor(t, drv, dialect)

			perms, total, err := db.GetClientEffectivePermissionsPaginated(context.Background(), nil, 7, 9, 3)
			require.NoError(t, err)
			assert.Equal(t, 5, total)
			assert.Empty(t, perms)
			assert.Equal(t, 2, drv.queryCount, "an empty page must not issue a routes query")
		})
	}
}
