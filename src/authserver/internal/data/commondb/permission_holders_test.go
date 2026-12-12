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

// GetPermissionUserAndGroupHoldersPaginated must fetch the page's distinct holders, the combined
// user+group total, and all user and group routes (including role and group identifiers) in
// set-based queries per page rather than issuing a lookup per holder row (#1121 decision 9).
func TestGetPermissionUserAndGroupHoldersPaginated_SetBasedRetrievalOnAllEngines(t *testing.T) {
	for _, dialect := range allDialects {
		t.Run(string(dialect)+"/page with users and groups issues one set-based user routes query and one set-based group routes query", func(t *testing.T) {
			drv := &scriptedDriver{
				rows: []*scriptedRows{
					{
						cols: []string{"kind", "id", "email", "username", "given_name", "middle_name", "family_name", "group_identifier", "description", "enabled"},
						values: [][]driver.Value{
							{"user", int64(7), "ana@example.com", "ana", "Ana", "", "Silva", "", "", true},
							{"user", int64(8), "bo@example.com", "bo", "Bo", "", "Lee", "", "", false},
							{"group", int64(7), "", "", "", "", "", "fulfilment", "Fulfilment team", false},
						},
					},
					{
						cols:   []string{"count"},
						values: [][]driver.Value{{int64(5)}},
					},
					{
						cols: []string{"user_id", "route_kind", "role_id", "role_identifier", "group_id", "group_identifier"},
						values: [][]driver.Value{
							{int64(7), "group_role", int64(20), "order-manager", int64(7), "fulfilment"},
							{int64(7), "direct", nil, nil, nil, nil},
							{int64(8), "group", nil, nil, int64(7), "fulfilment"},
						},
					},
					{
						cols: []string{"group_id", "route_kind", "role_id", "role_identifier"},
						values: [][]driver.Value{
							{int64(7), "role", int64(20), "order-manager"},
							{int64(7), "direct", nil, nil},
						},
					},
				},
			}
			db := scriptedDBFor(t, drv, dialect)

			holders, total, err := db.GetPermissionUserAndGroupHoldersPaginated(context.Background(), nil, 15, 1, 3)
			require.NoError(t, err)
			assert.Equal(t, 5, total)
			require.Len(t, holders, 3)

			// Exactly 4 queries: page + count + one set-based user routes query + one set-based group routes query.
			require.Equal(t, 4, drv.queryCount, "expected page, count, set-based user routes, and set-based group routes queries")
			require.Len(t, drv.statements, 4)
			userRoutesQuery := drv.statements[2]
			assert.Contains(t, strings.ToUpper(userRoutesQuery), " IN (")
			assert.Contains(t, userRoutesQuery, "role_identifier")
			assert.Contains(t, userRoutesQuery, "group_identifier")
			groupRoutesQuery := drv.statements[3]
			assert.Contains(t, strings.ToUpper(groupRoutesQuery), " IN (")
			assert.Contains(t, groupRoutesQuery, "role_identifier")

			// User ID 7 and group ID 7 keep their own distinct routes without map collision.
			assert.Equal(t, record.Holder{
				Kind:       record.HolderKindUser,
				ID:         7,
				Email:      "ana@example.com",
				Username:   "ana",
				GivenName:  "Ana",
				FamilyName: "Silva",
				Enabled:    true,
				Routes: []record.PermissionRoute{
					{Kind: record.PermissionRouteKindDirect},
					{Kind: record.PermissionRouteKindGroupRole, RoleID: 20, RoleIdentifier: "order-manager", GroupID: 7, GroupIdentifier: "fulfilment"},
				},
			}, holders[0])
			assert.Equal(t, record.Holder{
				Kind:       record.HolderKindUser,
				ID:         8,
				Email:      "bo@example.com",
				Username:   "bo",
				GivenName:  "Bo",
				FamilyName: "Lee",
				Enabled:    false,
				Routes: []record.PermissionRoute{
					{Kind: record.PermissionRouteKindGroup, GroupID: 7, GroupIdentifier: "fulfilment"},
				},
			}, holders[1])
			assert.Equal(t, record.Holder{
				Kind:            record.HolderKindGroup,
				ID:              7,
				GroupIdentifier: "fulfilment",
				Description:     "Fulfilment team",
				Routes: []record.PermissionRoute{
					{Kind: record.PermissionRouteKindDirect},
					{Kind: record.PermissionRouteKindRole, RoleID: 20, RoleIdentifier: "order-manager"},
				},
			}, holders[2])
		})

		t.Run(string(dialect)+"/user-only page skips group routes query", func(t *testing.T) {
			drv := &scriptedDriver{
				rows: []*scriptedRows{
					{
						cols: []string{"kind", "id", "email", "username", "given_name", "middle_name", "family_name", "group_identifier", "description", "enabled"},
						values: [][]driver.Value{
							{"user", int64(7), "ana@example.com", "ana", "Ana", "", "Silva", "", "", true},
						},
					},
					{
						cols:   []string{"count"},
						values: [][]driver.Value{{int64(1)}},
					},
					{
						cols: []string{"user_id", "route_kind", "role_id", "role_identifier", "group_id", "group_identifier"},
						values: [][]driver.Value{
							{int64(7), "direct", nil, nil, nil, nil},
						},
					},
				},
			}
			db := scriptedDBFor(t, drv, dialect)

			holders, total, err := db.GetPermissionUserAndGroupHoldersPaginated(context.Background(), nil, 15, 1, 10)
			require.NoError(t, err)
			assert.Equal(t, 1, total)
			require.Len(t, holders, 1)
			assert.Equal(t, 3, drv.queryCount, "a user-only page must not issue a group routes query")
		})

		t.Run(string(dialect)+"/group-only page skips user routes query", func(t *testing.T) {
			drv := &scriptedDriver{
				rows: []*scriptedRows{
					{
						cols: []string{"kind", "id", "email", "username", "given_name", "middle_name", "family_name", "group_identifier", "description", "enabled"},
						values: [][]driver.Value{
							{"group", int64(40), "", "", "", "", "", "fulfilment", "Fulfilment team", false},
						},
					},
					{
						cols:   []string{"count"},
						values: [][]driver.Value{{int64(1)}},
					},
					{
						cols: []string{"group_id", "route_kind", "role_id", "role_identifier"},
						values: [][]driver.Value{
							{int64(40), "role", int64(20), "order-manager"},
						},
					},
				},
			}
			db := scriptedDBFor(t, drv, dialect)

			holders, total, err := db.GetPermissionUserAndGroupHoldersPaginated(context.Background(), nil, 15, 1, 10)
			require.NoError(t, err)
			assert.Equal(t, 1, total)
			require.Len(t, holders, 1)
			assert.Equal(t, 3, drv.queryCount, "a group-only page must not issue a user routes query")
			assert.Equal(t, []record.PermissionRoute{{Kind: record.PermissionRouteKindRole, RoleID: 20, RoleIdentifier: "order-manager"}}, holders[0].Routes)
		})

		t.Run(string(dialect)+"/empty page skips routes queries", func(t *testing.T) {
			drv := &scriptedDriver{
				rows: []*scriptedRows{
					{cols: []string{"kind", "id", "email", "username", "given_name", "middle_name", "family_name", "group_identifier", "description", "enabled"}},
					{cols: []string{"count"}, values: [][]driver.Value{{int64(5)}}},
				},
			}
			db := scriptedDBFor(t, drv, dialect)

			holders, total, err := db.GetPermissionUserAndGroupHoldersPaginated(context.Background(), nil, 15, 9, 3)
			require.NoError(t, err)
			assert.Equal(t, 5, total)
			assert.Empty(t, holders)
			assert.Equal(t, 2, drv.queryCount, "an empty page must not issue routes queries")
		})
	}
}

// GetPermissionClientHoldersPaginated must fetch the page's distinct clients, the client total,
// and all client routes (including role and group identifiers) in one set-based query per page
// (#1121 decision 9).
func TestGetPermissionClientHoldersPaginated_SetBasedRetrievalOnAllEngines(t *testing.T) {
	for _, dialect := range allDialects {
		t.Run(string(dialect)+"/non-empty page issues one set-based routes query for clients", func(t *testing.T) {
			drv := &scriptedDriver{
				rows: []*scriptedRows{
					{
						cols: []string{"id", "client_identifier", "description", "enabled", "is_public", "client_credentials_enabled"},
						values: [][]driver.Value{
							{int64(21), "spa-app", "SPA", false, true, false},
							{int64(22), "warehouse-sync", "Sync worker", true, false, true},
						},
					},
					{
						cols:   []string{"count"},
						values: [][]driver.Value{{int64(4)}},
					},
					{
						cols: []string{"client_id", "route_kind", "role_id", "role_identifier", "group_id", "group_identifier"},
						values: [][]driver.Value{
							{int64(22), "group_role", int64(20), "order-manager", int64(40), "fulfilment"},
							{int64(22), "direct", nil, nil, nil, nil},
							{int64(21), "role", int64(21), "auditor", nil, nil},
						},
					},
				},
			}
			db := scriptedDBFor(t, drv, dialect)

			holders, total, err := db.GetPermissionClientHoldersPaginated(context.Background(), nil, 15, 1, 2)
			require.NoError(t, err)
			assert.Equal(t, 4, total)
			require.Len(t, holders, 2)

			require.Equal(t, 3, drv.queryCount, "expected one page query, one count query, and one set-based routes query")
			require.Len(t, drv.statements, 3)
			routesQuery := drv.statements[2]
			assert.Contains(t, strings.ToUpper(routesQuery), " IN (")
			assert.Contains(t, routesQuery, "role_identifier")
			assert.Contains(t, routesQuery, "group_identifier")

			assert.Equal(t, record.Holder{
				Kind:                     record.HolderKindClient,
				ID:                       21,
				ClientIdentifier:         "spa-app",
				Description:              "SPA",
				Enabled:                  false,
				IsPublic:                 true,
				ClientCredentialsEnabled: false,
				Routes: []record.PermissionRoute{
					{Kind: record.PermissionRouteKindRole, RoleID: 21, RoleIdentifier: "auditor"},
				},
			}, holders[0])
			assert.Equal(t, record.Holder{
				Kind:                     record.HolderKindClient,
				ID:                       22,
				ClientIdentifier:         "warehouse-sync",
				Description:              "Sync worker",
				Enabled:                  true,
				IsPublic:                 false,
				ClientCredentialsEnabled: true,
				Routes: []record.PermissionRoute{
					{Kind: record.PermissionRouteKindDirect},
					{Kind: record.PermissionRouteKindGroupRole, RoleID: 20, RoleIdentifier: "order-manager", GroupID: 40, GroupIdentifier: "fulfilment"},
				},
			}, holders[1])
		})

		t.Run(string(dialect)+"/empty page skips routes query", func(t *testing.T) {
			drv := &scriptedDriver{
				rows: []*scriptedRows{
					{cols: []string{"id", "client_identifier", "description", "enabled", "is_public", "client_credentials_enabled"}},
					{cols: []string{"count"}, values: [][]driver.Value{{int64(4)}}},
				},
			}
			db := scriptedDBFor(t, drv, dialect)

			holders, total, err := db.GetPermissionClientHoldersPaginated(context.Background(), nil, 15, 9, 2)
			require.NoError(t, err)
			assert.Equal(t, 4, total)
			assert.Empty(t, holders)
			assert.Equal(t, 2, drv.queryCount, "an empty page must not issue a routes query")
		})
	}
}
