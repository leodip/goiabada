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

// GetRoleUserAndGroupHoldersPaginated must fetch the page's distinct holders, the combined
// user+group total, and all user routes (including group identifiers) in one set-based query per
// page rather than issuing a lookup per holder row (#1121 decision 9).
func TestGetRoleUserAndGroupHoldersPaginated_SetBasedRetrievalOnAllEngines(t *testing.T) {
	for _, dialect := range allDialects {
		t.Run(string(dialect)+"/page with users and groups issues one set-based routes query for users", func(t *testing.T) {
			drv := &scriptedDriver{
				rows: []*scriptedRows{
					{
						cols: []string{"kind", "id", "subject", "email", "username", "given_name", "middle_name", "family_name", "group_identifier", "description", "enabled"},
						values: [][]driver.Value{
							{"user", int64(7), "sub-ana", "ana@example.com", "ana", "Ana", "", "Silva", "", "", true},
							{"user", int64(8), "sub-bo", "bo@example.com", "bo", "Bo", "", "Lee", "", "", false},
							{"group", int64(7), "", "", "", "", "", "", "fulfilment", "Fulfilment team", false},
						},
					},
					{
						cols:   []string{"count"},
						values: [][]driver.Value{{int64(5)}},
					},
					{
						cols: []string{"user_id", "route_kind", "group_id", "group_identifier"},
						values: [][]driver.Value{
							{int64(7), "group", int64(40), "fulfilment"},
							{int64(7), "direct", nil, nil},
							{int64(8), "group", int64(40), "fulfilment"},
						},
					},
				},
			}
			db := scriptedDBFor(t, drv, dialect)

			holders, total, err := db.GetRoleUserAndGroupHoldersPaginated(context.Background(), nil, 9, 1, 3)
			require.NoError(t, err)
			assert.Equal(t, 5, total)
			require.Len(t, holders, 3)

			// Exactly 3 queries: page + count + one set-based routes query for the page's users.
			require.Equal(t, 3, drv.queryCount, "expected one page query, one count query, and one set-based routes query")
			require.Len(t, drv.statements, 3)
			routesQuery := drv.statements[2]
			assert.Contains(t, strings.ToUpper(routesQuery), " IN (")
			assert.Contains(t, routesQuery, "group_identifier")

			assert.Equal(t, record.Holder{
				Kind:    record.HolderKindUser,
				ID:      7,
				Subject: "sub-ana", Email: "ana@example.com",
				Username:   "ana",
				GivenName:  "Ana",
				FamilyName: "Silva",
				Enabled:    true,
				Routes: []record.PermissionRoute{
					{Kind: record.PermissionRouteKindDirect},
					{Kind: record.PermissionRouteKindGroup, GroupID: 40, GroupIdentifier: "fulfilment"},
				},
			}, holders[0])
			assert.Equal(t, record.Holder{
				Kind:    record.HolderKindUser,
				ID:      8,
				Subject: "sub-bo", Email: "bo@example.com",
				Username:   "bo",
				GivenName:  "Bo",
				FamilyName: "Lee",
				Enabled:    false,
				Routes: []record.PermissionRoute{
					{Kind: record.PermissionRouteKindGroup, GroupID: 40, GroupIdentifier: "fulfilment"},
				},
			}, holders[1])
			assert.Equal(t, record.Holder{
				Kind:            record.HolderKindGroup,
				ID:              7,
				GroupIdentifier: "fulfilment",
				Description:     "Fulfilment team",
				Routes: []record.PermissionRoute{
					{Kind: record.PermissionRouteKindDirect},
				},
			}, holders[2])
		})

		t.Run(string(dialect)+"/group-only page skips user routes query", func(t *testing.T) {
			drv := &scriptedDriver{
				rows: []*scriptedRows{
					{
						cols: []string{"kind", "id", "subject", "email", "username", "given_name", "middle_name", "family_name", "group_identifier", "description", "enabled"},
						values: [][]driver.Value{
							{"group", int64(40), "", "", "", "", "", "", "fulfilment", "Fulfilment team", false},
						},
					},
					{
						cols:   []string{"count"},
						values: [][]driver.Value{{int64(1)}},
					},
				},
			}
			db := scriptedDBFor(t, drv, dialect)

			holders, total, err := db.GetRoleUserAndGroupHoldersPaginated(context.Background(), nil, 9, 1, 10)
			require.NoError(t, err)
			assert.Equal(t, 1, total)
			require.Len(t, holders, 1)
			assert.Equal(t, 2, drv.queryCount, "a group-only page must not issue a user routes query")
			assert.Equal(t, []record.PermissionRoute{{Kind: record.PermissionRouteKindDirect}}, holders[0].Routes)
		})

		t.Run(string(dialect)+"/empty page skips routes query", func(t *testing.T) {
			drv := &scriptedDriver{
				rows: []*scriptedRows{
					{cols: []string{"kind", "id", "subject", "email", "username", "given_name", "middle_name", "family_name", "group_identifier", "description", "enabled"}},
					{cols: []string{"count"}, values: [][]driver.Value{{int64(5)}}},
				},
			}
			db := scriptedDBFor(t, drv, dialect)

			holders, total, err := db.GetRoleUserAndGroupHoldersPaginated(context.Background(), nil, 9, 9, 3)
			require.NoError(t, err)
			assert.Equal(t, 5, total)
			assert.Empty(t, holders)
			assert.Equal(t, 2, drv.queryCount, "an empty page must not issue a routes query")
		})
	}
}

// GetRoleClientHoldersPaginated must fetch the page's distinct clients, the client total, and all
// client routes (including group identifiers) in one set-based query per page (#1121 decision 9).
func TestGetRoleClientHoldersPaginated_SetBasedRetrievalOnAllEngines(t *testing.T) {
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
						cols: []string{"client_id", "route_kind", "group_id", "group_identifier"},
						values: [][]driver.Value{
							{int64(22), "group", int64(40), "fulfilment"},
							{int64(22), "direct", nil, nil},
							{int64(21), "direct", nil, nil},
						},
					},
				},
			}
			db := scriptedDBFor(t, drv, dialect)

			holders, total, err := db.GetRoleClientHoldersPaginated(context.Background(), nil, 9, 1, 2)
			require.NoError(t, err)
			assert.Equal(t, 4, total)
			require.Len(t, holders, 2)

			require.Equal(t, 3, drv.queryCount, "expected one page query, one count query, and one set-based routes query")
			require.Len(t, drv.statements, 3)
			routesQuery := drv.statements[2]
			assert.Contains(t, strings.ToUpper(routesQuery), " IN (")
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
					{Kind: record.PermissionRouteKindDirect},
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
					{Kind: record.PermissionRouteKindGroup, GroupID: 40, GroupIdentifier: "fulfilment"},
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

			holders, total, err := db.GetRoleClientHoldersPaginated(context.Background(), nil, 9, 9, 2)
			require.NoError(t, err)
			assert.Equal(t, 4, total)
			assert.Empty(t, holders)
			assert.Equal(t, 2, drv.queryCount, "an empty page must not issue a routes query")
		})
	}
}
