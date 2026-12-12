package datatests

import (
	"context"
	"database/sql"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/record"
)

// absentIDBase is the first of a run of ids no row holds. Every table's ids are assigned by the
// engine from one, so a billion up is free, and padding with distinct values is what makes the
// parameter count the real one: a list of 2,101 repetitions of the same id is one parameter after
// deduplication and would prove nothing.
const absentIDBase = int64(1_000_000_000)

// TestIDListLookups_MoreIDsThanOneStatementCanCarry asks every id-list lookup in commondb for more
// ids than a single statement can bind.
//
// Every id in an IN list is a bound parameter, and SQL Server refuses a statement carrying more
// than 2,100 of them with error 8003, the lowest ceiling of the four engines, so an unbounded list
// answered a valid request with an error rather than its rows. #373 fixed that at GetClientsByIDs,
// which is where the crash was noticed, and left twelve lookups in the same package expanding
// without a bound; they read long lists in several statements now, through forEachIDBatch, and
// this is the case that says so on every engine.
//
// One table rather than a case per file, because the property is one property and the id-list
// lookups differ only in what they select. A new lookup adds a row here so it is exercised with
// more ids than one statement can bind, proving the IN list is built from each batch rather than
// from the whole list.
//
// The list length is 2,101, one past SQL Server's 2,100-parameter ceiling, with the three real
// ids in the first, second and final batches (positions 0, 1500 and 2100), so a lookup that builds
// its IN list from the full slice fails with SQL Server error 8003 and one that drops the final
// batch loses a row. forEachIDBatch's own exact-multiple loop boundary (2,000) is shared by every
// lookup and pinned by TestForEachIDBatch_SplitsAtTheBudget in commondb (#373, #1055).
//
// Takes about 1.5-2.5 s on SQL Server because each lookup binds 2,101 parameters
// across three statements (1,000, 1,000 and 101) against the shared database.
//
// GetClientsByIDs keeps its own pair of cases in client_test.go: it was first, and it carries the
// repeated-id-across-a-boundary case that belongs to the deduplication rather than to the split.
// readEmailGroup is the one lookup absent here, because its list is the users whose address
// differs from another only by case, and a group of 2,101 of those cannot be built without 2,101
// accounts; its batching is pinned in commondb's own tier instead.
func TestIDListLookups_MoreIDsThanOneStatementCanCarry(t *testing.T) {
	const totalIDs = 2101
	positions := []int{0, 1500, 2100}

	testCases := []struct {
		name string
		// rows creates three rows and returns the three ids the list will name: the rows' own ids
		// where the lookup selects by primary key, and their parents' where it selects by a
		// foreign key.
		rows func(t *testing.T) []int64
		// answered runs the lookup with the padded list and returns, out of what came back, the
		// ids the list named.
		answered func(t *testing.T, ids []int64) []int64
	}{
		{
			name: "GetGroupsByIDs",
			rows: func(t *testing.T) []int64 {
				return idsOfThree(func() int64 { return createTestGroup(t).ID })
			},
			answered: func(t *testing.T, ids []int64) []int64 {
				groups, err := database.GetGroupsByIDs(context.Background(), nil, ids)
				requireNoLookupError(t, err)
				found := make([]int64, 0, len(groups))
				for _, group := range groups {
					found = append(found, group.ID)
				}
				return found
			},
		},
		{
			name: "GetGroupAttributesByGroupIDs",
			rows: func(t *testing.T) []int64 {
				return idsOfThree(func() int64 {
					group := createTestGroup(t)
					createTestGroupAttribute(t, group.ID)
					return group.ID
				})
			},
			answered: func(t *testing.T, ids []int64) []int64 {
				attributes, err := database.GetGroupAttributesByGroupIDs(context.Background(), nil, ids)
				requireNoLookupError(t, err)
				found := make([]int64, 0, len(attributes))
				for _, attribute := range attributes {
					found = append(found, attribute.GroupID)
				}
				return found
			},
		},
		{
			name: "GetGroupPermissionsByGroupIDs",
			rows: func(t *testing.T) []int64 {
				resource := createTestResource(t)
				permission := createTestPermission(t, resource)
				return idsOfThree(func() int64 {
					group := createTestGroup(t)
					createTestGroupPermission(t, group.ID, permission.ID)
					return group.ID
				})
			},
			answered: func(t *testing.T, ids []int64) []int64 {
				groupPermissions, err := database.GetGroupPermissionsByGroupIDs(context.Background(), nil, ids)
				requireNoLookupError(t, err)
				found := make([]int64, 0, len(groupPermissions))
				for _, groupPermission := range groupPermissions {
					found = append(found, groupPermission.GroupID)
				}
				return found
			},
		},
		{
			name: "GetPermissionsByIDs",
			rows: func(t *testing.T) []int64 {
				resource := createTestResource(t)
				return idsOfThree(func() int64 { return createTestPermission(t, resource).ID })
			},
			answered: func(t *testing.T, ids []int64) []int64 {
				permissions, err := database.GetPermissionsByIDs(context.Background(), nil, ids)
				requireNoLookupError(t, err)
				found := make([]int64, 0, len(permissions))
				for _, permission := range permissions {
					found = append(found, permission.ID)
				}
				return found
			},
		},
		{
			name: "GetResourcesByIDs",
			rows: func(t *testing.T) []int64 {
				return idsOfThree(func() int64 { return createTestResource(t).ID })
			},
			answered: func(t *testing.T, ids []int64) []int64 {
				resources, err := database.GetResourcesByIDs(context.Background(), nil, ids)
				requireNoLookupError(t, err)
				found := make([]int64, 0, len(resources))
				for _, resource := range resources {
					found = append(found, resource.ID)
				}
				return found
			},
		},
		{
			name: "GetBrandAssetsByIDs",
			rows: func(t *testing.T) []int64 {
				return idsOfThree(func() int64 { return createTestBrandAsset(t, database, record.BrandAssetKindLogo).ID })
			},
			answered: func(t *testing.T, ids []int64) []int64 {
				assets, err := database.GetBrandAssetsByIDs(context.Background(), nil, ids)
				requireNoLookupError(t, err)
				found := make([]int64, 0, len(assets))
				for _, asset := range assets {
					found = append(found, asset.ID)
				}
				return found
			},
		},
		{
			name: "GetCurrentLegalDocumentVersionsByLegalDocumentIDs",
			rows: func(t *testing.T) []int64 {
				return idsOfThree(func() int64 {
					doc := createLegalDocument(t, record.LegalDocumentKindMustAccept)
					publishVersion(t, doc.ID, 1, "Terms v1", "First text.")
					publishVersion(t, doc.ID, 2, "Terms v2", "Second text.")
					return doc.ID
				})
			},
			answered: func(t *testing.T, ids []int64) []int64 {
				versions, err := database.GetCurrentLegalDocumentVersionsByLegalDocumentIDs(context.Background(), nil, ids)
				requireNoLookupError(t, err)
				found := make([]int64, 0, len(versions))
				for _, version := range versions {
					if version.VersionNumber != 2 {
						t.Errorf("document %d answered version %d, want 2", version.LegalDocumentID, version.VersionNumber)
					}
					if version.Markdown != "" {
						t.Errorf("document %d answered non-empty Markdown", version.LegalDocumentID)
					}
					found = append(found, version.LegalDocumentID)
				}
				return found
			},
		},
		{
			name: "GetLegalDocumentVersionsByIDs",
			rows: func(t *testing.T) []int64 {
				doc := createLegalDocument(t, record.LegalDocumentKindMustAccept)
				n := 0
				return idsOfThree(func() int64 {
					n++
					return publishVersion(t, doc.ID, n, "Terms", "Stored markdown.").ID
				})
			},
			answered: func(t *testing.T, ids []int64) []int64 {
				versions, err := database.GetLegalDocumentVersionsByIDs(context.Background(), nil, ids)
				requireNoLookupError(t, err)
				found := make([]int64, 0, len(versions))
				for _, version := range versions {
					if version.Markdown != "" {
						t.Errorf("version %d answered non-empty Markdown", version.ID)
					}
					found = append(found, version.ID)
				}
				return found
			},
		},
		{
			name: "GetLegalDocumentClientsByLegalDocumentIDs",
			rows: func(t *testing.T) []int64 {
				client := createTestClient(t)
				return idsOfThree(func() int64 {
					doc := createLegalDocument(t, record.LegalDocumentKindMustAccept)
					linkDocumentToClient(t, doc.ID, client.ID)
					return doc.ID
				})
			},
			answered: func(t *testing.T, ids []int64) []int64 {
				links, err := database.GetLegalDocumentClientsByLegalDocumentIDs(context.Background(), nil, ids)
				requireNoLookupError(t, err)
				found := make([]int64, 0, len(links))
				for _, link := range links {
					found = append(found, link.LegalDocumentID)
				}
				return found
			},
		},
		{
			name: "GetUsersByIDs",
			rows: func(t *testing.T) []int64 {
				return idsOfThree(func() int64 { return createTestUser(t).ID })
			},
			answered: func(t *testing.T, ids []int64) []int64 {
				users, err := database.GetUsersByIDs(context.Background(), nil, ids)
				requireNoLookupError(t, err)
				found := make([]int64, 0, len(users))
				for id := range users {
					found = append(found, id)
				}
				return found
			},
		},
		{
			name: "GetUserGroupsByUserIDs",
			rows: func(t *testing.T) []int64 {
				group := createTestGroup(t)
				return idsOfThree(func() int64 {
					user := createTestUser(t)
					createTestUserGroupWithUserAndGroup(t, user.ID, group.ID)
					return user.ID
				})
			},
			answered: func(t *testing.T, ids []int64) []int64 {
				userGroups, err := database.GetUserGroupsByUserIDs(context.Background(), nil, ids)
				requireNoLookupError(t, err)
				found := make([]int64, 0, len(userGroups))
				for _, userGroup := range userGroups {
					found = append(found, userGroup.UserID)
				}
				return found
			},
		},
		{
			name: "GetUserPermissionsByUserIDs",
			rows: func(t *testing.T) []int64 {
				resource := createTestResource(t)
				permission := createTestPermission(t, resource)
				return idsOfThree(func() int64 {
					user := createTestUser(t)
					createTestUserPermissionWithUserAndPermission(t, user.ID, permission.ID)
					return user.ID
				})
			},
			answered: func(t *testing.T, ids []int64) []int64 {
				userPermissions, err := database.GetUserPermissionsByUserIDs(context.Background(), nil, ids)
				requireNoLookupError(t, err)
				found := make([]int64, 0, len(userPermissions))
				for _, userPermission := range userPermissions {
					found = append(found, userPermission.UserID)
				}
				return found
			},
		},
		{
			name: "GetUserSessionClientsByUserSessionIDs",
			rows: func(t *testing.T) []int64 {
				client := createTestClient(t)
				return idsOfThree(func() int64 {
					user := createTestUser(t)
					session := createTestUserSession(t, user.ID)
					createTestUserSessionClientWithIDs(t, session.ID, client.ID)
					return session.ID
				})
			},
			answered: func(t *testing.T, ids []int64) []int64 {
				sessionClients, err := database.GetUserSessionClientsByUserSessionIDs(context.Background(), nil, ids)
				requireNoLookupError(t, err)
				found := make([]int64, 0, len(sessionClients))
				for _, sessionClient := range sessionClients {
					found = append(found, sessionClient.UserSessionID)
				}
				return found
			},
		},
		{
			name: "GetUserSessionsClientByIDs",
			rows: func(t *testing.T) []int64 {
				client := createTestClient(t)
				return idsOfThree(func() int64 {
					user := createTestUser(t)
					session := createTestUserSession(t, user.ID)
					return createTestUserSessionClientWithIDs(t, session.ID, client.ID).ID
				})
			},
			answered: func(t *testing.T, ids []int64) []int64 {
				sessionClients, err := database.GetUserSessionsClientByIDs(context.Background(), nil, ids)
				requireNoLookupError(t, err)
				found := make([]int64, 0, len(sessionClients))
				for _, sessionClient := range sessionClients {
					found = append(found, sessionClient.ID)
				}
				return found
			},
		},
		{
			// The one write in the family. It answers nothing, so the rows are read back and the
			// ones carrying the new generation are what the list reached.
			name: "PromoteRefreshTokenGenerations",
			rows: func(t *testing.T) []int64 {
				return idsOfThree(func() int64 { return createTestRefreshToken(t).ID })
			},
			answered: func(t *testing.T, ids []int64) []int64 {
				const generation = int64(4242)
				err := database.RunInTransaction(context.Background(), func(tx *sql.Tx) error {
					return database.PromoteRefreshTokenGenerations(context.Background(), tx, ids, generation)
				})
				requireNoLookupError(t, err)

				found := make([]int64, 0, 3)
				for _, id := range ids {
					if id >= absentIDBase {
						continue
					}
					token, err := database.GetRefreshTokenByID(context.Background(), nil, id)
					requireNoLookupError(t, err)
					if token != nil && token.AuthStateGeneration == generation {
						found = append(found, token.ID)
					}
				}
				return found
			},
		},
		{
			name: "GetRolesByIDs",
			rows: func(t *testing.T) []int64 {
				return idsOfThree(func() int64 { return createTestRole(t).ID })
			},
			answered: func(t *testing.T, ids []int64) []int64 {
				roles, err := database.GetRolesByIDs(context.Background(), nil, ids)
				requireNoLookupError(t, err)
				found := make([]int64, 0, len(roles))
				for _, role := range roles {
					found = append(found, role.ID)
				}
				return found
			},
		},
		{
			name: "GetRolePermissionsByRoleIDs",
			rows: func(t *testing.T) []int64 {
				resource := createTestResource(t)
				permission := createTestPermission(t, resource)
				return idsOfThree(func() int64 {
					role := createTestRole(t)
					grantToRole(t, database, role.ID, permission.ID)
					return role.ID
				})
			},
			answered: func(t *testing.T, ids []int64) []int64 {
				rps, err := database.GetRolePermissionsByRoleIDs(context.Background(), nil, ids)
				requireNoLookupError(t, err)
				found := make([]int64, 0, len(rps))
				for _, rp := range rps {
					found = append(found, rp.RoleID)
				}
				return found
			},
		},
		{
			name: "GetUserRolesByUserIDs",
			rows: func(t *testing.T) []int64 {
				role := createTestRole(t)
				return idsOfThree(func() int64 {
					user := createTestUser(t)
					giveRoleToUser(t, database, user.ID, role.ID)
					return user.ID
				})
			},
			answered: func(t *testing.T, ids []int64) []int64 {
				urs, err := database.GetUserRolesByUserIDs(context.Background(), nil, ids)
				requireNoLookupError(t, err)
				found := make([]int64, 0, len(urs))
				for _, ur := range urs {
					found = append(found, ur.UserID)
				}
				return found
			},
		},
		{
			name: "GetClientRolesByClientIDs",
			rows: func(t *testing.T) []int64 {
				role := createTestRole(t)
				return idsOfThree(func() int64 {
					client := createTestClient(t)
					giveRoleToClient(t, database, client.ID, role.ID)
					return client.ID
				})
			},
			answered: func(t *testing.T, ids []int64) []int64 {
				crs, err := database.GetClientRolesByClientIDs(context.Background(), nil, ids)
				requireNoLookupError(t, err)
				found := make([]int64, 0, len(crs))
				for _, cr := range crs {
					found = append(found, cr.ClientID)
				}
				return found
			},
		},
		{
			name: "GetGroupRolesByGroupIDs",
			rows: func(t *testing.T) []int64 {
				role := createTestRole(t)
				return idsOfThree(func() int64 {
					group := createTestGroup(t)
					giveRoleToGroup(t, database, group.ID, role.ID)
					return group.ID
				})
			},
			answered: func(t *testing.T, ids []int64) []int64 {
				grs, err := database.GetGroupRolesByGroupIDs(context.Background(), nil, ids)
				requireNoLookupError(t, err)
				found := make([]int64, 0, len(grs))
				for _, gr := range grs {
					found = append(found, gr.GroupID)
				}
				return found
			},
		},
		{
			name: "GetRoleVisibleClientsByRoleIDs",
			rows: func(t *testing.T) []int64 {
				client := createTestClient(t)
				return idsOfThree(func() int64 {
					role := createTestRole(t)
					makeRoleVisibleToClient(t, database, role.ID, client.ID)
					return role.ID
				})
			},
			answered: func(t *testing.T, ids []int64) []int64 {
				links, err := database.GetRoleVisibleClientsByRoleIDs(context.Background(), nil, ids)
				requireNoLookupError(t, err)
				found := make([]int64, 0, len(links))
				for _, link := range links {
					found = append(found, link.RoleID)
				}
				return found
			},
		},
		{
			name: "GetClientGroupsByClientIDs",
			rows: func(t *testing.T) []int64 {
				group := createTestGroup(t)
				return idsOfThree(func() int64 {
					client := createTestClient(t)
					addClientToGroup(t, database, client.ID, group.ID)
					return client.ID
				})
			},
			answered: func(t *testing.T, ids []int64) []int64 {
				clientGroups, err := database.GetClientGroupsByClientIDs(context.Background(), nil, ids)
				requireNoLookupError(t, err)
				found := make([]int64, 0, len(clientGroups))
				for _, cg := range clientGroups {
					found = append(found, cg.ClientID)
				}
				return found
			},
		},
		{
			name: "CountGroupClientMembersByGroupIDs",
			rows: func(t *testing.T) []int64 {
				client := createTestClient(t)
				return idsOfThree(func() int64 {
					group := createTestGroup(t)
					addClientToGroup(t, database, client.ID, group.ID)
					return group.ID
				})
			},
			answered: func(t *testing.T, ids []int64) []int64 {
				counts, err := database.CountGroupClientMembersByGroupIDs(context.Background(), nil, ids)
				requireNoLookupError(t, err)
				found := make([]int64, 0, len(counts))
				for groupID, count := range counts {
					if count != 1 {
						t.Errorf("group %d answered count %d, want 1", groupID, count)
					}
					found = append(found, groupID)
				}
				return found
			},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			realIDs := testCase.rows(t)
			if len(realIDs) != 3 {
				t.Fatalf("the fixture must create three rows, it created %d", len(realIDs))
			}

			ids := make([]int64, totalIDs)
			for i := range ids {
				ids[i] = absentIDBase + int64(i)
			}
			for i, position := range positions {
				ids[position] = realIDs[i]
			}

			found := testCase.answered(t, ids)

			for _, realID := range realIDs {
				if !containsID(found, realID) {
					t.Errorf("the list named id %d and the answer does not carry it: %v", realID, found)
				}
			}
			for _, id := range found {
				if id >= absentIDBase {
					t.Errorf("the answer carries id %d, which no row holds", id)
				}
			}
		})
	}
}

// idsOfThree runs create three times and collects what it returned, which is the shape every row
// in the table above builds its fixture with.
func idsOfThree(create func() int64) []int64 {
	ids := make([]int64, 0, 3)
	for i := 0; i < 3; i++ {
		ids = append(ids, create())
	}
	return ids
}

// requireNoLookupError stops the case on the failure it exists to catch. Before the split, a list
// past the ceiling came back from SQL Server as error 8003 rather than as rows, and a case that
// carried on to the assertions would report a missing row instead of the refusal that caused it.
func requireNoLookupError(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("the lookup answered an error rather than its rows: %v", err)
	}
}

func containsID(ids []int64, wanted int64) bool {
	for _, id := range ids {
		if id == wanted {
			return true
		}
	}
	return false
}
