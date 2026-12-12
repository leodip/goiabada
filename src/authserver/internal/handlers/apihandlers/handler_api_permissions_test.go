package apihandlers

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/core/i18n"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/data"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/inputvalidation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// The system resource's permissions are answered as stored. The read used to drop the userinfo
// row, which the save then demanded as a built-in, so a save built from the read was refused
// (#449); nothing is special-cased now, a row that happens to be identified userinfo included.
func TestHandlePermissionsByResourceGet_TheSystemResourceIsAnsweredAsStored(t *testing.T) {
	database := datamocks.NewDatabase(t)

	system := &record.Resource{ID: 1, ResourceIdentifier: builtin.AuthServerResourceIdentifier}
	stored := []record.Permission{
		{ID: 10, PermissionIdentifier: "userinfo", ResourceID: 1, Description: "Created by an administrator"},
		{ID: 11, PermissionIdentifier: builtin.ManageAccountPermissionIdentifier, ResourceID: 1, Description: "Manage account"},
		{ID: 12, PermissionIdentifier: builtin.ManagePermissionIdentifier, ResourceID: 1, Description: "Manage"},
	}
	database.On("GetPermissionsByResourceID", mock.Anything, (*sql.Tx)(nil), int64(1)).Return(stored, nil).Once()
	database.On("PermissionsLoadResources", mock.Anything, (*sql.Tx)(nil), mock.Anything).
		Run(func(args mock.Arguments) {
			for i := range args.Get(2).([]record.Permission) {
				args.Get(2).([]record.Permission)[i].Resource = *system
			}
		}).Return(nil).Once()
	database.On("GetAllPermissionRenames", mock.Anything, (*sql.Tx)(nil)).Return(nil, nil).Once()

	req := withPathValue(httptest.NewRequest(http.MethodGet, "/api/v1/admin/resources/1/permissions", nil), "resourceId", "1")
	rr := httptest.NewRecorder()
	HandlePermissionsByResourceGet(database).ServeHTTP(rr, req)

	require.Equal(t, http.StatusOK, rr.Code)
	var response api.GetPermissionsByResourceResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &response))
	identifiers := make([]string, 0, len(response.Permissions))
	for _, p := range response.Permissions {
		identifiers = append(identifiers, p.PermissionIdentifier)
	}
	assert.Equal(t, []string{"userinfo", builtin.ManageAccountPermissionIdentifier, builtin.ManagePermissionIdentifier}, identifiers)
	database.AssertExpectations(t)
}

func TestHandlePermissionsByResourceGet_IncludesRenameMetadataOnlyForRenamedPermissions(t *testing.T) {
	renamedAt := time.Date(2026, 12, 10, 15, 30, 0, 0, time.UTC)

	t.Run("authserver carries renamedFrom and renamedAt on renamed entries only", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		system := &record.Resource{ID: 1, ResourceIdentifier: builtin.AuthServerResourceIdentifier, Description: "Goiabada"}
		stored := []record.Permission{
			{ID: 10, PermissionIdentifier: builtin.ReadUsersPermissionIdentifier, ResourceID: 1, Description: "Read users"},
			{ID: 20, PermissionIdentifier: "read-users-custom", ResourceID: 1, Description: "Operator custom permission"},
		}
		database.On("GetPermissionsByResourceID", mock.Anything, (*sql.Tx)(nil), int64(1)).Return(stored, nil).Once()
		database.On("PermissionsLoadResources", mock.Anything, (*sql.Tx)(nil), mock.Anything).
			Run(func(args mock.Arguments) {
				for i := range args.Get(2).([]record.Permission) {
					args.Get(2).([]record.Permission)[i].Resource = *system
				}
			}).Return(nil).Once()
		database.On("GetAllPermissionRenames", mock.Anything, (*sql.Tx)(nil)).Return([]record.PermissionRename{
			{
				ID:                      1,
				PermissionID:            20,
				OldPermissionIdentifier: "read-users",
				NewPermissionIdentifier: "read-users-custom",
				RenamedAt:               renamedAt,
			},
			{
				ID:                      2,
				PermissionID:            999, // deleted permission still in record
				OldPermissionIdentifier: "read-clients",
				NewPermissionIdentifier: "read-clients-custom",
				RenamedAt:               renamedAt,
			},
		}, nil).Once()

		req := withPathValue(httptest.NewRequest(http.MethodGet, "/api/v1/admin/resources/1/permissions", nil), "resourceId", "1")
		rr := httptest.NewRecorder()
		HandlePermissionsByResourceGet(database).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		var raw struct {
			Permissions []map[string]any `json:"permissions"`
		}
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &raw))
		require.Len(t, raw.Permissions, 2)

		assert.Equal(t, builtin.ReadUsersPermissionIdentifier, raw.Permissions[0]["permissionIdentifier"])
		assert.NotContains(t, raw.Permissions[0], "renamedFrom")
		assert.NotContains(t, raw.Permissions[0], "renamedAt")

		assert.Equal(t, "read-users-custom", raw.Permissions[1]["permissionIdentifier"])
		assert.Equal(t, "read-users", raw.Permissions[1]["renamedFrom"])
		assert.Equal(t, "2026-12-10T15:30:00Z", raw.Permissions[1]["renamedAt"])
		database.AssertExpectations(t)
	})

	t.Run("non-authserver resource does not read renames or emit rename fields", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		other := &record.Resource{ID: 7, ResourceIdentifier: "billing-api", Description: "Billing"}
		stored := []record.Permission{
			{ID: 20, PermissionIdentifier: "read", ResourceID: 7, Description: "Read"},
		}
		database.On("GetPermissionsByResourceID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(stored, nil).Once()
		database.On("PermissionsLoadResources", mock.Anything, (*sql.Tx)(nil), mock.Anything).
			Run(func(args mock.Arguments) {
				for i := range args.Get(2).([]record.Permission) {
					args.Get(2).([]record.Permission)[i].Resource = *other
				}
			}).Return(nil).Once()

		req := withPathValue(httptest.NewRequest(http.MethodGet, "/api/v1/admin/resources/7/permissions", nil), "resourceId", "7")
		rr := httptest.NewRecorder()
		HandlePermissionsByResourceGet(database).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code)
		var raw struct {
			Permissions []map[string]any `json:"permissions"`
		}
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &raw))
		require.Len(t, raw.Permissions, 1)
		assert.NotContains(t, raw.Permissions[0], "renamedFrom")
		assert.NotContains(t, raw.Permissions[0], "renamedAt")
		database.AssertExpectations(t)
	})

	t.Run("failed rename read answers 500", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		system := &record.Resource{ID: 1, ResourceIdentifier: builtin.AuthServerResourceIdentifier}
		stored := []record.Permission{
			{ID: 10, PermissionIdentifier: builtin.ManagePermissionIdentifier, ResourceID: 1, Description: "Manage"},
		}
		database.On("GetPermissionsByResourceID", mock.Anything, (*sql.Tx)(nil), int64(1)).Return(stored, nil).Once()
		database.On("PermissionsLoadResources", mock.Anything, (*sql.Tx)(nil), mock.Anything).
			Run(func(args mock.Arguments) {
				for i := range args.Get(2).([]record.Permission) {
					args.Get(2).([]record.Permission)[i].Resource = *system
				}
			}).Return(nil).Once()
		database.On("GetAllPermissionRenames", mock.Anything, (*sql.Tx)(nil)).Return(nil, errors.New("db down")).Once()

		req := withPathValue(httptest.NewRequest(http.MethodGet, "/api/v1/admin/resources/1/permissions", nil), "resourceId", "1")
		rr := httptest.NewRecorder()
		HandlePermissionsByResourceGet(database).ServeHTTP(rr, req)

		assert.Equal(t, http.StatusInternalServerError, rr.Code)
		code, _ := decodeErrorEnvelope(t, rr)
		assert.Equal(t, "INTERNAL_SERVER_ERROR", code)
		database.AssertExpectations(t)
	})
}

// Decision 20: renamedFrom and renamedAt belong to GET /resources/{resourceId}/permissions alone.
// User, group, client and role permission reads keep the shared PermissionResponse shape.
func TestPermissionReadsOutsideResource_CarryNoRenameFields(t *testing.T) {
	system := record.Resource{ID: 1, ResourceIdentifier: builtin.AuthServerResourceIdentifier, Description: "Goiabada"}
	renamedPerm := record.Permission{
		ID:                   20,
		PermissionIdentifier: "read-users-custom",
		Description:          "Operator custom permission",
		ResourceID:           1,
		Resource:             system,
	}

	assertNoRenameFields := func(t *testing.T, body []byte) {
		t.Helper()
		var raw struct {
			Permissions []map[string]any `json:"permissions"`
		}
		require.NoError(t, json.Unmarshal(body, &raw))
		require.Len(t, raw.Permissions, 1)
		assert.Equal(t, "read-users-custom", raw.Permissions[0]["permissionIdentifier"])
		assert.NotContains(t, raw.Permissions[0], "renamedFrom")
		assert.NotContains(t, raw.Permissions[0], "renamedAt")
	}

	t.Run("user permissions", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.User{ID: 5}, nil).Once()
		database.On("UserLoadPermissions", mock.Anything, (*sql.Tx)(nil), mock.Anything).
			Run(func(args mock.Arguments) {
				args.Get(2).(*record.User).Permissions = []record.Permission{renamedPerm}
			}).Return(nil).Once()
		database.On("PermissionsLoadResources", mock.Anything, (*sql.Tx)(nil), mock.Anything).
			Run(func(args mock.Arguments) {
				args.Get(2).([]record.Permission)[0].Resource = system
			}).Return(nil).Once()

		req := withPathValue(httptest.NewRequest(http.MethodGet, "/api/v1/admin/users/5/permissions", nil), "id", "5")
		rr := httptest.NewRecorder()
		HandleUserPermissionsGet(database).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assertNoRenameFields(t, rr.Body.Bytes())
		database.AssertExpectations(t)
	})

	t.Run("group permissions", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(6)).Return(&record.Group{ID: 6}, nil).Once()
		database.On("GroupLoadPermissions", mock.Anything, (*sql.Tx)(nil), mock.Anything).
			Run(func(args mock.Arguments) {
				args.Get(2).(*record.Group).Permissions = []record.Permission{renamedPerm}
			}).Return(nil).Once()
		database.On("GetResourceByID", mock.Anything, (*sql.Tx)(nil), int64(1)).Return(&system, nil).Once()
		database.On("CountGroupMembers", mock.Anything, (*sql.Tx)(nil), int64(6)).Return(0, nil).Once()
		database.On("CountGroupClientMembersByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{6}).Return(map[int64]int{}, nil).Once()

		req := withPathValue(httptest.NewRequest(http.MethodGet, "/api/v1/admin/groups/6/permissions", nil), "id", "6")
		rr := httptest.NewRecorder()
		HandleGroupPermissionsGet(database).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assertNoRenameFields(t, rr.Body.Bytes())
		database.AssertExpectations(t)
	})

	t.Run("client permissions", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Client{ID: 7}, nil).Once()
		database.On("ClientLoadPermissions", mock.Anything, (*sql.Tx)(nil), mock.Anything).
			Run(func(args mock.Arguments) {
				args.Get(2).(*record.Client).Permissions = []record.Permission{renamedPerm}
			}).Return(nil).Once()
		database.On("PermissionsLoadResources", mock.Anything, (*sql.Tx)(nil), mock.Anything).
			Run(func(args mock.Arguments) {
				args.Get(2).([]record.Permission)[0].Resource = system
			}).Return(nil).Once()

		req := withPathValue(httptest.NewRequest(http.MethodGet, "/api/v1/admin/clients/7/permissions", nil), "id", "7")
		rr := httptest.NewRecorder()
		HandleClientPermissionsGet(database).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assertNoRenameFields(t, rr.Body.Bytes())
		database.AssertExpectations(t)
	})

	t.Run("role permissions", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(8)).Return(&record.Role{ID: 8, VisibleToAllClients: true}, nil).Once()
		database.On("RoleLoadPermissions", mock.Anything, (*sql.Tx)(nil), mock.Anything).
			Run(func(args mock.Arguments) {
				args.Get(2).(*record.Role).Permissions = []record.Permission{renamedPerm}
			}).Return(nil).Once()
		database.On("PermissionsLoadResources", mock.Anything, (*sql.Tx)(nil), mock.Anything).
			Run(func(args mock.Arguments) {
				args.Get(2).([]record.Permission)[0].Resource = system
			}).Return(nil).Once()
		database.On("CountRoleHolders", mock.Anything, (*sql.Tx)(nil), int64(8)).Return(record.RoleHolderCounts{}, nil).Once()

		req := withPathValue(httptest.NewRequest(http.MethodGet, "/api/v1/admin/roles/8/permissions", nil), "id", "8")
		rr := httptest.NewRecorder()
		HandleRolePermissionsGet(database).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assertNoRenameFields(t, rr.Body.Bytes())
		database.AssertExpectations(t)
	})
}

// TestHandleResourcePermissionsPut_BuiltInPermissionMissingFromDB verifies that when
// a built-in permission is missing from the system resource's database rows, the handler
// returns HTTP 500 with an appropriate integrity error message.
// This is a unit test because simulating a missing built-in permission in integration tests
// would cascade FK deletions that can't be rolled back.
func TestHandleResourcePermissionsPut_BuiltInPermissionMissingFromDB(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	identifierValidator := inputvalidation.NewIdentifierValidator()

	handler := HandleResourcePermissionsPut(database, identifierValidator, auditLogger)

	// System-level resource (authserver)
	resource := &record.Resource{
		ID:                 1,
		ResourceIdentifier: builtin.AuthServerResourceIdentifier,
	}

	// Return existing permissions that are MISSING the "manage" built-in permission
	existingPerms := []record.Permission{
		{ID: 11, PermissionIdentifier: builtin.ManageAccountPermissionIdentifier, ResourceID: 1, Description: "Manage account"},
		// "manage" is intentionally missing
		{ID: 13, PermissionIdentifier: builtin.AdminReadPermissionIdentifier, ResourceID: 1, Description: "Admin read"},
		{ID: 14, PermissionIdentifier: builtin.ManageUsersPermissionIdentifier, ResourceID: 1, Description: "Manage users"},
		{ID: 15, PermissionIdentifier: builtin.ManageClientsPermissionIdentifier, ResourceID: 1, Description: "Manage clients"},
		{ID: 16, PermissionIdentifier: builtin.ManageSettingsPermissionIdentifier, ResourceID: 1, Description: "Manage settings"},
	}

	database.On("GetResourceByID", mock.Anything, (*sql.Tx)(nil), int64(1)).Return(resource, nil)
	database.On("GetPermissionsByResourceID", mock.Anything, (*sql.Tx)(nil), int64(1)).Return(existingPerms, nil)

	// Build a valid request body that includes all the permissions we have
	var permUpserts []api.ResourcePermissionUpsert
	for _, p := range existingPerms {
		permUpserts = append(permUpserts, api.ResourcePermissionUpsert{
			ID:                   p.ID,
			PermissionIdentifier: p.PermissionIdentifier,
			Description:          p.Description,
		})
	}
	reqBody := api.UpdateResourcePermissionsRequest{Permissions: permUpserts, ExpectedPermissions: permUpserts}
	body, err := json.Marshal(reqBody)
	require.NoError(t, err)

	req, _ := http.NewRequest("PUT", "/api/v1/admin/resources/1/permissions", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.SetPathValue("resourceId", "1")
	rr := httptest.NewRecorder()

	handler.ServeHTTP(rr, req)

	assert.Equal(t, http.StatusInternalServerError, rr.Code)

	// The detail is in the log, not on the wire: every 500 on this surface answers the one
	// code and the one sentence, and the identifier that is missing goes to the operator as a
	// structured attribute (#279 decision 7).
	var response map[string]interface{}
	err = json.Unmarshal(rr.Body.Bytes(), &response)
	require.NoError(t, err)
	assert.Equal(t, "INTERNAL_SERVER_ERROR", response["error_code"])
	assert.Contains(t, response["error_description"], "An unexpected server error has occurred")

	database.AssertExpectations(t)
	assertNotAttemptedOnClientDatabase(t, database, "RunInTransaction")
}

// Seam 6 for PUT /resources/{id}/permissions, the one list save that keeps its own comparison:
// entries are renamed and re-described as well as added and dropped, so it plans with the rows'
// ids rather than replaceSet, inside the same three steps as the other six saves (#406, #428).

// resourcePermsTx is the transaction the stub hands the save's body. Not nil: a write expected on
// it cannot be matched by one made outside the transaction.
var resourcePermsTx = &sql.Tx{}

const resourcePermsID = int64(7)

// resourcePermsStored is the resource's stored permissions in the cases below: read, write, admin.
func resourcePermsStored() []record.Permission {
	return []record.Permission{
		{ID: 31, ResourceID: resourcePermsID, PermissionIdentifier: "read", Description: "Read"},
		{ID: 32, ResourceID: resourcePermsID, PermissionIdentifier: "write", Description: "Write"},
		{ID: 33, ResourceID: resourcePermsID, PermissionIdentifier: "admin", Description: "Admin"},
	}
}

// loadedEntries is permissions as a caller that read them sends them back as its loaded list.
func loadedEntries(permissions []record.Permission) []api.ResourcePermissionUpsert {
	out := make([]api.ResourcePermissionUpsert, 0, len(permissions))
	for _, p := range permissions {
		out = append(out, api.ResourcePermissionUpsert{ID: p.ID, PermissionIdentifier: p.PermissionIdentifier, Description: p.Description})
	}
	return out
}

// resourcePermsEdit is the save most cases send against resourcePermsStored: read re-described,
// write kept as it is, admin dropped, audit created.
func resourcePermsEdit() []api.ResourcePermissionUpsert {
	return []api.ResourcePermissionUpsert{
		{ID: 31, PermissionIdentifier: "read", Description: "Read everything"},
		{ID: 32, PermissionIdentifier: "write", Description: "Write"},
		{PermissionIdentifier: "audit", Description: "Audit"},
	}
}

func resourcePermsBody(t *testing.T, permissions, expected []api.ResourcePermissionUpsert) string {
	t.Helper()
	body, err := json.Marshal(api.UpdateResourcePermissionsRequest{Permissions: permissions, ExpectedPermissions: expected})
	require.NoError(t, err)
	return string(body)
}

// serveResourcePerms runs the save on a PUT carrying body.
func serveResourcePerms(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPut, "/api/v1/admin/resources/7/permissions", strings.NewReader(body))
	r.SetPathValue("resourceId", "7")
	rr := httptest.NewRecorder()
	HandleResourcePermissionsPut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, r)
	return rr
}

// expectResourcePermsResource registers the resource read the save makes first.
func expectResourcePermsResource(database *datamocks.Database, resourceIdentifier string) {
	database.On("GetResourceByID", mock.Anything, (*sql.Tx)(nil), resourcePermsID).
		Return(&record.Resource{ID: resourcePermsID, ResourceIdentifier: resourceIdentifier}, nil).Once()
}

// expectResourcePermsChecked registers the read of the stored rows step 1 refuses against,
// outside the transaction.
func expectResourcePermsChecked(database *datamocks.Database, stored []record.Permission) {
	database.On("GetPermissionsByResourceID", mock.Anything, (*sql.Tx)(nil), resourcePermsID).Return(stored, nil).Once()
}

// expectResourcePermsRead registers the read of the stored rows on the save's transaction.
func expectResourcePermsRead(database *datamocks.Database, stored []record.Permission) {
	database.On("GetPermissionsByResourceID", mock.Anything, resourcePermsTx, resourcePermsID).Return(stored, nil).Once()
}

// expectResourcePermsAudit accepts the one consolidated event and counts it.
func expectResourcePermsAudit(t *testing.T, auditLogger *handlersmocks.AuditLogger, order *[]string) *int {
	count := new(int)
	auditLogger.On("Log", mock.Anything, audit.EventUpdatedResourcePermissions, mock.Anything).
		Run(func(args mock.Arguments) {
			details := args.Get(2).(map[string]interface{})
			assert.Equal(t, resourcePermsID, details["resource_id"])
			assert.Contains(t, details, "logged_in_user")
			*count++
			if order != nil {
				*order = append(*order, "audit")
			}
		}).Return()
	return count
}

// The save is one transaction: the stored rows are read on the transaction the writes use,
// compared with the list the caller loaded, and changed by exactly the plan, on that transaction:
// the dropped row deleted, the re-described row updated, the unchanged row left alone, the new
// entry created. The one audit event follows the commit (#406, #428).
func TestHandleResourcePermissionsPut_SavesTheExactPlanInOneTransaction(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	expectResourcePermsResource(database, "a-resource")
	expectResourcePermsChecked(database, resourcePermsStored())
	var order []string
	stub := datamocks.ExpectRunInTransaction(database, resourcePermsTx, func(edge string) { order = append(order, edge) })
	expectResourcePermsRead(database, resourcePermsStored())
	database.On("DeletePermission", mock.Anything, resourcePermsTx, int64(33)).
		Run(func(mock.Arguments) { order = append(order, "delete") }).Return(nil).Once()
	var updated []record.Permission
	database.On("UpdatePermission", mock.Anything, resourcePermsTx, mock.Anything).
		Run(func(args mock.Arguments) {
			updated = append(updated, *args.Get(2).(*record.Permission))
			order = append(order, "update")
		}).Return(nil).Once()
	var created []record.Permission
	database.On("CreatePermission", mock.Anything, resourcePermsTx, mock.Anything).
		Run(func(args mock.Arguments) {
			created = append(created, *args.Get(2).(*record.Permission))
			order = append(order, "create")
		}).Return(nil).Once()
	audits := expectResourcePermsAudit(t, auditLogger, &order)

	rr := serveResourcePerms(database, auditLogger, resourcePermsBody(t, resourcePermsEdit(), loadedEntries(resourcePermsStored())))

	assert.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	require.NoError(t, stub.BodyErr)
	require.Len(t, updated, 1, "the re-described row, and not the unchanged one")
	assert.Equal(t, int64(31), updated[0].ID)
	assert.Equal(t, "read", updated[0].PermissionIdentifier)
	assert.Equal(t, "Read everything", updated[0].Description)
	require.Len(t, created, 1)
	assert.Equal(t, record.Permission{ResourceID: resourcePermsID, PermissionIdentifier: "audit", Description: "Audit"}, created[0])
	assert.Equal(t, 1, *audits)
	assert.Equal(t, []string{"begin", "delete", "update", "create", "commit", "audit"}, order)
	database.AssertExpectations(t)
}

// A rename is an update of the named row, on the transaction, and nothing else.
func TestHandleResourcePermissionsPut_ARenameUpdatesTheNamedRow(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	stored := resourcePermsStored()
	expectResourcePermsResource(database, "a-resource")
	expectResourcePermsChecked(database, stored)
	datamocks.ExpectRunInTransaction(database, resourcePermsTx)
	expectResourcePermsRead(database, stored)
	database.On("UpdatePermission", mock.Anything, resourcePermsTx, mock.MatchedBy(func(p *record.Permission) bool {
		return p.ID == 33 && p.PermissionIdentifier == "manage" && p.Description == "Admin"
	})).Return(nil).Once()
	expectResourcePermsAudit(t, auditLogger, nil)

	wanted := loadedEntries(stored)
	wanted[2].PermissionIdentifier = "manage"
	rr := serveResourcePerms(database, auditLogger, resourcePermsBody(t, wanted, loadedEntries(stored)))

	assert.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	database.AssertExpectations(t)
	assertNotAttemptedOnClientDatabase(t, database, "CreatePermission", "DeletePermission")
}

// A failure part way through commits nothing: the body hands the driver's error to the helper,
// which is when the real one rolls back, and the answer is one 500 with nothing audited. Written
// autocommitted, as this save was, the updates before the failure stayed committed under the 500
// (#406, #428).
func TestHandleResourcePermissionsPut_AFailedWriteCommitsNothing(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	expectResourcePermsResource(database, "a-resource")
	expectResourcePermsChecked(database, resourcePermsStored())
	stub := datamocks.ExpectRunInTransaction(database, resourcePermsTx)
	expectResourcePermsRead(database, resourcePermsStored())
	database.On("DeletePermission", mock.Anything, resourcePermsTx, int64(33)).Return(nil).Once()
	database.On("UpdatePermission", mock.Anything, resourcePermsTx, mock.Anything).Return(nil).Once()
	diskFull := errors.New("the disk is full")
	database.On("CreatePermission", mock.Anything, resourcePermsTx, mock.Anything).Return(diskFull).Once()

	rr := serveResourcePerms(database, auditLogger, resourcePermsBody(t, resourcePermsEdit(), loadedEntries(resourcePermsStored())))

	assert.Equal(t, http.StatusInternalServerError, rr.Code)
	assert.Equal(t, 1, strings.Count(rr.Body.String(), "INTERNAL_SERVER_ERROR"), "exactly one error response")
	require.ErrorIs(t, stub.BodyErr, diskFull, "the body hands the driver's error to the helper, which rolls back")
	assert.Contains(t, stub.BodyErr.Error(), "database error creating permission audit")
	database.AssertExpectations(t)
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
}

// Unlike locked list saves, resource permissions take no row lock, so two overlapping Admin API
// saves adding the same identifier at the same moment can meet the unique index: 409
// CONCURRENT_UPDATE, the whole save rolled back and nothing audited, where the autocommitted
// writes answered it 500 with the earlier writes kept (#428, #1135).
func TestHandleResourcePermissionsPut_AUniqueKeyRaceAnswersConflict(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	expectResourcePermsResource(database, "a-resource")
	expectResourcePermsChecked(database, resourcePermsStored())
	stub := datamocks.ExpectRunInTransaction(database, resourcePermsTx)
	expectResourcePermsRead(database, resourcePermsStored())
	database.On("DeletePermission", mock.Anything, resourcePermsTx, int64(33)).Return(nil).Once()
	database.On("UpdatePermission", mock.Anything, resourcePermsTx, mock.Anything).Return(nil).Once()
	refused := errs.Errorf("%w: %w", data.ErrUniqueViolation, errs.New("duplicate key value violates unique constraint \"idx_permissions_permission_identifier_resource\""))
	database.On("CreatePermission", mock.Anything, resourcePermsTx, mock.Anything).Return(refused).Once()

	rr := serveResourcePerms(database, auditLogger, resourcePermsBody(t, resourcePermsEdit(), loadedEntries(resourcePermsStored())))

	assert.Equal(t, http.StatusConflict, rr.Code)
	code, _ := decodeErrorEnvelope(t, rr)
	assert.Equal(t, "CONCURRENT_UPDATE", code)
	require.ErrorIs(t, stub.BodyErr, data.ErrUniqueViolation, "the body hands the refusal to the helper, which rolls back")
	database.AssertExpectations(t)
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
}

// The stored rows failing to read inside the transaction is one 500 under its own message, with no
// write and no audit: with the read's error ignored, a save dropping every permission would find
// nothing to delete and answer 200 with them all still stored, and with both lists empty it would
// answer 200 over a read that never happened (#428).
func TestHandleResourcePermissionsPut_AFailedLoadIsAnsweredAsALoadFailure(t *testing.T) {
	variants := []struct {
		name     string
		checked  []record.Permission
		expected []api.ResourcePermissionUpsert
	}{
		{name: "a save dropping every stored permission", checked: resourcePermsStored(), expected: loadedEntries(resourcePermsStored())},
		{name: "the loaded list and the wanted list are both empty", checked: nil, expected: []api.ResourcePermissionUpsert{}},
	}

	for _, variant := range variants {
		t.Run(variant.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			expectResourcePermsResource(database, "a-resource")
			expectResourcePermsChecked(database, variant.checked)
			stub := datamocks.ExpectRunInTransaction(database, resourcePermsTx)
			loadErr := errors.New("the read failed")
			database.On("GetPermissionsByResourceID", mock.Anything, resourcePermsTx, resourcePermsID).Return(nil, loadErr).Once()

			rr := serveResourcePerms(database, auditLogger, resourcePermsBody(t, []api.ResourcePermissionUpsert{}, variant.expected))

			assert.Equal(t, http.StatusInternalServerError, rr.Code, rr.Body.String())
			assert.Equal(t, 1, strings.Count(rr.Body.String(), "INTERNAL_SERVER_ERROR"), "exactly one error response")
			require.ErrorIs(t, stub.BodyErr, loadErr)
			assert.Contains(t, stub.BodyErr.Error(), "resource permissions before update")
			database.AssertExpectations(t)
			assertNotAttemptedOnClientDatabase(t, database, "CreatePermission", "UpdatePermission", "DeletePermission")
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

// A body aborted as a deadlock victim on its first attempt and rerun by the helper answers once
// and audits once: the plan is recomputed from a fresh read on each attempt, and the event is
// emitted after the attempt that committed (#301, #428).
func TestHandleResourcePermissionsPut_ARerunAttemptAnswersAndAuditsOnce(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	expectResourcePermsResource(database, "a-resource")
	expectResourcePermsChecked(database, resourcePermsStored())

	deadlock := errors.New("Error 1213: Deadlock found when trying to get lock")
	attempts := 0
	database.EXPECT().RunInTransaction(mock.Anything, mock.Anything).RunAndReturn(func(_ context.Context, fn func(tx *sql.Tx) error) error {
		for {
			attempts++
			err := fn(resourcePermsTx)
			if err == nil {
				return nil
			}
			require.ErrorIs(t, err, deadlock,
				"the body must hand the driver's error back in the chain, or the helper cannot tell a deadlock from a fault")
			require.Less(t, attempts, 3, "the second attempt was scripted to succeed")
		}
	}).Once()

	database.On("GetPermissionsByResourceID", mock.Anything, resourcePermsTx, resourcePermsID).Return(resourcePermsStored(), nil).Twice()
	database.On("DeletePermission", mock.Anything, resourcePermsTx, int64(33)).Return(nil).Twice()
	database.On("UpdatePermission", mock.Anything, resourcePermsTx, mock.Anything).Return(nil).Twice()
	// The first create is the deadlock victim; the second lands.
	database.On("CreatePermission", mock.Anything, resourcePermsTx, mock.Anything).Return(deadlock).Once()
	database.On("CreatePermission", mock.Anything, resourcePermsTx, mock.Anything).Return(nil).Once()
	audits := expectResourcePermsAudit(t, auditLogger, nil)

	rr := serveResourcePerms(database, auditLogger, resourcePermsBody(t, resourcePermsEdit(), loadedEntries(resourcePermsStored())))

	assert.Equal(t, 2, attempts)
	assert.Equal(t, http.StatusOK, rr.Code)
	assert.NotContains(t, rr.Body.String(), "INTERNAL_SERVER_ERROR")
	assert.Equal(t, 1, *audits, "the event of one committed save, not one per attempt")
	database.AssertExpectations(t)
}

// The helper giving up, a deadlock on every attempt, is one 500 and no audit event.
func TestHandleResourcePermissionsPut_AnExhaustedRetryIsOneFiveHundred(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	expectResourcePermsResource(database, "a-resource")
	expectResourcePermsChecked(database, resourcePermsStored())
	datamocks.ExpectRunInTransactionRefused(database, errors.New("transaction aborted as a deadlock victim on all 3 attempts"))

	rr := serveResourcePerms(database, auditLogger, resourcePermsBody(t, resourcePermsEdit(), loadedEntries(resourcePermsStored())))

	assert.Equal(t, http.StatusInternalServerError, rr.Code)
	assert.Equal(t, 1, strings.Count(rr.Body.String(), "INTERNAL_SERVER_ERROR"), "exactly one error response")
	database.AssertExpectations(t)
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
}

// A loaded list that differs from the rows read on the transaction is a save from an outdated
// page: 409 CONCURRENT_UPDATE, nothing written and nothing audited. Each entry is compared whole,
// so a description another save changed makes the list as outdated as a permission it added or
// dropped, and applying this save's whole list would silently undo that change (#428).
func TestHandleResourcePermissionsPut_AnOutdatedLoadedListIsRefused(t *testing.T) {
	variants := []struct {
		name   string
		stored func() []record.Permission
	}{
		{name: "another save added a permission", stored: func() []record.Permission {
			return append(resourcePermsStored(), record.Permission{ID: 34, ResourceID: resourcePermsID, PermissionIdentifier: "export", Description: "Export"})
		}},
		{name: "another save dropped a permission", stored: func() []record.Permission {
			return resourcePermsStored()[:2]
		}},
		{name: "another save changed a description", stored: func() []record.Permission {
			stored := resourcePermsStored()
			stored[1].Description = "Write anything"
			return stored
		}},
		{name: "another save renamed a permission", stored: func() []record.Permission {
			stored := resourcePermsStored()
			stored[1].PermissionIdentifier = "edit"
			return stored
		}},
	}

	for _, variant := range variants {
		t.Run(variant.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			expectResourcePermsResource(database, "a-resource")
			expectResourcePermsChecked(database, resourcePermsStored())
			stub := datamocks.ExpectRunInTransaction(database, resourcePermsTx)
			expectResourcePermsRead(database, variant.stored())

			rr := serveResourcePerms(database, auditLogger, resourcePermsBody(t, resourcePermsEdit(), loadedEntries(resourcePermsStored())))

			assert.Equal(t, http.StatusConflict, rr.Code)
			code, _ := decodeErrorEnvelope(t, rr)
			assert.Equal(t, "CONCURRENT_UPDATE", code)
			require.ErrorIs(t, stub.BodyErr, errListChanged, "the body refuses, so the helper rolls back")
			database.AssertExpectations(t)
			assertNotAttemptedOnClientDatabase(t, database, "CreatePermission", "UpdatePermission", "DeletePermission")
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

// A loaded list equal to the stored rows as a set proceeds: in another order and with a repeat,
// and [] against no stored permissions, which is a page that loaded none and not a missing field
// (#428).
func TestHandleResourcePermissionsPut_ALoadedListEqualAsASetProceeds(t *testing.T) {
	reordered := loadedEntries(resourcePermsStored())
	reordered = []api.ResourcePermissionUpsert{reordered[2], reordered[0], reordered[1], reordered[0]}

	variants := []struct {
		name     string
		stored   []record.Permission
		expected []api.ResourcePermissionUpsert
		wanted   []api.ResourcePermissionUpsert
	}{
		{name: "another order and a repeat", stored: resourcePermsStored(), expected: reordered, wanted: loadedEntries(resourcePermsStored())},
		{name: "an empty loaded list against no stored permissions", stored: nil, expected: []api.ResourcePermissionUpsert{}, wanted: []api.ResourcePermissionUpsert{}},
	}

	for _, variant := range variants {
		t.Run(variant.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			expectResourcePermsResource(database, "a-resource")
			expectResourcePermsChecked(database, variant.stored)
			datamocks.ExpectRunInTransaction(database, resourcePermsTx)
			expectResourcePermsRead(database, variant.stored)
			audits := expectResourcePermsAudit(t, auditLogger, nil)

			rr := serveResourcePerms(database, auditLogger, resourcePermsBody(t, variant.wanted, variant.expected))

			assert.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			assert.Equal(t, 1, *audits)
			database.AssertExpectations(t)
			assertNotAttemptedOnClientDatabase(t, database, "CreatePermission", "UpdatePermission", "DeletePermission")
		})
	}
}

// Every refusal is decided before the transaction opens, so a refused save writes nothing: the
// strict mock carries the reads each refusal needs and nothing else, and reaching RunInTransaction
// fails the case. The loaded list is required (#428); the identifier rule is the one the update
// and create loops applied, stated against the rows read here; and the system resource keeps its
// built-in protection (each of the eighteen refused on delete and on rename) while refusing any
// new permission or rename of an operator's own permission (#1126 decision 11).
func TestHandleResourcePermissionsPut_ARefusedSaveNeverOpensTheTransaction(t *testing.T) {
	stored := resourcePermsStored()
	loaded := loadedEntries(stored)
	withEntry := func(i int, identifier string) []api.ResourcePermissionUpsert {
		wanted := loadedEntries(stored)
		wanted[i].PermissionIdentifier = identifier
		return wanted
	}

	builtIns := make([]record.Permission, 0, len(builtin.AuthServerPermissionIdentifiers()))
	for i, identifier := range builtin.AuthServerPermissionIdentifiers() {
		builtIns = append(builtIns, record.Permission{ID: int64(40 + i), ResourceID: resourcePermsID, PermissionIdentifier: identifier, Description: identifier})
	}
	builtInsWithCustom := append(append([]record.Permission{}, builtIns...),
		record.Permission{ID: 90, ResourceID: resourcePermsID, PermissionIdentifier: "reports", Description: "Reports"})
	customRenamed := loadedEntries(builtInsWithCustom)
	customRenamed[len(customRenamed)-1].PermissionIdentifier = "reports-v2"
	without := func(i int) []api.ResourcePermissionUpsert {
		wanted := loadedEntries(builtIns)
		return append(wanted[:i:i], wanted[i+1:]...)
	}
	renamed := func(i int) []api.ResourcePermissionUpsert {
		wanted := loadedEntries(builtIns)
		wanted[i].PermissionIdentifier += "-renamed"
		return wanted
	}

	type refusedSave struct {
		name               string
		resourceIdentifier string
		stored             []record.Permission
		body               string
		wantStatus         int
		wantCode           string
		wantDescription    string
	}
	variants := []refusedSave{
		{
			name:            "the loaded list is absent",
			body:            `{"permissions":[]}`,
			wantStatus:      http.StatusBadRequest,
			wantCode:        "VALIDATION_ERROR",
			wantDescription: "expectedPermissions is required",
		},
		{
			name:            "the loaded list is null",
			body:            `{"permissions":[],"expectedPermissions":null}`,
			wantStatus:      http.StatusBadRequest,
			wantCode:        "VALIDATION_ERROR",
			wantDescription: "expectedPermissions is required",
		},
		{
			name:            "an id that is not one of the resource's permissions",
			stored:          stored,
			body:            resourcePermsBody(t, append(loadedEntries(stored), api.ResourcePermissionUpsert{ID: 99, PermissionIdentifier: "other", Description: "x"}), loaded),
			wantStatus:      http.StatusNotFound,
			wantCode:        "NOT_FOUND",
			wantDescription: "Permission not found",
		},
		{
			name:            "a rename onto another stored permission's identifier",
			stored:          stored,
			body:            resourcePermsBody(t, withEntry(0, "admin")[:1], loaded),
			wantStatus:      http.StatusBadRequest,
			wantCode:        i18n.ErrCodePermissionIdentifierInUse,
			wantDescription: "Permission identifier admin is already in use.",
		},
		{
			name:   "a swap of two stored identifiers",
			stored: stored,
			body: resourcePermsBody(t, []api.ResourcePermissionUpsert{
				{ID: 31, PermissionIdentifier: "write", Description: "Read"},
				{ID: 32, PermissionIdentifier: "read", Description: "Write"},
			}, loaded),
			wantStatus:      http.StatusBadRequest,
			wantCode:        i18n.ErrCodePermissionIdentifierInUse,
			wantDescription: "Permission identifier write is already in use.",
		},
		{
			name:            "a new permission reusing a stored identifier",
			stored:          stored,
			body:            resourcePermsBody(t, []api.ResourcePermissionUpsert{{PermissionIdentifier: "read", Description: "Read again"}}, loaded),
			wantStatus:      http.StatusBadRequest,
			wantCode:        i18n.ErrCodePermissionIdentifierInUse,
			wantDescription: "Permission identifier read is already in use.",
		},
		{
			name:               "a new permission added to authserver",
			resourceIdentifier: builtin.AuthServerResourceIdentifier,
			stored:             builtIns,
			body:               resourcePermsBody(t, append(loadedEntries(builtIns), api.ResourcePermissionUpsert{PermissionIdentifier: "export", Description: "Export"}), loadedEntries(builtIns)),
			wantStatus:         http.StatusBadRequest,
			wantCode:           i18n.ErrCodePermissionAuthServerAddNotAllowed,
			wantDescription:    "Permissions cannot be added to the authserver resource.",
		},
		{
			name:               "an operator's own permission renamed on authserver",
			resourceIdentifier: builtin.AuthServerResourceIdentifier,
			stored:             builtInsWithCustom,
			body:               resourcePermsBody(t, customRenamed, loadedEntries(builtInsWithCustom)),
			wantStatus:         http.StatusBadRequest,
			wantCode:           i18n.ErrCodePermissionAuthServerRenamed,
			wantDescription:    "Permission 'reports' on the authserver resource cannot be renamed.",
		},
	}
	for i, identifier := range builtin.AuthServerPermissionIdentifiers() {
		variants = append(variants,
			refusedSave{
				name:               "the system resource's list without " + identifier,
				resourceIdentifier: builtin.AuthServerResourceIdentifier,
				stored:             builtIns,
				body:               resourcePermsBody(t, without(i), loadedEntries(builtIns)),
				wantStatus:         http.StatusBadRequest,
				wantCode:           i18n.ErrCodePermissionBuiltInDeleted,
				wantDescription:    "Built-in permission '" + identifier + "' cannot be deleted.",
			},
			refusedSave{
				name:               "the system resource's list with " + identifier + " renamed",
				resourceIdentifier: builtin.AuthServerResourceIdentifier,
				stored:             builtIns,
				body:               resourcePermsBody(t, renamed(i), loadedEntries(builtIns)),
				wantStatus:         http.StatusBadRequest,
				wantCode:           i18n.ErrCodePermissionBuiltInRenamed,
				wantDescription:    "Built-in permission '" + identifier + "' cannot be renamed.",
			},
		)
	}

	for _, variant := range variants {
		t.Run(variant.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			resourceIdentifier := variant.resourceIdentifier
			if resourceIdentifier == "" {
				resourceIdentifier = "a-resource"
			}
			expectResourcePermsResource(database, resourceIdentifier)
			if variant.stored != nil {
				expectResourcePermsChecked(database, variant.stored)
			}

			rr := serveResourcePerms(database, auditLogger, variant.body)

			assert.Equal(t, variant.wantStatus, rr.Code)
			code, description := decodeErrorEnvelope(t, rr)
			assert.Equal(t, variant.wantCode, code)
			assert.Contains(t, description, variant.wantDescription)
			database.AssertExpectations(t)
			assertNotAttemptedOnClientDatabase(t, database, "RunInTransaction")
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

// A named row that the step 1 read carried and the transaction's read does not, with the loaded
// list still equal to the transaction's read, is a list that changed and changed back between the
// two reads: refused 409 with nothing written, rather than an update of a row that is gone (#428).
func TestHandleResourcePermissionsPut_ANamedRowGoneByTheTransactionIsRefused(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)

	stored := resourcePermsStored()
	expectResourcePermsResource(database, "a-resource")
	expectResourcePermsChecked(database, stored)
	stub := datamocks.ExpectRunInTransaction(database, resourcePermsTx)
	expectResourcePermsRead(database, stored[:2])

	rr := serveResourcePerms(database, auditLogger, resourcePermsBody(t, loadedEntries(stored), loadedEntries(stored[:2])))

	assert.Equal(t, http.StatusConflict, rr.Code)
	require.ErrorIs(t, stub.BodyErr, errListChanged)
	database.AssertExpectations(t)
	assertNotAttemptedOnClientDatabase(t, database, "CreatePermission", "UpdatePermission", "DeletePermission")
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
}

// Decision 11: an operator's own permission already on authserver keeps working — its description
// can still be edited, and it can still be deleted.
func TestHandleResourcePermissionsPut_AuthServerCustomPermissionDescriptionEditAndDeleteAllowed(t *testing.T) {
	builtIns := make([]record.Permission, 0, len(builtin.AuthServerPermissionIdentifiers()))
	for i, identifier := range builtin.AuthServerPermissionIdentifiers() {
		builtIns = append(builtIns, record.Permission{ID: int64(40 + i), ResourceID: resourcePermsID, PermissionIdentifier: identifier, Description: identifier})
	}
	stored := append(append([]record.Permission{}, builtIns...),
		record.Permission{ID: 90, ResourceID: resourcePermsID, PermissionIdentifier: "reports", Description: "Reports"})

	t.Run("editing description of an operator's own permission", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		expectResourcePermsResource(database, builtin.AuthServerResourceIdentifier)
		expectResourcePermsChecked(database, stored)
		datamocks.ExpectRunInTransaction(database, resourcePermsTx)
		expectResourcePermsRead(database, stored)
		database.On("UpdatePermission", mock.Anything, resourcePermsTx, mock.MatchedBy(func(p *record.Permission) bool {
			return p.ID == 90 && p.PermissionIdentifier == "reports" && p.Description == "Updated reports description"
		})).Return(nil).Once()
		expectResourcePermsAudit(t, auditLogger, nil)

		wanted := loadedEntries(stored)
		wanted[len(wanted)-1].Description = "Updated reports description"
		rr := serveResourcePerms(database, auditLogger, resourcePermsBody(t, wanted, loadedEntries(stored)))

		assert.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		database.AssertExpectations(t)
		assertNotAttemptedOnClientDatabase(t, database, "CreatePermission", "DeletePermission")
	})

	t.Run("deleting an operator's own permission", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		expectResourcePermsResource(database, builtin.AuthServerResourceIdentifier)
		expectResourcePermsChecked(database, stored)
		datamocks.ExpectRunInTransaction(database, resourcePermsTx)
		expectResourcePermsRead(database, stored)
		database.On("DeletePermission", mock.Anything, resourcePermsTx, int64(90)).Return(nil).Once()
		expectResourcePermsAudit(t, auditLogger, nil)

		wanted := loadedEntries(builtIns)
		rr := serveResourcePerms(database, auditLogger, resourcePermsBody(t, wanted, loadedEntries(stored)))

		assert.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		database.AssertExpectations(t)
		assertNotAttemptedOnClientDatabase(t, database, "CreatePermission", "UpdatePermission")
	})
}
