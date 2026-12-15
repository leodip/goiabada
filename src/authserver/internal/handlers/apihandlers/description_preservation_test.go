package apihandlers

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/audit"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/inputvalidation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func putJSONWithManage(target, pathParam, pathVal string, payload any) *http.Request {
	body, err := json.Marshal(payload)
	if err != nil {
		panic(err)
	}
	req := httptest.NewRequest(http.MethodPut, target, bytes.NewReader(body))
	req.SetPathValue(pathParam, pathVal)
	return setTokenContextWithClaims(req, map[string]interface{}{
		"scope": manageScope,
		"sub":   "admin-sub",
	})
}

func TestHandleGroupUpdatePut_PreservesUnchangedOuterWhitespaceAndTrimsEdits(t *testing.T) {
	storedOuter := "\n  Line 1\r\nLine 2\rLine 3  \n"
	hundredOuter := "  " + strings.Repeat("a", 95) + "\nb "
	require.Equal(t, 100, inputvalidation.TextLength(hundredOuter))

	t.Run("unchanged outer whitespace and mixed line endings are preserved verbatim", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			stored string
		}{
			{"outer blank lines and mixed endings", storedOuter},
			{"100 UTF-16 code units with outer spaces", hundredOuter},
		} {
			t.Run(tc.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				tx := &sql.Tx{}

				stored := &record.Group{
					ID:                   5,
					GroupIdentifier:      "sales",
					Description:          tc.stored,
					IncludeInIDToken:     true,
					IncludeInAccessToken: true,
				}
				database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(stored, nil).Once()
				datamocks.ExpectRunInTransaction(database, tx)
				expectAdministratorsLock(database, tx)
				database.On("GetGroupByID", mock.Anything, tx, int64(5)).Return(stored, nil).Once()
				database.On("GetGroupByGroupIdentifier", mock.Anything, tx, "sales").Return(stored, nil).Once()

				var saved record.Group
				database.On("UpdateGroup", mock.Anything, tx, mock.AnythingOfType("*record.Group")).
					Run(func(args mock.Arguments) {
						saved = *args.Get(2).(*record.Group)
					}).Return(nil).Once()
				database.On("CountGroupMembers", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(0, nil).Once()
				database.On("CountGroupClientMembersByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{5}).Return(map[int64]int{}, nil).Once()
				auditLogger.On("Log", mock.Anything, audit.EventUpdatedGroup, mock.Anything).Return().Once()

				req := putJSONWithManage("/api/v1/admin/groups/5", "id", "5", api.UpdateGroupRequest{
					GroupIdentifier:      "sales",
					Description:          tc.stored,
					IncludeInIDToken:     false,
					IncludeInAccessToken: true,
					ExpectedSettings: &api.ExpectedGroupSettings{
						GroupIdentifier:      "sales",
						Description:          tc.stored,
						IncludeInIDToken:     true,
						IncludeInAccessToken: true,
					},
				})
				rr := httptest.NewRecorder()
				HandleGroupUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, req)

				require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
				assert.Equal(t, tc.stored, saved.Description)
				var resp api.UpdateGroupResponse
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
				assert.Equal(t, tc.stored, resp.Group.Description)
			})
		}
	})

	t.Run("real edit trims outer whitespace while keeping internal line breaks", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		tx := &sql.Tx{}

		stored := &record.Group{ID: 5, GroupIdentifier: "sales", Description: storedOuter}
		database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(stored, nil).Once()
		datamocks.ExpectRunInTransaction(database, tx)
		expectAdministratorsLock(database, tx)
		database.On("GetGroupByID", mock.Anything, tx, int64(5)).Return(stored, nil).Once()
		database.On("GetGroupByGroupIdentifier", mock.Anything, tx, "sales").Return(stored, nil).Once()

		var saved record.Group
		database.On("UpdateGroup", mock.Anything, tx, mock.AnythingOfType("*record.Group")).
			Run(func(args mock.Arguments) {
				saved = *args.Get(2).(*record.Group)
			}).Return(nil).Once()
		database.On("CountGroupMembers", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(0, nil).Once()
		database.On("CountGroupClientMembersByGroupIDs", mock.Anything, (*sql.Tx)(nil), []int64{5}).Return(map[int64]int{}, nil).Once()
		auditLogger.On("Log", mock.Anything, audit.EventUpdatedGroup, mock.Anything).Return().Once()

		req := putJSONWithManage("/api/v1/admin/groups/5", "id", "5", api.UpdateGroupRequest{
			GroupIdentifier: "sales",
			Description:     "  First\r\n\nSecond\rThird  ",
			ExpectedSettings: &api.ExpectedGroupSettings{
				GroupIdentifier:      "sales",
				Description:          storedOuter,
				IncludeInIDToken:     false,
				IncludeInAccessToken: false,
			},
		})
		rr := httptest.NewRecorder()
		HandleGroupUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assert.Equal(t, "First\r\n\nSecond\rThird", saved.Description)
	})

	t.Run("validation still rejects over-limit or angle-bracket descriptions even when unchanged", func(t *testing.T) {
		overLimit := "  " + strings.Repeat("a", 99)
		for _, tc := range []struct {
			name string
			desc string
		}{
			{"over 100 UTF-16 code units", overLimit},
			{"angle brackets", "  <b>Sales</b>  "},
		} {
			t.Run(tc.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				stored := &record.Group{ID: 5, GroupIdentifier: "sales", Description: tc.desc}
				database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(stored, nil).Once()

				req := putJSONWithManage("/api/v1/admin/groups/5", "id", "5", api.UpdateGroupRequest{
					GroupIdentifier: "sales",
					Description:     tc.desc,
					ExpectedSettings: &api.ExpectedGroupSettings{
						GroupIdentifier:      "sales",
						Description:          tc.desc,
						IncludeInIDToken:     false,
						IncludeInAccessToken: false,
					},
				})
				rr := httptest.NewRecorder()
				HandleGroupUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, req)

				assert.Equal(t, http.StatusBadRequest, rr.Code)
				database.AssertNotCalled(t, "UpdateGroup", mock.Anything, mock.Anything, mock.Anything)
			})
		}
	})
}

func TestHandleResourceUpdatePut_PreservesUnchangedOuterWhitespaceAndTrimsEdits(t *testing.T) {
	storedOuter := "\n  Orders\r\nBilling  \n"

	t.Run("unchanged outer whitespace and mixed line endings are preserved verbatim", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		tx := &sql.Tx{}
		stored := &record.Resource{ID: 8, ResourceIdentifier: "orders-api", Description: storedOuter}
		database.On("GetResourceByID", mock.Anything, (*sql.Tx)(nil), int64(8)).Return(stored, nil).Once()
		datamocks.ExpectRunInTransaction(database, tx)
		database.On("GetResourceByIDForUpdate", mock.Anything, tx, int64(8)).Return(stored, nil).Once()
		database.On("GetResourceByResourceIdentifier", mock.Anything, tx, "orders-api").Return(stored, nil).Once()

		var saved record.Resource
		database.On("UpdateResource", mock.Anything, tx, mock.AnythingOfType("*record.Resource")).
			Run(func(args mock.Arguments) {
				saved = *args.Get(2).(*record.Resource)
			}).Return(nil).Once()
		auditLogger.On("Log", mock.Anything, audit.EventUpdatedResource, mock.Anything).Return().Once()

		req := putJSONWithManage("/api/v1/admin/resources/8", "id", "8", api.UpdateResourceRequest{
			ResourceIdentifier: "orders-api",
			Description:        storedOuter,
			ExpectedSettings: &api.ExpectedResourceSettings{
				ResourceIdentifier: "orders-api",
				Description:        storedOuter,
			},
		})
		rr := httptest.NewRecorder()
		HandleResourceUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assert.Equal(t, storedOuter, saved.Description)
		var resp api.UpdateResourceResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		assert.Equal(t, storedOuter, resp.Resource.Description)
	})

	t.Run("real edit trims outer whitespace while keeping internal line breaks", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		tx := &sql.Tx{}
		stored := &record.Resource{ID: 8, ResourceIdentifier: "orders-api", Description: storedOuter}
		database.On("GetResourceByID", mock.Anything, (*sql.Tx)(nil), int64(8)).Return(stored, nil).Once()
		datamocks.ExpectRunInTransaction(database, tx)
		database.On("GetResourceByIDForUpdate", mock.Anything, tx, int64(8)).Return(stored, nil).Once()
		database.On("GetResourceByResourceIdentifier", mock.Anything, tx, "orders-api").Return(stored, nil).Once()

		var saved record.Resource
		database.On("UpdateResource", mock.Anything, tx, mock.AnythingOfType("*record.Resource")).
			Run(func(args mock.Arguments) {
				saved = *args.Get(2).(*record.Resource)
			}).Return(nil).Once()
		auditLogger.On("Log", mock.Anything, audit.EventUpdatedResource, mock.Anything).Return().Once()

		req := putJSONWithManage("/api/v1/admin/resources/8", "id", "8", api.UpdateResourceRequest{
			ResourceIdentifier: "orders-api",
			Description:        "  Updated\nLine 2  ",
			ExpectedSettings: &api.ExpectedResourceSettings{
				ResourceIdentifier: "orders-api",
				Description:        storedOuter,
			},
		})
		rr := httptest.NewRecorder()
		HandleResourceUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assert.Equal(t, "Updated\nLine 2", saved.Description)
	})
}

func TestHandleClientUpdatePut_PreservesUnchangedOuterWhitespaceAndTrimsEdits(t *testing.T) {
	storedDCRName := "\n  MCP Client\r\nTeam A  \n"

	t.Run("unchanged self-registered client description with outer blank lines is preserved verbatim", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		tx := &sql.Tx{}

		stored := &record.Client{
			ID:               7,
			ClientIdentifier: "dcr_123456789012345678901234567890123456",
			Description:      storedDCRName,
			CreatedViaDCR:    true,
			Enabled:          true,
			ConsentRequired:  true,
		}
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(stored, nil).Once()
		datamocks.ExpectRunInTransaction(database, tx)
		expectAdministratorsLock(database, tx)
		database.On("AcquireClientRow", mock.Anything, tx, int64(7)).Return(nil).Once()
		database.On("GetClientByID", mock.Anything, tx, int64(7)).Return(stored, nil).Once()
		database.On("SetClientIdentifier", mock.Anything, tx, int64(7), stored.ClientIdentifier).Return(false, nil).Once()

		var saved record.Client
		database.On("UpdateClient", mock.Anything, tx, mock.AnythingOfType("*record.Client")).
			Run(func(args mock.Arguments) {
				saved = *args.Get(2).(*record.Client)
			}).Return(nil).Once()
		stubClientResponseLoads(database)
		auditLogger.On("Log", mock.Anything, audit.EventUpdatedClientSettings, mock.Anything).Return().Once()

		req := putJSONWithManage("/api/v1/admin/clients/7", "id", "7", api.UpdateClientSettingsRequest{
			ClientIdentifier: stored.ClientIdentifier,
			Description:      storedDCRName,
			Enabled:          true,
			ConsentRequired:  false,
			ExpectedSettings: expectedClientSettingsFromRecord(stored),
		})
		rr := httptest.NewRecorder()
		HandleClientUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assert.Equal(t, storedDCRName, saved.Description)
		var resp api.UpdateClientResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		assert.Equal(t, storedDCRName, resp.Client.Description)
	})

	t.Run("real edit trims outer whitespace while keeping internal line breaks", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		tx := &sql.Tx{}

		stored := &record.Client{ID: 7, ClientIdentifier: "portal", Description: storedDCRName, Enabled: true}
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(stored, nil).Once()
		datamocks.ExpectRunInTransaction(database, tx)
		expectAdministratorsLock(database, tx)
		database.On("AcquireClientRow", mock.Anything, tx, int64(7)).Return(nil).Once()
		database.On("GetClientByID", mock.Anything, tx, int64(7)).Return(stored, nil).Once()
		database.On("SetClientIdentifier", mock.Anything, tx, int64(7), stored.ClientIdentifier).Return(false, nil).Once()

		var saved record.Client
		database.On("UpdateClient", mock.Anything, tx, mock.AnythingOfType("*record.Client")).
			Run(func(args mock.Arguments) {
				saved = *args.Get(2).(*record.Client)
			}).Return(nil).Once()
		stubClientResponseLoads(database)
		auditLogger.On("Log", mock.Anything, audit.EventUpdatedClientSettings, mock.Anything).Return().Once()

		req := putJSONWithManage("/api/v1/admin/clients/7", "id", "7", api.UpdateClientSettingsRequest{
			ClientIdentifier: "portal",
			Description:      "  Edited\r\nPortal  ",
			Enabled:          true,
			ExpectedSettings: expectedClientSettingsFromRecord(stored),
		})
		rr := httptest.NewRecorder()
		HandleClientUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assert.Equal(t, "Edited\r\nPortal", saved.Description)
	})
}

func TestHandleRoleUpdatePut_PreservesUnchangedOuterWhitespaceAndTrimsEdits(t *testing.T) {
	storedOuter := "\n  Editors\r\nEMEA  \n"

	t.Run("explicitly sending unchanged description preserves outer whitespace verbatim", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		tx := &sql.Tx{}

		stored := &record.Role{
			ID:                  4,
			RoleIdentifier:      "editors",
			Description:         storedOuter,
			VisibleToAllClients: true,
		}
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(4)).Return(stored, nil).Once()
		datamocks.ExpectRunInTransaction(database, tx)
		expectAdministratorsLock(database, tx)
		database.On("GetRoleByID", mock.Anything, tx, int64(4)).Return(stored, nil).Once()
		database.On("GetRoleByRoleIdentifier", mock.Anything, tx, "editors").Return(stored, nil).Once()

		var saved record.Role
		database.On("UpdateRole", mock.Anything, tx, mock.AnythingOfType("*record.Role")).
			Run(func(args mock.Arguments) {
				saved = *args.Get(2).(*record.Role)
			}).Return(nil).Once()
		database.On("CountRoleHolders", mock.Anything, tx, int64(4)).Return(record.RoleHolderCounts{}, nil).Once()
		auditLogger.On("Log", mock.Anything, audit.EventUpdatedRole, mock.Anything).Return().Once()

		req := putJSONWithManage("/api/v1/admin/roles/4", "id", "4", map[string]any{
			"roleIdentifier":         "editors",
			"expectedRoleIdentifier": "editors",
			"description":            storedOuter,
			"expectedDescription":    storedOuter,
		})
		rr := httptest.NewRecorder()
		HandleRoleUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assert.Equal(t, storedOuter, saved.Description)
		var resp api.UpdateRoleResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
		assert.Equal(t, storedOuter, resp.Role.Description)
	})

	t.Run("real edit trims outer whitespace while keeping internal line breaks", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		tx := &sql.Tx{}

		stored := &record.Role{
			ID:                  4,
			RoleIdentifier:      "editors",
			Description:         storedOuter,
			VisibleToAllClients: true,
		}
		database.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(4)).Return(stored, nil).Once()
		datamocks.ExpectRunInTransaction(database, tx)
		expectAdministratorsLock(database, tx)
		database.On("GetRoleByID", mock.Anything, tx, int64(4)).Return(stored, nil).Once()
		database.On("GetRoleByRoleIdentifier", mock.Anything, tx, "editors").Return(stored, nil).Once()

		var saved record.Role
		database.On("UpdateRole", mock.Anything, tx, mock.AnythingOfType("*record.Role")).
			Run(func(args mock.Arguments) {
				saved = *args.Get(2).(*record.Role)
			}).Return(nil).Once()
		database.On("CountRoleHolders", mock.Anything, tx, int64(4)).Return(record.RoleHolderCounts{}, nil).Once()
		auditLogger.On("Log", mock.Anything, audit.EventUpdatedRole, mock.Anything).Return().Once()

		req := putJSONWithManage("/api/v1/admin/roles/4", "id", "4", map[string]any{
			"roleIdentifier":         "editors",
			"expectedRoleIdentifier": "editors",
			"description":            "  Edited\r\nRole  ",
			"expectedDescription":    storedOuter,
		})
		rr := httptest.NewRecorder()
		HandleRoleUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assert.Equal(t, "Edited\r\nRole", saved.Description)
	})
}
