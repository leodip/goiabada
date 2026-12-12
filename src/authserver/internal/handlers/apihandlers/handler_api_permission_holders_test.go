package apihandlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type stubPermissionHoldersDB struct {
	perm            *record.Permission
	permErr         error
	usersAndGroups  []record.Holder
	usersTotal      int
	usersErr        error
	forbidUsersRead bool
	gotUsersPermID  int64
	gotUsersPage    int
	gotUsersSize    int
	usersCalls      int

	clients           []record.Holder
	clientsTotal      int
	clientsErr        error
	forbidClientsRead bool
	gotClientsPermID  int64
	gotClientsPage    int
	gotClientsSize    int
	clientsCalls      int
}

func (s *stubPermissionHoldersDB) GetPermissionByID(_ context.Context, _ *sql.Tx, _ int64) (*record.Permission, error) {
	if s.permErr != nil {
		return nil, s.permErr
	}
	return s.perm, nil
}

func (s *stubPermissionHoldersDB) GetPermissionUserAndGroupHoldersPaginated(_ context.Context, _ *sql.Tx, permID int64, page int, pageSize int) ([]record.Holder, int, error) {
	s.usersCalls++
	s.gotUsersPermID = permID
	s.gotUsersPage = page
	s.gotUsersSize = pageSize
	if s.forbidUsersRead {
		return nil, 0, errors.New("forbidden read of users and groups part")
	}
	if s.usersErr != nil {
		return nil, 0, s.usersErr
	}
	return s.usersAndGroups, s.usersTotal, nil
}

func (s *stubPermissionHoldersDB) GetPermissionClientHoldersPaginated(_ context.Context, _ *sql.Tx, permID int64, page int, pageSize int) ([]record.Holder, int, error) {
	s.clientsCalls++
	s.gotClientsPermID = permID
	s.gotClientsPage = page
	s.gotClientsSize = pageSize
	if s.forbidClientsRead {
		return nil, 0, errors.New("forbidden read of clients part")
	}
	if s.clientsErr != nil {
		return nil, 0, s.clientsErr
	}
	return s.clients, s.clientsTotal, nil
}

func permissionHoldersRequest(target string, pathID string, scope string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, target, nil)
	if pathID != "" {
		req.SetPathValue("id", pathID)
	}
	if scope != "" {
		req = req.WithContext(reqctx.WithValidatedToken(req.Context(), oauth.JWTToken{
			Claims: map[string]interface{}{"scope": scope},
		}))
	}
	return req
}

func TestHandlePermissionHoldersGet(t *testing.T) {
	t.Parallel()

	sampleUsersAndGroups := []record.Holder{
		{
			Kind:       record.HolderKindUser,
			ID:         7,
			Email:      "ana@example.com",
			Username:   "ana",
			GivenName:  "Ana",
			FamilyName: "Silva",
			Enabled:    false,
			Routes: []record.PermissionRoute{
				{Kind: record.PermissionRouteKindDirect},
				{Kind: record.PermissionRouteKindGroupRole, RoleID: 12, RoleIdentifier: "order-manager", GroupID: 40, GroupIdentifier: "fulfilment"},
			},
		},
		{
			Kind:            record.HolderKindGroup,
			ID:              40,
			GroupIdentifier: "fulfilment",
			Description:     "Fulfilment team",
			Routes: []record.PermissionRoute{
				{Kind: record.PermissionRouteKindRole, RoleID: 12, RoleIdentifier: "order-manager"},
			},
		},
	}
	sampleClients := []record.Holder{
		{
			Kind:                     record.HolderKindClient,
			ID:                       21,
			ClientIdentifier:         "warehouse-sync",
			Description:              "Sync worker",
			Enabled:                  true,
			IsPublic:                 false,
			ClientCredentialsEnabled: false,
			Routes: []record.PermissionRoute{
				{Kind: record.PermissionRouteKindGroupRole, RoleID: 12, RoleIdentifier: "order-manager", GroupID: 40, GroupIdentifier: "fulfilment"},
			},
		},
	}

	t.Run("missing or invalid permission ID returns 400 VALIDATION_ERROR", func(t *testing.T) {
		db := &stubPermissionHoldersDB{forbidUsersRead: true, forbidClientsRead: true}
		h := HandlePermissionHoldersGet(db)

		for _, tc := range []struct {
			name   string
			pathID string
		}{
			{"missing", ""},
			{"non-numeric", "abc"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, permissionHoldersRequest("/api/v1/admin/permissions/x/holders", tc.pathID, "authserver:admin-read"))
				assert.Equal(t, http.StatusBadRequest, rec.Code)
				var errResp api.ErrorResponse
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &errResp))
				assert.Equal(t, "VALIDATION_ERROR", errResp.ErrorCode)
				assert.Zero(t, db.usersCalls)
				assert.Zero(t, db.clientsCalls)
			})
		}
	})

	t.Run("unknown permission returns 404 NOT_FOUND without reading holder parts", func(t *testing.T) {
		db := &stubPermissionHoldersDB{perm: nil, forbidUsersRead: true, forbidClientsRead: true}
		rec := httptest.NewRecorder()
		HandlePermissionHoldersGet(db).ServeHTTP(rec, permissionHoldersRequest("/api/v1/admin/permissions/99/holders", "99", "authserver:admin-read"))

		assert.Equal(t, http.StatusNotFound, rec.Code)
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &errResp))
		assert.Equal(t, "NOT_FOUND", errResp.ErrorCode)
		assert.Zero(t, db.usersCalls)
		assert.Zero(t, db.clientsCalls)
	})

	t.Run("database errors return 500 with no partial success", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			db   *stubPermissionHoldersDB
		}{
			{
				name: "permission lookup fails",
				db:   &stubPermissionHoldersDB{permErr: errors.New("boom")},
			},
			{
				name: "users and groups read fails",
				db: &stubPermissionHoldersDB{
					perm:     &record.Permission{ID: 15, PermissionIdentifier: "refund"},
					usersErr: errors.New("users boom"),
					clients:  sampleClients,
				},
			},
			{
				name: "clients read fails after users read succeeded",
				db: &stubPermissionHoldersDB{
					perm:           &record.Permission{ID: 15, PermissionIdentifier: "refund"},
					usersAndGroups: sampleUsersAndGroups,
					usersTotal:     2,
					clientsErr:     errors.New("clients boom"),
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				rec := httptest.NewRecorder()
				HandlePermissionHoldersGet(tc.db).ServeHTTP(rec, permissionHoldersRequest("/api/v1/admin/permissions/15/holders", "15", "authserver:admin-read"))
				assert.Equal(t, http.StatusInternalServerError, rec.Code)
				assert.NotContains(t, rec.Body.String(), `"usersAndGroups"`)
				assert.NotContains(t, rec.Body.String(), `"clients"`)
			})
		}
	})

	t.Run("caller with both abilities receives both parts with flags, routes, and no admin markers or fingerprint", func(t *testing.T) {
		db := &stubPermissionHoldersDB{
			perm:           &record.Permission{ID: 15, PermissionIdentifier: "refund"},
			usersAndGroups: sampleUsersAndGroups,
			usersTotal:     2,
			clients:        sampleClients,
			clientsTotal:   1,
		}
		rec := httptest.NewRecorder()
		HandlePermissionHoldersGet(db).ServeHTTP(rec, permissionHoldersRequest("/api/v1/admin/permissions/15/holders", "15", "authserver:read-settings authserver:read-users authserver:read-clients"))

		require.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, 1, db.usersCalls)
		assert.Equal(t, int64(15), db.gotUsersPermID)
		assert.Equal(t, 1, db.clientsCalls)
		assert.Equal(t, int64(15), db.gotClientsPermID)

		var raw map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &raw))
		assert.Contains(t, raw, "usersAndGroups")
		assert.Contains(t, raw, "clients")
		assert.NotContains(t, raw, "fingerprint")
		assert.NotContains(t, rec.Body.String(), "isAdministrator")

		var got api.GetHoldersResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
		require.NotNil(t, got.UsersAndGroups)
		assert.Equal(t, 2, got.UsersAndGroups.Total)
		assert.Equal(t, 1, got.UsersAndGroups.Page)
		assert.Equal(t, 10, got.UsersAndGroups.Size)
		require.Len(t, got.UsersAndGroups.Holders, 2)

		u := got.UsersAndGroups.Holders[0]
		assert.Equal(t, api.HolderKindUser, u.Kind)
		assert.Equal(t, int64(7), u.ID)
		assert.Equal(t, "ana@example.com", u.Email)
		require.NotNil(t, u.Enabled)
		assert.False(t, *u.Enabled)
		assert.Equal(t, []api.PermissionRouteResponse{
			{Kind: api.PermissionRouteKindDirect},
			{Kind: api.PermissionRouteKindGroupRole, RoleID: 12, RoleIdentifier: "order-manager", GroupID: 40, GroupIdentifier: "fulfilment"},
		}, u.Routes)

		g := got.UsersAndGroups.Holders[1]
		assert.Equal(t, api.HolderKindGroup, g.Kind)
		assert.Equal(t, int64(40), g.ID)
		assert.Equal(t, "fulfilment", g.GroupIdentifier)
		assert.Equal(t, []api.PermissionRouteResponse{
			{Kind: api.PermissionRouteKindRole, RoleID: 12, RoleIdentifier: "order-manager"},
		}, g.Routes)

		require.NotNil(t, got.Clients)
		assert.Equal(t, 1, got.Clients.Total)
		assert.Equal(t, 1, got.Clients.Page)
		assert.Equal(t, 10, got.Clients.Size)
		require.Len(t, got.Clients.Holders, 1)
		c := got.Clients.Holders[0]
		assert.Equal(t, api.HolderKindClient, c.Kind)
		assert.Equal(t, "warehouse-sync", c.ClientIdentifier)
		require.NotNil(t, c.Enabled)
		assert.True(t, *c.Enabled)
		require.NotNil(t, c.IsPublic)
		assert.False(t, *c.IsPublic)
		require.NotNil(t, c.ClientCredentialsEnabled)
		assert.False(t, *c.ClientCredentialsEnabled)
	})

	t.Run("users-only reader omits clients completely and never queries clients", func(t *testing.T) {
		db := &stubPermissionHoldersDB{
			perm:              &record.Permission{ID: 15, PermissionIdentifier: "refund"},
			usersAndGroups:    sampleUsersAndGroups,
			usersTotal:        2,
			forbidClientsRead: true,
		}
		rec := httptest.NewRecorder()
		HandlePermissionHoldersGet(db).ServeHTTP(rec, permissionHoldersRequest("/api/v1/admin/permissions/15/holders", "15", "authserver:read-settings authserver:read-users"))

		require.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, 1, db.usersCalls)
		assert.Zero(t, db.clientsCalls, "clients part must not be fetched when caller lacks clients.read")

		var raw map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &raw))
		assert.Contains(t, raw, "usersAndGroups")
		assert.NotContains(t, raw, "clients")
	})

	t.Run("clients-only reader omits usersAndGroups completely and never queries users and groups", func(t *testing.T) {
		db := &stubPermissionHoldersDB{
			perm:            &record.Permission{ID: 15, PermissionIdentifier: "refund"},
			clients:         sampleClients,
			clientsTotal:    1,
			forbidUsersRead: true,
		}
		rec := httptest.NewRecorder()
		HandlePermissionHoldersGet(db).ServeHTTP(rec, permissionHoldersRequest("/api/v1/admin/permissions/15/holders", "15", "authserver:read-settings authserver:read-clients"))

		require.Equal(t, http.StatusOK, rec.Code)
		assert.Zero(t, db.usersCalls, "usersAndGroups part must not be fetched when caller lacks users.access.read")
		assert.Equal(t, 1, db.clientsCalls)

		var raw map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &raw))
		assert.NotContains(t, raw, "usersAndGroups")
		assert.Contains(t, raw, "clients")
	})

	t.Run("empty authorized parts serialize as empty arrays rather than null", func(t *testing.T) {
		db := &stubPermissionHoldersDB{
			perm: &record.Permission{ID: 15, PermissionIdentifier: "refund"},
		}
		rec := httptest.NewRecorder()
		HandlePermissionHoldersGet(db).ServeHTTP(rec, permissionHoldersRequest("/api/v1/admin/permissions/15/holders", "15", "authserver:manage"))

		require.Equal(t, http.StatusOK, rec.Code)
		assert.JSONEq(t, `{"usersAndGroups":{"holders":[],"total":0,"page":1,"size":10},"clients":{"holders":[],"total":0,"page":1,"size":10}}`, rec.Body.String())
	})

	t.Run("pagination: omitted clientsPage follows page while empty or invalid clientsPage defaults to 1", func(t *testing.T) {
		for _, tc := range []struct {
			name            string
			query           string
			wantUsersPage   int
			wantClientsPage int
			wantSize        int
		}{
			{"defaults", "", 1, 1, 10},
			{"page=3 with omitted clientsPage applies to both parts", "?page=3", 3, 3, 10},
			{"page=3 with valid clientsPage=2", "?page=3&clientsPage=2", 3, 2, 10},
			{"page=3 with empty clientsPage= defaults clients to 1", "?page=3&clientsPage=", 3, 1, 10},
			{"page=3 with clientsPage=0 defaults clients to 1", "?page=3&clientsPage=0", 3, 1, 10},
			{"page=3 with clientsPage=-2 defaults clients to 1", "?page=3&clientsPage=-2", 3, 1, 10},
			{"page=3 with non-numeric clientsPage defaults clients to 1", "?page=3&clientsPage=abc", 3, 1, 10},
			{"size=200 allowed", "?page=2&size=200", 2, 2, 200},
			{"size=201 falls back to 10", "?page=2&size=201", 2, 2, 10},
			{"invalid page falls back to 1 independently of valid clientsPage", "?page=bad&clientsPage=4&size=25", 1, 4, 25},
		} {
			t.Run(tc.name, func(t *testing.T) {
				db := &stubPermissionHoldersDB{
					perm: &record.Permission{ID: 15, PermissionIdentifier: "refund"},
				}
				rec := httptest.NewRecorder()
				HandlePermissionHoldersGet(db).ServeHTTP(rec, permissionHoldersRequest("/api/v1/admin/permissions/15/holders"+tc.query, "15", "authserver:admin-read"))

				require.Equal(t, http.StatusOK, rec.Code)
				assert.Equal(t, tc.wantUsersPage, db.gotUsersPage)
				assert.Equal(t, tc.wantSize, db.gotUsersSize)
				assert.Equal(t, tc.wantClientsPage, db.gotClientsPage)
				assert.Equal(t, tc.wantSize, db.gotClientsSize)

				var got api.GetHoldersResponse
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
				require.NotNil(t, got.UsersAndGroups)
				require.NotNil(t, got.Clients)
				assert.Equal(t, tc.wantUsersPage, got.UsersAndGroups.Page)
				assert.Equal(t, tc.wantSize, got.UsersAndGroups.Size)
				assert.Equal(t, tc.wantClientsPage, got.Clients.Page)
				assert.Equal(t, tc.wantSize, got.Clients.Size)
			})
		}
	})
}
