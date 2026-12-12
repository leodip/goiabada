package datatests

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/handlers/apihandlers"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Count and reach-fingerprint races on real database engines (#1116 decisions 17 and 18).
//
// Each case runs sequentially on every engine (including SQLite, whose pool has one connection)
// with the intervening commit landing between the request's pre-transaction checks and its
// transaction, and also runs concurrently with a barrier on MySQL, PostgreSQL and SQL Server so
// the second transaction genuinely blocks on AcquireManagePermissionRow while the first commits.

func authServerPermissionRow(t *testing.T, permIdentifier string) *record.Permission {
	t.Helper()
	ctx := context.Background()
	managePermissionRow(t) // ensures authserver resource and manage exist
	resource, err := database.GetResourceByResourceIdentifier(ctx, nil, builtin.AuthServerResourceIdentifier)
	require.NoError(t, err)
	require.NotNil(t, resource)
	perms, err := database.GetPermissionsByResourceID(ctx, nil, resource.ID)
	require.NoError(t, err)
	for i := range perms {
		if perms[i].PermissionIdentifier == permIdentifier {
			return &perms[i]
		}
	}
	p := &record.Permission{PermissionIdentifier: permIdentifier, Description: permIdentifier, ResourceID: resource.ID}
	require.NoError(t, database.CreatePermission(ctx, nil, p))
	return p
}

func fetchRoleReachFingerprint(t *testing.T, ctx context.Context, roleID int64) string {
	t.Helper()
	manageScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManagePermissionIdentifier
	roleIDStr := strconv.FormatInt(roleID, 10)
	rr := serveAdminAPI(ctx, apihandlers.HandleRoleReachGet(database),
		http.MethodGet, "/api/v1/admin/roles/"+roleIDStr+"/reach",
		map[string]string{"id": roleIDStr}, nil, "reach-admin", manageScope)
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	var resp api.GetRoleReachResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
	require.NotEmpty(t, resp.Fingerprint)
	return resp.Fingerprint
}

func assertRoleHoldersChanged(t *testing.T, rr *httptest.ResponseRecorder, wantUsers, wantGroups, wantClients int) {
	t.Helper()
	require.Equal(t, http.StatusConflict, rr.Code, "expected 409 ROLE_HOLDERS_CHANGED: %s", rr.Body.String())
	var resp api.ErrorResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
	assert.Equal(t, "ROLE_HOLDERS_CHANGED", resp.ErrorCode)
	require.NotNil(t, resp.UserCount)
	require.NotNil(t, resp.GroupCount)
	require.NotNil(t, resp.ClientCount)
	assert.Equal(t, wantUsers, *resp.UserCount)
	assert.Equal(t, wantGroups, *resp.GroupCount)
	assert.Equal(t, wantClients, *resp.ClientCount)
}

// A role's permissions saved with counts that no longer match answers 409 ROLE_HOLDERS_CHANGED
// carrying the current counts, with nothing written (#1116 decision 17).
func TestRolePermissionsSave_StaleCountsAnswersCurrentCounts(t *testing.T) {
	ctx := context.Background()
	managePermissionRow(t)
	manageScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManagePermissionIdentifier
	res := createTestResource(t)
	perm := createTestPermission(t, res)

	role := createTestRole(t)
	user := newHolder(t, database, true)
	group := createTestGroup(t)
	roleIDStr := strconv.FormatInt(role.ID, 10)

	saveBody, err := json.Marshal(map[string]any{
		"permissionIds":         []int64{perm.ID},
		"expectedPermissionIds": []int64{},
		"expectedUserCount":     0,
		"expectedGroupCount":    0,
		"expectedClientCount":   0,
	})
	require.NoError(t, err)

	// Before the save's transaction runs, a user and a group are assigned the role.
	saveDB := &beforeTxHook{
		Database: database,
		hook: func() {
			require.NoError(t, database.CreateUserRole(ctx, nil, &record.UserRole{UserID: user.ID, RoleID: role.ID}))
			require.NoError(t, database.CreateGroupRole(ctx, nil, &record.GroupRole{GroupID: group.ID, RoleID: role.ID}))
		},
	}

	rr := serveAdminAPI(ctx, apihandlers.HandleRolePermissionsPut(saveDB, &recoveryAuditRecorder{}),
		http.MethodPut, "/api/v1/admin/roles/"+roleIDStr+"/permissions",
		map[string]string{"id": roleIDStr}, saveBody, "admin-1", manageScope)

	require.True(t, saveDB.fired)
	assertRoleHoldersChanged(t, rr, 1, 1, 0)

	storedPerms, err := database.GetRolePermissionsByRoleID(ctx, nil, role.ID)
	require.NoError(t, err)
	assert.Empty(t, storedPerms, "nothing written on ROLE_HOLDERS_CHANGED")
}

// A role deleted with counts that no longer match answers 409 ROLE_HOLDERS_CHANGED carrying the
// current counts, leaving the role in place (#1116 decision 17).
func TestRoleDelete_StaleCountsAnswersCurrentCounts(t *testing.T) {
	ctx := context.Background()
	managePermissionRow(t)
	manageScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManagePermissionIdentifier

	role := createTestRole(t)
	client := createTestClient(t)
	roleIDStr := strconv.FormatInt(role.ID, 10)

	delDB := &beforeTxHook{
		Database: database,
		hook: func() {
			require.NoError(t, database.CreateClientRole(ctx, nil, &record.ClientRole{ClientID: client.ID, RoleID: role.ID}))
		},
	}

	rr := serveAdminAPI(ctx, apihandlers.HandleRoleDelete(delDB, &recoveryAuditRecorder{}),
		http.MethodDelete, "/api/v1/admin/roles/"+roleIDStr+"?expectedUserCount=0&expectedGroupCount=0&expectedClientCount=0",
		map[string]string{"id": roleIDStr}, nil, "admin-1", manageScope)

	require.True(t, delDB.fired)
	assertRoleHoldersChanged(t, rr, 0, 0, 1)

	stillThere, err := database.GetRoleByID(ctx, nil, role.ID)
	require.NoError(t, err)
	assert.NotNil(t, stillThere, "role must not be deleted on ROLE_HOLDERS_CHANGED")
}

// A role held by one group: a user joining the group, and again one user leaving as another joins
// (so the total user count does not move), makes a save adding authserver:admin-read with the
// earlier fingerprint answer 409 ROLE_REACH_CHANGED, and retrying with the new fingerprint goes
// through (#1116 decision 18).
func TestRolePermissionsSave_ReachFingerprintRace(t *testing.T) {
	manageScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManagePermissionIdentifier
	manageUsersScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManageUsersPermissionIdentifier

	t.Run("sequential on every engine: join, then swap with same total, then retry with new fingerprint", func(t *testing.T) {
		ctx := context.Background()
		adminRead := authServerPermissionRow(t, builtin.AdminReadPermissionIdentifier)

		role := createTestRole(t)
		group := createTestGroup(t)
		userA := newHolder(t, database, true)
		userB := newHolder(t, database, true)
		require.NoError(t, database.CreateGroupRole(ctx, nil, &record.GroupRole{GroupID: group.ID, RoleID: role.ID}))

		roleIDStr := strconv.FormatInt(role.ID, 10)
		groupIDStr := strconv.FormatInt(group.ID, 10)

		// 1. Read reach while group is empty; userA joins the group before the save's transaction.
		fpEmpty := fetchRoleReachFingerprint(t, ctx, role.ID)
		saveBody1, err := json.Marshal(map[string]any{
			"permissionIds":            []int64{adminRead.ID},
			"expectedPermissionIds":    []int64{},
			"expectedUserCount":        0,
			"expectedGroupCount":       1,
			"expectedClientCount":      0,
			"expectedReachFingerprint": fpEmpty,
		})
		require.NoError(t, err)

		addUserABody, err := json.Marshal(map[string]int64{"userId": userA.ID})
		require.NoError(t, err)
		var joinRR *httptest.ResponseRecorder
		saveDB1 := &beforeTxHook{
			Database: database,
			hook: func() {
				joinRR = serveAdminAPI(ctx, apihandlers.HandleGroupMemberAddPost(database, &recoveryAuditRecorder{}),
					http.MethodPost, "/api/v1/admin/groups/"+groupIDStr+"/members",
					map[string]string{"id": groupIDStr}, addUserABody, "user-admin", manageUsersScope)
			},
		}

		rr1 := serveAdminAPI(ctx, apihandlers.HandleRolePermissionsPut(saveDB1, &recoveryAuditRecorder{}),
			http.MethodPut, "/api/v1/admin/roles/"+roleIDStr+"/permissions",
			map[string]string{"id": roleIDStr}, saveBody1, "admin-1", manageScope)

		require.True(t, saveDB1.fired)
		require.Equal(t, http.StatusCreated, joinRR.Code, joinRR.Body.String())
		require.Equal(t, http.StatusConflict, rr1.Code, rr1.Body.String())
		var errResp1 api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr1.Body.Bytes(), &errResp1))
		assert.Equal(t, "ROLE_REACH_CHANGED", errResp1.ErrorCode)

		// 2. Read reach with [userA]; userA leaves and userB joins (total stays 1 user, 1 group!).
		fpUserA := fetchRoleReachFingerprint(t, ctx, role.ID)
		assert.NotEqual(t, fpEmpty, fpUserA)
		saveBody2, err := json.Marshal(map[string]any{
			"permissionIds":            []int64{adminRead.ID},
			"expectedPermissionIds":    []int64{},
			"expectedUserCount":        0,
			"expectedGroupCount":       1,
			"expectedClientCount":      0,
			"expectedReachFingerprint": fpUserA,
		})
		require.NoError(t, err)

		addUserBBody, err := json.Marshal(map[string]int64{"userId": userB.ID})
		require.NoError(t, err)
		saveDB2 := &beforeTxHook{
			Database: database,
			hook: func() {
				remRR := serveAdminAPI(ctx, apihandlers.HandleGroupMemberDelete(database, &recoveryAuditRecorder{}),
					http.MethodDelete, "/api/v1/admin/groups/"+groupIDStr+"/members/"+strconv.FormatInt(userA.ID, 10),
					map[string]string{"id": groupIDStr, "userId": strconv.FormatInt(userA.ID, 10)}, nil, "user-admin", manageUsersScope)
				require.Equal(t, http.StatusOK, remRR.Code, remRR.Body.String())
				addRR := serveAdminAPI(ctx, apihandlers.HandleGroupMemberAddPost(database, &recoveryAuditRecorder{}),
					http.MethodPost, "/api/v1/admin/groups/"+groupIDStr+"/members",
					map[string]string{"id": groupIDStr}, addUserBBody, "user-admin", manageUsersScope)
				require.Equal(t, http.StatusCreated, addRR.Code, addRR.Body.String())
			},
		}

		rr2 := serveAdminAPI(ctx, apihandlers.HandleRolePermissionsPut(saveDB2, &recoveryAuditRecorder{}),
			http.MethodPut, "/api/v1/admin/roles/"+roleIDStr+"/permissions",
			map[string]string{"id": roleIDStr}, saveBody2, "admin-1", manageScope)

		require.True(t, saveDB2.fired)
		require.Equal(t, http.StatusConflict, rr2.Code, rr2.Body.String())
		var errResp2 api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr2.Body.Bytes(), &errResp2))
		assert.Equal(t, "ROLE_REACH_CHANGED", errResp2.ErrorCode)

		storedPerms, err := database.GetRolePermissionsByRoleID(ctx, nil, role.ID)
		require.NoError(t, err)
		assert.Empty(t, storedPerms, "nothing written when reach changed")

		// 3. Read new fingerprint (now [userB]) and save again -> succeeds.
		fpUserB := fetchRoleReachFingerprint(t, ctx, role.ID)
		assert.NotEqual(t, fpUserA, fpUserB)
		saveBody3, err := json.Marshal(map[string]any{
			"permissionIds":            []int64{adminRead.ID},
			"expectedPermissionIds":    []int64{},
			"expectedUserCount":        0,
			"expectedGroupCount":       1,
			"expectedClientCount":      0,
			"expectedReachFingerprint": fpUserB,
		})
		require.NoError(t, err)

		rr3 := serveAdminAPI(ctx, apihandlers.HandleRolePermissionsPut(database, &recoveryAuditRecorder{}),
			http.MethodPut, "/api/v1/admin/roles/"+roleIDStr+"/permissions",
			map[string]string{"id": roleIDStr}, saveBody3, "admin-1", manageScope)
		require.Equal(t, http.StatusOK, rr3.Code, rr3.Body.String())

		storedPerms, err = database.GetRolePermissionsByRoleID(ctx, nil, role.ID)
		require.NoError(t, err)
		require.Len(t, storedPerms, 1)
		assert.Equal(t, adminRead.ID, storedPerms[0].PermissionID)
	})

	t.Run("sequential on every engine: indirect client join, then equal-size swap, then retry with new fingerprint", func(t *testing.T) {
		ctx := context.Background()
		adminRead := authServerPermissionRow(t, builtin.AdminReadPermissionIdentifier)

		role := createTestRole(t)
		group := createTestGroup(t)
		clientA := createTestClient(t)
		clientB := createTestClient(t)
		require.NoError(t, database.CreateGroupRole(ctx, nil, &record.GroupRole{GroupID: group.ID, RoleID: role.ID}))

		roleIDStr := strconv.FormatInt(role.ID, 10)

		// 1. Read reach while group has no clients; clientA joins the group before the save's
		// transaction. Direct holder counts remain unchanged (0 users, 1 group, 0 direct clients).
		fpEmpty := fetchRoleReachFingerprint(t, ctx, role.ID)
		saveBody1, err := json.Marshal(map[string]any{
			"permissionIds":            []int64{adminRead.ID},
			"expectedPermissionIds":    []int64{},
			"expectedUserCount":        0,
			"expectedGroupCount":       1,
			"expectedClientCount":      0,
			"expectedReachFingerprint": fpEmpty,
		})
		require.NoError(t, err)

		saveDB1 := &beforeTxHook{
			Database: database,
			hook: func() {
				require.NoError(t, database.CreateClientGroup(ctx, nil, &record.ClientGroup{ClientID: clientA.ID, GroupID: group.ID}))
			},
		}

		rr1 := serveAdminAPI(ctx, apihandlers.HandleRolePermissionsPut(saveDB1, &recoveryAuditRecorder{}),
			http.MethodPut, "/api/v1/admin/roles/"+roleIDStr+"/permissions",
			map[string]string{"id": roleIDStr}, saveBody1, "admin-1", manageScope)

		require.True(t, saveDB1.fired)
		require.Equal(t, http.StatusConflict, rr1.Code, rr1.Body.String())
		var errResp1 api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr1.Body.Bytes(), &errResp1))
		assert.Equal(t, "ROLE_REACH_CHANGED", errResp1.ErrorCode)

		// 2. Read reach with [clientA]; clientA leaves and clientB joins (equal-size swap: total
		// reached clients stays 1 and direct client count stays 0).
		fpClientA := fetchRoleReachFingerprint(t, ctx, role.ID)
		assert.NotEqual(t, fpEmpty, fpClientA)
		saveBody2, err := json.Marshal(map[string]any{
			"permissionIds":            []int64{adminRead.ID},
			"expectedPermissionIds":    []int64{},
			"expectedUserCount":        0,
			"expectedGroupCount":       1,
			"expectedClientCount":      0,
			"expectedReachFingerprint": fpClientA,
		})
		require.NoError(t, err)

		saveDB2 := &beforeTxHook{
			Database: database,
			hook: func() {
				cg, getErr := database.GetClientGroupByClientIDAndGroupID(ctx, nil, clientA.ID, group.ID)
				require.NoError(t, getErr)
				require.NotNil(t, cg)
				require.NoError(t, database.DeleteClientGroup(ctx, nil, cg.ID))
				require.NoError(t, database.CreateClientGroup(ctx, nil, &record.ClientGroup{ClientID: clientB.ID, GroupID: group.ID}))
			},
		}

		rr2 := serveAdminAPI(ctx, apihandlers.HandleRolePermissionsPut(saveDB2, &recoveryAuditRecorder{}),
			http.MethodPut, "/api/v1/admin/roles/"+roleIDStr+"/permissions",
			map[string]string{"id": roleIDStr}, saveBody2, "admin-1", manageScope)

		require.True(t, saveDB2.fired)
		require.Equal(t, http.StatusConflict, rr2.Code, rr2.Body.String())
		var errResp2 api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr2.Body.Bytes(), &errResp2))
		assert.Equal(t, "ROLE_REACH_CHANGED", errResp2.ErrorCode)

		storedPerms, err := database.GetRolePermissionsByRoleID(ctx, nil, role.ID)
		require.NoError(t, err)
		assert.Empty(t, storedPerms, "nothing written when indirect client reach changed")

		// 3. Read new fingerprint (now [clientB]) and save again -> succeeds.
		fpClientB := fetchRoleReachFingerprint(t, ctx, role.ID)
		assert.NotEqual(t, fpClientA, fpClientB)
		saveBody3, err := json.Marshal(map[string]any{
			"permissionIds":            []int64{adminRead.ID},
			"expectedPermissionIds":    []int64{},
			"expectedUserCount":        0,
			"expectedGroupCount":       1,
			"expectedClientCount":      0,
			"expectedReachFingerprint": fpClientB,
		})
		require.NoError(t, err)

		rr3 := serveAdminAPI(ctx, apihandlers.HandleRolePermissionsPut(database, &recoveryAuditRecorder{}),
			http.MethodPut, "/api/v1/admin/roles/"+roleIDStr+"/permissions",
			map[string]string{"id": roleIDStr}, saveBody3, "admin-1", manageScope)
		require.Equal(t, http.StatusOK, rr3.Code, rr3.Body.String())

		storedPerms, err = database.GetRolePermissionsByRoleID(ctx, nil, role.ID)
		require.NoError(t, err)
		require.Len(t, storedPerms, 1)
		assert.Equal(t, adminRead.ID, storedPerms[0].PermissionID)
	})

	t.Run("concurrent on overlapping engines: group member join parked on administrators lock beats administrative role save", func(t *testing.T) {
		skipWhereRemovalsCannotOverlap(t)
		ctx := context.Background()
		other := secondDatabase(t)
		adminRead := authServerPermissionRow(t, builtin.AdminReadPermissionIdentifier)

		role := createTestRole(t)
		group := createTestGroup(t)
		user := newHolder(t, database, true)
		require.NoError(t, database.CreateGroupRole(ctx, nil, &record.GroupRole{GroupID: group.ID, RoleID: role.ID}))

		fpBefore := fetchRoleReachFingerprint(t, ctx, role.ID)
		roleIDStr := strconv.FormatInt(role.ID, 10)
		groupIDStr := strconv.FormatInt(group.ID, 10)

		addBody, err := json.Marshal(map[string]int64{"userId": user.ID})
		require.NoError(t, err)
		saveBody, err := json.Marshal(map[string]any{
			"permissionIds":            []int64{adminRead.ID},
			"expectedPermissionIds":    []int64{},
			"expectedUserCount":        0,
			"expectedGroupCount":       1,
			"expectedClientCount":      0,
			"expectedReachFingerprint": fpBefore,
		})
		require.NoError(t, err)

		passedPreCheck := make(chan struct{})
		joinParked := make(chan struct{})
		parked := newBarrier(t, "the group member join expanding the role's reach")

		var saveReached func()
		saveDB := &beforeTxHook{
			Database: other,
			hook: func() {
				close(passedPreCheck)
				<-joinParked
				saveReached()
			},
		}

		joinDone := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			<-passedPreCheck
			joinDone <- serveAdminAPI(ctx,
				apihandlers.HandleGroupMemberAddPost(&parkedAfterGroupMemberInsert{Database: database, b: parked}, &recoveryAuditRecorder{}),
				http.MethodPost, "/api/v1/admin/groups/"+groupIDStr+"/members",
				map[string]string{"id": groupIDStr}, addBody, "user-admin", manageUsersScope)
		}()

		saveDone := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			saveDone <- serveAdminAPI(ctx,
				apihandlers.HandleRolePermissionsPut(saveDB, &recoveryAuditRecorder{}),
				http.MethodPut, "/api/v1/admin/roles/"+roleIDStr+"/permissions",
				map[string]string{"id": roleIDStr}, saveBody, "admin-1", manageScope)
		}()

		holder := parked.awaitParked(t)
		second := goBlocked(t, "the administrative role save waiting for the administrators' lock", holder, func(reached func()) *httptest.ResponseRecorder {
			saveReached = reached
			close(joinParked)
			return <-saveDone
		})
		second.requireBlocked(t)
		second.requireStillWaiting(t)

		parked.releaseParked()
		joinRR := awaitWorker(t, "the group member join expanding the role's reach", joinDone)
		require.Equal(t, http.StatusCreated, joinRR.Code, joinRR.Body.String())

		saveRR := second.await(t)
		require.Equal(t, http.StatusConflict, saveRR.Code, saveRR.Body.String())
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(saveRR.Body.Bytes(), &errResp))
		assert.Equal(t, "ROLE_REACH_CHANGED", errResp.ErrorCode)

		storedPerms, err := database.GetRolePermissionsByRoleID(ctx, nil, role.ID)
		require.NoError(t, err)
		assert.Empty(t, storedPerms, "nothing written when concurrent group join expanded reach")
	})
}

// parkedAfterRolePermissionInsert parks HandleRolePermissionsPut inside its transaction after
// inserting the administrative permission and before committing, still holding
// AcquireManagePermissionRow.
type parkedAfterRolePermissionInsert struct {
	data.Database
	b *barrier
}

func (d *parkedAfterRolePermissionInsert) CreateRolePermission(ctx context.Context, tx *sql.Tx, rp *record.RolePermission) error {
	err := d.Database.CreateRolePermission(ctx, tx, rp)
	if err == nil && tx != nil {
		d.b.arriveBefore(tx)
	}
	return err
}

// parkedAfterUserRoleInsert parks HandleRoleUserAddPost inside its transaction after inserting the
// user role assignment and before committing, still holding AcquireManagePermissionRow.
type parkedAfterUserRoleInsert struct {
	data.Database
	b *barrier
}

func (d *parkedAfterUserRoleInsert) CreateUserRole(ctx context.Context, tx *sql.Tx, ur *record.UserRole) error {
	err := d.Database.CreateUserRole(ctx, tx, ur)
	if err == nil && tx != nil {
		d.b.arriveBefore(tx)
	}
	return err
}

// An administrative permission added to a role, carrying the holder counts it was shown, racing
// the gift of that role to an ordinary user under authserver:manage-users: whichever commits
// second is refused — the gift 403 MANAGE_SCOPE_REQUIRED because the role is now administrative,
// or the save 409 ROLE_HOLDERS_CHANGED carrying the current counts (#1116 decisions 15 and 17).
func TestRoleGift_RacesAdministrativePermissionSave(t *testing.T) {
	manageScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManagePermissionIdentifier
	manageUsersScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManageUsersPermissionIdentifier

	assertGiftRefusedAsAdministrative := func(t *testing.T, ctx context.Context, userID, roleID, adminPermID int64,
		rr *httptest.ResponseRecorder, recorder *recoveryAuditRecorder) {
		t.Helper()
		require.Equal(t, http.StatusForbidden, rr.Code, "expected 403 MANAGE_SCOPE_REQUIRED: %s", rr.Body.String())
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
		assert.Equal(t, "MANAGE_SCOPE_REQUIRED", errResp.ErrorCode)
		assert.Contains(t, rr.Header().Get("WWW-Authenticate"), "insufficient_scope")

		require.Equal(t, []string{audit.EventAdministratorChangeRefused}, recorder.events)
		assert.Equal(t, "grant", recorder.details[0]["ceiling"])
		assert.Equal(t, "user", recorder.details[0]["target_kind"])
		assert.Equal(t, userID, recorder.details[0]["target_id"])
		assert.Equal(t, userID, recorder.details[0]["user_id"])
		assert.Equal(t, []int64{roleID}, recorder.details[0]["role_ids"])
		assert.Equal(t, []int64{adminPermID}, recorder.details[0]["permission_ids"])

		assigned, err := database.GetUserRoleByUserIDAndRoleID(ctx, nil, userID, roleID)
		require.NoError(t, err)
		assert.Nil(t, assigned, "refused gift must leave no users_roles row")
	}

	t.Run("sequential on every engine: administrative save commits first, gift is refused 403", func(t *testing.T) {
		ctx := context.Background()
		adminRead := authServerPermissionRow(t, builtin.AdminReadPermissionIdentifier)
		role := createTestRole(t)
		user := newHolder(t, database, true)

		fpEmpty := fetchRoleReachFingerprint(t, ctx, role.ID)
		roleIDStr := strconv.FormatInt(role.ID, 10)
		saveBody, err := json.Marshal(map[string]any{
			"permissionIds":            []int64{adminRead.ID},
			"expectedPermissionIds":    []int64{},
			"expectedUserCount":        0,
			"expectedGroupCount":       0,
			"expectedClientCount":      0,
			"expectedReachFingerprint": fpEmpty,
		})
		require.NoError(t, err)
		giftBody, err := json.Marshal(map[string]int64{"userId": user.ID})
		require.NoError(t, err)

		var saveRR *httptest.ResponseRecorder
		giftDB := &beforeTxHook{
			Database: database,
			hook: func() {
				saveRR = serveAdminAPI(ctx, apihandlers.HandleRolePermissionsPut(database, &recoveryAuditRecorder{}),
					http.MethodPut, "/api/v1/admin/roles/"+roleIDStr+"/permissions",
					map[string]string{"id": roleIDStr}, saveBody, "admin-1", manageScope)
			},
		}

		giftAudit := &recoveryAuditRecorder{}
		giftRR := serveAdminAPI(ctx, apihandlers.HandleRoleUserAddPost(giftDB, giftAudit),
			http.MethodPost, "/api/v1/admin/roles/"+roleIDStr+"/users",
			map[string]string{"id": roleIDStr}, giftBody, "user-admin", manageUsersScope)

		require.True(t, giftDB.fired)
		require.Equal(t, http.StatusOK, saveRR.Code, saveRR.Body.String())
		assertGiftRefusedAsAdministrative(t, ctx, user.ID, role.ID, adminRead.ID, giftRR, giftAudit)
	})

	t.Run("sequential on every engine: gift commits first, administrative save is refused 409 ROLE_HOLDERS_CHANGED", func(t *testing.T) {
		ctx := context.Background()
		adminRead := authServerPermissionRow(t, builtin.AdminReadPermissionIdentifier)
		role := createTestRole(t)
		user := newHolder(t, database, true)

		fpEmpty := fetchRoleReachFingerprint(t, ctx, role.ID)
		roleIDStr := strconv.FormatInt(role.ID, 10)
		saveBody, err := json.Marshal(map[string]any{
			"permissionIds":            []int64{adminRead.ID},
			"expectedPermissionIds":    []int64{},
			"expectedUserCount":        0,
			"expectedGroupCount":       0,
			"expectedClientCount":      0,
			"expectedReachFingerprint": fpEmpty,
		})
		require.NoError(t, err)
		giftBody, err := json.Marshal(map[string]int64{"userId": user.ID})
		require.NoError(t, err)

		var giftRR *httptest.ResponseRecorder
		saveDB := &beforeTxHook{
			Database: database,
			hook: func() {
				giftRR = serveAdminAPI(ctx, apihandlers.HandleRoleUserAddPost(database, &recoveryAuditRecorder{}),
					http.MethodPost, "/api/v1/admin/roles/"+roleIDStr+"/users",
					map[string]string{"id": roleIDStr}, giftBody, "user-admin", manageUsersScope)
			},
		}

		saveRR := serveAdminAPI(ctx, apihandlers.HandleRolePermissionsPut(saveDB, &recoveryAuditRecorder{}),
			http.MethodPut, "/api/v1/admin/roles/"+roleIDStr+"/permissions",
			map[string]string{"id": roleIDStr}, saveBody, "admin-1", manageScope)

		require.True(t, saveDB.fired)
		require.Equal(t, http.StatusCreated, giftRR.Code, giftRR.Body.String())
		assertRoleHoldersChanged(t, saveRR, 1, 0, 0)

		storedPerms, err := database.GetRolePermissionsByRoleID(ctx, nil, role.ID)
		require.NoError(t, err)
		assert.Empty(t, storedPerms, "refused administrative save must leave no roles_permissions row")
	})

	t.Run("concurrent on overlapping engines: administrative save commits first, gift blocks on lock and is refused 403", func(t *testing.T) {
		skipWhereRemovalsCannotOverlap(t)
		ctx := context.Background()
		other := secondDatabase(t)
		adminRead := authServerPermissionRow(t, builtin.AdminReadPermissionIdentifier)
		role := createTestRole(t)
		user := newHolder(t, database, true)

		fpEmpty := fetchRoleReachFingerprint(t, ctx, role.ID)
		roleIDStr := strconv.FormatInt(role.ID, 10)
		saveBody, err := json.Marshal(map[string]any{
			"permissionIds":            []int64{adminRead.ID},
			"expectedPermissionIds":    []int64{},
			"expectedUserCount":        0,
			"expectedGroupCount":       0,
			"expectedClientCount":      0,
			"expectedReachFingerprint": fpEmpty,
		})
		require.NoError(t, err)
		giftBody, err := json.Marshal(map[string]int64{"userId": user.ID})
		require.NoError(t, err)

		passedPreCheck := make(chan struct{})
		saveParked := make(chan struct{})
		parked := newBarrier(t, "the administrative save making the role administrative")

		var giftReached func()
		giftDB := &beforeTxHook{
			Database: other,
			hook: func() {
				close(passedPreCheck)
				<-saveParked
				giftReached()
			},
		}

		saveDone := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			<-passedPreCheck
			saveDone <- serveAdminAPI(ctx,
				apihandlers.HandleRolePermissionsPut(&parkedAfterRolePermissionInsert{Database: database, b: parked}, &recoveryAuditRecorder{}),
				http.MethodPut, "/api/v1/admin/roles/"+roleIDStr+"/permissions",
				map[string]string{"id": roleIDStr}, saveBody, "admin-1", manageScope)
		}()

		giftAudit := &recoveryAuditRecorder{}
		giftDone := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			giftDone <- serveAdminAPI(ctx,
				apihandlers.HandleRoleUserAddPost(giftDB, giftAudit),
				http.MethodPost, "/api/v1/admin/roles/"+roleIDStr+"/users",
				map[string]string{"id": roleIDStr}, giftBody, "user-admin", manageUsersScope)
		}()

		holder := parked.awaitParked(t)
		second := goBlocked(t, "the role gift waiting for the administrators' lock", holder, func(reached func()) *httptest.ResponseRecorder {
			giftReached = reached
			close(saveParked)
			return <-giftDone
		})
		second.requireBlocked(t)
		second.requireStillWaiting(t)

		parked.releaseParked()
		saveRR := awaitWorker(t, "the administrative save making the role administrative", saveDone)
		require.Equal(t, http.StatusOK, saveRR.Code, saveRR.Body.String())

		giftRR := second.await(t)
		assertGiftRefusedAsAdministrative(t, ctx, user.ID, role.ID, adminRead.ID, giftRR, giftAudit)
	})

	t.Run("concurrent on overlapping engines: gift commits first, administrative save blocks on lock and is refused 409 ROLE_HOLDERS_CHANGED", func(t *testing.T) {
		skipWhereRemovalsCannotOverlap(t)
		ctx := context.Background()
		other := secondDatabase(t)
		adminRead := authServerPermissionRow(t, builtin.AdminReadPermissionIdentifier)
		role := createTestRole(t)
		user := newHolder(t, database, true)

		fpEmpty := fetchRoleReachFingerprint(t, ctx, role.ID)
		roleIDStr := strconv.FormatInt(role.ID, 10)
		saveBody, err := json.Marshal(map[string]any{
			"permissionIds":            []int64{adminRead.ID},
			"expectedPermissionIds":    []int64{},
			"expectedUserCount":        0,
			"expectedGroupCount":       0,
			"expectedClientCount":      0,
			"expectedReachFingerprint": fpEmpty,
		})
		require.NoError(t, err)
		giftBody, err := json.Marshal(map[string]int64{"userId": user.ID})
		require.NoError(t, err)

		passedPreCheck := make(chan struct{})
		giftParked := make(chan struct{})
		parked := newBarrier(t, "the role gift adding a direct holder")

		var saveReached func()
		saveDB := &beforeTxHook{
			Database: other,
			hook: func() {
				close(passedPreCheck)
				<-giftParked
				saveReached()
			},
		}

		giftDone := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			<-passedPreCheck
			giftDone <- serveAdminAPI(ctx,
				apihandlers.HandleRoleUserAddPost(&parkedAfterUserRoleInsert{Database: database, b: parked}, &recoveryAuditRecorder{}),
				http.MethodPost, "/api/v1/admin/roles/"+roleIDStr+"/users",
				map[string]string{"id": roleIDStr}, giftBody, "user-admin", manageUsersScope)
		}()

		saveDone := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			saveDone <- serveAdminAPI(ctx,
				apihandlers.HandleRolePermissionsPut(saveDB, &recoveryAuditRecorder{}),
				http.MethodPut, "/api/v1/admin/roles/"+roleIDStr+"/permissions",
				map[string]string{"id": roleIDStr}, saveBody, "admin-1", manageScope)
		}()

		holder := parked.awaitParked(t)
		second := goBlocked(t, "the administrative role save waiting for the administrators' lock", holder, func(reached func()) *httptest.ResponseRecorder {
			saveReached = reached
			close(giftParked)
			return <-saveDone
		})
		second.requireBlocked(t)
		second.requireStillWaiting(t)

		parked.releaseParked()
		giftRR := awaitWorker(t, "the role gift adding a direct holder", giftDone)
		require.Equal(t, http.StatusCreated, giftRR.Code, giftRR.Body.String())

		saveRR := second.await(t)
		assertRoleHoldersChanged(t, saveRR, 1, 0, 0)

		storedPerms, err := database.GetRolePermissionsByRoleID(ctx, nil, role.ID)
		require.NoError(t, err)
		assert.Empty(t, storedPerms, "refused administrative save must leave no roles_permissions row")
	})
}

// parkedAfterClientDelete parks HandleClientDelete inside its transaction after deleting the client
// (and cascading clients_roles) and before committing, still holding AcquireManagePermissionRow.
type parkedAfterClientDelete struct {
	data.Database
	b *barrier
}

func (d *parkedAfterClientDelete) DeleteClient(ctx context.Context, tx *sql.Tx, clientID int64) error {
	err := d.Database.DeleteClient(ctx, tx, clientID)
	if err == nil && tx != nil {
		d.b.arriveBefore(tx)
	}
	return err
}

// Deleting a client holding a role (even under authserver:manage) takes the administrators' lock
// so cascading clients_roles removal serializes with a role permission save's holder count check
// (#1116 decisions 15 and 17).
func TestRolePermissionsSave_SerializesWithManageClientDelete(t *testing.T) {
	manageScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManagePermissionIdentifier

	t.Run("sequential on every engine: manage client delete commits first, role save answers 409 ROLE_HOLDERS_CHANGED", func(t *testing.T) {
		ctx := context.Background()
		managePermissionRow(t)
		res := createTestResource(t)
		perm := createTestPermission(t, res)
		role := createTestRole(t)
		client := createTestClient(t)
		require.NoError(t, database.CreateClientRole(ctx, nil, &record.ClientRole{ClientID: client.ID, RoleID: role.ID}))

		roleIDStr := strconv.FormatInt(role.ID, 10)
		clientIDStr := strconv.FormatInt(client.ID, 10)
		saveBody, err := json.Marshal(map[string]any{
			"permissionIds":         []int64{perm.ID},
			"expectedPermissionIds": []int64{},
			"expectedUserCount":     0,
			"expectedGroupCount":    0,
			"expectedClientCount":   1,
		})
		require.NoError(t, err)

		var delRR *httptest.ResponseRecorder
		saveDB := &beforeTxHook{
			Database: database,
			hook: func() {
				delRR = serveAdminAPI(ctx, apihandlers.HandleClientDelete(database, &recoveryAuditRecorder{}),
					http.MethodDelete, "/api/v1/admin/clients/"+clientIDStr,
					map[string]string{"id": clientIDStr}, nil, "admin-1", manageScope)
			},
		}

		saveRR := serveAdminAPI(ctx, apihandlers.HandleRolePermissionsPut(saveDB, &recoveryAuditRecorder{}),
			http.MethodPut, "/api/v1/admin/roles/"+roleIDStr+"/permissions",
			map[string]string{"id": roleIDStr}, saveBody, "admin-1", manageScope)

		require.True(t, saveDB.fired)
		require.Equal(t, http.StatusOK, delRR.Code, delRR.Body.String())
		assertRoleHoldersChanged(t, saveRR, 0, 0, 0)

		storedPerms, err := database.GetRolePermissionsByRoleID(ctx, nil, role.ID)
		require.NoError(t, err)
		assert.Empty(t, storedPerms)
	})

	t.Run("concurrent on overlapping engines: manage client delete holds administrators lock while role save waits", func(t *testing.T) {
		skipWhereRemovalsCannotOverlap(t)
		ctx := context.Background()
		other := secondDatabase(t)
		managePermissionRow(t)
		res := createTestResource(t)
		perm := createTestPermission(t, res)
		role := createTestRole(t)
		client := createTestClient(t)
		require.NoError(t, database.CreateClientRole(ctx, nil, &record.ClientRole{ClientID: client.ID, RoleID: role.ID}))

		roleIDStr := strconv.FormatInt(role.ID, 10)
		clientIDStr := strconv.FormatInt(client.ID, 10)
		saveBody, err := json.Marshal(map[string]any{
			"permissionIds":         []int64{perm.ID},
			"expectedPermissionIds": []int64{},
			"expectedUserCount":     0,
			"expectedGroupCount":    0,
			"expectedClientCount":   1,
		})
		require.NoError(t, err)

		passedPreCheck := make(chan struct{})
		delParked := make(chan struct{})
		parked := newBarrier(t, "the manage client delete removing a direct role holder")

		var saveReached func()
		saveDB := &beforeTxHook{
			Database: other,
			hook: func() {
				close(passedPreCheck)
				<-delParked
				saveReached()
			},
		}

		delDone := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			<-passedPreCheck
			delDone <- serveAdminAPI(ctx,
				apihandlers.HandleClientDelete(&parkedAfterClientDelete{Database: database, b: parked}, &recoveryAuditRecorder{}),
				http.MethodDelete, "/api/v1/admin/clients/"+clientIDStr,
				map[string]string{"id": clientIDStr}, nil, "admin-1", manageScope)
		}()

		saveDone := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			saveDone <- serveAdminAPI(ctx,
				apihandlers.HandleRolePermissionsPut(saveDB, &recoveryAuditRecorder{}),
				http.MethodPut, "/api/v1/admin/roles/"+roleIDStr+"/permissions",
				map[string]string{"id": roleIDStr}, saveBody, "admin-1", manageScope)
		}()

		holder := parked.awaitParked(t)
		second := goBlocked(t, "the role permission save waiting for the administrators' lock", holder, func(reached func()) *httptest.ResponseRecorder {
			saveReached = reached
			close(delParked)
			return <-saveDone
		})
		second.requireBlocked(t)
		second.requireStillWaiting(t)

		parked.releaseParked()
		delRR := awaitWorker(t, "the manage client delete removing a direct role holder", delDone)
		require.Equal(t, http.StatusOK, delRR.Code, delRR.Body.String())

		saveRR := second.await(t)
		assertRoleHoldersChanged(t, saveRR, 0, 0, 0)

		storedPerms, err := database.GetRolePermissionsByRoleID(ctx, nil, role.ID)
		require.NoError(t, err)
		assert.Empty(t, storedPerms)
	})
}
