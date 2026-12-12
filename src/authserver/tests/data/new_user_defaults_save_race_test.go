package datatests

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/handlers/apihandlers"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/usercreation"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func serveAdminAPIWithSettingsID(ctx context.Context, settingsID int64, handler http.HandlerFunc, method, target string,
	params map[string]string, body []byte, sub, scope string) *httptest.ResponseRecorder {
	req := httptest.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	for key, value := range params {
		req.SetPathValue(key, value)
	}
	ctx = reqctx.WithSettings(req.Context(), &record.Settings{
		ID:             settingsID,
		AppName:        "Goiabada",
		PasswordPolicy: record.PasswordPolicyLow,
	})
	ctx = reqctx.WithValidatedToken(ctx, oauth.JWTToken{Claims: map[string]interface{}{
		"sub":   sub,
		"scope": scope,
	}})
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req.WithContext(ctx))
	return rr
}

func clearNewUserDefaultsOn(t *testing.T, db data.Database, settingsID int64) {
	t.Helper()
	ctx := context.Background()
	roles, err := db.GetNewUserDefaultRolesBySettingsID(ctx, nil, settingsID)
	require.NoError(t, err)
	for _, link := range roles {
		require.NoError(t, db.DeleteNewUserDefaultRole(ctx, nil, link.ID))
	}
	groups, err := db.GetNewUserDefaultGroupsBySettingsID(ctx, nil, settingsID)
	require.NoError(t, err)
	for _, link := range groups {
		require.NoError(t, db.DeleteNewUserDefaultGroup(ctx, nil, link.ID))
	}
}

func authServerPermissionRowOn(t *testing.T, db data.Database, permIdentifier string) *record.Permission {
	t.Helper()
	ctx := context.Background()
	ensureCreationFixtures(t, db)
	resource, err := db.GetResourceByResourceIdentifier(ctx, nil, builtin.AuthServerResourceIdentifier)
	require.NoError(t, err)
	require.NotNil(t, resource)
	perms, err := db.GetPermissionsByResourceID(ctx, nil, resource.ID)
	require.NoError(t, err)
	for i := range perms {
		if perms[i].PermissionIdentifier == permIdentifier {
			return &perms[i]
		}
	}
	p := &record.Permission{PermissionIdentifier: permIdentifier, Description: permIdentifier, ResourceID: resource.ID}
	require.NoError(t, db.CreatePermission(ctx, nil, p))
	return p
}

func fetchRoleReachFingerprintOn(t *testing.T, ctx context.Context, db data.Database, settingsID, roleID int64) string {
	t.Helper()
	manageScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManagePermissionIdentifier
	roleIDStr := strconv.FormatInt(roleID, 10)
	rr := serveAdminAPIWithSettingsID(ctx, settingsID, apihandlers.HandleRoleReachGet(db),
		http.MethodGet, "/api/v1/admin/roles/"+roleIDStr+"/reach",
		map[string]string{"id": roleIDStr}, nil, "reach-admin", manageScope)
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	var resp api.GetRoleReachResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
	require.NotEmpty(t, resp.Fingerprint)
	return resp.Fingerprint
}

func createRoleOn(t *testing.T, db data.Database, prefix string) *record.Role {
	t.Helper()
	role := &record.Role{
		RoleIdentifier:      prefix + "-" + fake.UUID()[:8],
		Description:         "Role " + prefix,
		VisibleToAllClients: true,
	}
	require.NoError(t, db.CreateRole(context.Background(), nil, role))
	t.Cleanup(func() { _ = db.DeleteRole(context.Background(), nil, role.ID) })
	return role
}

func createGroupOn(t *testing.T, db data.Database, prefix string) *record.Group {
	t.Helper()
	group := &record.Group{
		GroupIdentifier: prefix + "-" + fake.UUID()[:8],
		Description:     "Group " + prefix,
	}
	require.NoError(t, db.CreateGroup(context.Background(), nil, group))
	t.Cleanup(func() { _ = db.DeleteGroup(context.Background(), nil, group.ID) })
	return group
}

// parkedAfterDefaultRoleInsert parks HandleSettingsNewUserDefaultsPut mid-replacement (after
// inserting the new default role, while still holding the exclusive administrators' lock and
// before inserting the new default group or committing), proving a concurrent creation waits and
// never observes a half-replaced pair (#1122 decisions 5 and 11).
type parkedAfterDefaultRoleInsert struct {
	data.Database
	b *barrier
}

func (d *parkedAfterDefaultRoleInsert) CreateNewUserDefaultRole(ctx context.Context, tx *sql.Tx, link *record.NewUserDefaultRole) error {
	err := d.Database.CreateNewUserDefaultRole(ctx, tx, link)
	if err == nil && tx != nil {
		d.b.arriveBefore(tx)
	}
	return err
}

// parkedAfterAcquireManageLock parks HandleSettingsNewUserDefaultsPut as soon as it holds the
// exclusive administrators' lock (before touching either default table), proving a concurrent GET
// blocks on AcquireManagePermissionRowForShare rather than reading across the save (#1122 decision 8).
type parkedAfterAcquireManageLock struct {
	data.Database
	b *barrier
}

func (d *parkedAfterAcquireManageLock) AcquireManagePermissionRow(ctx context.Context, tx *sql.Tx) (int64, error) {
	id, err := d.Database.AcquireManagePermissionRow(ctx, tx)
	if err == nil && tx != nil {
		d.b.arriveBefore(tx)
	}
	return id, err
}

// TestNewUserDefaultsSave_RacesCreateUser exercises both orders of account creation against
// replacing both default lists via HandleSettingsNewUserDefaultsPut on all four engines:
// sequential on every engine (including SQLite) and overlapping on MySQL, PostgreSQL and SQL
// Server (#1122 decisions 5 and 11).
func TestNewUserDefaultsSave_RacesCreateUser(t *testing.T) {
	runNewUserDefaultsSaveRacesCreateUser(t, database, func(t *testing.T) data.Database {
		skipWhereRemovalsCannotOverlap(t)
		return secondDatabase(t)
	})
}

// TestNewUserDefaultsSave_RacesCreateUser_RCSI runs the concurrent defaults save vs creation races
// on SQL Server with READ_COMMITTED_SNAPSHOT on. Skips on other engines.
func TestNewUserDefaultsSave_RacesCreateUser_RCSI(t *testing.T) {
	f := rcsiDatabase(t)
	runNewUserDefaultsSaveRacesCreateUser(t, f.primary, func(t *testing.T) data.Database { return f.secondary })
}

func runNewUserDefaultsSaveRacesCreateUser(t *testing.T, db data.Database, second func(t *testing.T) data.Database) {
	manageScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManagePermissionIdentifier

	setupPairs := func(t *testing.T) (settingsID int64, oldRole, newRole *record.Role, oldGroup, newGroup *record.Group, saveBody []byte) {
		t.Helper()
		ctx := context.Background()
		settingsID = ensureCreationFixtures(t, db)
		clearNewUserDefaultsOn(t, db, settingsID)
		t.Cleanup(func() { clearNewUserDefaultsOn(t, db, settingsID) })

		oldRole = createRoleOn(t, db, "old-role")
		newRole = createRoleOn(t, db, "new-role")
		oldGroup = createGroupOn(t, db, "old-group")
		newGroup = createGroupOn(t, db, "new-group")

		require.NoError(t, db.CreateNewUserDefaultRole(ctx, nil, &record.NewUserDefaultRole{SettingsID: settingsID, RoleID: oldRole.ID}))
		require.NoError(t, db.CreateNewUserDefaultGroup(ctx, nil, &record.NewUserDefaultGroup{SettingsID: settingsID, GroupID: oldGroup.ID}))

		var err error
		saveBody, err = json.Marshal(api.UpdateSettingsNewUserDefaultsRequest{
			RoleIDs:          []int64{newRole.ID},
			GroupIDs:         []int64{newGroup.ID},
			ExpectedRoleIDs:  []int64{oldRole.ID},
			ExpectedGroupIDs: []int64{oldGroup.ID},
		})
		require.NoError(t, err)
		return settingsID, oldRole, newRole, oldGroup, newGroup, saveBody
	}

	assertUserGotPair := func(t *testing.T, res *usercreation.Result, wantRole *record.Role, wantGroup *record.Group) {
		t.Helper()
		require.NotNil(t, res)
		assert.Equal(t, []record.NewUserDefaultRoleItem{{ID: wantRole.ID, RoleIdentifier: wantRole.RoleIdentifier}}, res.Defaults.Roles)
		assert.Equal(t, []record.NewUserDefaultGroupItem{{ID: wantGroup.ID, GroupIdentifier: wantGroup.GroupIdentifier}}, res.Defaults.Groups)

		ctx := context.Background()
		roles, err := db.GetUserRolesByUserID(ctx, nil, res.User.ID)
		require.NoError(t, err)
		require.Len(t, roles, 1)
		assert.Equal(t, wantRole.ID, roles[0].RoleID)

		groups, err := db.GetUserGroupsByUserID(ctx, nil, res.User.ID)
		require.NoError(t, err)
		require.Len(t, groups, 1)
		assert.Equal(t, wantGroup.ID, groups[0].GroupID)
	}

	t.Run("sequential: creation first gets complete old pair, save commits complete new pair", func(t *testing.T) {
		ctx := context.Background()
		settingsID, oldRole, newRole, oldGroup, newGroup, saveBody := setupPairs(t)

		created, err := usercreation.New(db).CreateUser(ctx, &usercreation.Input{
			Email: "seq-create-first-" + fake.UUID()[:8] + "@example.com",
		})
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.DeleteUser(context.Background(), nil, created.User.ID) })

		rr := serveAdminAPIWithSettingsID(ctx, settingsID,
			apihandlers.HandleSettingsNewUserDefaultsPut(db, &recoveryAuditRecorder{}),
			http.MethodPut, "/api/v1/admin/settings/new-user-defaults", nil, saveBody, "admin-1", manageScope)
		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())

		assertUserGotPair(t, created, oldRole, oldGroup)

		stored, err := db.GetNewUserDefaults(ctx, nil, settingsID)
		require.NoError(t, err)
		assert.Equal(t, []record.NewUserDefaultRoleItem{{ID: newRole.ID, RoleIdentifier: newRole.RoleIdentifier}}, stored.Roles)
		assert.Equal(t, []record.NewUserDefaultGroupItem{{ID: newGroup.ID, GroupIdentifier: newGroup.GroupIdentifier}}, stored.Groups)
	})

	t.Run("sequential: save first replaces both lists, creation gets complete new pair", func(t *testing.T) {
		ctx := context.Background()
		settingsID, _, newRole, _, newGroup, saveBody := setupPairs(t)

		rr := serveAdminAPIWithSettingsID(ctx, settingsID,
			apihandlers.HandleSettingsNewUserDefaultsPut(db, &recoveryAuditRecorder{}),
			http.MethodPut, "/api/v1/admin/settings/new-user-defaults", nil, saveBody, "admin-1", manageScope)
		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())

		created, err := usercreation.New(db).CreateUser(ctx, &usercreation.Input{
			Email: "seq-save-first-" + fake.UUID()[:8] + "@example.com",
		})
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.DeleteUser(context.Background(), nil, created.User.ID) })

		assertUserGotPair(t, created, newRole, newGroup)
	})

	t.Run("concurrent: creation holds shared lock while defaults save waits, creation gets complete old pair", func(t *testing.T) {
		other := second(t)
		ctx := context.Background()
		settingsID, oldRole, newRole, oldGroup, newGroup, saveBody := setupPairs(t)

		parked := newBarrier(t, "user creation holding shared administrators' lock")
		type createOutcome struct {
			result *usercreation.Result
			err    error
		}
		createDone := make(chan createOutcome, 1)
		go func() {
			res, err := usercreation.New(&parkedAfterApplyDefaults{Database: db, b: parked}).CreateUser(ctx, &usercreation.Input{
				Email: "conc-create-first-" + fake.UUID()[:8] + "@example.com",
			})
			createDone <- createOutcome{res, err}
		}()

		holder := parked.awaitParked(t)
		save := goBlocked(t, "defaults save waiting for creation's shared lock", holder, func(reached func()) *httptest.ResponseRecorder {
			reached()
			return serveAdminAPIWithSettingsID(ctx, settingsID,
				apihandlers.HandleSettingsNewUserDefaultsPut(other, &recoveryAuditRecorder{}),
				http.MethodPut, "/api/v1/admin/settings/new-user-defaults", nil, saveBody, "admin-1", manageScope)
		})
		save.requireBlocked(t)
		save.requireStillWaiting(t)

		parked.releaseParked()
		outcome := awaitWorker(t, "user creation", createDone)
		require.NoError(t, outcome.err)
		t.Cleanup(func() { _ = db.DeleteUser(context.Background(), nil, outcome.result.User.ID) })

		saveRR := save.await(t)
		require.Equal(t, http.StatusOK, saveRR.Code, saveRR.Body.String())

		assertUserGotPair(t, outcome.result, oldRole, oldGroup)

		stored, err := db.GetNewUserDefaults(ctx, nil, settingsID)
		require.NoError(t, err)
		assert.Equal(t, []record.NewUserDefaultRoleItem{{ID: newRole.ID, RoleIdentifier: newRole.RoleIdentifier}}, stored.Roles)
		assert.Equal(t, []record.NewUserDefaultGroupItem{{ID: newGroup.ID, GroupIdentifier: newGroup.GroupIdentifier}}, stored.Groups)
	})

	t.Run("concurrent: defaults save holds exclusive lock mid-replacement while creation waits and gets complete new pair", func(t *testing.T) {
		other := second(t)
		ctx := context.Background()
		settingsID, _, newRole, _, newGroup, saveBody := setupPairs(t)

		parked := newBarrier(t, "defaults save holding exclusive administrators' lock mid-replacement")
		saveDone := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			saveDone <- serveAdminAPIWithSettingsID(ctx, settingsID,
				apihandlers.HandleSettingsNewUserDefaultsPut(&parkedAfterDefaultRoleInsert{Database: db, b: parked}, &recoveryAuditRecorder{}),
				http.MethodPut, "/api/v1/admin/settings/new-user-defaults", nil, saveBody, "admin-1", manageScope)
		}()

		holder := parked.awaitParked(t)
		type createOutcome struct {
			result *usercreation.Result
			err    error
		}
		creation := goBlocked(t, "user creation waiting for defaults save's exclusive lock", holder, func(reached func()) createOutcome {
			reached()
			res, err := usercreation.New(other).CreateUser(ctx, &usercreation.Input{
				Email: "conc-save-first-" + fake.UUID()[:8] + "@example.com",
			})
			return createOutcome{res, err}
		})
		creation.requireBlocked(t)
		creation.requireStillWaiting(t)

		parked.releaseParked()
		saveRR := awaitWorker(t, "defaults save", saveDone)
		require.Equal(t, http.StatusOK, saveRR.Code, saveRR.Body.String())

		outcome := creation.await(t)
		require.NoError(t, outcome.err)
		t.Cleanup(func() { _ = db.DeleteUser(context.Background(), nil, outcome.result.User.ID) })

		assertUserGotPair(t, outcome.result, newRole, newGroup)
	})
}

// TestNewUserDefaultsSave_RacesAdministrativeRolePermissionSave races naming an ordinary role in
// new-user defaults against granting that role an administrative permission (with valid reach and
// holder counts) on all four engines: whichever commits first succeeds, and the other is refused
// for the non-administrative defaults policy under AcquireManagePermissionRow (#1122 decisions 9,
// 10 and 11).
func TestNewUserDefaultsSave_RacesAdministrativeRolePermissionSave(t *testing.T) {
	runDefaultsSaveRacesAdminRolePerm(t, database, func(t *testing.T) data.Database {
		skipWhereRemovalsCannotOverlap(t)
		return secondDatabase(t)
	})
}

// TestNewUserDefaultsSave_RacesAdministrativeRolePermissionSave_RCSI runs the concurrent race on
// SQL Server with READ_COMMITTED_SNAPSHOT on. Skips on other engines.
func TestNewUserDefaultsSave_RacesAdministrativeRolePermissionSave_RCSI(t *testing.T) {
	f := rcsiDatabase(t)
	runDefaultsSaveRacesAdminRolePerm(t, f.primary, func(t *testing.T) data.Database { return f.secondary })
}

func runDefaultsSaveRacesAdminRolePerm(t *testing.T, db data.Database, second func(t *testing.T) data.Database) {
	manageScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManagePermissionIdentifier

	setupRace := func(t *testing.T) (settingsID int64, role *record.Role, adminRead *record.Permission, defaultsBody, rolePermBody []byte) {
		t.Helper()
		ctx := context.Background()
		settingsID = ensureCreationFixtures(t, db)
		clearNewUserDefaultsOn(t, db, settingsID)
		t.Cleanup(func() { clearNewUserDefaultsOn(t, db, settingsID) })

		adminRead = authServerPermissionRowOn(t, db, builtin.AdminReadPermissionIdentifier)
		role = createRoleOn(t, db, "race-default-role")
		fpEmpty := fetchRoleReachFingerprintOn(t, ctx, db, settingsID, role.ID)

		var err error
		defaultsBody, err = json.Marshal(api.UpdateSettingsNewUserDefaultsRequest{
			RoleIDs:          []int64{role.ID},
			GroupIDs:         []int64{},
			ExpectedRoleIDs:  []int64{},
			ExpectedGroupIDs: []int64{},
		})
		require.NoError(t, err)
		rolePermBody, err = json.Marshal(map[string]any{
			"permissionIds":            []int64{adminRead.ID},
			"expectedPermissionIds":    []int64{},
			"expectedUserCount":        0,
			"expectedGroupCount":       0,
			"expectedClientCount":      0,
			"expectedReachFingerprint": fpEmpty,
		})
		require.NoError(t, err)
		return settingsID, role, adminRead, defaultsBody, rolePermBody
	}

	assertErrorCode := func(t *testing.T, rr *httptest.ResponseRecorder, wantStatus int, wantCode string) {
		t.Helper()
		require.Equal(t, wantStatus, rr.Code, rr.Body.String())
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
		assert.Equal(t, wantCode, errResp.ErrorCode)
	}

	t.Run("sequential: administrative permission save commits first, defaults save is refused 400", func(t *testing.T) {
		ctx := context.Background()
		settingsID, role, _, defaultsBody, rolePermBody := setupRace(t)
		roleIDStr := strconv.FormatInt(role.ID, 10)

		var permRR *httptest.ResponseRecorder
		defaultsDB := &beforeTxHook{
			Database: db,
			hook: func() {
				permRR = serveAdminAPIWithSettingsID(ctx, settingsID,
					apihandlers.HandleRolePermissionsPut(db, &recoveryAuditRecorder{}),
					http.MethodPut, "/api/v1/admin/roles/"+roleIDStr+"/permissions",
					map[string]string{"id": roleIDStr}, rolePermBody, "admin-1", manageScope)
			},
		}

		defaultsAudit := &recoveryAuditRecorder{}
		defaultsRR := serveAdminAPIWithSettingsID(ctx, settingsID,
			apihandlers.HandleSettingsNewUserDefaultsPut(defaultsDB, defaultsAudit),
			http.MethodPut, "/api/v1/admin/settings/new-user-defaults", nil, defaultsBody, "admin-2", manageScope)

		require.True(t, defaultsDB.fired)
		require.Equal(t, http.StatusOK, permRR.Code, permRR.Body.String())
		assertErrorCode(t, defaultsRR, http.StatusBadRequest, i18n.ErrCodeNewUserDefaultsRoleAdministrative)
		assert.Empty(t, defaultsAudit.events)

		stored, err := db.GetNewUserDefaults(ctx, nil, settingsID)
		require.NoError(t, err)
		assert.Empty(t, stored.Roles)
	})

	t.Run("sequential: defaults save commits first, administrative permission save is refused 400", func(t *testing.T) {
		ctx := context.Background()
		settingsID, role, _, defaultsBody, rolePermBody := setupRace(t)
		roleIDStr := strconv.FormatInt(role.ID, 10)

		var defaultsRR *httptest.ResponseRecorder
		permDB := &beforeTxHook{
			Database: db,
			hook: func() {
				defaultsRR = serveAdminAPIWithSettingsID(ctx, settingsID,
					apihandlers.HandleSettingsNewUserDefaultsPut(db, &recoveryAuditRecorder{}),
					http.MethodPut, "/api/v1/admin/settings/new-user-defaults", nil, defaultsBody, "admin-2", manageScope)
			},
		}

		permAudit := &recoveryAuditRecorder{}
		permRR := serveAdminAPIWithSettingsID(ctx, settingsID,
			apihandlers.HandleRolePermissionsPut(permDB, permAudit),
			http.MethodPut, "/api/v1/admin/roles/"+roleIDStr+"/permissions",
			map[string]string{"id": roleIDStr}, rolePermBody, "admin-1", manageScope)

		require.True(t, permDB.fired)
		require.Equal(t, http.StatusOK, defaultsRR.Code, defaultsRR.Body.String())
		assertErrorCode(t, permRR, http.StatusBadRequest, i18n.ErrCodeRoleNewUserDefaultAdministrativePermission)
		assert.Empty(t, permAudit.events)

		perms, err := db.GetRolePermissionsByRoleID(ctx, nil, role.ID)
		require.NoError(t, err)
		assert.Empty(t, perms)
	})

	t.Run("concurrent: administrative permission save commits first, defaults save blocks and is refused 400", func(t *testing.T) {
		other := second(t)
		ctx := context.Background()
		settingsID, role, _, defaultsBody, rolePermBody := setupRace(t)
		roleIDStr := strconv.FormatInt(role.ID, 10)

		parked := newBarrier(t, "administrative role permission save holding exclusive lock")
		permDone := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			permDone <- serveAdminAPIWithSettingsID(ctx, settingsID,
				apihandlers.HandleRolePermissionsPut(&parkedAfterRolePermissionInsert{Database: db, b: parked}, &recoveryAuditRecorder{}),
				http.MethodPut, "/api/v1/admin/roles/"+roleIDStr+"/permissions",
				map[string]string{"id": roleIDStr}, rolePermBody, "admin-1", manageScope)
		}()

		holder := parked.awaitParked(t)
		defaultsAudit := &recoveryAuditRecorder{}
		defaultsSave := goBlocked(t, "defaults save waiting for exclusive administrators' lock", holder, func(reached func()) *httptest.ResponseRecorder {
			reached()
			return serveAdminAPIWithSettingsID(ctx, settingsID,
				apihandlers.HandleSettingsNewUserDefaultsPut(other, defaultsAudit),
				http.MethodPut, "/api/v1/admin/settings/new-user-defaults", nil, defaultsBody, "admin-2", manageScope)
		})
		defaultsSave.requireBlocked(t)
		defaultsSave.requireStillWaiting(t)

		parked.releaseParked()
		permRR := awaitWorker(t, "administrative role permission save", permDone)
		require.Equal(t, http.StatusOK, permRR.Code, permRR.Body.String())

		defaultsRR := defaultsSave.await(t)
		assertErrorCode(t, defaultsRR, http.StatusBadRequest, i18n.ErrCodeNewUserDefaultsRoleAdministrative)
		assert.Empty(t, defaultsAudit.events)

		stored, err := db.GetNewUserDefaults(ctx, nil, settingsID)
		require.NoError(t, err)
		assert.Empty(t, stored.Roles)
	})

	t.Run("concurrent: defaults save commits first, administrative permission save blocks and is refused 400", func(t *testing.T) {
		other := second(t)
		ctx := context.Background()
		settingsID, role, _, defaultsBody, rolePermBody := setupRace(t)
		roleIDStr := strconv.FormatInt(role.ID, 10)

		passedPreCheck := make(chan struct{})
		defaultsParked := make(chan struct{})
		parked := newBarrier(t, "defaults save holding exclusive lock")

		var permReached func()
		permDB := &beforeTxHook{
			Database: other,
			hook: func() {
				close(passedPreCheck)
				<-defaultsParked
				permReached()
			},
		}

		defaultsAudit := &recoveryAuditRecorder{}
		defaultsDone := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			<-passedPreCheck
			defaultsDone <- serveAdminAPIWithSettingsID(ctx, settingsID,
				apihandlers.HandleSettingsNewUserDefaultsPut(&parkedAfterDefaultRoleInsert{Database: db, b: parked}, defaultsAudit),
				http.MethodPut, "/api/v1/admin/settings/new-user-defaults", nil, defaultsBody, "admin-2", manageScope)
		}()

		permAudit := &recoveryAuditRecorder{}
		permDone := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			permDone <- serveAdminAPIWithSettingsID(ctx, settingsID,
				apihandlers.HandleRolePermissionsPut(permDB, permAudit),
				http.MethodPut, "/api/v1/admin/roles/"+roleIDStr+"/permissions",
				map[string]string{"id": roleIDStr}, rolePermBody, "admin-1", manageScope)
		}()

		holder := parked.awaitParked(t)
		permWait := goBlocked(t, "administrative role permission save waiting for exclusive administrators' lock", holder, func(reached func()) *httptest.ResponseRecorder {
			permReached = reached
			close(defaultsParked)
			return <-permDone
		})
		permWait.requireBlocked(t)
		permWait.requireStillWaiting(t)

		parked.releaseParked()
		defaultsRR := awaitWorker(t, "defaults save", defaultsDone)
		require.Equal(t, http.StatusOK, defaultsRR.Code, defaultsRR.Body.String())
		assert.Equal(t, []string{audit.EventUpdatedNewUserDefaults}, defaultsAudit.events)

		permRR := permWait.await(t)
		assertErrorCode(t, permRR, http.StatusBadRequest, i18n.ErrCodeRoleNewUserDefaultAdministrativePermission)
		assert.Empty(t, permAudit.events)

		perms, err := db.GetRolePermissionsByRoleID(ctx, nil, role.ID)
		require.NoError(t, err)
		assert.Empty(t, perms)
	})
}

// TestNewUserDefaultsGet_RacesSave verifies that GET /api/v1/admin/settings/new-user-defaults
// takes the shared administrators' lock inside a transaction so it waits for an overlapping PUT
// and returns the complete new pair rather than interleaving roles and groups across the save on
// locking READ COMMITTED engines like SQL Server (#1122 decision 8).
func TestNewUserDefaultsGet_RacesSave(t *testing.T) {
	skipWhereRemovalsCannotOverlap(t)
	runNewUserDefaultsGetRacesSave(t, database, secondDatabase(t))
}

// TestNewUserDefaultsGet_RacesSave_RCSI runs the concurrent GET vs PUT race on SQL Server with
// READ_COMMITTED_SNAPSHOT on. Skips on other engines.
func TestNewUserDefaultsGet_RacesSave_RCSI(t *testing.T) {
	f := rcsiDatabase(t)
	runNewUserDefaultsGetRacesSave(t, f.primary, f.secondary)
}

func runNewUserDefaultsGetRacesSave(t *testing.T, db, other data.Database) {
	ctx := context.Background()
	manageScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManagePermissionIdentifier
	readScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ReadSettingsPermissionIdentifier

	settingsID := ensureCreationFixtures(t, db)
	clearNewUserDefaultsOn(t, db, settingsID)
	t.Cleanup(func() { clearNewUserDefaultsOn(t, db, settingsID) })

	oldRole := createRoleOn(t, db, "get-old-role")
	newRole := createRoleOn(t, db, "get-new-role")
	oldGroup := createGroupOn(t, db, "get-old-group")
	newGroup := createGroupOn(t, db, "get-new-group")

	require.NoError(t, db.CreateNewUserDefaultRole(ctx, nil, &record.NewUserDefaultRole{SettingsID: settingsID, RoleID: oldRole.ID}))
	require.NoError(t, db.CreateNewUserDefaultGroup(ctx, nil, &record.NewUserDefaultGroup{SettingsID: settingsID, GroupID: oldGroup.ID}))

	saveBody, err := json.Marshal(api.UpdateSettingsNewUserDefaultsRequest{
		RoleIDs:          []int64{newRole.ID},
		GroupIDs:         []int64{newGroup.ID},
		ExpectedRoleIDs:  []int64{oldRole.ID},
		ExpectedGroupIDs: []int64{oldGroup.ID},
	})
	require.NoError(t, err)

	parked := newBarrier(t, "defaults save holding exclusive administrators' lock")
	saveDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		saveDone <- serveAdminAPIWithSettingsID(ctx, settingsID,
			apihandlers.HandleSettingsNewUserDefaultsPut(&parkedAfterAcquireManageLock{Database: db, b: parked}, &recoveryAuditRecorder{}),
			http.MethodPut, "/api/v1/admin/settings/new-user-defaults", nil, saveBody, "admin-1", manageScope)
	}()

	holder := parked.awaitParked(t)
	getReq := goBlocked(t, "defaults GET waiting for save's exclusive administrators' lock", holder, func(reached func()) *httptest.ResponseRecorder {
		reached()
		return serveAdminAPIWithSettingsID(ctx, settingsID,
			apihandlers.HandleSettingsNewUserDefaultsGet(other),
			http.MethodGet, "/api/v1/admin/settings/new-user-defaults", nil, nil, "reader-1", readScope)
	})
	getReq.requireBlocked(t)
	getReq.requireStillWaiting(t)

	parked.releaseParked()
	saveRR := awaitWorker(t, "defaults save", saveDone)
	require.Equal(t, http.StatusOK, saveRR.Code, saveRR.Body.String())

	getRR := getReq.await(t)
	require.Equal(t, http.StatusOK, getRR.Code, getRR.Body.String())

	var got api.SettingsNewUserDefaultsResponse
	require.NoError(t, json.Unmarshal(getRR.Body.Bytes(), &got))
	assert.Equal(t, []api.NewUserDefaultRoleResponse{{ID: newRole.ID, RoleIdentifier: newRole.RoleIdentifier}}, got.Roles)
	assert.Equal(t, []api.NewUserDefaultGroupResponse{{ID: newGroup.ID, GroupIdentifier: newGroup.GroupIdentifier}}, got.Groups)
}
