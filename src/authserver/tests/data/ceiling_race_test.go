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

	"github.com/leodip/goiabada/authserver/internal/accountvalidation"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/handlers/apihandlers"
	"github.com/leodip/goiabada/authserver/internal/passwordhash"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/inputvalidation"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The check and the write under one lock on real engines (#1116 decision 15).
//
// On MySQL, PostgreSQL and SQL Server the two transactions overlap with a barrier so the second
// request passes its pre-transaction ceiling check, then blocks inside its transaction on
// AcquireManagePermissionRow while the first commits. SQLite's pool has one connection, so each
// case also runs sequentially there with the first commit landing between the second request's
// pre-transaction check and its transaction.

// parkedAfterGrantInsert parks HandleUserPermissionsPut inside its transaction after inserting the
// grant and before committing, still holding AcquireManagePermissionRow.
type parkedAfterGrantInsert struct {
	data.Database
	b *barrier
}

func (d *parkedAfterGrantInsert) CreateUserPermission(ctx context.Context, tx *sql.Tx, up *record.UserPermission) error {
	err := d.Database.CreateUserPermission(ctx, tx, up)
	if err == nil && tx != nil {
		d.b.arriveBefore(tx)
	}
	return err
}

// parkedAfterGroupMemberInsert parks HandleGroupMemberAddPost inside its transaction after
// inserting the membership and before committing, still holding AcquireManagePermissionRow.
type parkedAfterGroupMemberInsert struct {
	data.Database
	b *barrier
}

func (d *parkedAfterGroupMemberInsert) CreateUserGroup(ctx context.Context, tx *sql.Tx, ug *record.UserGroup) error {
	err := d.Database.CreateUserGroup(ctx, tx, ug)
	if err == nil && tx != nil {
		d.b.arriveBefore(tx)
	}
	return err
}

// beforeTxHook runs hook once right before the handler opens its transaction, after every
// pre-transaction read and ceiling check has already passed.
type beforeTxHook struct {
	data.Database
	hook  func()
	fired bool
}

func (d *beforeTxHook) RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error {
	if !d.fired {
		d.fired = true
		d.hook()
	}
	return d.Database.RunInTransaction(ctx, fn)
}

func serveAdminAPI(ctx context.Context, handler http.HandlerFunc, method, target string, params map[string]string,
	body []byte, sub, scope string) *httptest.ResponseRecorder {
	req := httptest.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	for key, value := range params {
		req.SetPathValue(key, value)
	}
	ctx = reqctx.WithSettings(req.Context(), &record.Settings{
		ID:             1,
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

func assertPasswordRefusedAndUnchanged(t *testing.T, ctx context.Context, db data.Database, userID int64,
	oldHash string, rr *httptest.ResponseRecorder, recorder *recoveryAuditRecorder) {
	t.Helper()
	require.Equal(t, http.StatusForbidden, rr.Code, "expected 403 MANAGE_SCOPE_REQUIRED: %s", rr.Body.String())
	var envelope struct {
		ErrorCode string `json:"error_code"`
	}
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &envelope))
	assert.Equal(t, "MANAGE_SCOPE_REQUIRED", envelope.ErrorCode)
	assert.Contains(t, rr.Header().Get("WWW-Authenticate"), "insufficient_scope")

	require.Equal(t, []string{audit.EventAdministratorChangeRefused}, recorder.events)
	assert.Equal(t, "target", recorder.details[0]["ceiling"])
	assert.Equal(t, "user", recorder.details[0]["target_kind"])
	assert.Equal(t, userID, recorder.details[0]["target_id"])
	assert.Equal(t, userID, recorder.details[0]["user_id"])

	stored, err := db.GetUserByID(ctx, nil, userID)
	require.NoError(t, err)
	require.NotNil(t, stored)
	assert.Equal(t, oldHash, stored.PasswordHash, "the refused password write must leave the stored hash untouched")
}

// A password save for an ordinary user under authserver:manage-users is refused when a grant that
// makes them an administrator commits first (#1116 decision 15).
//
// MySQL, PostgreSQL and SQL Server: the password save passes its pre-transaction ceiling check and
// password hashing while the user is still ordinary, then blocks on AcquireManagePermissionRow
// behind the parked grant. Once the grant commits, the password save re-reads the user's grants
// under the lock, rolls back, and answers 403 MANAGE_SCOPE_REQUIRED with nothing written.
func TestPasswordSave_RefusedWhenAdministratorGrantCommitsFirst_Concurrent(t *testing.T) {
	skipWhereRemovalsCannotOverlap(t)
	ctx := context.Background()
	other := secondDatabase(t)
	manage := managePermissionRow(t)
	manageScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManagePermissionIdentifier
	manageUsersScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManageUsersPermissionIdentifier

	user := newHolder(t, database, true)
	oldHash, err := passwordhash.Hash("Original-Password-2026!")
	require.NoError(t, err)
	require.NoError(t, database.SetUserPasswordHash(ctx, nil, user.ID, oldHash))

	userIDStr := strconv.FormatInt(user.ID, 10)
	grantBody, err := json.Marshal(map[string]any{
		"permissionIds":         []int64{manage.ID},
		"expectedPermissionIds": []int64{},
	})
	require.NoError(t, err)
	pwdBody, err := json.Marshal(map[string]string{
		"newPassword": "Attacker-Chosen-Password-2026!",
	})
	require.NoError(t, err)

	passedPreCheck := make(chan struct{})
	grantParked := make(chan struct{})
	parked := newBarrier(t, "the grant making the user an administrator")

	// Start the password save; it passes its pre-transaction check and password hash before the
	// grant begins, then waits for the grant to park holding AcquireManagePermissionRow.
	pwdAudit := &recoveryAuditRecorder{}
	var pwdReached func()
	pwdDB := &beforeTxHook{
		Database: other,
		hook: func() {
			close(passedPreCheck)
			<-grantParked
			pwdReached()
		},
	}

	// Start the grant once the password save has passed its pre-transaction check.
	grantAudit := &recoveryAuditRecorder{}
	grantDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		<-passedPreCheck
		grantDone <- serveAdminAPI(ctx,
			apihandlers.HandleUserPermissionsPut(&parkedAfterGrantInsert{Database: database, b: parked}, grantAudit),
			http.MethodPut, "/api/v1/admin/users/"+userIDStr+"/permissions",
			map[string]string{"id": userIDStr}, grantBody, "grant-admin", manageScope)
	}()

	// Launch the password save goroutine, wait for it to pass its pre-transaction check, then wait
	// for the grant to park holding AcquireManagePermissionRow, and finally let the password save
	// enter its transaction and block on AcquireManagePermissionRow.
	pwdDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		pwdDone <- serveAdminAPI(ctx,
			apihandlers.HandleUserPasswordPut(pwdDB, accountvalidation.NewPasswordValidator(), pwdAudit, noNotices{}, noLogoutTokens{}),
			http.MethodPut, "/api/v1/admin/users/"+userIDStr+"/password",
			map[string]string{"id": userIDStr}, pwdBody, "granular-caller", manageUsersScope)
	}()

	holder := parked.awaitParked(t)
	second := goBlocked(t, "the password save waiting for the administrators' lock", holder, func(reached func()) *httptest.ResponseRecorder {
		pwdReached = reached
		close(grantParked)
		return <-pwdDone
	})
	second.requireBlocked(t)
	second.requireStillWaiting(t)

	parked.releaseParked()
	grantRR := awaitWorker(t, "the grant making the user an administrator", grantDone)
	require.Equal(t, http.StatusOK, grantRR.Code, grantRR.Body.String())

	pwdRR := second.await(t)
	assertPasswordRefusedAndUnchanged(t, ctx, database, user.ID, oldHash, pwdRR, pwdAudit)
}

// Sequential counterpart of the password race for every engine, including SQLite whose pool has
// one connection: the grant commits between the password save's pre-transaction ceiling check and
// its transaction, and the in-transaction re-read under AcquireManagePermissionRow refuses it.
func TestPasswordSave_RefusedWhenAdministratorGrantCommitsFirst_Sequential(t *testing.T) {
	ctx := context.Background()
	manage := managePermissionRow(t)
	manageScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManagePermissionIdentifier
	manageUsersScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManageUsersPermissionIdentifier

	user := newHolder(t, database, true)
	oldHash, err := passwordhash.Hash("Original-Password-Seq-2026!")
	require.NoError(t, err)
	require.NoError(t, database.SetUserPasswordHash(ctx, nil, user.ID, oldHash))

	userIDStr := strconv.FormatInt(user.ID, 10)
	grantBody, err := json.Marshal(map[string]any{
		"permissionIds":         []int64{manage.ID},
		"expectedPermissionIds": []int64{},
	})
	require.NoError(t, err)
	pwdBody, err := json.Marshal(map[string]string{
		"newPassword": "Attacker-Chosen-Password-Seq-2026!",
	})
	require.NoError(t, err)

	var grantRR *httptest.ResponseRecorder
	pwdDB := &beforeTxHook{
		Database: database,
		hook: func() {
			grantRR = serveAdminAPI(ctx,
				apihandlers.HandleUserPermissionsPut(database, &recoveryAuditRecorder{}),
				http.MethodPut, "/api/v1/admin/users/"+userIDStr+"/permissions",
				map[string]string{"id": userIDStr}, grantBody, "grant-admin", manageScope)
		},
	}

	pwdAudit := &recoveryAuditRecorder{}
	pwdRR := serveAdminAPI(ctx,
		apihandlers.HandleUserPasswordPut(pwdDB, accountvalidation.NewPasswordValidator(), pwdAudit, noNotices{}, noLogoutTokens{}),
		http.MethodPut, "/api/v1/admin/users/"+userIDStr+"/password",
		map[string]string{"id": userIDStr}, pwdBody, "granular-caller", manageUsersScope)

	require.True(t, pwdDB.fired, "the password save passed its pre-transaction check and reached its transaction")
	require.NotNil(t, grantRR)
	require.Equal(t, http.StatusOK, grantRR.Code, grantRR.Body.String())
	assertPasswordRefusedAndUnchanged(t, ctx, database, user.ID, oldHash, pwdRR, pwdAudit)
}

// Adding a user to a group checks existing membership and inserts inside one transaction under
// AcquireManagePermissionRow, so two adds at once store one row and removing the member leaves
// none (#1116).
func TestGroupMemberAdd_TwoAddsStoreOneMembership(t *testing.T) {
	manageUsersScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManageUsersPermissionIdentifier

	t.Run("concurrent on overlapping engines", func(t *testing.T) {
		skipWhereRemovalsCannotOverlap(t)
		ctx := context.Background()
		other := secondDatabase(t)
		managePermissionRow(t)

		user := newHolder(t, database, true)
		group := createTestGroup(t)
		groupIDStr := strconv.FormatInt(group.ID, 10)
		addBody, err := json.Marshal(map[string]int64{"userId": user.ID})
		require.NoError(t, err)

		passedPreCheck := make(chan struct{})
		firstParked := make(chan struct{})
		parked := newBarrier(t, "the first group member add")

		var secondReached func()
		secondDB := &beforeTxHook{
			Database: other,
			hook: func() {
				close(passedPreCheck)
				<-firstParked
				secondReached()
			},
		}

		firstDone := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			<-passedPreCheck
			firstDone <- serveAdminAPI(ctx,
				apihandlers.HandleGroupMemberAddPost(&parkedAfterGroupMemberInsert{Database: database, b: parked}, &recoveryAuditRecorder{}),
				http.MethodPost, "/api/v1/admin/groups/"+groupIDStr+"/members",
				map[string]string{"id": groupIDStr}, addBody, "caller-1", manageUsersScope)
		}()

		secondDone := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			secondDone <- serveAdminAPI(ctx,
				apihandlers.HandleGroupMemberAddPost(secondDB, &recoveryAuditRecorder{}),
				http.MethodPost, "/api/v1/admin/groups/"+groupIDStr+"/members",
				map[string]string{"id": groupIDStr}, addBody, "caller-2", manageUsersScope)
		}()

		holder := parked.awaitParked(t)
		second := goBlocked(t, "the second group member add waiting for the administrators' lock", holder, func(reached func()) *httptest.ResponseRecorder {
			secondReached = reached
			close(firstParked)
			return <-secondDone
		})
		second.requireBlocked(t)
		second.requireStillWaiting(t)

		parked.releaseParked()
		firstRR := awaitWorker(t, "the first group member add", firstDone)
		require.Equal(t, http.StatusCreated, firstRR.Code, firstRR.Body.String())

		secondRR := second.await(t)
		require.Equal(t, http.StatusBadRequest, secondRR.Code, secondRR.Body.String())

		rows, err := database.GetUserGroupsByUserID(ctx, nil, user.ID)
		require.NoError(t, err)
		assert.Len(t, rows, 1, "one membership row stored, not two")
	})

	t.Run("sequential on every engine", func(t *testing.T) {
		ctx := context.Background()
		managePermissionRow(t)

		user := newHolder(t, database, true)
		group := createTestGroup(t)
		groupIDStr := strconv.FormatInt(group.ID, 10)
		addBody, err := json.Marshal(map[string]int64{"userId": user.ID})
		require.NoError(t, err)

		var firstRR *httptest.ResponseRecorder
		secondDB := &beforeTxHook{
			Database: database,
			hook: func() {
				firstRR = serveAdminAPI(ctx,
					apihandlers.HandleGroupMemberAddPost(database, &recoveryAuditRecorder{}),
					http.MethodPost, "/api/v1/admin/groups/"+groupIDStr+"/members",
					map[string]string{"id": groupIDStr}, addBody, "caller-1", manageUsersScope)
			},
		}

		secondRR := serveAdminAPI(ctx,
			apihandlers.HandleGroupMemberAddPost(secondDB, &recoveryAuditRecorder{}),
			http.MethodPost, "/api/v1/admin/groups/"+groupIDStr+"/members",
			map[string]string{"id": groupIDStr}, addBody, "caller-2", manageUsersScope)

		require.True(t, secondDB.fired, "the second add passed its pre-transaction check and reached its transaction")
		require.NotNil(t, firstRR)
		require.Equal(t, http.StatusCreated, firstRR.Code, firstRR.Body.String())
		require.Equal(t, http.StatusBadRequest, secondRR.Code, secondRR.Body.String())

		rows, err := database.GetUserGroupsByUserID(ctx, nil, user.ID)
		require.NoError(t, err)
		assert.Len(t, rows, 1, "one membership row stored, not two")
	})
}

// parkedAfterClientGroupInsert parks HandleGroupClientMemberAddPost inside its transaction after
// inserting the client membership and before committing, still holding AcquireManagePermissionRow.
type parkedAfterClientGroupInsert struct {
	data.Database
	b *barrier
}

func (d *parkedAfterClientGroupInsert) CreateClientGroup(ctx context.Context, tx *sql.Tx, cg *record.ClientGroup) error {
	err := d.Database.CreateClientGroup(ctx, tx, cg)
	if err == nil && tx != nil {
		d.b.arriveBefore(tx)
	}
	return err
}

// parkedAfterGroupPermInsert parks HandleGroupPermissionsPut inside its transaction after
// inserting a group permission and before committing, still holding AcquireManagePermissionRow.
type parkedAfterGroupPermInsert struct {
	data.Database
	b *barrier
}

func (d *parkedAfterGroupPermInsert) CreateGroupPermission(ctx context.Context, tx *sql.Tx, gp *record.GroupPermission) error {
	err := d.Database.CreateGroupPermission(ctx, tx, gp)
	if err == nil && tx != nil {
		d.b.arriveBefore(tx)
	}
	return err
}

// Decision 9 (#1120): a client join beating a users-only group permission save refuses the
// permission save with 403 INSUFFICIENT_SCOPE naming authserver:manage-clients and writes nothing.
func TestClientGroupJoin_BeatsUsersOnlyGroupPermissionSave(t *testing.T) {
	manageClientsScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManageClientsPermissionIdentifier
	manageUsersScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManageUsersPermissionIdentifier

	assertPermSaveRefused := func(t *testing.T, ctx context.Context, groupID int64, rr *httptest.ResponseRecorder) {
		t.Helper()
		require.Equal(t, http.StatusForbidden, rr.Code, "expected 403 INSUFFICIENT_SCOPE: %s", rr.Body.String())
		var envelope struct {
			ErrorCode string `json:"error_code"`
		}
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &envelope))
		assert.Equal(t, "INSUFFICIENT_SCOPE", envelope.ErrorCode)
		assert.Contains(t, rr.Header().Get("WWW-Authenticate"), `scope="authserver:manage-clients"`)

		perms, err := database.GetGroupPermissionsByGroupID(ctx, nil, groupID)
		require.NoError(t, err)
		assert.Empty(t, perms, "refused permission save must write nothing")
	}

	t.Run("concurrent on overlapping engines", func(t *testing.T) {
		skipWhereRemovalsCannotOverlap(t)
		ctx := context.Background()
		other := secondDatabase(t)
		managePermissionRow(t)

		group := createTestGroup(t)
		client := createTestClient(t)
		res := createTestResource(t)
		ordPerm := createTestPermission(t, res)

		groupIDStr := strconv.FormatInt(group.ID, 10)
		addBody, err := json.Marshal(map[string]int64{"clientId": client.ID})
		require.NoError(t, err)
		permBody, err := json.Marshal(map[string]any{
			"permissionIds":         []int64{ordPerm.ID},
			"expectedPermissionIds": []int64{},
		})
		require.NoError(t, err)

		passedPreCheck := make(chan struct{})
		joinParked := make(chan struct{})
		parked := newBarrier(t, "the client join beating the users-only permission save")

		var permReached func()
		permDB := &beforeTxHook{
			Database: other,
			hook: func() {
				close(passedPreCheck)
				<-joinParked
				permReached()
			},
		}

		joinDone := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			<-passedPreCheck
			joinDone <- serveAdminAPI(ctx,
				apihandlers.HandleGroupClientMemberAddPost(&parkedAfterClientGroupInsert{Database: database, b: parked}, &recoveryAuditRecorder{}),
				http.MethodPost, "/api/v1/admin/groups/"+groupIDStr+"/client-members",
				map[string]string{"id": groupIDStr}, addBody, "client-admin", manageClientsScope)
		}()

		permDone := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			permDone <- serveAdminAPI(ctx,
				apihandlers.HandleGroupPermissionsPut(permDB, &recoveryAuditRecorder{}),
				http.MethodPut, "/api/v1/admin/groups/"+groupIDStr+"/permissions",
				map[string]string{"id": groupIDStr}, permBody, "user-admin", manageUsersScope)
		}()

		holder := parked.awaitParked(t)
		second := goBlocked(t, "the permission save waiting for the administrators' lock", holder, func(reached func()) *httptest.ResponseRecorder {
			permReached = reached
			close(joinParked)
			return <-permDone
		})
		second.requireBlocked(t)
		second.requireStillWaiting(t)

		parked.releaseParked()
		joinRR := awaitWorker(t, "the client join", joinDone)
		require.Equal(t, http.StatusCreated, joinRR.Code, joinRR.Body.String())

		permRR := second.await(t)
		assertPermSaveRefused(t, ctx, group.ID, permRR)
	})

	t.Run("sequential on every engine", func(t *testing.T) {
		ctx := context.Background()
		managePermissionRow(t)

		group := createTestGroup(t)
		client := createTestClient(t)
		res := createTestResource(t)
		ordPerm := createTestPermission(t, res)

		groupIDStr := strconv.FormatInt(group.ID, 10)
		addBody, err := json.Marshal(map[string]int64{"clientId": client.ID})
		require.NoError(t, err)
		permBody, err := json.Marshal(map[string]any{
			"permissionIds":         []int64{ordPerm.ID},
			"expectedPermissionIds": []int64{},
		})
		require.NoError(t, err)

		var joinRR *httptest.ResponseRecorder
		permDB := &beforeTxHook{
			Database: database,
			hook: func() {
				joinRR = serveAdminAPI(ctx,
					apihandlers.HandleGroupClientMemberAddPost(database, &recoveryAuditRecorder{}),
					http.MethodPost, "/api/v1/admin/groups/"+groupIDStr+"/client-members",
					map[string]string{"id": groupIDStr}, addBody, "client-admin", manageClientsScope)
			},
		}

		permRR := serveAdminAPI(ctx,
			apihandlers.HandleGroupPermissionsPut(permDB, &recoveryAuditRecorder{}),
			http.MethodPut, "/api/v1/admin/groups/"+groupIDStr+"/permissions",
			map[string]string{"id": groupIDStr}, permBody, "user-admin", manageUsersScope)

		require.True(t, permDB.fired)
		require.NotNil(t, joinRR)
		require.Equal(t, http.StatusCreated, joinRR.Code, joinRR.Body.String())
		assertPermSaveRefused(t, ctx, group.ID, permRR)
	})
}

// Decision 9 (#1120): the reverse order — when a group permission save commits first, an
// authorized client join still succeeds after an ordinary grant, while a granular client join is
// refused 403 MANAGE_SCOPE_REQUIRED after an administrative grant.
func TestGroupPermissionSave_CommitsBeforeClientJoin_Decision9(t *testing.T) {
	manageScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManagePermissionIdentifier
	manageClientsScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManageClientsPermissionIdentifier
	manageUsersScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManageUsersPermissionIdentifier

	t.Run("ordinary grant first allows client join (concurrent)", func(t *testing.T) {
		skipWhereRemovalsCannotOverlap(t)
		ctx := context.Background()
		other := secondDatabase(t)
		managePermissionRow(t)

		group := createTestGroup(t)
		client := createTestClient(t)
		res := createTestResource(t)
		ordPerm := createTestPermission(t, res)

		groupIDStr := strconv.FormatInt(group.ID, 10)
		permBody, err := json.Marshal(map[string]any{"permissionIds": []int64{ordPerm.ID}, "expectedPermissionIds": []int64{}})
		require.NoError(t, err)
		addBody, err := json.Marshal(map[string]int64{"clientId": client.ID})
		require.NoError(t, err)

		passedPreCheck := make(chan struct{})
		grantParked := make(chan struct{})
		parked := newBarrier(t, "the ordinary group grant committing first")

		var joinReached func()
		joinDB := &beforeTxHook{
			Database: other,
			hook: func() {
				close(passedPreCheck)
				<-grantParked
				joinReached()
			},
		}

		grantDone := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			<-passedPreCheck
			grantDone <- serveAdminAPI(ctx,
				apihandlers.HandleGroupPermissionsPut(&parkedAfterGroupPermInsert{Database: database, b: parked}, &recoveryAuditRecorder{}),
				http.MethodPut, "/api/v1/admin/groups/"+groupIDStr+"/permissions",
				map[string]string{"id": groupIDStr}, permBody, "user-admin", manageUsersScope)
		}()

		joinDone := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			joinDone <- serveAdminAPI(ctx,
				apihandlers.HandleGroupClientMemberAddPost(joinDB, &recoveryAuditRecorder{}),
				http.MethodPost, "/api/v1/admin/groups/"+groupIDStr+"/client-members",
				map[string]string{"id": groupIDStr}, addBody, "client-admin", manageClientsScope)
		}()

		holder := parked.awaitParked(t)
		second := goBlocked(t, "the client join waiting for the administrators' lock", holder, func(reached func()) *httptest.ResponseRecorder {
			joinReached = reached
			close(grantParked)
			return <-joinDone
		})
		second.requireBlocked(t)
		second.requireStillWaiting(t)

		parked.releaseParked()
		grantRR := awaitWorker(t, "the ordinary grant", grantDone)
		require.Equal(t, http.StatusOK, grantRR.Code, grantRR.Body.String())

		joinRR := second.await(t)
		require.Equal(t, http.StatusCreated, joinRR.Code, joinRR.Body.String())

		rows, err := database.GetClientGroupsByClientID(ctx, nil, client.ID)
		require.NoError(t, err)
		assert.Len(t, rows, 1)
	})

	t.Run("ordinary grant first allows client join (sequential)", func(t *testing.T) {
		ctx := context.Background()
		managePermissionRow(t)

		group := createTestGroup(t)
		client := createTestClient(t)
		res := createTestResource(t)
		ordPerm := createTestPermission(t, res)

		groupIDStr := strconv.FormatInt(group.ID, 10)
		permBody, err := json.Marshal(map[string]any{"permissionIds": []int64{ordPerm.ID}, "expectedPermissionIds": []int64{}})
		require.NoError(t, err)
		addBody, err := json.Marshal(map[string]int64{"clientId": client.ID})
		require.NoError(t, err)

		var grantRR *httptest.ResponseRecorder
		joinDB := &beforeTxHook{
			Database: database,
			hook: func() {
				grantRR = serveAdminAPI(ctx,
					apihandlers.HandleGroupPermissionsPut(database, &recoveryAuditRecorder{}),
					http.MethodPut, "/api/v1/admin/groups/"+groupIDStr+"/permissions",
					map[string]string{"id": groupIDStr}, permBody, "user-admin", manageUsersScope)
			},
		}

		joinRR := serveAdminAPI(ctx,
			apihandlers.HandleGroupClientMemberAddPost(joinDB, &recoveryAuditRecorder{}),
			http.MethodPost, "/api/v1/admin/groups/"+groupIDStr+"/client-members",
			map[string]string{"id": groupIDStr}, addBody, "client-admin", manageClientsScope)

		require.True(t, joinDB.fired)
		require.NotNil(t, grantRR)
		require.Equal(t, http.StatusOK, grantRR.Code, grantRR.Body.String())
		require.Equal(t, http.StatusCreated, joinRR.Code, joinRR.Body.String())
		rows, err := database.GetClientGroupsByClientID(ctx, nil, client.ID)
		require.NoError(t, err)
		assert.Len(t, rows, 1)
	})

	assertJoinRefusedManage := func(t *testing.T, ctx context.Context, clientID, groupID, managePermID int64,
		rr *httptest.ResponseRecorder, recorder *recoveryAuditRecorder) {
		t.Helper()
		require.Equal(t, http.StatusForbidden, rr.Code, "expected 403 MANAGE_SCOPE_REQUIRED: %s", rr.Body.String())
		var envelope struct {
			ErrorCode string `json:"error_code"`
		}
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &envelope))
		assert.Equal(t, "MANAGE_SCOPE_REQUIRED", envelope.ErrorCode)
		assert.Contains(t, rr.Header().Get("WWW-Authenticate"), `scope="authserver:manage"`)

		require.Equal(t, []string{audit.EventAdministratorChangeRefused}, recorder.events)
		assert.Equal(t, "grant", recorder.details[0]["ceiling"])
		assert.Equal(t, "client", recorder.details[0]["target_kind"])
		assert.Equal(t, clientID, recorder.details[0]["target_id"])
		assert.Equal(t, []int64{groupID}, recorder.details[0]["group_ids"])
		assert.Equal(t, []int64{managePermID}, recorder.details[0]["permission_ids"])

		rows, err := database.GetClientGroupsByClientID(ctx, nil, clientID)
		require.NoError(t, err)
		assert.Empty(t, rows, "refused join must store no membership")
	}

	t.Run("administrative grant first refuses granular client join (concurrent)", func(t *testing.T) {
		skipWhereRemovalsCannotOverlap(t)
		ctx := context.Background()
		other := secondDatabase(t)
		manage := managePermissionRow(t)

		group := createTestGroup(t)
		client := createTestClient(t)

		groupIDStr := strconv.FormatInt(group.ID, 10)
		permBody, err := json.Marshal(map[string]any{"permissionIds": []int64{manage.ID}, "expectedPermissionIds": []int64{}})
		require.NoError(t, err)
		addBody, err := json.Marshal(map[string]int64{"clientId": client.ID})
		require.NoError(t, err)

		passedPreCheck := make(chan struct{})
		grantParked := make(chan struct{})
		parked := newBarrier(t, "the administrative group grant committing first")

		var joinReached func()
		joinDB := &beforeTxHook{
			Database: other,
			hook: func() {
				close(passedPreCheck)
				<-grantParked
				joinReached()
			},
		}

		grantDone := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			<-passedPreCheck
			grantDone <- serveAdminAPI(ctx,
				apihandlers.HandleGroupPermissionsPut(&parkedAfterGroupPermInsert{Database: database, b: parked}, &recoveryAuditRecorder{}),
				http.MethodPut, "/api/v1/admin/groups/"+groupIDStr+"/permissions",
				map[string]string{"id": groupIDStr}, permBody, "full-admin", manageScope)
		}()

		joinAudit := &recoveryAuditRecorder{}
		joinDone := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			joinDone <- serveAdminAPI(ctx,
				apihandlers.HandleGroupClientMemberAddPost(joinDB, joinAudit),
				http.MethodPost, "/api/v1/admin/groups/"+groupIDStr+"/client-members",
				map[string]string{"id": groupIDStr}, addBody, "client-admin", manageClientsScope)
		}()

		holder := parked.awaitParked(t)
		second := goBlocked(t, "the granular client join waiting for the administrators' lock", holder, func(reached func()) *httptest.ResponseRecorder {
			joinReached = reached
			close(grantParked)
			return <-joinDone
		})
		second.requireBlocked(t)
		second.requireStillWaiting(t)

		parked.releaseParked()
		grantRR := awaitWorker(t, "the administrative grant", grantDone)
		require.Equal(t, http.StatusOK, grantRR.Code, grantRR.Body.String())

		joinRR := second.await(t)
		assertJoinRefusedManage(t, ctx, client.ID, group.ID, manage.ID, joinRR, joinAudit)
	})

	t.Run("administrative grant first refuses granular client join (sequential)", func(t *testing.T) {
		ctx := context.Background()
		manage := managePermissionRow(t)

		group := createTestGroup(t)
		client := createTestClient(t)

		groupIDStr := strconv.FormatInt(group.ID, 10)
		permBody, err := json.Marshal(map[string]any{"permissionIds": []int64{manage.ID}, "expectedPermissionIds": []int64{}})
		require.NoError(t, err)
		addBody, err := json.Marshal(map[string]int64{"clientId": client.ID})
		require.NoError(t, err)

		var grantRR *httptest.ResponseRecorder
		joinDB := &beforeTxHook{
			Database: database,
			hook: func() {
				grantRR = serveAdminAPI(ctx,
					apihandlers.HandleGroupPermissionsPut(database, &recoveryAuditRecorder{}),
					http.MethodPut, "/api/v1/admin/groups/"+groupIDStr+"/permissions",
					map[string]string{"id": groupIDStr}, permBody, "full-admin", manageScope)
			},
		}

		joinAudit := &recoveryAuditRecorder{}
		joinRR := serveAdminAPI(ctx,
			apihandlers.HandleGroupClientMemberAddPost(joinDB, joinAudit),
			http.MethodPost, "/api/v1/admin/groups/"+groupIDStr+"/client-members",
			map[string]string{"id": groupIDStr}, addBody, "client-admin", manageClientsScope)

		require.True(t, joinDB.fired)
		require.NotNil(t, grantRR)
		require.Equal(t, http.StatusOK, grantRR.Code, grantRR.Body.String())
		assertJoinRefusedManage(t, ctx, client.ID, group.ID, manage.ID, joinRR, joinAudit)
	})
}

// Adding a client to a group checks existing membership and inserts inside one transaction under
// AcquireManagePermissionRow, so two adds at once serialize and store one row (#1120 decision 9).
func TestGroupClientMemberAdd_TwoAddsStoreOneMembership(t *testing.T) {
	manageClientsScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManageClientsPermissionIdentifier

	t.Run("concurrent on overlapping engines", func(t *testing.T) {
		skipWhereRemovalsCannotOverlap(t)
		ctx := context.Background()
		other := secondDatabase(t)
		managePermissionRow(t)

		client := createTestClient(t)
		group := createTestGroup(t)
		groupIDStr := strconv.FormatInt(group.ID, 10)
		addBody, err := json.Marshal(map[string]int64{"clientId": client.ID})
		require.NoError(t, err)

		passedPreCheck := make(chan struct{})
		firstParked := make(chan struct{})
		parked := newBarrier(t, "the first group client member add")

		var secondReached func()
		secondDB := &beforeTxHook{
			Database: other,
			hook: func() {
				close(passedPreCheck)
				<-firstParked
				secondReached()
			},
		}

		firstDone := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			<-passedPreCheck
			firstDone <- serveAdminAPI(ctx,
				apihandlers.HandleGroupClientMemberAddPost(&parkedAfterClientGroupInsert{Database: database, b: parked}, &recoveryAuditRecorder{}),
				http.MethodPost, "/api/v1/admin/groups/"+groupIDStr+"/client-members",
				map[string]string{"id": groupIDStr}, addBody, "caller-1", manageClientsScope)
		}()

		secondDone := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			secondDone <- serveAdminAPI(ctx,
				apihandlers.HandleGroupClientMemberAddPost(secondDB, &recoveryAuditRecorder{}),
				http.MethodPost, "/api/v1/admin/groups/"+groupIDStr+"/client-members",
				map[string]string{"id": groupIDStr}, addBody, "caller-2", manageClientsScope)
		}()

		holder := parked.awaitParked(t)
		second := goBlocked(t, "the second group client member add waiting for the administrators' lock", holder, func(reached func()) *httptest.ResponseRecorder {
			secondReached = reached
			close(firstParked)
			return <-secondDone
		})
		second.requireBlocked(t)
		second.requireStillWaiting(t)

		parked.releaseParked()
		firstRR := awaitWorker(t, "the first group client member add", firstDone)
		require.Equal(t, http.StatusCreated, firstRR.Code, firstRR.Body.String())

		secondRR := second.await(t)
		require.Equal(t, http.StatusBadRequest, secondRR.Code, secondRR.Body.String())

		rows, err := database.GetClientGroupsByClientID(ctx, nil, client.ID)
		require.NoError(t, err)
		assert.Len(t, rows, 1, "one client membership row stored, not two")
	})

	t.Run("sequential on every engine", func(t *testing.T) {
		ctx := context.Background()
		managePermissionRow(t)

		client := createTestClient(t)
		group := createTestGroup(t)
		groupIDStr := strconv.FormatInt(group.ID, 10)
		addBody, err := json.Marshal(map[string]int64{"clientId": client.ID})
		require.NoError(t, err)

		var firstRR *httptest.ResponseRecorder
		secondDB := &beforeTxHook{
			Database: database,
			hook: func() {
				firstRR = serveAdminAPI(ctx,
					apihandlers.HandleGroupClientMemberAddPost(database, &recoveryAuditRecorder{}),
					http.MethodPost, "/api/v1/admin/groups/"+groupIDStr+"/client-members",
					map[string]string{"id": groupIDStr}, addBody, "caller-1", manageClientsScope)
			},
		}

		secondRR := serveAdminAPI(ctx,
			apihandlers.HandleGroupClientMemberAddPost(secondDB, &recoveryAuditRecorder{}),
			http.MethodPost, "/api/v1/admin/groups/"+groupIDStr+"/client-members",
			map[string]string{"id": groupIDStr}, addBody, "caller-2", manageClientsScope)

		require.True(t, secondDB.fired)
		require.NotNil(t, firstRR)
		require.Equal(t, http.StatusCreated, firstRR.Code, firstRR.Body.String())
		require.Equal(t, http.StatusBadRequest, secondRR.Code, secondRR.Body.String())

		rows, err := database.GetClientGroupsByClientID(ctx, nil, client.ID)
		require.NoError(t, err)
		assert.Len(t, rows, 1, "one client membership row stored, not two")
	})
}

func assertProfileRefusedAndUnchanged(t *testing.T, ctx context.Context, db data.Database, userID, managePermID int64,
	wantGivenName, wantFamilyName string, rr *httptest.ResponseRecorder, recorder *recoveryAuditRecorder) {
	t.Helper()
	require.Equal(t, http.StatusForbidden, rr.Code, "expected 403 MANAGE_SCOPE_REQUIRED: %s", rr.Body.String())
	var envelope struct {
		ErrorCode string `json:"error_code"`
	}
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &envelope))
	assert.Equal(t, "MANAGE_SCOPE_REQUIRED", envelope.ErrorCode)
	assert.Contains(t, rr.Header().Get("WWW-Authenticate"), "insufficient_scope")
	assert.Contains(t, rr.Header().Get("WWW-Authenticate"), `scope="authserver:manage"`)

	require.Equal(t, []string{audit.EventAdministratorChangeRefused}, recorder.events)
	assert.Equal(t, "target", recorder.details[0]["ceiling"])
	assert.Equal(t, "user", recorder.details[0]["target_kind"])
	assert.Equal(t, userID, recorder.details[0]["target_id"])
	assert.Equal(t, userID, recorder.details[0]["user_id"])

	perms, err := db.GetUserPermissionsByUserID(ctx, nil, userID)
	require.NoError(t, err)
	var hasManage bool
	for _, p := range perms {
		if p.PermissionID == managePermID {
			hasManage = true
			break
		}
	}
	assert.True(t, hasManage, "the winning administrator grant must persist")

	stored, err := db.GetUserByID(ctx, nil, userID)
	require.NoError(t, err)
	require.NotNil(t, stored)
	assert.Equal(t, wantGivenName, stored.GivenName, "the refused profile write must leave GivenName untouched")
	assert.Equal(t, wantFamilyName, stored.FamilyName, "the refused profile write must leave FamilyName untouched")
}

// A profile save for an ordinary user under authserver:manage-users is refused when a grant that
// makes them an administrator commits first (#1135).
//
// MySQL, PostgreSQL and SQL Server: the profile save passes preflight validation and its
// pre-transaction ceiling check while the user is still ordinary, then blocks on
// AcquireManagePermissionRow behind the parked grant. Once the grant commits, the profile save
// re-reads the user's grants under the lock, rolls back, and answers 403 MANAGE_SCOPE_REQUIRED
// with nothing written.
func TestProfileSave_RefusedWhenAdministratorGrantCommitsFirst_Concurrent(t *testing.T) {
	skipWhereRemovalsCannotOverlap(t)
	ctx := context.Background()
	other := secondDatabase(t)
	manage := managePermissionRow(t)
	manageScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManagePermissionIdentifier
	manageUsersScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManageUsersPermissionIdentifier

	user := newHolder(t, database, true)
	origProfile := *user
	origProfile.GivenName = "Original"
	origProfile.FamilyName = "Holder"
	require.NoError(t, database.SetUserProfile(ctx, nil, &origProfile, false))

	userIDStr := strconv.FormatInt(user.ID, 10)
	grantBody, err := json.Marshal(map[string]any{
		"permissionIds":         []int64{manage.ID},
		"expectedPermissionIds": []int64{},
	})
	require.NoError(t, err)
	profileBody, err := json.Marshal(api.UpdateUserProfileRequest{
		Username:   user.Username,
		GivenName:  "Overwritten",
		FamilyName: "ByNarrowScope",
	})
	require.NoError(t, err)

	passedPreCheck := make(chan struct{})
	grantParked := make(chan struct{})
	parked := newBarrier(t, "the grant making the user an administrator")

	profileAudit := &recoveryAuditRecorder{}
	var profileReached func()
	profileDB := &beforeTxHook{
		Database: other,
		hook: func() {
			close(passedPreCheck)
			<-grantParked
			profileReached()
		},
	}

	grantAudit := &recoveryAuditRecorder{}
	grantDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		<-passedPreCheck
		grantDone <- serveAdminAPI(ctx,
			apihandlers.HandleUserPermissionsPut(&parkedAfterGrantInsert{Database: database, b: parked}, grantAudit),
			http.MethodPut, "/api/v1/admin/users/"+userIDStr+"/permissions",
			map[string]string{"id": userIDStr}, grantBody, "grant-admin", manageScope)
	}()

	profileDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		profileDone <- serveAdminAPI(ctx,
			apihandlers.HandleUserProfilePut(profileDB, accountvalidation.NewProfileValidator(profileDB), profileAudit, nil),
			http.MethodPut, "/api/v1/admin/users/"+userIDStr+"/profile",
			map[string]string{"id": userIDStr}, profileBody, "granular-caller", manageUsersScope)
	}()

	holder := parked.awaitParked(t)
	second := goBlocked(t, "the profile save waiting for the administrators' lock", holder, func(reached func()) *httptest.ResponseRecorder {
		profileReached = reached
		close(grantParked)
		return <-profileDone
	})
	second.requireBlocked(t)
	second.requireStillWaiting(t)

	parked.releaseParked()
	grantRR := awaitWorker(t, "the grant making the user an administrator", grantDone)
	require.Equal(t, http.StatusOK, grantRR.Code, grantRR.Body.String())

	profileRR := second.await(t)
	assertProfileRefusedAndUnchanged(t, ctx, database, user.ID, manage.ID, "Original", "Holder", profileRR, profileAudit)
}

// Sequential counterpart of the profile race for every engine, including SQLite whose pool has
// one connection: the grant commits between the profile save's pre-transaction ceiling check and
// its transaction, and the in-transaction re-read under AcquireManagePermissionRow refuses it.
func TestProfileSave_RefusedWhenAdministratorGrantCommitsFirst_Sequential(t *testing.T) {
	ctx := context.Background()
	manage := managePermissionRow(t)
	manageScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManagePermissionIdentifier
	manageUsersScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManageUsersPermissionIdentifier

	user := newHolder(t, database, true)
	origProfile := *user
	origProfile.GivenName = "OriginalSeq"
	origProfile.FamilyName = "HolderSeq"
	require.NoError(t, database.SetUserProfile(ctx, nil, &origProfile, false))

	userIDStr := strconv.FormatInt(user.ID, 10)
	grantBody, err := json.Marshal(map[string]any{
		"permissionIds":         []int64{manage.ID},
		"expectedPermissionIds": []int64{},
	})
	require.NoError(t, err)
	profileBody, err := json.Marshal(api.UpdateUserProfileRequest{
		Username:   user.Username,
		GivenName:  "OverwrittenSeq",
		FamilyName: "ByNarrowScopeSeq",
	})
	require.NoError(t, err)

	var grantRR *httptest.ResponseRecorder
	profileDB := &beforeTxHook{
		Database: database,
		hook: func() {
			grantRR = serveAdminAPI(ctx,
				apihandlers.HandleUserPermissionsPut(database, &recoveryAuditRecorder{}),
				http.MethodPut, "/api/v1/admin/users/"+userIDStr+"/permissions",
				map[string]string{"id": userIDStr}, grantBody, "grant-admin", manageScope)
		},
	}

	profileAudit := &recoveryAuditRecorder{}
	profileRR := serveAdminAPI(ctx,
		apihandlers.HandleUserProfilePut(profileDB, accountvalidation.NewProfileValidator(profileDB), profileAudit, nil),
		http.MethodPut, "/api/v1/admin/users/"+userIDStr+"/profile",
		map[string]string{"id": userIDStr}, profileBody, "granular-caller", manageUsersScope)

	require.True(t, profileDB.fired, "the profile save passed its pre-transaction check and reached its transaction")
	require.NotNil(t, grantRR)
	require.Equal(t, http.StatusOK, grantRR.Code, grantRR.Body.String())
	assertProfileRefusedAndUnchanged(t, ctx, database, user.ID, manage.ID, "OriginalSeq", "HolderSeq", profileRR, profileAudit)
}

func assertGroupDetailsRefusedAndUnchanged(t *testing.T, ctx context.Context, db data.Database, groupID, managePermID int64,
	wantIdentifier, wantDescription string, wantIncludeIDToken, wantIncludeAccessToken bool,
	rr *httptest.ResponseRecorder, recorder *recoveryAuditRecorder) {
	t.Helper()
	require.Equal(t, http.StatusForbidden, rr.Code, "expected 403 MANAGE_SCOPE_REQUIRED: %s", rr.Body.String())
	var envelope struct {
		ErrorCode string `json:"error_code"`
	}
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &envelope))
	assert.Equal(t, "MANAGE_SCOPE_REQUIRED", envelope.ErrorCode)
	assert.Contains(t, rr.Header().Get("WWW-Authenticate"), "insufficient_scope")
	assert.Contains(t, rr.Header().Get("WWW-Authenticate"), `scope="authserver:manage"`)

	require.Equal(t, []string{audit.EventAdministratorChangeRefused}, recorder.events)
	assert.Equal(t, "target", recorder.details[0]["ceiling"])
	assert.Equal(t, "group", recorder.details[0]["target_kind"])
	assert.Equal(t, groupID, recorder.details[0]["target_id"])
	assert.NotContains(t, recorder.details[0], "user_id")

	perms, err := db.GetGroupPermissionsByGroupID(ctx, nil, groupID)
	require.NoError(t, err)
	var hasManage bool
	for _, p := range perms {
		if p.PermissionID == managePermID {
			hasManage = true
			break
		}
	}
	assert.True(t, hasManage, "the winning administrator grant must persist")

	stored, err := db.GetGroupByID(ctx, nil, groupID)
	require.NoError(t, err)
	require.NotNil(t, stored)
	assert.Equal(t, wantIdentifier, stored.GroupIdentifier, "the refused group details write must leave GroupIdentifier untouched")
	assert.Equal(t, wantDescription, stored.Description, "the refused group details write must leave Description untouched")
	assert.Equal(t, wantIncludeIDToken, stored.IncludeInIDToken, "the refused group details write must leave IncludeInIDToken untouched")
	assert.Equal(t, wantIncludeAccessToken, stored.IncludeInAccessToken, "the refused group details write must leave IncludeInAccessToken untouched")
}

// A group details save for an ordinary group under authserver:manage-users is refused when a grant
// that makes it an administrative group commits first (#1135).
//
// MySQL, PostgreSQL and SQL Server: the details save passes preflight validation and its
// pre-transaction ceiling check while the group is still ordinary, then blocks on
// AcquireManagePermissionRow behind the parked grant. Once the grant commits, the details save
// re-reads the group's grants under the lock, rolls back, and answers 403 MANAGE_SCOPE_REQUIRED
// with nothing written.
func TestGroupDetailsSave_RefusedWhenAdministratorGrantCommitsFirst_Concurrent(t *testing.T) {
	skipWhereRemovalsCannotOverlap(t)
	ctx := context.Background()
	other := secondDatabase(t)
	manage := managePermissionRow(t)
	manageScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManagePermissionIdentifier
	manageUsersScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManageUsersPermissionIdentifier

	group := createTestGroup(t)
	group.Description = "Original group description"
	group.IncludeInIDToken = true
	group.IncludeInAccessToken = false
	require.NoError(t, database.UpdateGroup(ctx, nil, group))
	origIdentifier := group.GroupIdentifier

	groupIDStr := strconv.FormatInt(group.ID, 10)
	grantBody, err := json.Marshal(map[string]any{
		"permissionIds":         []int64{manage.ID},
		"expectedPermissionIds": []int64{},
	})
	require.NoError(t, err)
	updateBody, err := json.Marshal(map[string]any{
		"groupIdentifier":      origIdentifier + "_overwritten",
		"description":          "Overwritten by narrow scope",
		"includeInIdToken":     false,
		"includeInAccessToken": true,
		"expectedSettings": map[string]any{
			"groupIdentifier":      origIdentifier,
			"description":          "Original group description",
			"includeInIdToken":     true,
			"includeInAccessToken": false,
		},
	})
	require.NoError(t, err)

	passedPreCheck := make(chan struct{})
	grantParked := make(chan struct{})
	parked := newBarrier(t, "the grant making the group an administrator")

	groupAudit := &recoveryAuditRecorder{}
	var groupReached func()
	groupDB := &beforeTxHook{
		Database: other,
		hook: func() {
			close(passedPreCheck)
			<-grantParked
			groupReached()
		},
	}

	grantAudit := &recoveryAuditRecorder{}
	grantDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		<-passedPreCheck
		grantDone <- serveAdminAPI(ctx,
			apihandlers.HandleGroupPermissionsPut(&parkedAfterGroupPermInsert{Database: database, b: parked}, grantAudit),
			http.MethodPut, "/api/v1/admin/groups/"+groupIDStr+"/permissions",
			map[string]string{"id": groupIDStr}, grantBody, "grant-admin", manageScope)
	}()

	groupDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		groupDone <- serveAdminAPI(ctx,
			apihandlers.HandleGroupUpdatePut(groupDB, inputvalidation.NewIdentifierValidator(), groupAudit),
			http.MethodPut, "/api/v1/admin/groups/"+groupIDStr,
			map[string]string{"id": groupIDStr}, updateBody, "granular-caller", manageUsersScope)
	}()

	holder := parked.awaitParked(t)
	second := goBlocked(t, "the group details save waiting for the administrators' lock", holder, func(reached func()) *httptest.ResponseRecorder {
		groupReached = reached
		close(grantParked)
		return <-groupDone
	})
	second.requireBlocked(t)
	second.requireStillWaiting(t)

	parked.releaseParked()
	grantRR := awaitWorker(t, "the grant making the group an administrator", grantDone)
	require.Equal(t, http.StatusOK, grantRR.Code, grantRR.Body.String())

	groupRR := second.await(t)
	assertGroupDetailsRefusedAndUnchanged(t, ctx, database, group.ID, manage.ID,
		origIdentifier, "Original group description", true, false, groupRR, groupAudit)
}

// Sequential counterpart of the group details race for every engine, including SQLite whose pool
// has one connection: the grant commits between the group details save's pre-transaction ceiling
// check and its transaction, and the in-transaction re-read under AcquireManagePermissionRow
// refuses it.
func TestGroupDetailsSave_RefusedWhenAdministratorGrantCommitsFirst_Sequential(t *testing.T) {
	ctx := context.Background()
	manage := managePermissionRow(t)
	manageScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManagePermissionIdentifier
	manageUsersScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManageUsersPermissionIdentifier

	group := createTestGroup(t)
	group.Description = "Original seq description"
	group.IncludeInIDToken = false
	group.IncludeInAccessToken = true
	require.NoError(t, database.UpdateGroup(ctx, nil, group))
	origIdentifier := group.GroupIdentifier

	groupIDStr := strconv.FormatInt(group.ID, 10)
	grantBody, err := json.Marshal(map[string]any{
		"permissionIds":         []int64{manage.ID},
		"expectedPermissionIds": []int64{},
	})
	require.NoError(t, err)
	updateBody, err := json.Marshal(map[string]any{
		"groupIdentifier":      origIdentifier + "_overwritten_seq",
		"description":          "Overwritten seq by narrow scope",
		"includeInIdToken":     true,
		"includeInAccessToken": false,
		"expectedSettings": map[string]any{
			"groupIdentifier":      origIdentifier,
			"description":          "Original seq description",
			"includeInIdToken":     false,
			"includeInAccessToken": true,
		},
	})
	require.NoError(t, err)

	var grantRR *httptest.ResponseRecorder
	groupDB := &beforeTxHook{
		Database: database,
		hook: func() {
			grantRR = serveAdminAPI(ctx,
				apihandlers.HandleGroupPermissionsPut(database, &recoveryAuditRecorder{}),
				http.MethodPut, "/api/v1/admin/groups/"+groupIDStr+"/permissions",
				map[string]string{"id": groupIDStr}, grantBody, "grant-admin", manageScope)
		},
	}

	groupAudit := &recoveryAuditRecorder{}
	groupRR := serveAdminAPI(ctx,
		apihandlers.HandleGroupUpdatePut(groupDB, inputvalidation.NewIdentifierValidator(), groupAudit),
		http.MethodPut, "/api/v1/admin/groups/"+groupIDStr,
		map[string]string{"id": groupIDStr}, updateBody, "granular-caller", manageUsersScope)

	require.True(t, groupDB.fired, "the group details save passed its pre-transaction check and reached its transaction")
	require.NotNil(t, grantRR)
	require.Equal(t, http.StatusOK, grantRR.Code, grantRR.Body.String())
	assertGroupDetailsRefusedAndUnchanged(t, ctx, database, group.ID, manage.ID,
		origIdentifier, "Original seq description", false, true, groupRR, groupAudit)
}

// parkedAfterClientPermInsert parks HandleClientPermissionsPut inside its transaction after
// inserting a client permission and before committing, still holding AcquireManagePermissionRow.
type parkedAfterClientPermInsert struct {
	data.Database
	b *barrier
}

func (d *parkedAfterClientPermInsert) CreateClientPermission(ctx context.Context, tx *sql.Tx, cp *record.ClientPermission) error {
	err := d.Database.CreateClientPermission(ctx, tx, cp)
	if err == nil && tx != nil {
		d.b.arriveBefore(tx)
	}
	return err
}

func assertClientTokensRefusedAndUnchanged(t *testing.T, ctx context.Context, db data.Database, clientID, managePermID int64,
	wantTokenExp, wantIdleTimeout, wantMaxLifetime int, wantAccessClaims, wantIDClaims string,
	rr *httptest.ResponseRecorder, recorder *recoveryAuditRecorder) {
	t.Helper()
	require.Equal(t, http.StatusForbidden, rr.Code, "expected 403 MANAGE_SCOPE_REQUIRED: %s", rr.Body.String())
	var envelope struct {
		ErrorCode string `json:"error_code"`
	}
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &envelope))
	assert.Equal(t, "MANAGE_SCOPE_REQUIRED", envelope.ErrorCode)
	assert.Contains(t, rr.Header().Get("WWW-Authenticate"), "insufficient_scope")
	assert.Contains(t, rr.Header().Get("WWW-Authenticate"), `scope="authserver:manage"`)

	require.Equal(t, []string{audit.EventAdministratorChangeRefused}, recorder.events)
	assert.Equal(t, "target", recorder.details[0]["ceiling"])
	assert.Equal(t, "client", recorder.details[0]["target_kind"])
	assert.Equal(t, clientID, recorder.details[0]["target_id"])
	assert.NotContains(t, recorder.details[0], "user_id")

	perms, err := db.GetClientPermissionsByClientID(ctx, nil, clientID)
	require.NoError(t, err)
	var hasManage bool
	for _, p := range perms {
		if p.PermissionID == managePermID {
			hasManage = true
			break
		}
	}
	assert.True(t, hasManage, "the winning administrator grant must persist")

	stored, err := db.GetClientByID(ctx, nil, clientID)
	require.NoError(t, err)
	require.NotNil(t, stored)
	assert.Equal(t, wantTokenExp, stored.TokenExpirationInSeconds, "the refused token-settings write must leave TokenExpirationInSeconds untouched")
	assert.Equal(t, wantIdleTimeout, stored.RefreshTokenOfflineIdleTimeoutInSeconds, "the refused token-settings write must leave RefreshTokenOfflineIdleTimeoutInSeconds untouched")
	assert.Equal(t, wantMaxLifetime, stored.RefreshTokenOfflineMaxLifetimeInSeconds, "the refused token-settings write must leave RefreshTokenOfflineMaxLifetimeInSeconds untouched")
	assert.Equal(t, wantAccessClaims, stored.IncludeOpenIDConnectClaimsInAccessToken, "the refused token-settings write must leave IncludeOpenIDConnectClaimsInAccessToken untouched")
	assert.Equal(t, wantIDClaims, stored.IncludeOpenIDConnectClaimsInIDToken, "the refused token-settings write must leave IncludeOpenIDConnectClaimsInIDToken untouched")
}

// A client token-settings save for an ordinary client under authserver:manage-clients is refused
// when a grant that makes the client an administrator commits first (#1135).
//
// MySQL, PostgreSQL and SQL Server: the token-settings save passes preflight validation and its
// pre-transaction ceiling check while the client is still ordinary, then blocks on
// AcquireManagePermissionRow behind the parked grant. Once the grant commits, the token-settings
// save acquires the client row, re-reads the client and its grants under the lock, rolls back,
// and answers 403 MANAGE_SCOPE_REQUIRED with nothing written.
func TestClientTokensSave_RefusedWhenAdministratorGrantCommitsFirst_Concurrent(t *testing.T) {
	skipWhereRemovalsCannotOverlap(t)
	ctx := context.Background()
	other := secondDatabase(t)
	manage := managePermissionRow(t)
	manageScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManagePermissionIdentifier
	manageClientsScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManageClientsPermissionIdentifier

	client := createTestClient(t)
	client.TokenExpirationInSeconds = 300
	client.RefreshTokenOfflineIdleTimeoutInSeconds = 1800
	client.RefreshTokenOfflineMaxLifetimeInSeconds = 7200
	client.IncludeOpenIDConnectClaimsInAccessToken = record.ThreeStateSettingOff.String()
	client.IncludeOpenIDConnectClaimsInIDToken = record.ThreeStateSettingDefault.String()
	require.NoError(t, database.UpdateClient(ctx, nil, client))

	clientIDStr := strconv.FormatInt(client.ID, 10)
	grantBody, err := json.Marshal(map[string]any{
		"permissionIds":         []int64{manage.ID},
		"expectedPermissionIds": []int64{},
	})
	require.NoError(t, err)
	tokensBody, err := json.Marshal(map[string]any{
		"tokenExpirationInSeconds":                900,
		"refreshTokenOfflineIdleTimeoutInSeconds": 3600,
		"refreshTokenOfflineMaxLifetimeInSeconds": 14400,
		"includeOpenIDConnectClaimsInAccessToken": record.ThreeStateSettingOn.String(),
		"includeOpenIDConnectClaimsInIdToken":     record.ThreeStateSettingOn.String(),
	})
	require.NoError(t, err)

	passedPreCheck := make(chan struct{})
	grantParked := make(chan struct{})
	parked := newBarrier(t, "the grant making the client an administrator")

	tokensAudit := &recoveryAuditRecorder{}
	var tokensReached func()
	tokensDB := &beforeTxHook{
		Database: other,
		hook: func() {
			close(passedPreCheck)
			<-grantParked
			tokensReached()
		},
	}

	grantAudit := &recoveryAuditRecorder{}
	grantDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		<-passedPreCheck
		grantDone <- serveAdminAPI(ctx,
			apihandlers.HandleClientPermissionsPut(&parkedAfterClientPermInsert{Database: database, b: parked}, grantAudit),
			http.MethodPut, "/api/v1/admin/clients/"+clientIDStr+"/permissions",
			map[string]string{"id": clientIDStr}, grantBody, "grant-admin", manageScope)
	}()

	tokensDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		tokensDone <- serveAdminAPI(ctx,
			apihandlers.HandleClientTokensPut(tokensDB, tokensAudit),
			http.MethodPut, "/api/v1/admin/clients/"+clientIDStr+"/tokens",
			map[string]string{"id": clientIDStr}, tokensBody, "granular-caller", manageClientsScope)
	}()

	holder := parked.awaitParked(t)
	second := goBlocked(t, "the client token-settings save waiting for the administrators' lock", holder, func(reached func()) *httptest.ResponseRecorder {
		tokensReached = reached
		close(grantParked)
		return <-tokensDone
	})
	second.requireBlocked(t)
	second.requireStillWaiting(t)

	parked.releaseParked()
	grantRR := awaitWorker(t, "the grant making the client an administrator", grantDone)
	require.Equal(t, http.StatusOK, grantRR.Code, grantRR.Body.String())

	tokensRR := second.await(t)
	assertClientTokensRefusedAndUnchanged(t, ctx, database, client.ID, manage.ID,
		300, 1800, 7200, record.ThreeStateSettingOff.String(), record.ThreeStateSettingDefault.String(),
		tokensRR, tokensAudit)
}

// Sequential counterpart of the client token-settings race for every engine, including SQLite whose
// pool has one connection: the grant commits between the token-settings save's pre-transaction
// ceiling check and its transaction, and the in-transaction re-read under
// AcquireManagePermissionRow refuses it.
func TestClientTokensSave_RefusedWhenAdministratorGrantCommitsFirst_Sequential(t *testing.T) {
	ctx := context.Background()
	manage := managePermissionRow(t)
	manageScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManagePermissionIdentifier
	manageClientsScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManageClientsPermissionIdentifier

	client := createTestClient(t)
	client.TokenExpirationInSeconds = 600
	client.RefreshTokenOfflineIdleTimeoutInSeconds = 1200
	client.RefreshTokenOfflineMaxLifetimeInSeconds = 3600
	client.IncludeOpenIDConnectClaimsInAccessToken = record.ThreeStateSettingDefault.String()
	client.IncludeOpenIDConnectClaimsInIDToken = record.ThreeStateSettingOff.String()
	require.NoError(t, database.UpdateClient(ctx, nil, client))

	clientIDStr := strconv.FormatInt(client.ID, 10)
	grantBody, err := json.Marshal(map[string]any{
		"permissionIds":         []int64{manage.ID},
		"expectedPermissionIds": []int64{},
	})
	require.NoError(t, err)
	tokensBody, err := json.Marshal(map[string]any{
		"tokenExpirationInSeconds":                1200,
		"refreshTokenOfflineIdleTimeoutInSeconds": 2400,
		"refreshTokenOfflineMaxLifetimeInSeconds": 7200,
		"includeOpenIDConnectClaimsInAccessToken": record.ThreeStateSettingOn.String(),
		"includeOpenIDConnectClaimsInIdToken":     record.ThreeStateSettingOn.String(),
	})
	require.NoError(t, err)

	var grantRR *httptest.ResponseRecorder
	tokensDB := &beforeTxHook{
		Database: database,
		hook: func() {
			grantRR = serveAdminAPI(ctx,
				apihandlers.HandleClientPermissionsPut(database, &recoveryAuditRecorder{}),
				http.MethodPut, "/api/v1/admin/clients/"+clientIDStr+"/permissions",
				map[string]string{"id": clientIDStr}, grantBody, "grant-admin", manageScope)
		},
	}

	tokensAudit := &recoveryAuditRecorder{}
	tokensRR := serveAdminAPI(ctx,
		apihandlers.HandleClientTokensPut(tokensDB, tokensAudit),
		http.MethodPut, "/api/v1/admin/clients/"+clientIDStr+"/tokens",
		map[string]string{"id": clientIDStr}, tokensBody, "granular-caller", manageClientsScope)

	require.True(t, tokensDB.fired, "the token-settings save passed its pre-transaction check and reached its transaction")
	require.NotNil(t, grantRR)
	require.Equal(t, http.StatusOK, grantRR.Code, grantRR.Body.String())
	assertClientTokensRefusedAndUnchanged(t, ctx, database, client.ID, manage.ID,
		600, 1200, 3600, record.ThreeStateSettingDefault.String(), record.ThreeStateSettingOff.String(),
		tokensRR, tokensAudit)
}
