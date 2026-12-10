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
	"github.com/leodip/goiabada/core/builtin"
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
