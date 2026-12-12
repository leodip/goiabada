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

	"github.com/leodip/goiabada/authserver/internal/accountnotice"
	"github.com/leodip/goiabada/authserver/internal/backchannel"
	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/handlers/apihandlers"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The last-administrator guard on real engines (#402 decisions 10 and 11, #1116 decision 14). An
// administrator remains while at least one enabled user holds authserver:manage, directly, through
// a role, or through a group (its own permissions or its roles), and a write that would bring that
// count to zero is refused. What a mock cannot show is what the count reads on each engine, and
// that two removals of the last two administrators at the same instant end with one committed and
// one refused rather than both committed.

// newHolder creates an enabled or disabled user on db, with nothing granted.
func newHolder(t *testing.T, db data.Database, enabled bool) *record.User {
	t.Helper()
	user := &record.User{Subject: fake.UUID(), Enabled: enabled, Email: fake.Email(), GivenName: fake.FirstName()}
	require.NoError(t, db.CreateUser(context.Background(), nil, user))
	return user
}

func grantToUser(t *testing.T, db data.Database, userID, permissionID int64) {
	t.Helper()
	require.NoError(t, db.CreateUserPermission(context.Background(), nil, &record.UserPermission{UserID: userID, PermissionID: permissionID}))
}

func grantToGroup(t *testing.T, db data.Database, groupID, permissionID int64) {
	t.Helper()
	require.NoError(t, db.CreateGroupPermission(context.Background(), nil, &record.GroupPermission{GroupID: groupID, PermissionID: permissionID}))
}

func joinGroup(t *testing.T, db data.Database, userID, groupID int64) {
	t.Helper()
	require.NoError(t, db.CreateUserGroup(context.Background(), nil, &record.UserGroup{UserID: userID, GroupID: groupID}))
}

// What the guard counts: the enabled users holding the permission, directly, through any of their
// roles, or through any of their groups (the groups' own permissions or the groups' roles), each
// once. A permission of the test's own, so the shared database's other rows cannot reach the count.
func TestCountEnabledUsersHoldingPermission(t *testing.T) {
	ctx := context.Background()
	resource := createTestResource(t)
	held := createTestPermission(t, resource)
	other := createTestPermission(t, resource)

	giving := createTestGroup(t)
	grantToGroup(t, database, giving.ID, held.ID)
	ordinary := createTestGroup(t)
	grantToGroup(t, database, ordinary.ID, other.ID)

	givingRole := createTestRole(t)
	grantToRole(t, database, givingRole.ID, held.ID)
	secondGivingRole := createTestRole(t)
	grantToRole(t, database, secondGivingRole.ID, held.ID)
	ordinaryRole := createTestRole(t)
	grantToRole(t, database, ordinaryRole.ID, other.ID)

	givingRoleGroup := createTestGroup(t)
	giveRoleToGroup(t, database, givingRoleGroup.ID, givingRole.ID)
	ordinaryRoleGroup := createTestGroup(t)
	giveRoleToGroup(t, database, ordinaryRoleGroup.ID, ordinaryRole.ID)

	direct := newHolder(t, database, true)
	grantToUser(t, database, direct.ID, held.ID)

	throughGroup := newHolder(t, database, true)
	joinGroup(t, database, throughGroup.ID, giving.ID)

	throughRole := newHolder(t, database, true)
	giveRoleToUser(t, database, throughRole.ID, givingRole.ID)

	throughGroupRole := newHolder(t, database, true)
	joinGroup(t, database, throughGroupRole.ID, givingRoleGroup.ID)

	allRoutes := newHolder(t, database, true)
	grantToUser(t, database, allRoutes.ID, held.ID)
	joinGroup(t, database, allRoutes.ID, giving.ID)
	giveRoleToUser(t, database, allRoutes.ID, givingRole.ID)
	giveRoleToUser(t, database, allRoutes.ID, secondGivingRole.ID)
	joinGroup(t, database, allRoutes.ID, givingRoleGroup.ID)

	disabledDirect := newHolder(t, database, false)
	grantToUser(t, database, disabledDirect.ID, held.ID)

	disabledThroughGroup := newHolder(t, database, false)
	joinGroup(t, database, disabledThroughGroup.ID, giving.ID)

	disabledThroughRole := newHolder(t, database, false)
	giveRoleToUser(t, database, disabledThroughRole.ID, givingRole.ID)

	disabledThroughGroupRole := newHolder(t, database, false)
	joinGroup(t, database, disabledThroughGroupRole.ID, givingRoleGroup.ID)

	holdsAnotherPermission := newHolder(t, database, true)
	grantToUser(t, database, holdsAnotherPermission.ID, other.ID)
	joinGroup(t, database, holdsAnotherPermission.ID, ordinary.ID)
	giveRoleToUser(t, database, holdsAnotherPermission.ID, ordinaryRole.ID)
	joinGroup(t, database, holdsAnotherPermission.ID, ordinaryRoleGroup.ID)

	// Clients holding the permission directly, through a role, or through a group never count.
	client := createTestClient(t)
	grantToClient(t, client.ID, held.ID)
	giveRoleToClient(t, database, client.ID, givingRole.ID)
	require.NoError(t, database.CreateClientGroup(ctx, nil, &record.ClientGroup{ClientID: client.ID, GroupID: giving.ID}))
	require.NoError(t, database.CreateClientGroup(ctx, nil, &record.ClientGroup{ClientID: client.ID, GroupID: givingRoleGroup.ID}))

	count, err := database.CountEnabledUsersHoldingPermission(ctx, nil, held.ID)
	require.NoError(t, err)
	assert.Equal(t, 5, count, "direct, through group, through direct role, through group role, and all routes counted once each; disabled users, clients, and other permission holders not at all")

	t.Run("on a transaction, the count reads the transaction's own writes", func(t *testing.T) {
		tx := beginTx(t)
		directGrant, err := database.GetUserPermissionByUserIDAndPermissionID(ctx, tx, direct.ID, held.ID)
		require.NoError(t, err)
		require.NotNil(t, directGrant)
		require.NoError(t, database.DeleteUserPermission(ctx, tx, directGrant.ID))

		membership, err := database.GetUserGroupByUserIDAndGroupID(ctx, tx, allRoutes.ID, giving.ID)
		require.NoError(t, err)
		require.NotNil(t, membership)
		require.NoError(t, database.DeleteUserGroup(ctx, tx, membership.ID))

		roleAssignment, err := database.GetUserRoleByUserIDAndRoleID(ctx, tx, throughRole.ID, givingRole.ID)
		require.NoError(t, err)
		require.NotNil(t, roleAssignment)
		require.NoError(t, database.DeleteUserRole(ctx, tx, roleAssignment.ID))

		groupRoleAssignment, err := database.GetGroupRoleByGroupIDAndRoleID(ctx, tx, givingRoleGroup.ID, givingRole.ID)
		require.NoError(t, err)
		require.NotNil(t, groupRoleAssignment)
		require.NoError(t, database.DeleteGroupRole(ctx, tx, groupRoleAssignment.ID))

		count, err := database.CountEnabledUsersHoldingPermission(ctx, tx, held.ID)
		require.NoError(t, err)
		assert.Equal(t, 2, count, "direct, throughRole, and throughGroupRole lost their only route; throughGroup and allRoutes remain")
		require.NoError(t, database.RollbackTransaction(ctx, tx))
	})

	t.Run("a permission nobody holds counts zero", func(t *testing.T) {
		nobody := createTestPermission(t, resource)
		count, err := database.CountEnabledUsersHoldingPermission(ctx, nil, nobody.ID)
		require.NoError(t, err)
		assert.Zero(t, count)
	})

	t.Run("an already cancelled context is refused, not a count of zero", func(t *testing.T) {
		_, err := database.CountEnabledUsersHoldingPermission(cancelled(), nil, held.ID)
		require.Error(t, err)
		assert.ErrorIs(t, err, context.Canceled)
	})
}

// parkedAfterTheRemovalCounted parks a user deletion at the end of its transaction body: after it
// took the lock, decided, counted, deleted and counted again, and before it commits. That is the
// widest window two removals can overlap in, the one where each has seen the other administrator
// still there.
type parkedAfterTheRemovalCounted struct {
	data.Database
	b       *barrier
	deleted bool
}

func (d *parkedAfterTheRemovalCounted) DeleteUser(ctx context.Context, tx *sql.Tx, userID int64) error {
	err := d.Database.DeleteUser(ctx, tx, userID)
	if tx != nil {
		d.deleted = true
	}
	return err
}

func (d *parkedAfterTheRemovalCounted) CountEnabledUsersHoldingPermission(ctx context.Context, tx *sql.Tx, permissionID int64) (int, error) {
	count, err := d.Database.CountEnabledUsersHoldingPermission(ctx, tx, permissionID)
	if tx != nil && d.deleted {
		d.b.arriveBefore(tx)
	}
	return count, err
}

// serveAsManage serves one admin API request through handler, with no router, under a validated
// token carrying authserver:manage, the only token that reaches the guard. The body arrives
// encoded, because the callers serve from a worker goroutine and an encoding failure has to stop
// the test on its own goroutine.
func serveAsManage(handler http.HandlerFunc, method, target string, params map[string]string, body []byte) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	for key, value := range params {
		req.SetPathValue(key, value)
	}
	ctx := reqctx.WithSettings(req.Context(), &record.Settings{ID: 1})
	ctx = reqctx.WithValidatedToken(ctx, oauth.JWTToken{Claims: map[string]interface{}{
		"sub":   "last-administrator-test",
		"scope": builtin.AuthServerResourceIdentifier + ":" + builtin.ManagePermissionIdentifier,
	}})

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req.WithContext(ctx))
	return rr
}

// noNotices is the notifier for a deletion whose notice the test is not about: serveAsManage's
// settings have SMTP off, so the real one would send nothing either.
type noNotices struct{}

func (noNotices) Send(*http.Request, accountnotice.Notice, accountnotice.Recipient) {}

// Two removals of the last two administrators at the same instant: one deletes A, the other
// disables B, two different writes on two different rows that share nothing but the manage
// permission row both take first. The deletion is parked at the end of its transaction, having
// counted B still there; the disable then waits for it on that row rather than counting A still
// there, and once the deletion commits it counts what is left, finds that disabling B leaves no
// one, and is refused 409 LAST_ADMINISTRATOR with nothing written. Without the shared row each
// would count the other and both would commit.
//
// MySQL, PostgreSQL and SQL Server only: SQLite has one connection, so two removals never overlap.
// An isolated database, because the count is of every holder of the real manage permission, which
// the shared database's other tests grant freely. Takes about 1-2 s on MySQL and SQL Server to
// create and migrate that isolated database.
func TestLastAdministrator_TwoConcurrentRemovalsOfTheLastTwoEndWithOneRefused(t *testing.T) {
	t.Parallel()
	skipWhereRemovalsCannotOverlap(t)
	ctx := context.Background()
	h := migratedIsolatedDB(t)

	resource := &record.Resource{ResourceIdentifier: builtin.AuthServerResourceIdentifier, Description: "Authorization server (system-level)"}
	require.NoError(t, h.DB.CreateResource(ctx, nil, resource))
	manage := &record.Permission{PermissionIdentifier: builtin.ManagePermissionIdentifier, Description: "Manage the authorization server", ResourceID: resource.ID}
	require.NoError(t, h.DB.CreatePermission(ctx, nil, manage))

	a := newHolder(t, h.DB, true)
	grantToUser(t, h.DB, a.ID, manage.ID)
	b := newHolder(t, h.DB, true)
	admins := &record.Group{GroupIdentifier: "admins-" + fake.LetterN(6), Description: "Administrators"}
	require.NoError(t, h.DB.CreateGroup(ctx, nil, admins))
	grantToGroup(t, h.DB, admins.ID, manage.ID)
	joinGroup(t, h.DB, b.ID, admins.ID)

	auditLogger := &countingAuditLogger{}
	parked := newBarrier(t, "the deletion of administrator A")
	first := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		aID := strconv.FormatInt(a.ID, 10)
		first <- serveAsManage(apihandlers.HandleUserDelete(&parkedAfterTheRemovalCounted{Database: h.DB, b: parked}, auditLogger, noNotices{}, noLogoutTokens{}),
			http.MethodDelete, "/api/v1/admin/users/"+aID, map[string]string{"id": aID}, nil)
	}()
	holder := parked.awaitParked(t)

	disable, err := json.Marshal(map[string]bool{"enabled": false})
	require.NoError(t, err)
	second := goBlockedOn(t, "the disabling of administrator B", h.SQL, holder, func(reached func()) *httptest.ResponseRecorder {
		bID := strconv.FormatInt(b.ID, 10)
		reached()
		return serveAsManage(apihandlers.HandleUserEnabledPut(h.DB, auditLogger, noLogoutTokens{}),
			http.MethodPut, "/api/v1/admin/users/"+bID+"/enabled", map[string]string{"id": bID}, disable)
	})
	second.requireBlocked(t)
	second.requireStillWaiting(t)

	parked.releaseParked()
	firstRR := awaitWorker(t, "the deletion of administrator A", first)
	require.Equal(t, http.StatusOK, firstRR.Code, "the first removal leaves B: %s", firstRR.Body.String())

	secondRR := second.await(t)
	require.Equal(t, http.StatusConflict, secondRR.Code, "the second removal would leave no one: %s", secondRR.Body.String())
	var envelope struct {
		ErrorCode        string `json:"error_code"`
		ErrorDescription string `json:"error_description"`
	}
	require.NoError(t, json.Unmarshal(secondRR.Body.Bytes(), &envelope))
	assert.Equal(t, "LAST_ADMINISTRATOR", envelope.ErrorCode)

	gone, err := h.DB.GetUserByID(ctx, nil, a.ID)
	require.NoError(t, err)
	assert.Nil(t, gone, "A's deletion committed")
	kept, err := h.DB.GetUserByID(ctx, nil, b.ID)
	require.NoError(t, err)
	require.NotNil(t, kept)
	assert.True(t, kept.Enabled, "B's disable was rolled back")
	count, err := h.DB.CountEnabledUsersHoldingPermission(ctx, nil, manage.ID)
	require.NoError(t, err)
	assert.Equal(t, 1, count, "one administrator remains")
}

// noLogoutTokens drops the logout tokens a removal hands it: what reaches the apps is the
// integration tier's to show.
type noLogoutTokens struct{}

func (noLogoutTokens) Send(context.Context, string, []backchannel.Delivery) {}
