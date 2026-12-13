package datatests

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/usersession"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Seam 4 of #242: the two narrow writes behind the OTP configuration generation, exercised
// against the real implementation on all four engines rather than through a mock.
//
// The reason this tier owns them: a mock-backed case shows a method was HANDED a transaction,
// never that it used it. The rollback cases below are the only place that distinction is
// observable, and it is the property decision 2 rests on. If IncrementUserOTPConfigGeneration
// quietly ran outside the caller's transaction, every unit test in the tree would stay green
// while a failed enrollment left the counter advanced and every session of that user carrying
// a re-prompt it does not owe.
//
// Run per dialect via: ./run-tests.sh --type data --db <sqlite|mysql|postgres|mssql>

// TestIncrementUserOTPConfigGeneration covers the counter's whole contract: it moves exactly
// one row by exactly one, it refuses the arguments that could silently do nothing, and it
// enlists in the caller's transaction.
func TestIncrementUserOTPConfigGeneration(t *testing.T) {
	moved := createTestUser(t)
	bystander := createTestUser(t)

	reload := func(id int64) int64 {
		u, err := database.GetUserByID(context.Background(), nil, id)
		require.NoError(t, err, "reload user %d", id)
		require.NotNil(t, u, "user %d vanished", id)
		return u.OTPConfigGeneration
	}

	require.EqualValues(t, 0, reload(moved.ID), "a fresh user starts at generation 0")

	// By one, and the returned value is the one that landed. The read-back rather than
	// computing the successor in Go is what makes this true under a concurrent increment, and
	// the browser enrollment promotes exactly this number onto the session it creates.
	tx, err := database.BeginTransaction(context.Background())
	require.NoError(t, err, "BeginTransaction")
	got, err := database.IncrementUserOTPConfigGeneration(context.Background(), tx, moved.ID)
	require.NoError(t, err, "IncrementUserOTPConfigGeneration")
	require.NoError(t, database.CommitTransaction(context.Background(), tx), "CommitTransaction")

	assert.EqualValues(t, 1, got, "the returned value must be the one that landed")
	assert.EqualValues(t, 1, reload(moved.ID))
	assert.EqualValues(t, 0, reload(bystander.ID),
		"the increment is keyed on one user id and must not reach any other row")

	// Twice more, so "by one" is a property rather than a coincidence of starting at 0.
	for want := int64(2); want <= 3; want++ {
		loopTx, loopErr := database.BeginTransaction(context.Background())
		require.NoError(t, loopErr, "BeginTransaction")
		got, loopErr := database.IncrementUserOTPConfigGeneration(context.Background(), loopTx, moved.ID)
		require.NoError(t, loopErr, "IncrementUserOTPConfigGeneration")
		require.NoError(t, database.CommitTransaction(context.Background(), loopTx), "CommitTransaction")
		assert.Equal(t, want, got)
	}
	assert.EqualValues(t, 3, reload(moved.ID))

	// A nil transaction is refused rather than tolerated. Outside a transaction the increment
	// and its read-back are separable, so a concurrent increment landing between them would
	// have this caller return the other caller's generation and promote it onto a session that
	// never answered for it. IncrementUserAuthStateGeneration refuses nil for the same reason.
	_, err = database.IncrementUserOTPConfigGeneration(context.Background(), nil, moved.ID)
	require.Error(t, err, "a nil transaction must be refused")
	assert.EqualValues(t, 3, reload(moved.ID), "the refused call must not have moved anything")

	// ID 0 is refused. Nothing has that id, so an unguarded call would match no row, and the
	// rowsAffected check below would report it as "user not found" anyway; refusing it up front
	// names the mistake rather than the symptom.
	tx, err = database.BeginTransaction(context.Background())
	require.NoError(t, err, "BeginTransaction")
	_, err = database.IncrementUserOTPConfigGeneration(context.Background(), tx, 0)
	require.Error(t, err, "user id 0 must be refused")
	require.NoError(t, database.RollbackTransaction(context.Background(), tx), "RollbackTransaction")

	// An id that matches no row is an error, not a no-op. The caller is establishing or
	// removing an authenticator and the counter is what tells every session about it; a silent
	// success would commit the authenticator change with nobody informed.
	tx, err = database.BeginTransaction(context.Background())
	require.NoError(t, err, "BeginTransaction")
	_, err = database.IncrementUserOTPConfigGeneration(context.Background(), tx, bystander.ID+1_000_000)
	require.Error(t, err, "an unknown user id must be refused")
	require.NoError(t, database.RollbackTransaction(context.Background(), tx), "RollbackTransaction")
}

// TestIncrementUserOTPConfigGeneration_EnlistsInTheCallersTransaction is the case that cannot
// be written at any other tier. Decision 2 of #242 requires the counter to commit with the
// write that changed the authenticator, and "was handed a *sql.Tx" is not the same claim as
// "used it": a method that ignored its argument and ran on the pool would satisfy every mock
// in the tree and break exactly this.
func TestIncrementUserOTPConfigGeneration_EnlistsInTheCallersTransaction(t *testing.T) {
	user := createTestUser(t)

	tx, err := database.BeginTransaction(context.Background())
	require.NoError(t, err, "BeginTransaction")

	got, err := database.IncrementUserOTPConfigGeneration(context.Background(), tx, user.ID)
	require.NoError(t, err, "IncrementUserOTPConfigGeneration")
	assert.EqualValues(t, 1, got, "inside the transaction the increment is visible to its own read-back")

	require.NoError(t, database.RollbackTransaction(context.Background(), tx), "RollbackTransaction")

	after, err := database.GetUserByID(context.Background(), nil, user.ID)
	require.NoError(t, err, "reload user")
	require.NotNil(t, after)
	assert.EqualValues(t, 0, after.OTPConfigGeneration,
		"a rolled back transaction must leave the counter where it was; if this reads 1 the "+
			"increment ran outside the caller's transaction and a failed enrollment would strand it")
}

// TestPromoteUserSessionOTPConfigGeneration covers the snapshot write: it lands on the named
// session only, and refuses the two ids that would otherwise write nothing quietly.
func TestPromoteUserSessionOTPConfigGeneration(t *testing.T) {
	user := createTestUser(t)
	named := createTestUserSession(t, user.ID)
	unnamed := createTestUserSession(t, user.ID)

	reload := func(id int64) int64 {
		us, err := database.GetUserSessionByID(context.Background(), nil, id)
		require.NoError(t, err, "reload user session %d", id)
		require.NotNil(t, us, "user session %d vanished", id)
		return us.OTPConfigGeneration
	}

	require.NoError(t, database.PromoteUserSessionOTPConfigGeneration(context.Background(), nil, named.ID, 7),
		"PromoteUserSessionOTPConfigGeneration")

	assert.EqualValues(t, 7, reload(named.ID))
	assert.EqualValues(t, 0, reload(unnamed.ID),
		"the promotion is keyed on one session id: another device of the same user has not "+
			"answered this ceremony's level 2 question and must keep owing its re-prompt")

	require.Error(t, database.PromoteUserSessionOTPConfigGeneration(context.Background(), nil, 0, 7),
		"user session id 0 must be refused")

	// A promotion that matched nothing is an error rather than a no-op, as for
	// PromoteUserSessionGeneration: the ceremony has just answered the level 2 question, and
	// failing to record that silently leaves the session re-prompted on every later request.
	require.Error(t, database.PromoteUserSessionOTPConfigGeneration(context.Background(), nil, unnamed.ID+1_000_000, 7),
		"an unknown user session id must be refused")
	assert.EqualValues(t, 0, reload(unnamed.ID), "the refused calls must not have moved anything")
}

// The promote's half of the enlistment property: PromoteUserSessionOTPConfigGeneration enlists in
// the caller's transaction, and BindUserSession runs it inside the binding transaction alongside
// UpdateUserSession and the client write so proof and generation commit or roll back atomically
// (#242, #1172 decision 7).
func TestPromoteUserSessionOTPConfigGeneration_EnlistsInTheCallersTransaction(t *testing.T) {
	t.Run("raw promotion rolls back with the caller's transaction", func(t *testing.T) {
		user := createTestUser(t)
		session := createTestUserSession(t, user.ID)

		tx, err := database.BeginTransaction(context.Background())
		require.NoError(t, err, "BeginTransaction")

		require.NoError(t, database.PromoteUserSessionOTPConfigGeneration(context.Background(), tx, session.ID, 7),
			"PromoteUserSessionOTPConfigGeneration")

		require.NoError(t, database.RollbackTransaction(context.Background(), tx), "RollbackTransaction")

		after, err := database.GetUserSessionByID(context.Background(), nil, session.ID)
		require.NoError(t, err, "reload user session")
		require.NotNil(t, after)
		assert.EqualValues(t, 0, after.OTPConfigGeneration,
			"a rolled back transaction must leave the snapshot where it was")
	})

	t.Run("BindUserSession commits proof, client and promoted generation together and handles idempotent re-promotion", func(t *testing.T) {
		user := createTestUser(t)
		client := createTestClient(t)
		session := createTestUserSession(t, user.ID)

		initialTime := time.Now().UTC().Add(-5 * time.Minute).Truncate(time.Microsecond)
		session.ACRLevel = record.ACRLevel1
		session.AuthMethods = "pwd"
		session.AuthTime = initialTime
		session.PasswordAuthTime = initialTime
		require.NoError(t, database.UpdateUserSession(context.Background(), nil, session))

		manager := usersession.NewManager(database)

		// First: ordinary bind without promotion leaves OTPConfigGeneration untouched.
		ordinaryAt := initialTime.Add(time.Minute)
		ordinary, err := manager.BindUserSession(context.Background(), session.SessionIdentifier, client.ID,
			usersession.Authentication{
				UserID: user.ID, AuthMethods: "pwd", ACRLevel: record.ACRLevel1,
				AuthTime: &ordinaryAt, PasswordAuthTime: &ordinaryAt,
			}, true, nil, "198.51.100.10")
		require.NoError(t, err)
		assert.EqualValues(t, 0, ordinary.OTPConfigGeneration)

		// Second: promoting bind commits proof and generation 4 together.
		stepUpAt := ordinaryAt.Add(time.Minute)
		promoted := int64(4)
		bound, err := manager.BindUserSession(context.Background(), session.SessionIdentifier, client.ID,
			usersession.Authentication{
				UserID: user.ID, AuthMethods: "pwd otp", ACRLevel: record.ACRLevel2Mandatory,
				AuthTime: &stepUpAt,
			}, false, &promoted, "198.51.100.11")
		require.NoError(t, err)
		assert.EqualValues(t, 4, bound.OTPConfigGeneration)

		after, err := database.GetUserSessionByID(context.Background(), nil, session.ID)
		require.NoError(t, err)
		require.NotNil(t, after)
		assert.Equal(t, record.ACRLevel2Mandatory, after.ACRLevel)
		assert.Equal(t, "pwd otp", after.AuthMethods)
		assert.Truef(t, after.AuthTime.Equal(stepUpAt), "auth_time = %v, want %v", after.AuthTime, stepUpAt)
		assert.EqualValues(t, 4, after.OTPConfigGeneration)
		require.NoError(t, database.UserSessionLoadClients(context.Background(), nil, after))
		require.Len(t, after.Clients, 1)
		assert.Equal(t, client.ID, after.Clients[0].ClientID)

		// Third: re-promoting the same generation (4 -> 4) in the same transaction as
		// UpdateUserSession succeeds on every engine, including MySQL when both updates land in the
		// same microsecond with identical column values.
		rebound, err := manager.BindUserSession(context.Background(), session.SessionIdentifier, client.ID,
			usersession.Authentication{
				UserID: user.ID, AuthMethods: "pwd otp", ACRLevel: record.ACRLevel2Mandatory,
				AuthTime: &stepUpAt,
			}, false, &promoted, "198.51.100.11")
		require.NoError(t, err)
		assert.EqualValues(t, 4, rebound.OTPConfigGeneration)
	})

	t.Run("BindUserSession rolls back proof when promotion fails", func(t *testing.T) {
		user := createTestUser(t)
		client := createTestClient(t)
		session := createTestUserSession(t, user.ID)

		initialTime := time.Now().UTC().Add(-5 * time.Minute).Truncate(time.Microsecond)
		session.ACRLevel = record.ACRLevel1
		session.AuthMethods = "pwd"
		session.AuthTime = initialTime
		session.PasswordAuthTime = initialTime
		require.NoError(t, database.UpdateUserSession(context.Background(), nil, session))

		promoteErr := errors.New("injected promotion failure")
		failingDB := &failingPromoteDatabase{Database: database, err: promoteErr}
		manager := usersession.NewManager(failingDB)

		stepUpAt := initialTime.Add(time.Minute)
		promoted := int64(4)
		bound, err := manager.BindUserSession(context.Background(), session.SessionIdentifier, client.ID,
			usersession.Authentication{
				UserID: user.ID, AuthMethods: "pwd otp", ACRLevel: record.ACRLevel2Mandatory,
				AuthTime: &stepUpAt,
			}, false, &promoted, "198.51.100.12")
		require.ErrorIs(t, err, promoteErr)
		assert.Nil(t, bound)

		after, err := database.GetUserSessionByID(context.Background(), nil, session.ID)
		require.NoError(t, err)
		require.NotNil(t, after)
		assert.Equal(t, record.ACRLevel1, after.ACRLevel, "failed promotion must roll back the session's ACR")
		assert.Equal(t, "pwd", after.AuthMethods, "failed promotion must roll back the session's methods")
		assert.Truef(t, after.AuthTime.Equal(initialTime), "failed promotion must roll back auth_time: %v", after.AuthTime)
		assert.EqualValues(t, 0, after.OTPConfigGeneration)
		require.NoError(t, database.UserSessionLoadClients(context.Background(), nil, after))
		assert.Empty(t, after.Clients)
	})

	t.Run("BindUserSession rolls back both proof and promotion when client write fails", func(t *testing.T) {
		user := createTestUser(t)
		session := createTestUserSession(t, user.ID)

		initialTime := time.Now().UTC().Add(-5 * time.Minute).Truncate(time.Microsecond)
		session.ACRLevel = record.ACRLevel1
		session.AuthMethods = "pwd"
		session.AuthTime = initialTime
		session.PasswordAuthTime = initialTime
		require.NoError(t, database.UpdateUserSession(context.Background(), nil, session))

		clientErr := errors.New("injected client write failure")
		failingDB := &failingCreateClientDatabase{Database: database, err: clientErr}
		manager := usersession.NewManager(failingDB)

		stepUpAt := initialTime.Add(time.Minute)
		promoted := int64(4)
		bound, err := manager.BindUserSession(context.Background(), session.SessionIdentifier, 999_999_999,
			usersession.Authentication{
				UserID: user.ID, AuthMethods: "pwd otp", ACRLevel: record.ACRLevel2Mandatory,
				AuthTime: &stepUpAt,
			}, false, &promoted, "198.51.100.13")
		require.ErrorIs(t, err, clientErr)
		assert.Nil(t, bound)
		assert.True(t, failingDB.promotedInTx,
			"promotion must have executed on the binding transaction before the client write failed")

		after, err := database.GetUserSessionByID(context.Background(), nil, session.ID)
		require.NoError(t, err)
		require.NotNil(t, after)
		assert.Equal(t, record.ACRLevel1, after.ACRLevel, "failed client write must roll back the session's ACR")
		assert.Equal(t, "pwd", after.AuthMethods, "failed client write must roll back the session's methods")
		assert.Truef(t, after.AuthTime.Equal(initialTime), "failed client write must roll back auth_time: %v", after.AuthTime)
		assert.EqualValues(t, 0, after.OTPConfigGeneration,
			"failed client write must roll back the promoted OTP config generation with the rest of the bind")
	})
}

type failingPromoteDatabase struct {
	data.Database
	err error
}

func (f *failingPromoteDatabase) PromoteUserSessionOTPConfigGeneration(context.Context, *sql.Tx, int64, int64) error {
	return f.err
}

type failingCreateClientDatabase struct {
	data.Database
	err          error
	promotedInTx bool
	clearedInTx  bool
}

func (f *failingCreateClientDatabase) PromoteUserSessionOTPConfigGeneration(ctx context.Context, tx *sql.Tx, userSessionID int64, generation int64) error {
	if tx != nil {
		f.promotedInTx = true
	}
	return f.Database.PromoteUserSessionOTPConfigGeneration(ctx, tx, userSessionID, generation)
}

func (f *failingCreateClientDatabase) ClearUserSessionRememberedBrowserManagementID(ctx context.Context, tx *sql.Tx, userSessionID int64, userID int64) (bool, error) {
	if tx != nil {
		f.clearedInTx = true
	}
	return f.Database.ClearUserSessionRememberedBrowserManagementID(ctx, tx, userSessionID, userID)
}

func (f *failingCreateClientDatabase) CreateUserSessionClient(context.Context, *sql.Tx, *record.UserSessionClient) error {
	return f.err
}

// TestUpdateUser_DoesNotClobberOTPConfigGeneration is the users-table half of the dont-update
// tag, the sibling of TestUpdateUserSession_DoesNotClobberAuthStateGeneration.
//
// The hazard is direct rather than theoretical: both OTP enable sites load the whole user, set
// OTPEnabled and write it back through UpdateUser inside the same transaction as the increment.
// With the column in the ordinary update set, that write would carry the pre-increment value
// and undo the advance the very statement beside it just made, so every session of the user
// would keep its snapshot matching and no re-prompt would ever be owed (#242).
func TestUpdateUser_DoesNotClobberOTPConfigGeneration(t *testing.T) {
	user := createTestUser(t)

	tx, err := database.BeginTransaction(context.Background())
	require.NoError(t, err, "BeginTransaction")
	_, err = database.IncrementUserOTPConfigGeneration(context.Background(), tx, user.ID)
	require.NoError(t, err, "IncrementUserOTPConfigGeneration")
	require.NoError(t, database.CommitTransaction(context.Background(), tx), "CommitTransaction")

	stale, err := database.GetUserByID(context.Background(), nil, user.ID)
	require.NoError(t, err, "reload user")
	require.NotNil(t, stale)
	require.EqualValues(t, 1, stale.OTPConfigGeneration)

	stale.OTPConfigGeneration = 0
	stale.OTPEnabled = true
	require.NoError(t, database.UpdateUser(context.Background(), nil, stale), "UpdateUser")

	after, err := database.GetUserByID(context.Background(), nil, user.ID)
	require.NoError(t, err, "reload user")
	require.NotNil(t, after)
	assert.EqualValues(t, 1, after.OTPConfigGeneration,
		"UpdateUser must not carry otp_config_generation; is the dont-update tag missing?")
	assert.True(t, after.OTPEnabled, "the rest of the update must still apply")
}
