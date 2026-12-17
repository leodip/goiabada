package datatests

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/otpcredential"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/usersession"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A removal of the authenticator lowers each of the user's sessions to what the password alone
// reached: amr "pwd", level 2 optional at most, auth_time back to the time the password was
// entered, and any remembered_browser_management_id association cleared to NULL. A session that
// already claims no more than a password with no association is not touched, and neither is another
// user's session or any remembered_browsers row (#542, #1172 decision 7).
func TestLowerUserSessionsToPassword_LowersWhatClaimsMoreThanAPassword(t *testing.T) {
	ctx := context.Background()
	passwordAt := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Microsecond)
	codeAt := passwordAt.Add(90 * time.Minute)
	otherAt := passwordAt.Add(30 * time.Minute)

	user := createTestUser(t)
	someoneElse := createTestUser(t)

	userEntry, userSecret := newTestRememberedBrowser(user.ID, passwordAt)
	require.NoError(t, database.CreateRememberedBrowser(ctx, nil, userEntry, userSecret.Digest()))
	staleOnMandatoryMgmtID := newTestManagementID()
	staleOnPwdMgmtID := newTestManagementID()
	otherUserMgmtID := newTestManagementID()

	seed := func(userID int64, acr record.ACRLevel, methods string, authTime time.Time, mgmtID string) *record.UserSession {
		session := createTestUserSession(t, userID)
		session.ACRLevel, session.AuthMethods, session.AuthTime, session.Level1AuthTime = acr, methods, authTime, passwordAt
		require.NoError(t, database.UpdateUserSession(ctx, nil, session))
		if mgmtID != "" {
			require.NoError(t, database.RunInTransaction(ctx, func(tx *sql.Tx) error {
				matched, err := database.SetUserSessionRememberedBrowserManagementID(ctx, tx, session.ID, userID, mgmtID)
				require.True(t, matched)
				return err
			}))
		}
		return session
	}

	stepUpToLevel3 := seed(user.ID, record.ACRLevel2Mandatory, "pwd otp", codeAt, "")
	recoveryAtLevel3 := seed(user.ID, record.ACRLevel2Mandatory, "pwd recovery_code", codeAt, "")
	codeAtLevel2 := seed(user.ID, record.ACRLevel2Optional, "pwd otp", codeAt, "")
	rememberedAtLevel2 := seed(user.ID, record.ACRLevel2Optional, "pwd remembered_browser", otherAt, userEntry.ManagementID)
	stepUpWithAssociation := seed(user.ID, record.ACRLevel2Mandatory, "pwd otp", codeAt, staleOnMandatoryMgmtID)
	passwordOnlyWithAssociation := seed(user.ID, record.ACRLevel2Optional, "pwd", otherAt, staleOnPwdMgmtID)
	// auth_time differs from the password's only so a write to it would show.
	passwordOnly := seed(user.ID, record.ACRLevel2Optional, "pwd", otherAt, "")
	levelOne := seed(user.ID, record.ACRLevel1, "pwd", otherAt, "")
	notThisUser := seed(someoneElse.ID, record.ACRLevel2Mandatory, "pwd otp", codeAt, "")
	notThisUserRemembered := seed(someoneElse.ID, record.ACRLevel2Optional, "pwd remembered_browser", otherAt, otherUserMgmtID)

	require.NoError(t, database.RunInTransaction(ctx, func(tx *sql.Tx) error {
		return database.LowerUserSessions(ctx, tx, user.ID, "pwd", record.ACRLevel2Optional)
	}))

	for _, tc := range []struct {
		name     string
		session  *record.UserSession
		acr      record.ACRLevel
		methods  string
		authTime time.Time
		mgmtID   sql.NullString
	}{
		{"a level 3 session that stepped up with a code", stepUpToLevel3, record.ACRLevel2Optional, "pwd", passwordAt, sql.NullString{}},
		{"a level 3 session that used a recovery code", recoveryAtLevel3, record.ACRLevel2Optional, "pwd", passwordAt, sql.NullString{}},
		{"a level 2 session that entered a code", codeAtLevel2, record.ACRLevel2Optional, "pwd", passwordAt, sql.NullString{}},
		{"a level 2 session that skipped a code via a remembered browser", rememberedAtLevel2, record.ACRLevel2Optional, "pwd", passwordAt, sql.NullString{}},
		{"a level 3 session with a stale remembered-browser association", stepUpWithAssociation, record.ACRLevel2Optional, "pwd", passwordAt, sql.NullString{}},
		{"a password-only session with a contradictory remembered-browser association", passwordOnlyWithAssociation, record.ACRLevel2Optional, "pwd", passwordAt, sql.NullString{}},
		{"a session that claims only the password", passwordOnly, record.ACRLevel2Optional, "pwd", otherAt, sql.NullString{}},
		{"a level 1 session", levelOne, record.ACRLevel1, "pwd", otherAt, sql.NullString{}},
		{"another user's session", notThisUser, record.ACRLevel2Mandatory, "pwd otp", codeAt, sql.NullString{}},
		{"another user's remembered-browser session", notThisUserRemembered, record.ACRLevel2Optional, "pwd remembered_browser", otherAt, sql.NullString{String: otherUserMgmtID, Valid: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			read, err := database.GetUserSessionByID(ctx, nil, tc.session.ID)
			require.NoError(t, err)
			assert.Equal(t, tc.acr, read.ACRLevel)
			assert.Equal(t, tc.methods, read.AuthMethods)
			assert.Truef(t, read.AuthTime.Equal(tc.authTime), "auth_time %v, want %v", read.AuthTime, tc.authTime)
			assert.True(t, read.Level1AuthTime.Equal(passwordAt), "the password's instant never moves")
			assert.Equal(t, tc.mgmtID, read.RememberedBrowserManagementID)
		})
	}

	gotEntry, err := database.GetRememberedBrowserByID(ctx, nil, userEntry.ID)
	require.NoError(t, err)
	require.NotNil(t, gotEntry, "lowering sessions does not delete remembered_browsers rows")

	t.Run("lowers optional and mandatory sessions to level 1 when reachable level is level 1", func(t *testing.T) {
		level1User := createTestUser(t)
		mand := seed(level1User.ID, record.ACRLevel2Mandatory, "pwd otp", codeAt, "")
		opt := seed(level1User.ID, record.ACRLevel2Optional, "pwd", otherAt, "")
		l1 := seed(level1User.ID, record.ACRLevel1, "pwd", otherAt, "")

		require.NoError(t, database.RunInTransaction(ctx, func(tx *sql.Tx) error {
			return database.LowerUserSessions(ctx, tx, level1User.ID, "pwd", record.ACRLevel1)
		}))

		readMand, err := database.GetUserSessionByID(ctx, nil, mand.ID)
		require.NoError(t, err)
		assert.Equal(t, record.ACRLevel1, readMand.ACRLevel)
		assert.Equal(t, "pwd", readMand.AuthMethods)
		assert.True(t, readMand.AuthTime.Equal(passwordAt))

		readOpt, err := database.GetUserSessionByID(ctx, nil, opt.ID)
		require.NoError(t, err)
		assert.Equal(t, record.ACRLevel1, readOpt.ACRLevel)
		assert.Equal(t, "pwd", readOpt.AuthMethods)
		assert.True(t, readOpt.AuthTime.Equal(passwordAt))

		readL1, err := database.GetUserSessionByID(ctx, nil, l1.ID)
		require.NoError(t, err)
		assert.Equal(t, record.ACRLevel1, readL1.ACRLevel)
		assert.True(t, readL1.AuthTime.Equal(otherAt), "an unaffected level-1 session stays untouched")
	})

	t.Run("refuses invalid lowering arguments", func(t *testing.T) {
		require.Error(t, database.LowerUserSessions(ctx, nil, 0, "pwd", record.ACRLevel2Optional))
		require.Error(t, database.LowerUserSessions(ctx, nil, user.ID, "", record.ACRLevel2Optional))
		require.Error(t, database.LowerUserSessions(ctx, nil, user.ID, "pwd", ""))
		require.Error(t, database.LowerUserSessions(ctx, nil, user.ID, "pwd", record.ACRLevel2Mandatory))
	})
}

// A sign-in binding a code to the session holds the user's row, as its claim check takes it, and the
// session's, with the step-up written and not yet committed, when the authenticator is removed. The
// removal takes the user's row first, so it waits, and then lowers what the sign-in wrote rather than
// running past it. The session's row alone would not do: the session claimed no code until the
// sign-in's write commits, so PostgreSQL's UPDATE does not even wait for a row it would not have
// lowered as committed (#542).
func TestRemove_WaitsForABindHoldingTheUserRowAndLowersWhatItWrote(t *testing.T) {
	ctx := context.Background()
	other := secondDatabase(t)
	passwordAt := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
	codeAt := passwordAt.Add(30 * time.Minute)

	user := createTestUser(t)
	user.OTPEnabled = true
	user.OTPSecretEncrypted = []byte("the authenticator's seed")
	require.NoError(t, database.UpdateUser(ctx, nil, user))
	user, err := database.GetUserByID(ctx, nil, user.ID)
	require.NoError(t, err)

	session := createTestUserSession(t, user.ID)
	session.ACRLevel, session.AuthMethods, session.AuthTime, session.Level1AuthTime = record.ACRLevel1, "pwd", passwordAt, passwordAt
	require.NoError(t, database.UpdateUserSession(ctx, nil, session))

	rememberedMgmtID := newTestManagementID()
	rememberedSession := createTestUserSession(t, user.ID)
	rememberedSession.ACRLevel, rememberedSession.AuthMethods, rememberedSession.AuthTime, rememberedSession.Level1AuthTime =
		record.ACRLevel2Optional, "pwd remembered_browser", codeAt, passwordAt
	require.NoError(t, database.UpdateUserSession(ctx, nil, rememberedSession))
	require.NoError(t, database.RunInTransaction(ctx, func(tx *sql.Tx) error {
		matched, setErr := database.SetUserSessionRememberedBrowserManagementID(ctx, tx, rememberedSession.ID, user.ID, rememberedMgmtID)
		require.True(t, matched)
		return setErr
	}))

	tx, err := database.BeginTransaction(ctx)
	require.NoError(t, err)
	defer func() { _ = database.RollbackTransaction(ctx, tx) }()

	// The bind's statements, in BindUserSession's order: the user's row for the claim check, the
	// session's row, the read, and the step-up written whole.
	require.NoError(t, database.AcquireUserRow(ctx, tx, user.ID))
	live, err := database.AcquireUserSessionRow(ctx, tx, session.SessionIdentifier)
	require.NoError(t, err)
	require.True(t, live)
	bound, err := database.GetUserSessionBySessionIdentifier(ctx, tx, session.SessionIdentifier)
	require.NoError(t, err)
	bound.ACRLevel, bound.AuthMethods, bound.AuthTime = record.ACRLevel2Mandatory, "pwd otp", codeAt
	require.NoError(t, database.UpdateUserSession(ctx, tx, bound))

	removal := goBlocked(t, "the removal", tx, func(reached func()) error {
		reached()
		removed, removeErr := otpcredential.Remove(ctx, other, user)
		if removeErr == nil && !removed.Removed {
			return errors.New("the removal matched no authenticator")
		}
		return removeErr
	})
	removal.requireBlocked(t)
	removal.requireStillWaiting(t)
	require.NoError(t, database.CommitTransaction(ctx, tx))
	require.NoError(t, removal.await(t), "the removal waits for the bind and then commits")

	read, err := database.GetUserSessionByID(ctx, nil, session.ID)
	require.NoError(t, err)
	assert.Equal(t, record.ACRLevel2Optional, read.ACRLevel, "the bind's level 3 is lowered")
	assert.Equal(t, "pwd", read.AuthMethods, "the bind's otp is lowered")
	assert.True(t, read.AuthTime.Equal(passwordAt), "auth_time is the password's again")

	readRemembered, err := database.GetUserSessionByID(ctx, nil, rememberedSession.ID)
	require.NoError(t, err)
	assert.Equal(t, record.ACRLevel2Optional, readRemembered.ACRLevel)
	assert.Equal(t, "pwd", readRemembered.AuthMethods, "the remembered-browser marker is lowered")
	assert.True(t, readRemembered.AuthTime.Equal(passwordAt), "remembered session auth_time is the password's again")
	assert.False(t, readRemembered.RememberedBrowserManagementID.Valid, "the remembered-browser association is cleared")
}

// The other order, which is finding 3 of #542's review: the removal has lowered the session and not
// committed when a bump arrives. The bump takes the row before it reads it, so it waits and then
// writes the whole row back from the lowered one; reading first, it wrote back the otp and the
// level 3 the removal had just taken away.
func TestBumpUserSession_WaitsForALoweringHoldingTheRow(t *testing.T) {
	ctx := context.Background()
	other := secondDatabase(t)
	passwordAt := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
	codeAt := passwordAt.Add(30 * time.Minute)

	client := createTestClient(t)
	user := createTestUser(t)
	session := createTestUserSession(t, user.ID)
	session.ACRLevel, session.AuthMethods, session.AuthTime, session.Level1AuthTime = record.ACRLevel2Mandatory, "pwd otp", codeAt, passwordAt
	require.NoError(t, database.UpdateUserSession(ctx, nil, session))

	tx, err := database.BeginTransaction(ctx)
	require.NoError(t, err)
	defer func() { _ = database.RollbackTransaction(ctx, tx) }()
	require.NoError(t, database.LowerUserSessions(ctx, tx, user.ID, "pwd", record.ACRLevel2Optional))

	manager := usersession.NewManager(other)
	bump := goBlocked(t, "the bump", tx, func(reached func()) error {
		reached()
		_, bumpErr := manager.BumpUserSession(ctx, session.SessionIdentifier, client.ID, "", "", "")
		return bumpErr
	})
	bump.requireBlocked(t)
	bump.requireStillWaiting(t)
	require.NoError(t, database.CommitTransaction(ctx, tx))
	require.NoError(t, bump.await(t))

	read, err := database.GetUserSessionByID(ctx, nil, session.ID)
	require.NoError(t, err)
	assert.Equal(t, record.ACRLevel2Optional, read.ACRLevel, "the bump does not put level 3 back")
	assert.Equal(t, "pwd", read.AuthMethods, "the bump does not put otp back")
	assert.True(t, read.AuthTime.Equal(passwordAt), "the bump does not put the code's auth_time back")
}
