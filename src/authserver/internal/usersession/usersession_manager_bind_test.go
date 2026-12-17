package usersession

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/core/errs"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/authserver/internal/data/mocks"
)

// A bump takes the session's row before it reads it, so the whole row it writes back is never a
// copy a removal of the authenticator has lowered since (#542).
func TestBumpUserSession_TakesTheRowBeforeReadingIt(t *testing.T) {
	database := datamocks.NewDatabase(t)
	manager := &Manager{database: database}

	var order []string
	datamocks.ExpectRunInTransaction(database, txSentinel)
	database.On("AcquireUserSessionRow", mock.Anything, txSentinel, bumpSessionIdentifier).Return(true, nil).
		Run(func(mock.Arguments) { order = append(order, "lock") }).Once()
	database.On("GetUserSessionBySessionIdentifier", mock.Anything, txSentinel, bumpSessionIdentifier).Return(bumpedSession(), nil).
		Run(func(mock.Arguments) { order = append(order, "read") }).Once()
	database.On("UserSessionLoadClients", mock.Anything, txSentinel, mock.Anything).Return(nil).Once()
	database.On("UpdateUserSession", mock.Anything, txSentinel, mock.Anything).Return(nil).
		Run(func(mock.Arguments) { order = append(order, "write") }).Once()
	database.On("CreateUserSessionClient", mock.Anything, txSentinel, mock.Anything).Return(nil).Once()

	_, err := manager.BumpUserSession(context.Background(), bumpSessionIdentifier, 456, "", "", "")

	require.NoError(t, err)
	assert.Equal(t, []string{"lock", "read", "write"}, order)
}

// A sign-in claiming a code is checked on the user under the user's row, before the session's row is
// taken or anything read: the order a removal takes the two in (#542).
func TestBindUserSession_ChecksTheClaimUnderTheUserRowFirst(t *testing.T) {
	database := datamocks.NewDatabase(t)
	manager := &Manager{database: database}
	generation := int64(4)

	var order []string
	datamocks.ExpectRunInTransaction(database, txSentinel)
	database.On("GetUserByIDForUpdate", mock.Anything, txSentinel, int64(123)).
		Return(&record.User{ID: 123, OTPEnabled: true, Level2Generation: 4}, nil).
		Run(func(mock.Arguments) { order = append(order, "user lock") }).Once()
	database.On("AcquireUserSessionRow", mock.Anything, txSentinel, bumpSessionIdentifier).Return(true, nil).
		Run(func(mock.Arguments) { order = append(order, "session lock") }).Once()
	database.On("GetUserSessionBySessionIdentifier", mock.Anything, txSentinel, bumpSessionIdentifier).Return(bumpedSession(), nil).
		Run(func(mock.Arguments) { order = append(order, "session read") }).Once()
	database.On("UserSessionLoadClients", mock.Anything, txSentinel, mock.Anything).Return(nil).Once()
	database.On("UpdateUserSession", mock.Anything, txSentinel, mock.MatchedBy(func(s *record.UserSession) bool {
		return s.AuthMethods == "pwd otp" && s.ACRLevel == record.ACRLevel2Mandatory
	})).Return(nil).Once()
	database.On("CreateUserSessionClient", mock.Anything, txSentinel, mock.Anything).Return(nil).Once()

	_, err := manager.BindUserSession(context.Background(), bumpSessionIdentifier, 456, Authentication{
		UserID: 123, AuthMethods: "pwd otp", ACRLevel: record.ACRLevel2Mandatory,
		Level2Evidence: signinmethods.Level2Evidence{Claimed: true, Generation: &generation},
	}, false, nil, "")

	require.NoError(t, err)
	assert.Equal(t, []string{"user lock", "session lock", "session read"}, order)
}

// A code from an authenticator removed, or removed and replaced, since the ceremony checked it
// raises nothing: the session's row is not even taken (#542).
func TestBindUserSession_AClaimThatNoLongerStandsWritesNothing(t *testing.T) {
	gen := func(v int64) *int64 { return &v }
	for _, tc := range []struct {
		name     string
		evidence signinmethods.Level2Evidence
		user     *record.User
	}{
		{
			name:     "the authenticator removed",
			evidence: signinmethods.Level2Evidence{Claimed: true, Generation: gen(4)},
			user:     &record.User{ID: 123, Level2Generation: 5},
		},
		{
			name:     "the authenticator removed and another set up",
			evidence: signinmethods.Level2Evidence{Claimed: true, Generation: gen(4)},
			user:     &record.User{ID: 123, OTPEnabled: true, Level2Generation: 6},
		},
		{
			name:     "missing level-2 evidence generation",
			evidence: signinmethods.Level2Evidence{Claimed: true, Generation: nil},
			user:     &record.User{ID: 123, OTPEnabled: true, Level2Generation: 4},
		},
		{
			name:     "ahead level-2 evidence generation",
			evidence: signinmethods.Level2Evidence{Claimed: true, Generation: gen(9)},
			user:     &record.User{ID: 123, OTPEnabled: true, Level2Generation: 4},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			manager := &Manager{database: database}
			generation := int64(4)

			stub := datamocks.ExpectRunInTransaction(database, txSentinel)
			database.On("GetUserByIDForUpdate", mock.Anything, txSentinel, int64(123)).Return(tc.user, nil).Once()

			result, err := manager.BindUserSession(context.Background(), bumpSessionIdentifier, 456, Authentication{
				UserID: 123, AuthMethods: "pwd otp", ACRLevel: record.ACRLevel2Mandatory,
				Level2Evidence: tc.evidence,
			}, false, &generation, "")

			require.ErrorIs(t, err, signinmethods.ErrLevel2EvidenceStale)
			require.ErrorIs(t, stub.BodyErr, signinmethods.ErrLevel2EvidenceStale)
			assert.Nil(t, result)
			database.AssertNotCalled(t, "AcquireUserSessionRow", mock.Anything, mock.Anything, mock.Anything)
			database.AssertNotCalled(t, "UpdateUserSession", mock.Anything, mock.Anything, mock.Anything)
			database.AssertNotCalled(t, "PromoteUserSessionLevel2Generation", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

// A ceremony that verified the password itself replaces the session's authentication, the password's
// instant with it, in the same write as the bump: the level, the methods and both times are the
// sign-in's, lower than the session's or not (#537, #542).
func TestBindUserSession_ReplaceWritesTheSignInsAuthentication(t *testing.T) {
	database := datamocks.NewDatabase(t)
	manager := &Manager{database: database}

	old := time.Date(2026, 10, 10, 6, 0, 0, 0, time.UTC)
	session := bumpedSession()
	session.ACRLevel, session.AuthMethods, session.AuthTime, session.Level1AuthTime =
		record.ACRLevel2Mandatory, "pwd otp", old, old
	signedIn := time.Date(2026, 10, 10, 9, 0, 0, 0, time.UTC)

	datamocks.ExpectRunInTransaction(database, txSentinel)
	database.On("GetUserByIDForUpdate", mock.Anything, txSentinel, int64(123)).Return(&record.User{ID: 123}, nil).Once()
	database.On("AcquireUserSessionRow", mock.Anything, txSentinel, bumpSessionIdentifier).Return(true, nil).Once()
	database.On("GetUserSessionBySessionIdentifier", mock.Anything, txSentinel, bumpSessionIdentifier).Return(session, nil).Once()
	database.On("UserSessionLoadClients", mock.Anything, txSentinel, session).Return(nil).Once()
	database.On("UpdateUserSession", mock.Anything, txSentinel, mock.MatchedBy(func(s *record.UserSession) bool {
		return s.ACRLevel == record.ACRLevel1 && s.AuthMethods == "pwd" &&
			s.AuthTime.Equal(signedIn) && s.Level1AuthTime.Equal(signedIn)
	})).Return(nil).Once()
	database.On("CreateUserSessionClient", mock.Anything, txSentinel, mock.Anything).Return(nil).Once()

	result, err := manager.BindUserSession(context.Background(), bumpSessionIdentifier, 456, Authentication{
		UserID: 123, AuthMethods: "pwd", ACRLevel: record.ACRLevel1, AuthTime: &signedIn, Level1AuthTime: &signedIn,
	}, true, nil, "")

	require.NoError(t, err)
	assert.Equal(t, record.ACRLevel1, result.ACRLevel)
}

// A code entered over a reused session moves auth_time and leaves the password's instant alone:
// a removal of the authenticator later lowers auth_time back to it (#542).
func TestBindUserSession_AStepUpLeavesThePasswordInstant(t *testing.T) {
	database := datamocks.NewDatabase(t)
	manager := &Manager{database: database}

	passwordAt := time.Date(2026, 10, 10, 6, 0, 0, 0, time.UTC)
	session := bumpedSession()
	session.AuthTime, session.Level1AuthTime = passwordAt, passwordAt
	codeAt := time.Date(2026, 10, 10, 9, 0, 0, 0, time.UTC)

	datamocks.ExpectRunInTransaction(database, txSentinel)
	database.On("AcquireUserSessionRow", mock.Anything, txSentinel, bumpSessionIdentifier).Return(true, nil).Once()
	database.On("GetUserSessionBySessionIdentifier", mock.Anything, txSentinel, bumpSessionIdentifier).Return(session, nil).Once()
	database.On("UserSessionLoadClients", mock.Anything, txSentinel, session).Return(nil).Once()
	database.On("UpdateUserSession", mock.Anything, txSentinel, mock.MatchedBy(func(s *record.UserSession) bool {
		return s.AuthMethods == "pwd otp" && s.AuthTime.Equal(codeAt) && s.Level1AuthTime.Equal(passwordAt)
	})).Return(nil).Once()
	database.On("CreateUserSessionClient", mock.Anything, txSentinel, mock.Anything).Return(nil).Once()

	_, err := manager.BindUserSession(context.Background(), bumpSessionIdentifier, 456, Authentication{
		AuthMethods: "pwd otp", ACRLevel: record.ACRLevel2Optional, AuthTime: &codeAt,
	}, false, nil, "")

	require.NoError(t, err)
}

// Replacing a session's authentication with no password instant would leave password_auth_time
// describing an older sign-in, so it is refused before a transaction opens.
func TestBindUserSession_ReplaceWithoutAPasswordInstantIsRefused(t *testing.T) {
	signedIn := time.Now().UTC()
	zero := time.Time{}

	for _, tc := range []struct {
		name             string
		passwordAuthTime *time.Time
	}{
		{"nil", nil},
		{"zero", &zero},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			manager := &Manager{database: database}

			_, err := manager.BindUserSession(context.Background(), bumpSessionIdentifier, 456, Authentication{
				UserID: 123, AuthMethods: "pwd", ACRLevel: record.ACRLevel1, AuthTime: &signedIn, Level1AuthTime: tc.passwordAuthTime,
			}, true, nil, "")

			require.Error(t, err)
			database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
		})
	}
}

// A sign-in binds only its own user's session.
func TestBindUserSession_RefusesAnotherUsersSession(t *testing.T) {
	database := datamocks.NewDatabase(t)
	manager := &Manager{database: database}

	stub := datamocks.ExpectRunInTransaction(database, txSentinel)
	database.On("AcquireUserSessionRow", mock.Anything, txSentinel, bumpSessionIdentifier).Return(true, nil).Once()
	database.On("GetUserSessionBySessionIdentifier", mock.Anything, txSentinel, bumpSessionIdentifier).Return(bumpedSession(), nil).Once()

	generation := int64(4)
	_, err := manager.BindUserSession(context.Background(), bumpSessionIdentifier, 456, Authentication{
		UserID: 999, AuthMethods: "pwd", ACRLevel: record.ACRLevel1,
	}, false, &generation, "")

	require.ErrorContains(t, err, "refusing to bind user session")
	require.Error(t, stub.BodyErr)
	database.AssertNotCalled(t, "UpdateUserSession", mock.Anything, mock.Anything, mock.Anything)
	database.AssertNotCalled(t, "PromoteUserSessionLevel2Generation", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
}

// A new session records the password's instant beside auth_time, which a code entered after the
// password made the later of the two (#542).
func TestStartNewUserSession_RecordsThePasswordInstant(t *testing.T) {
	m := newStartSessionMocks(t)
	captured := m.expectPersistThroughCommit(123, nil)
	passwordAt := time.Now().UTC().Add(-3 * time.Minute)
	codeAt := passwordAt.Add(time.Minute)

	result, _, err := m.manager.StartNewUserSession(context.Background(), 7,
		Authentication{UserID: 123, AuthMethods: "pwd otp", ACRLevel: record.ACRLevel2Mandatory, AuthTime: &codeAt, Level1AuthTime: &passwordAt},
		0, nil, thisBrowser(), "192.168.1.50", nil, &record.Settings{})

	require.NoError(t, err)
	assert.Same(t, *captured, result)
	assert.True(t, result.AuthTime.Equal(codeAt))
	assert.True(t, result.Level1AuthTime.Equal(passwordAt))
}

// No session is created without the password's instant: it is what a removal of the authenticator
// lowers auth_time to, and there is nothing true to invent in its place.
func TestStartNewUserSession_RefusesAMissingPasswordInstant(t *testing.T) {
	at := time.Now().UTC()
	zero := time.Time{}

	for _, tc := range []struct {
		name             string
		passwordAuthTime *time.Time
	}{
		{"nil", nil},
		{"zero", &zero},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newStartSessionMocks(t)

			_, _, err := m.manager.StartNewUserSession(context.Background(), 7,
				Authentication{UserID: 123, AuthMethods: "pwd", ACRLevel: record.ACRLevel1, AuthTime: &at, Level1AuthTime: tc.passwordAuthTime},
				0, nil, thisBrowser(), "192.168.1.50", nil, &record.Settings{})

			require.Error(t, err)
			m.db.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
		})
	}
}

// A code from an authenticator removed since the ceremony checked it creates no session: the claim
// is asked again under the user's row, first in the transaction (#542).
func TestStartNewUserSession_AClaimThatNoLongerStandsCreatesNothing(t *testing.T) {
	m := newStartSessionMocks(t)
	at := time.Now().UTC()
	generation := int64(4)

	stub := datamocks.ExpectRunInTransaction(m.db, txSentinel)
	m.db.On("AcquireUserRow", mock.Anything, txSentinel, int64(123)).Return(nil).Once()
	m.db.On("GetUserByID", mock.Anything, txSentinel, int64(123)).Return(&record.User{ID: 123, Level2Generation: 5}, nil).Once()

	result, removed, err := m.manager.StartNewUserSession(context.Background(), 7,
		Authentication{
			UserID: 123, AuthMethods: "pwd otp", ACRLevel: record.ACRLevel2Mandatory, AuthTime: &at, Level1AuthTime: &at,
			Level2Evidence: signinmethods.Level2Evidence{Claimed: true, Generation: &generation},
		},
		0, &generation, thisBrowser(), "192.168.1.50", nil, &record.Settings{
			SignInMethodsLevel1: `["pwd"]`,
			SignInMethodsLevel2: `["otp"]`,
		})

	require.ErrorIs(t, err, signinmethods.ErrLevel2EvidenceStale)
	require.ErrorIs(t, stub.BodyErr, signinmethods.ErrLevel2EvidenceStale)
	assert.Nil(t, result)
	assert.Empty(t, removed)
	m.db.AssertNotCalled(t, "CreateUserSession", mock.Anything, mock.Anything, mock.Anything)
}

// StartNewUserSession stores the password entry's Keep me signed in answer on the new session row
// (#1107 decision 3).
func TestStartNewUserSession_RecordsKeepSignedIn(t *testing.T) {
	for _, tc := range []struct {
		name         string
		keepSignedIn bool
	}{
		{"ticked", true},
		{"unticked", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newStartSessionMocks(t)
			captured := m.expectPersistThroughCommit(123, nil)
			at := time.Now().UTC().Add(-time.Minute)

			result, _, err := m.manager.StartNewUserSession(context.Background(), 7,
				Authentication{
					UserID: 123, AuthMethods: "pwd", ACRLevel: record.ACRLevel1,
					AuthTime: &at, Level1AuthTime: &at, KeepSignedIn: tc.keepSignedIn,
				},
				0, nil, thisBrowser(), "192.168.1.50", nil, &record.Settings{})

			require.NoError(t, err)
			assert.Same(t, *captured, result)
			assert.Equal(t, tc.keepSignedIn, result.KeepSignedIn)
		})
	}
}

// A replacing bind writes the password entry's Keep me signed in answer over the reused session's
// stored answer in either direction; a non-replacing bind (single sign-on, step-up, or token
// refresh bump) leaves the session's stored answer untouched (#1107 decisions 3 and 5).
func TestBindUserSession_ReplaceWritesKeepSignedInAndNonReplaceLeavesIt(t *testing.T) {
	old := time.Date(2026, 10, 10, 6, 0, 0, 0, time.UTC)
	signedIn := time.Date(2026, 10, 10, 9, 0, 0, 0, time.UTC)

	for _, tc := range []struct {
		name            string
		initialKeep     bool
		incomingKeep    bool
		replace         bool
		wantKeepAfter   bool
		useBumpShortcut bool
	}{
		{"replace unticked -> ticked", false, true, true, true, false},
		{"replace ticked -> unticked", true, false, true, false, false},
		{"replace ticked -> ticked", true, true, true, true, false},
		{"replace unticked -> unticked", false, false, true, false, false},
		{"single sign-on leaves kept session kept", true, false, false, true, false},
		{"single sign-on leaves regular session regular even if incoming true", false, true, false, false, false},
		{"bump leaves kept session kept", true, false, false, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			manager := &Manager{database: database}

			session := bumpedSession()
			session.ACRLevel, session.AuthMethods, session.AuthTime, session.Level1AuthTime =
				record.ACRLevel1, "pwd", old, old
			session.KeepSignedIn = tc.initialKeep

			datamocks.ExpectRunInTransaction(database, txSentinel)
			if tc.replace {
				database.On("GetUserByIDForUpdate", mock.Anything, txSentinel, int64(123)).Return(&record.User{ID: 123}, nil).Once()
			}
			database.On("AcquireUserSessionRow", mock.Anything, txSentinel, bumpSessionIdentifier).Return(true, nil).Once()
			database.On("GetUserSessionBySessionIdentifier", mock.Anything, txSentinel, bumpSessionIdentifier).Return(session, nil).Once()
			database.On("UserSessionLoadClients", mock.Anything, txSentinel, session).Return(nil).Once()
			var writtenKeep bool
			database.On("UpdateUserSession", mock.Anything, txSentinel, mock.Anything).Return(nil).Once().
				Run(func(args mock.Arguments) {
					writtenKeep = args.Get(2).(*record.UserSession).KeepSignedIn
				})
			database.On("CreateUserSessionClient", mock.Anything, txSentinel, mock.Anything).Return(nil).Once()

			var (
				result *record.UserSession
				err    error
			)
			if tc.useBumpShortcut {
				result, err = manager.BumpUserSession(context.Background(), bumpSessionIdentifier, 456, "", "", "")
			} else {
				auth := Authentication{
					UserID: 123, AuthMethods: "pwd", ACRLevel: record.ACRLevel1,
					KeepSignedIn: tc.incomingKeep,
				}
				if tc.replace {
					auth.AuthTime = &signedIn
					auth.Level1AuthTime = &signedIn
				}
				result, err = manager.BindUserSession(context.Background(), bumpSessionIdentifier, 456, auth, tc.replace, nil, "")
			}

			require.NoError(t, err)
			require.NotNil(t, result)
			assert.Equal(t, tc.wantKeepAfter, writtenKeep)
			assert.Equal(t, tc.wantKeepAfter, result.KeepSignedIn)
		})
	}
}

// A reused-session bind that carries a captured OTP configuration generation promotes it inside
// the binding transaction, on the very same *sql.Tx as UpdateUserSession and the client write, so
// proof and generation commit or roll back together (#1172 decision 7). A nil generation leaves
// the column untouched, as does BumpUserSession.
func TestBindUserSession_PromotesOTPConfigGenerationOnTheBindingTransaction(t *testing.T) {
	fixedNow := time.Date(2026, 12, 13, 15, 0, 0, 0, time.UTC)
	old := fixedNow.Add(-2 * time.Hour)
	signedIn := fixedNow.Add(-time.Minute)
	captured := int64(4)
	zero := int64(0)

	for _, tc := range []struct {
		name               string
		replace            bool
		initialGeneration  int64
		incomingGeneration *int64
		wantPromoted       bool
		wantGeneration     int64
	}{
		{"step-up promotes captured generation on the binding transaction", false, 3, &captured, true, 4},
		{"replacing bind promotes captured generation on the binding transaction", true, 3, &captured, true, 4},
		{"captured zero generation still promotes when passed", false, 0, &zero, true, 0},
		{"ordinary non-promoting bind leaves generation untouched", false, 3, nil, false, 3},
		{"ordinary replacing bind without promotion leaves generation untouched", true, 3, nil, false, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			manager := &Manager{database: database, now: func() time.Time { return fixedNow }}

			session := bumpedSession()
			session.ID = 9
			session.ACRLevel, session.AuthMethods, session.AuthTime, session.Level1AuthTime =
				record.ACRLevel1, "pwd", old, old
			session.Level2Generation = tc.initialGeneration

			var order []string
			stub := datamocks.ExpectRunInTransaction(database, txSentinel)
			database.On("GetUserByIDForUpdate", mock.Anything, txSentinel, int64(123)).Return(&record.User{ID: 123}, nil).Once()
			database.On("AcquireUserSessionRow", mock.Anything, txSentinel, bumpSessionIdentifier).Return(true, nil).Once()
			database.On("GetUserSessionBySessionIdentifier", mock.Anything, txSentinel, bumpSessionIdentifier).Return(session, nil).Once()
			database.On("UserSessionLoadClients", mock.Anything, txSentinel, session).Return(nil).Once()
			database.On("UpdateUserSession", mock.Anything, txSentinel, session).Return(nil).Once().
				Run(func(mock.Arguments) { order = append(order, "update") })
			if tc.wantPromoted {
				database.On("PromoteUserSessionLevel2Generation", mock.Anything, txSentinel, int64(9), *tc.incomingGeneration).
					Return(nil).Once().
					Run(func(mock.Arguments) { order = append(order, "promote") })
			}
			database.On("CreateUserSessionClient", mock.Anything, txSentinel, mock.Anything).Return(nil).Once().
				Run(func(mock.Arguments) { order = append(order, "client") })

			auth := Authentication{
				UserID: 123, AuthMethods: "pwd otp", ACRLevel: record.ACRLevel2Optional,
				AuthTime: &signedIn,
			}
			if tc.replace {
				auth.Level1AuthTime = &signedIn
			}

			result, err := manager.BindUserSession(context.Background(), bumpSessionIdentifier, 456,
				auth, tc.replace, tc.incomingGeneration, "")

			require.NoError(t, err)
			require.NoError(t, stub.BodyErr)
			require.NotNil(t, result)
			assert.Equal(t, tc.wantGeneration, result.Level2Generation)
			assert.Equal(t, fixedNow, result.LastAccessed)
			if tc.wantPromoted {
				assert.Equal(t, []string{"update", "promote", "client"}, order)
			} else {
				assert.Equal(t, []string{"update", "client"}, order)
				database.AssertNotCalled(t, "PromoteUserSessionLevel2Generation", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
			}
			database.AssertExpectations(t)
		})
	}
}

// A conflict retry on the (session, client) key reruns promotion on the second attempt's
// transaction against a fresh session read, and returns the committed attempt's promoted session.
func TestBindUserSession_ConflictRetryPromotesOnTheCommittedTransaction(t *testing.T) {
	fixedNow := time.Date(2026, 12, 13, 15, 0, 0, 0, time.UTC)
	signedIn := fixedNow.Add(-time.Minute)
	captured := int64(4)
	tx1 := new(sql.Tx)
	tx2 := new(sql.Tx)

	database := datamocks.NewDatabase(t)
	manager := &Manager{database: database, now: func() time.Time { return fixedNow }}

	first := bumpedSession()
	first.ID = 9
	first.Level2Generation = 3
	second := bumpedSession(record.UserSessionClient{ID: 11, UserSessionID: 9, ClientID: 456, LastAccessed: fixedNow.Add(-time.Minute)})
	second.ID = 9
	second.Level2Generation = 3

	attempt1 := datamocks.ExpectRunInTransaction(database, tx1)
	attempt2 := datamocks.ExpectRunInTransaction(database, tx2)
	database.On("GetUserByIDForUpdate", mock.Anything, tx1, int64(123)).Return(&record.User{ID: 123}, nil).Once()
	database.On("AcquireUserSessionRow", mock.Anything, tx1, bumpSessionIdentifier).Return(true, nil).Once()
	database.On("GetUserSessionBySessionIdentifier", mock.Anything, tx1, bumpSessionIdentifier).Return(first, nil).Once()
	database.On("UserSessionLoadClients", mock.Anything, tx1, first).Return(nil).Once()
	database.On("UpdateUserSession", mock.Anything, tx1, first).Return(nil).Once()
	database.On("PromoteUserSessionLevel2Generation", mock.Anything, tx1, int64(9), int64(4)).Return(nil).Once()
	database.On("CreateUserSessionClient", mock.Anything, tx1, mock.Anything).Return(lostTheAssociationKey()).Once()

	database.On("GetUserByIDForUpdate", mock.Anything, tx2, int64(123)).Return(&record.User{ID: 123}, nil).Once()
	database.On("AcquireUserSessionRow", mock.Anything, tx2, bumpSessionIdentifier).Return(true, nil).Once()
	database.On("GetUserSessionBySessionIdentifier", mock.Anything, tx2, bumpSessionIdentifier).Return(second, nil).Once()
	database.On("UserSessionLoadClients", mock.Anything, tx2, second).Return(nil).Once()
	database.On("UpdateUserSession", mock.Anything, tx2, second).Return(nil).Once()
	database.On("PromoteUserSessionLevel2Generation", mock.Anything, tx2, int64(9), int64(4)).Return(nil).Once()
	database.On("UpdateUserSessionClient", mock.Anything, tx2, mock.MatchedBy(func(c *record.UserSessionClient) bool {
		return c.ID == 11 && c.ClientID == 456
	})).Return(nil).Once()

	result, err := manager.BindUserSession(context.Background(), bumpSessionIdentifier, 456, Authentication{
		UserID: 123, AuthMethods: "pwd otp", ACRLevel: record.ACRLevel2Optional, AuthTime: &signedIn,
	}, false, &captured, "")

	require.NoError(t, err)
	require.ErrorIs(t, attempt1.BodyErr, data.ErrUniqueViolation)
	require.NoError(t, attempt2.BodyErr)
	assert.Same(t, second, result)
	assert.EqualValues(t, 4, result.Level2Generation)
	database.AssertExpectations(t)
}

// A deadlock rerun executes promotion on the rerun's fresh read and transaction, returning the
// committed attempt's promoted session.
func TestBindUserSession_DeadlockRerunPromotesOnTheCommittedTransaction(t *testing.T) {
	fixedNow := time.Date(2026, 12, 13, 15, 0, 0, 0, time.UTC)
	signedIn := fixedNow.Add(-time.Minute)
	captured := int64(4)

	database := datamocks.NewDatabase(t)
	manager := &Manager{database: database, now: func() time.Time { return fixedNow }}

	first := bumpedSession()
	first.ID = 9
	first.Level2Generation = 3
	second := bumpedSession(record.UserSessionClient{ID: 11, UserSessionID: 9, ClientID: 456, LastAccessed: fixedNow.Add(-time.Minute)})
	second.ID = 9
	second.Level2Generation = 3

	stub := datamocks.ExpectRunInTransactionRerun(database, txSentinel)
	database.On("GetUserByIDForUpdate", mock.Anything, txSentinel, int64(123)).Return(&record.User{ID: 123}, nil).Twice()
	database.On("AcquireUserSessionRow", mock.Anything, txSentinel, bumpSessionIdentifier).Return(true, nil).Twice()
	database.On("GetUserSessionBySessionIdentifier", mock.Anything, txSentinel, bumpSessionIdentifier).Return(first, nil).Once()
	database.On("GetUserSessionBySessionIdentifier", mock.Anything, txSentinel, bumpSessionIdentifier).Return(second, nil).Once()
	database.On("UserSessionLoadClients", mock.Anything, txSentinel, first).Return(nil).Once()
	database.On("UserSessionLoadClients", mock.Anything, txSentinel, second).Return(nil).Once()
	database.On("UpdateUserSession", mock.Anything, txSentinel, first).Return(nil).Once()
	database.On("UpdateUserSession", mock.Anything, txSentinel, second).Return(nil).Once()
	database.On("PromoteUserSessionLevel2Generation", mock.Anything, txSentinel, int64(9), int64(4)).Return(nil).Twice()
	database.On("CreateUserSessionClient", mock.Anything, txSentinel, mock.Anything).Return(nil).Once()
	database.On("UpdateUserSessionClient", mock.Anything, txSentinel, mock.MatchedBy(func(c *record.UserSessionClient) bool {
		return c.ID == 11 && c.ClientID == 456
	})).Return(nil).Once()

	result, err := manager.BindUserSession(context.Background(), bumpSessionIdentifier, 456, Authentication{
		UserID: 123, AuthMethods: "pwd otp", ACRLevel: record.ACRLevel2Optional, AuthTime: &signedIn,
	}, false, &captured, "")

	require.NoError(t, err)
	require.NoError(t, stub.BodyErr)
	assert.Same(t, second, result)
	assert.EqualValues(t, 4, result.Level2Generation)
	database.AssertExpectations(t)
}

// A failed promotion or refused commit rolls back the whole bind, is not retried as a key
// conflict, and returns no session.
func TestBindUserSession_PromotionFailureOrRefusedCommitRollsBackAndReturnsNoSession(t *testing.T) {
	fixedNow := time.Date(2026, 12, 13, 15, 0, 0, 0, time.UTC)
	signedIn := fixedNow.Add(-time.Minute)
	captured := int64(4)
	boom := errs.New("promote failed")

	t.Run("promotion failure aborts the transaction without retrying", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		manager := &Manager{database: database, now: func() time.Time { return fixedNow }}

		session := bumpedSession()
		session.ID = 9
		session.Level2Generation = 3

		stub := datamocks.ExpectRunInTransaction(database, txSentinel)
		database.On("GetUserByIDForUpdate", mock.Anything, txSentinel, int64(123)).Return(&record.User{ID: 123}, nil).Once()
		database.On("AcquireUserSessionRow", mock.Anything, txSentinel, bumpSessionIdentifier).Return(true, nil).Once()
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, txSentinel, bumpSessionIdentifier).Return(session, nil).Once()
		database.On("UserSessionLoadClients", mock.Anything, txSentinel, session).Return(nil).Once()
		database.On("UpdateUserSession", mock.Anything, txSentinel, session).Return(nil).Once()
		database.On("PromoteUserSessionLevel2Generation", mock.Anything, txSentinel, int64(9), int64(4)).Return(boom).Once()

		result, err := manager.BindUserSession(context.Background(), bumpSessionIdentifier, 456, Authentication{
			UserID: 123, AuthMethods: "pwd otp", ACRLevel: record.ACRLevel2Optional, AuthTime: &signedIn,
		}, false, &captured, "")

		require.ErrorIs(t, err, boom)
		require.ErrorIs(t, stub.BodyErr, boom)
		assert.Nil(t, result)
		assert.EqualValues(t, 3, session.Level2Generation, "failed promotion must not mutate the in-memory generation")
		database.AssertNotCalled(t, "CreateUserSessionClient", mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "UpdateUserSessionClient", mock.Anything, mock.Anything, mock.Anything)
		database.AssertExpectations(t)
	})

	t.Run("refused commit returns no session", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		manager := &Manager{database: database, now: func() time.Time { return fixedNow }}

		session := bumpedSession()
		session.ID = 9
		session.Level2Generation = 3

		datamocks.ExpectRunInTransactionThenFail(database, txSentinel, boom)
		database.On("GetUserByIDForUpdate", mock.Anything, txSentinel, int64(123)).Return(&record.User{ID: 123}, nil).Once()
		database.On("AcquireUserSessionRow", mock.Anything, txSentinel, bumpSessionIdentifier).Return(true, nil).Once()
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, txSentinel, bumpSessionIdentifier).Return(session, nil).Once()
		database.On("UserSessionLoadClients", mock.Anything, txSentinel, session).Return(nil).Once()
		database.On("UpdateUserSession", mock.Anything, txSentinel, session).Return(nil).Once()
		database.On("PromoteUserSessionLevel2Generation", mock.Anything, txSentinel, int64(9), int64(4)).Return(nil).Once()
		database.On("CreateUserSessionClient", mock.Anything, txSentinel, mock.Anything).Return(nil).Once()

		result, err := manager.BindUserSession(context.Background(), bumpSessionIdentifier, 456, Authentication{
			UserID: 123, AuthMethods: "pwd otp", ACRLevel: record.ACRLevel2Optional, AuthTime: &signedIn,
		}, false, &captured, "")

		require.ErrorIs(t, err, boom)
		assert.Nil(t, result)
		database.AssertExpectations(t)
	})
}

// Marked-session step-up and fresh password replacement (#1172 decision 7):
// genuine OTP or recovery-code step-up replaces the remembered_browser marker with the real factor,
// advances auth_time while retaining password_auth_time and KeepSignedIn, promotes
// otp_config_generation, and clears the obsolete remembered_browser_management_id via
// ClearSessionAssociationTx under the owning user lock in the same transaction. Fresh password
// replacement replaces the whole proof (even downward to level1) and clears the obsolete link.
// Ordinary SSO reuse and BumpUserSession leave the marked session and association untouched.
func TestBindUserSession_MarkedSessionStepUpAndReplacement(t *testing.T) {
	const mgmtID = "0123456789abcdef0123456789abcdef"
	fixedNow := time.Date(2026, 12, 13, 16, 0, 0, 0, time.UTC)
	pwdAt := fixedNow.Add(-10 * time.Minute)
	factorAt := fixedNow.Add(-2 * time.Minute)
	newPwdAt := fixedNow.Add(-1 * time.Minute)
	gen := int64(4)

	markedSession := func() *record.UserSession {
		s := bumpedSession()
		s.ID = 9
		s.UserID = 123
		s.ACRLevel = record.ACRLevel2Optional
		s.AuthMethods = "pwd remembered_browser"
		s.AuthTime = pwdAt
		s.Level1AuthTime = pwdAt
		s.KeepSignedIn = true
		s.Level2Generation = 3
		s.RememberedBrowserManagementID = sql.NullString{String: mgmtID, Valid: true}
		return s
	}

	t.Run("OTP step-up over marked session replaces marker, keeps password instant, promotes generation and clears association in user->session lock order", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			targetACR record.ACRLevel
			wantACR   record.ACRLevel
		}{
			{"to mandatory level 2", record.ACRLevel2Mandatory, record.ACRLevel2Mandatory},
			{"at equal optional level 2", record.ACRLevel2Optional, record.ACRLevel2Optional},
		} {
			t.Run(tc.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				manager := &Manager{database: database, now: func() time.Time { return fixedNow }}
				session := markedSession()

				var order []string
				datamocks.ExpectRunInTransaction(database, txSentinel)
				database.On("GetUserByIDForUpdate", mock.Anything, txSentinel, int64(123)).
					Return(&record.User{ID: 123, Enabled: true, OTPEnabled: true, Level2Generation: gen}, nil).
					Run(func(mock.Arguments) { order = append(order, "user_lock") }).Once()
				database.On("AcquireUserSessionRow", mock.Anything, txSentinel, bumpSessionIdentifier).
					Return(true, nil).
					Run(func(mock.Arguments) { order = append(order, "session_lock") }).Once()
				database.On("GetUserSessionBySessionIdentifier", mock.Anything, txSentinel, bumpSessionIdentifier).
					Return(session, nil).Once()
				database.On("UserSessionLoadClients", mock.Anything, txSentinel, session).Return(nil).Once()
				database.On("UpdateUserSession", mock.Anything, txSentinel, mock.MatchedBy(func(s *record.UserSession) bool {
					return s.ACRLevel == tc.wantACR &&
						s.AuthMethods == "pwd otp" &&
						s.AuthTime.Equal(factorAt) &&
						s.Level1AuthTime.Equal(pwdAt) &&
						s.KeepSignedIn
				})).Return(nil).Run(func(mock.Arguments) { order = append(order, "update_session") }).Once()
				database.On("PromoteUserSessionLevel2Generation", mock.Anything, txSentinel, int64(9), gen).
					Return(nil).Run(func(mock.Arguments) { order = append(order, "promote_gen") }).Once()
				database.On("ClearUserSessionRememberedBrowserManagementID", mock.Anything, txSentinel, int64(9), int64(123)).
					Return(true, nil).Run(func(mock.Arguments) { order = append(order, "clear_assoc") }).Once()
				database.On("CreateUserSessionClient", mock.Anything, txSentinel, mock.Anything).Return(nil).Once()

				result, err := manager.BindUserSession(context.Background(), bumpSessionIdentifier, 456, Authentication{
					UserID:          123,
					AuthMethods:     "pwd otp",
					ACRLevel:        tc.targetACR,
					AuthTime:        &factorAt,
					AdoptedAuthTime: &pwdAt,
					Level2Evidence:  signinmethods.Level2Evidence{Claimed: true, Generation: &gen},
				}, false, &gen, "198.51.100.10")

				require.NoError(t, err)
				require.NotNil(t, result)
				assert.Equal(t, []string{"user_lock", "session_lock", "update_session", "promote_gen", "clear_assoc"}, order)
				assert.Equal(t, tc.wantACR, result.ACRLevel)
				assert.Equal(t, "pwd otp", result.AuthMethods)
				assert.True(t, result.AuthTime.Equal(factorAt))
				assert.True(t, result.Level1AuthTime.Equal(pwdAt))
				assert.True(t, result.KeepSignedIn)
				assert.Equal(t, gen, result.Level2Generation)
				assert.False(t, result.RememberedBrowserManagementID.Valid)
				database.AssertExpectations(t)
			})
		}
	})

	t.Run("recovery-code step-up over marked session works while authenticator is locked out and clears association", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		manager := &Manager{database: database, now: func() time.Time { return fixedNow }}
		session := markedSession()

		datamocks.ExpectRunInTransaction(database, txSentinel)
		database.On("GetUserByIDForUpdate", mock.Anything, txSentinel, int64(123)).
			Return(&record.User{
				ID:                     123,
				Enabled:                true,
				OTPEnabled:             true,
				OTPConsecutiveFailures: record.OTPConsecutiveFailureLimit,
				Level2Generation:       gen,
			}, nil).Once()
		database.On("AcquireUserSessionRow", mock.Anything, txSentinel, bumpSessionIdentifier).Return(true, nil).Once()
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, txSentinel, bumpSessionIdentifier).Return(session, nil).Once()
		database.On("UserSessionLoadClients", mock.Anything, txSentinel, session).Return(nil).Once()
		database.On("UpdateUserSession", mock.Anything, txSentinel, mock.MatchedBy(func(s *record.UserSession) bool {
			return s.ACRLevel == record.ACRLevel2Mandatory &&
				s.AuthMethods == "pwd recovery_code" &&
				s.AuthTime.Equal(factorAt) &&
				s.Level1AuthTime.Equal(pwdAt) &&
				s.KeepSignedIn
		})).Return(nil).Once()
		database.On("PromoteUserSessionLevel2Generation", mock.Anything, txSentinel, int64(9), gen).Return(nil).Once()
		database.On("ClearUserSessionRememberedBrowserManagementID", mock.Anything, txSentinel, int64(9), int64(123)).Return(true, nil).Once()
		database.On("CreateUserSessionClient", mock.Anything, txSentinel, mock.Anything).Return(nil).Once()

		result, err := manager.BindUserSession(context.Background(), bumpSessionIdentifier, 456, Authentication{
			UserID:          123,
			AuthMethods:     "pwd recovery_code",
			ACRLevel:        record.ACRLevel2Mandatory,
			AuthTime:        &factorAt,
			AdoptedAuthTime: &pwdAt,
			Level2Evidence:  signinmethods.Level2Evidence{Claimed: true, Generation: &gen},
		}, false, &gen, "198.51.100.11")

		require.NoError(t, err)
		require.NotNil(t, result)
		assert.Equal(t, "pwd recovery_code", result.AuthMethods)
		assert.Equal(t, record.ACRLevel2Mandatory, result.ACRLevel)
		assert.True(t, result.AuthTime.Equal(factorAt))
		assert.True(t, result.Level1AuthTime.Equal(pwdAt))
		assert.False(t, result.RememberedBrowserManagementID.Valid)
		database.AssertExpectations(t)
	})

	t.Run("fresh password replacement downward to level 1 replaces proof, instants, persistence and clears association", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		manager := &Manager{database: database, now: func() time.Time { return fixedNow }}
		session := markedSession()

		datamocks.ExpectRunInTransaction(database, txSentinel)
		database.On("GetUserByIDForUpdate", mock.Anything, txSentinel, int64(123)).
			Return(&record.User{ID: 123, Enabled: true, OTPEnabled: true, Level2Generation: gen}, nil).Once()
		database.On("AcquireUserSessionRow", mock.Anything, txSentinel, bumpSessionIdentifier).Return(true, nil).Once()
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, txSentinel, bumpSessionIdentifier).Return(session, nil).Once()
		database.On("UserSessionLoadClients", mock.Anything, txSentinel, session).Return(nil).Once()
		database.On("UpdateUserSession", mock.Anything, txSentinel, mock.MatchedBy(func(s *record.UserSession) bool {
			return s.ACRLevel == record.ACRLevel1 &&
				s.AuthMethods == "pwd" &&
				s.AuthTime.Equal(newPwdAt) &&
				s.Level1AuthTime.Equal(newPwdAt) &&
				!s.KeepSignedIn
		})).Return(nil).Once()
		database.On("ClearUserSessionRememberedBrowserManagementID", mock.Anything, txSentinel, int64(9), int64(123)).Return(true, nil).Once()
		database.On("CreateUserSessionClient", mock.Anything, txSentinel, mock.Anything).Return(nil).Once()

		result, err := manager.BindUserSession(context.Background(), bumpSessionIdentifier, 456, Authentication{
			UserID:         123,
			AuthMethods:    "pwd",
			ACRLevel:       record.ACRLevel1,
			AuthTime:       &newPwdAt,
			Level1AuthTime: &newPwdAt,
			KeepSignedIn:   false,
		}, true, nil, "198.51.100.12")

		require.NoError(t, err)
		require.NotNil(t, result)
		assert.Equal(t, record.ACRLevel1, result.ACRLevel)
		assert.Equal(t, "pwd", result.AuthMethods)
		assert.True(t, result.AuthTime.Equal(newPwdAt))
		assert.True(t, result.Level1AuthTime.Equal(newPwdAt))
		assert.False(t, result.KeepSignedIn)
		assert.False(t, result.RememberedBrowserManagementID.Valid)
		database.AssertNotCalled(t, "PromoteUserSessionLevel2Generation", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		database.AssertExpectations(t)
	})

	t.Run("ordinary level 1 SSO reuse and BumpUserSession preserve marked session proof and association", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			call func(m *Manager) (*record.UserSession, error)
		}{
			{
				name: "level 1 SSO reuse",
				call: func(m *Manager) (*record.UserSession, error) {
					return m.BindUserSession(context.Background(), bumpSessionIdentifier, 456, Authentication{
						UserID:          123,
						AuthMethods:     "pwd remembered_browser",
						ACRLevel:        record.ACRLevel1,
						AdoptedAuthTime: &pwdAt,
					}, false, nil, "198.51.100.13")
				},
			},
			{
				name: "refresh BumpUserSession",
				call: func(m *Manager) (*record.UserSession, error) {
					return m.BumpUserSession(context.Background(), bumpSessionIdentifier, 456, "", "", "")
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				manager := &Manager{database: database, now: func() time.Time { return fixedNow }}
				session := markedSession()

				datamocks.ExpectRunInTransaction(database, txSentinel)
				database.On("AcquireUserSessionRow", mock.Anything, txSentinel, bumpSessionIdentifier).Return(true, nil).Once()
				database.On("GetUserSessionBySessionIdentifier", mock.Anything, txSentinel, bumpSessionIdentifier).Return(session, nil).Once()
				database.On("UserSessionLoadClients", mock.Anything, txSentinel, session).Return(nil).Once()
				database.On("UpdateUserSession", mock.Anything, txSentinel, mock.MatchedBy(func(s *record.UserSession) bool {
					return s.ACRLevel == record.ACRLevel2Optional &&
						s.AuthMethods == "pwd remembered_browser" &&
						s.AuthTime.Equal(pwdAt) &&
						s.Level1AuthTime.Equal(pwdAt)
				})).Return(nil).Once()
				database.On("CreateUserSessionClient", mock.Anything, txSentinel, mock.Anything).Return(nil).Once()

				result, err := tc.call(manager)

				require.NoError(t, err)
				require.NotNil(t, result)
				assert.Equal(t, "pwd remembered_browser", result.AuthMethods)
				assert.Equal(t, record.ACRLevel2Optional, result.ACRLevel)
				assert.True(t, result.RememberedBrowserManagementID.Valid)
				assert.Equal(t, mgmtID, result.RememberedBrowserManagementID.String)
				database.AssertNotCalled(t, "GetUserByIDForUpdate", mock.Anything, mock.Anything, mock.Anything)
				database.AssertNotCalled(t, "ClearUserSessionRememberedBrowserManagementID", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
				database.AssertExpectations(t)
			})
		}
	})

	t.Run("clear failure aborts transaction without mutating in-memory association", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		manager := &Manager{database: database, now: func() time.Time { return fixedNow }}
		session := markedSession()
		clearBoom := errs.New("clear association failed")

		stub := datamocks.ExpectRunInTransaction(database, txSentinel)
		database.On("GetUserByIDForUpdate", mock.Anything, txSentinel, int64(123)).
			Return(&record.User{ID: 123, Enabled: true, OTPEnabled: true, Level2Generation: gen}, nil).Once()
		database.On("AcquireUserSessionRow", mock.Anything, txSentinel, bumpSessionIdentifier).Return(true, nil).Once()
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, txSentinel, bumpSessionIdentifier).Return(session, nil).Once()
		database.On("UserSessionLoadClients", mock.Anything, txSentinel, session).Return(nil).Once()
		database.On("UpdateUserSession", mock.Anything, txSentinel, session).Return(nil).Once()
		database.On("ClearUserSessionRememberedBrowserManagementID", mock.Anything, txSentinel, int64(9), int64(123)).Return(false, clearBoom).Once()

		result, err := manager.BindUserSession(context.Background(), bumpSessionIdentifier, 456, Authentication{
			UserID:         123,
			AuthMethods:    "pwd",
			ACRLevel:       record.ACRLevel1,
			AuthTime:       &newPwdAt,
			Level1AuthTime: &newPwdAt,
		}, true, nil, "")

		require.ErrorIs(t, err, clearBoom)
		require.ErrorIs(t, stub.BodyErr, clearBoom)
		assert.Nil(t, result)
		assert.True(t, session.RememberedBrowserManagementID.Valid)
		database.AssertNotCalled(t, "CreateUserSessionClient", mock.Anything, mock.Anything, mock.Anything)
		database.AssertExpectations(t)
	})

	t.Run("synthetic registry level-2 and standalone MFA proofs replace remembered_browser marker and clear association", func(t *testing.T) {
		reg, err := signinmethods.NewRegistry(
			signinmethods.Method{
				Protocol: signinmethods.Protocol{
					ID:          signinmethods.IDPassword,
					FactorKinds: signinmethods.FactorKnowledge,
					AMRValues:   []string{"pwd"},
				},
				Flow: signinmethods.Flow{
					AllowedLevels:      signinmethods.Level1,
					RequiresEnrollment: true,
					Held:               func(u *record.User) bool { return u != nil && u.PasswordHash != "" },
					Step:               signinmethods.Step{State: "level1_password", Path: "/auth/pwd"},
				},
			},
			signinmethods.Method{
				Protocol: signinmethods.Protocol{
					ID:          "webauthn",
					FactorKinds: signinmethods.FactorPossession,
					AMRValues:   []string{"hwk"},
				},
				Flow: signinmethods.Flow{
					AllowedLevels:      signinmethods.Level2,
					RequiresEnrollment: true,
					Held:               func(u *record.User) bool { return u != nil },
					Step:               signinmethods.Step{State: "level2_webauthn", Path: "/auth/webauthn"},
				},
			},
			signinmethods.Method{
				Protocol: signinmethods.Protocol{
					ID:                    "passkey",
					FactorKinds:           signinmethods.FactorPossession | signinmethods.FactorInherence,
					StandaloneMultiFactor: true,
					AMRValues:             []string{"hwk"},
				},
				Flow: signinmethods.Flow{
					AllowedLevels:      signinmethods.Level1,
					RequiresEnrollment: true,
					Held:               func(u *record.User) bool { return u != nil },
					Step:               signinmethods.Step{State: "level1_passkey", Path: "/auth/passkey"},
				},
			},
		)
		require.NoError(t, err)

		for _, tc := range []struct {
			name        string
			authMethods string
			wantMethods string
		}{
			{"registered level-2 method", "pwd webauthn", "pwd webauthn"},
			{"standalone multi-factor method", "passkey", "pwd passkey"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				manager := NewManager(database).WithNow(func() time.Time { return fixedNow }).WithRegistry(reg)
				session := markedSession()

				var order []string
				datamocks.ExpectRunInTransaction(database, txSentinel)
				database.On("GetUserByIDForUpdate", mock.Anything, txSentinel, int64(123)).
					Return(&record.User{ID: 123, Enabled: true, Level2Generation: gen}, nil).
					Run(func(mock.Arguments) { order = append(order, "user_lock") }).Once()
				database.On("AcquireUserSessionRow", mock.Anything, txSentinel, bumpSessionIdentifier).
					Return(true, nil).
					Run(func(mock.Arguments) { order = append(order, "session_lock") }).Once()
				database.On("GetUserSessionBySessionIdentifier", mock.Anything, txSentinel, bumpSessionIdentifier).
					Return(session, nil).Once()
				database.On("UserSessionLoadClients", mock.Anything, txSentinel, session).Return(nil).Once()
				database.On("UpdateUserSession", mock.Anything, txSentinel, mock.MatchedBy(func(s *record.UserSession) bool {
					return s.ACRLevel == record.ACRLevel2Optional &&
						s.AuthMethods == tc.wantMethods &&
						s.AuthTime.Equal(factorAt) &&
						s.Level1AuthTime.Equal(pwdAt) &&
						s.KeepSignedIn
				})).Return(nil).Run(func(mock.Arguments) { order = append(order, "update_session") }).Once()
				database.On("ClearUserSessionRememberedBrowserManagementID", mock.Anything, txSentinel, int64(9), int64(123)).
					Return(true, nil).Run(func(mock.Arguments) { order = append(order, "clear_assoc") }).Once()
				database.On("CreateUserSessionClient", mock.Anything, txSentinel, mock.Anything).Return(nil).Once()

				result, err := manager.BindUserSession(context.Background(), bumpSessionIdentifier, 456, Authentication{
					UserID:          123,
					AuthMethods:     tc.authMethods,
					ACRLevel:        record.ACRLevel2Optional,
					AuthTime:        &factorAt,
					AdoptedAuthTime: &pwdAt,
				}, false, nil, "198.51.100.14")

				require.NoError(t, err)
				require.NotNil(t, result)
				assert.Equal(t, []string{"user_lock", "session_lock", "update_session", "clear_assoc"}, order)
				assert.Equal(t, tc.wantMethods, result.AuthMethods)
				assert.False(t, result.RememberedBrowserManagementID.Valid)
				database.AssertExpectations(t)
			})
		}
	})

	t.Run("non-replacing bind with unregistered token does not strip marker or clear association", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		manager := NewManager(database).WithNow(func() time.Time { return fixedNow })
		session := markedSession()

		datamocks.ExpectRunInTransaction(database, txSentinel)
		database.On("AcquireUserSessionRow", mock.Anything, txSentinel, bumpSessionIdentifier).Return(true, nil).Once()
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, txSentinel, bumpSessionIdentifier).Return(session, nil).Once()
		database.On("UserSessionLoadClients", mock.Anything, txSentinel, session).Return(nil).Once()
		database.On("UpdateUserSession", mock.Anything, txSentinel, mock.MatchedBy(func(s *record.UserSession) bool {
			return s.AuthMethods == "pwd remembered_browser custom_unknown" &&
				s.RememberedBrowserManagementID.Valid &&
				s.RememberedBrowserManagementID.String == mgmtID
		})).Return(nil).Once()
		database.On("CreateUserSessionClient", mock.Anything, txSentinel, mock.Anything).Return(nil).Once()

		result, err := manager.BindUserSession(context.Background(), bumpSessionIdentifier, 456, Authentication{
			UserID:          123,
			AuthMethods:     "pwd custom_unknown",
			ACRLevel:        record.ACRLevel2Optional,
			AdoptedAuthTime: &pwdAt,
		}, false, nil, "198.51.100.15")

		require.NoError(t, err)
		require.NotNil(t, result)
		assert.Equal(t, "pwd remembered_browser custom_unknown", result.AuthMethods)
		assert.True(t, result.RememberedBrowserManagementID.Valid)
		database.AssertNotCalled(t, "GetUserByIDForUpdate", mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "ClearUserSessionRememberedBrowserManagementID", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		database.AssertExpectations(t)
	})
}

func TestStartAndBindUserSession_ActivePolicyLockedRecheck(t *testing.T) {
	reg, err := signinmethods.NewRegistry(
		signinmethods.Method{
			Protocol: signinmethods.Protocol{ID: signinmethods.IDPassword, FactorKinds: signinmethods.FactorKnowledge, AMRValues: []string{"pwd"}},
			Flow:     signinmethods.Flow{AllowedLevels: signinmethods.Level1, Step: signinmethods.Step{State: "level1_password", Path: "/auth/pwd"}},
		},
		signinmethods.Method{
			Protocol: signinmethods.Protocol{ID: signinmethods.IDOTP, FactorKinds: signinmethods.FactorPossession, AMRValues: []string{"otp"}},
			Flow: signinmethods.Flow{
				AllowedLevels: signinmethods.Level2,
				Held:          func(u *record.User) bool { return u != nil && u.OTPEnabled },
				Step:          signinmethods.Step{State: "level2_otp", Path: "/auth/otp"},
				SetupStep:     signinmethods.Step{State: "level2_otp", Path: "/auth/otp"},
			},
		},
		signinmethods.Method{
			Protocol: signinmethods.Protocol{ID: "security_key", FactorKinds: signinmethods.FactorPossession, AMRValues: []string{"hwk"}},
			Flow: signinmethods.Flow{
				AllowedLevels: signinmethods.Level2,
				Held:          func(u *record.User) bool { return u != nil && u.PhoneNumberVerified },
				Step:          signinmethods.Step{State: "level2_key", Path: "/auth/key"},
				SetupStep:     signinmethods.Step{State: "level2_key", Path: "/auth/key"},
			},
		},
	)
	require.NoError(t, err)

	keyOnly := signinmethods.LevelPolicy{
		Level1: []string{signinmethods.IDPassword},
		Level2: []string{"security_key"},
	}
	at := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	generation := int64(4)

	t.Run("StartNewUserSession rejects fresh disallowed otp under user row lock even when user holds security_key", func(t *testing.T) {
		m := newStartSessionMocks(t)
		m.manager.WithRegistry(reg)

		stub := datamocks.ExpectRunInTransaction(m.db, txSentinel)
		m.db.On("AcquireUserRow", mock.Anything, txSentinel, int64(123)).Return(nil).Once()
		m.db.On("GetUserByID", mock.Anything, txSentinel, int64(123)).
			Return(&record.User{ID: 123, OTPEnabled: true, PhoneNumberVerified: true, Level2Generation: 4}, nil).Once()

		res, removed, err := m.manager.StartNewUserSession(context.Background(), 7, Authentication{
			UserID:         123,
			AuthMethods:    "pwd otp",
			ACRLevel:       record.ACRLevel2Mandatory,
			AuthTime:       &at,
			Level1AuthTime: &at,
			Level2Evidence: signinmethods.Level2Evidence{
				Claimed:      true,
				Generation:   &generation,
				Policy:       &keyOnly,
				FreshMethods: []string{signinmethods.IDOTP},
			},
		}, 0, &generation, thisBrowser(), "192.168.1.50", nil, &record.Settings{
			SignInMethodsLevel1: `["pwd"]`,
			SignInMethodsLevel2: `["security_key"]`,
		})
		require.ErrorIs(t, err, signinmethods.ErrLevel2EvidenceStale)
		require.ErrorIs(t, stub.BodyErr, signinmethods.ErrLevel2EvidenceStale)
		assert.Nil(t, res)
		assert.Empty(t, removed)
		m.db.AssertNotCalled(t, "CreateUserSession", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("BindUserSession rejects fresh disallowed otp under user row lock before touching session", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		manager := NewManager(database).WithRegistry(reg)

		stub := datamocks.ExpectRunInTransaction(database, txSentinel)
		database.On("GetUserByIDForUpdate", mock.Anything, txSentinel, int64(123)).
			Return(&record.User{ID: 123, OTPEnabled: true, PhoneNumberVerified: true, Level2Generation: 4}, nil).Once()

		res, err := manager.BindUserSession(context.Background(), bumpSessionIdentifier, 456, Authentication{
			UserID:      123,
			AuthMethods: "pwd otp",
			ACRLevel:    record.ACRLevel2Mandatory,
			AuthTime:    &at,
			Level2Evidence: signinmethods.Level2Evidence{
				Claimed:      true,
				Generation:   &generation,
				Policy:       &keyOnly,
				FreshMethods: []string{signinmethods.IDOTP},
			},
		}, false, &generation, "198.51.100.15")
		require.ErrorIs(t, err, signinmethods.ErrLevel2EvidenceStale)
		require.ErrorIs(t, stub.BodyErr, signinmethods.ErrLevel2EvidenceStale)
		assert.Nil(t, res)
		database.AssertNotCalled(t, "AcquireUserSessionRow", mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "UpdateUserSession", mock.Anything, mock.Anything, mock.Anything)
	})
}
