package usersession

import (
	"context"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/otpcredential"
	"github.com/leodip/goiabada/authserver/internal/record"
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
	database.On("AcquireUserRow", mock.Anything, txSentinel, int64(123)).Return(nil).
		Run(func(mock.Arguments) { order = append(order, "user lock") }).Once()
	database.On("GetUserByID", mock.Anything, txSentinel, int64(123)).
		Return(&record.User{ID: 123, OTPEnabled: true, OTPConfigGeneration: 4}, nil).
		Run(func(mock.Arguments) { order = append(order, "user read") }).Once()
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
		OTPClaim: otpcredential.OTPClaim{Claimed: true, Generation: &generation},
	}, false, "")

	require.NoError(t, err)
	assert.Equal(t, []string{"user lock", "user read", "session lock", "session read"}, order)
}

// A code from an authenticator removed, or removed and replaced, since the ceremony checked it
// raises nothing: the session's row is not even taken (#542).
func TestBindUserSession_AClaimThatNoLongerStandsWritesNothing(t *testing.T) {
	for _, tc := range []struct {
		name string
		user *record.User
	}{
		{"the authenticator removed", &record.User{ID: 123, OTPConfigGeneration: 5}},
		{"the authenticator removed and another set up", &record.User{ID: 123, OTPEnabled: true, OTPConfigGeneration: 6}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			manager := &Manager{database: database}
			generation := int64(4)

			stub := datamocks.ExpectRunInTransaction(database, txSentinel)
			database.On("AcquireUserRow", mock.Anything, txSentinel, int64(123)).Return(nil).Once()
			database.On("GetUserByID", mock.Anything, txSentinel, int64(123)).Return(tc.user, nil).Once()

			result, err := manager.BindUserSession(context.Background(), bumpSessionIdentifier, 456, Authentication{
				UserID: 123, AuthMethods: "pwd otp", ACRLevel: record.ACRLevel2Mandatory,
				OTPClaim: otpcredential.OTPClaim{Claimed: true, Generation: &generation},
			}, false, "")

			require.ErrorIs(t, err, otpcredential.ErrAuthenticatorRemoved)
			require.ErrorIs(t, stub.BodyErr, otpcredential.ErrAuthenticatorRemoved)
			assert.Nil(t, result)
			database.AssertNotCalled(t, "AcquireUserSessionRow", mock.Anything, mock.Anything, mock.Anything)
			database.AssertNotCalled(t, "UpdateUserSession", mock.Anything, mock.Anything, mock.Anything)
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
	session.ACRLevel, session.AuthMethods, session.AuthTime, session.PasswordAuthTime =
		record.ACRLevel2Mandatory, "pwd otp", old, old
	signedIn := time.Date(2026, 10, 10, 9, 0, 0, 0, time.UTC)

	datamocks.ExpectRunInTransaction(database, txSentinel)
	database.On("AcquireUserSessionRow", mock.Anything, txSentinel, bumpSessionIdentifier).Return(true, nil).Once()
	database.On("GetUserSessionBySessionIdentifier", mock.Anything, txSentinel, bumpSessionIdentifier).Return(session, nil).Once()
	database.On("UserSessionLoadClients", mock.Anything, txSentinel, session).Return(nil).Once()
	database.On("UpdateUserSession", mock.Anything, txSentinel, mock.MatchedBy(func(s *record.UserSession) bool {
		return s.ACRLevel == record.ACRLevel1 && s.AuthMethods == "pwd" &&
			s.AuthTime.Equal(signedIn) && s.PasswordAuthTime.Equal(signedIn)
	})).Return(nil).Once()
	database.On("CreateUserSessionClient", mock.Anything, txSentinel, mock.Anything).Return(nil).Once()

	result, err := manager.BindUserSession(context.Background(), bumpSessionIdentifier, 456, Authentication{
		UserID: 123, AuthMethods: "pwd", ACRLevel: record.ACRLevel1, AuthTime: &signedIn, PasswordAuthTime: &signedIn,
	}, true, "")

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
	session.AuthTime, session.PasswordAuthTime = passwordAt, passwordAt
	codeAt := time.Date(2026, 10, 10, 9, 0, 0, 0, time.UTC)

	datamocks.ExpectRunInTransaction(database, txSentinel)
	database.On("AcquireUserSessionRow", mock.Anything, txSentinel, bumpSessionIdentifier).Return(true, nil).Once()
	database.On("GetUserSessionBySessionIdentifier", mock.Anything, txSentinel, bumpSessionIdentifier).Return(session, nil).Once()
	database.On("UserSessionLoadClients", mock.Anything, txSentinel, session).Return(nil).Once()
	database.On("UpdateUserSession", mock.Anything, txSentinel, mock.MatchedBy(func(s *record.UserSession) bool {
		return s.AuthMethods == "pwd otp" && s.AuthTime.Equal(codeAt) && s.PasswordAuthTime.Equal(passwordAt)
	})).Return(nil).Once()
	database.On("CreateUserSessionClient", mock.Anything, txSentinel, mock.Anything).Return(nil).Once()

	_, err := manager.BindUserSession(context.Background(), bumpSessionIdentifier, 456, Authentication{
		AuthMethods: "pwd otp", ACRLevel: record.ACRLevel2Optional, AuthTime: &codeAt,
	}, false, "")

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
				UserID: 123, AuthMethods: "pwd", ACRLevel: record.ACRLevel1, AuthTime: &signedIn, PasswordAuthTime: tc.passwordAuthTime,
			}, true, "")

			require.ErrorContains(t, err, "no password instant captured")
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

	_, err := manager.BindUserSession(context.Background(), bumpSessionIdentifier, 456, Authentication{
		UserID: 999, AuthMethods: "pwd", ACRLevel: record.ACRLevel1,
	}, false, "")

	require.ErrorContains(t, err, "refusing to bind user session")
	require.Error(t, stub.BodyErr)
	database.AssertNotCalled(t, "UpdateUserSession", mock.Anything, mock.Anything, mock.Anything)
}

// A new session records the password's instant beside auth_time, which a code entered after the
// password made the later of the two (#542).
func TestStartNewUserSession_RecordsThePasswordInstant(t *testing.T) {
	m := newStartSessionMocks(t)
	captured := m.expectPersistThroughCommit(123, nil)
	passwordAt := time.Now().UTC().Add(-3 * time.Minute)
	codeAt := passwordAt.Add(time.Minute)

	result, _, err := m.manager.StartNewUserSession(context.Background(), 7,
		Authentication{UserID: 123, AuthMethods: "pwd otp", ACRLevel: record.ACRLevel2Mandatory, AuthTime: &codeAt, PasswordAuthTime: &passwordAt},
		0, nil, thisBrowser(), "192.168.1.50", nil, &record.Settings{})

	require.NoError(t, err)
	assert.Same(t, *captured, result)
	assert.True(t, result.AuthTime.Equal(codeAt))
	assert.True(t, result.PasswordAuthTime.Equal(passwordAt))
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
				Authentication{UserID: 123, AuthMethods: "pwd", ACRLevel: record.ACRLevel1, AuthTime: &at, PasswordAuthTime: tc.passwordAuthTime},
				0, nil, thisBrowser(), "192.168.1.50", nil, &record.Settings{})

			require.ErrorContains(t, err, "no password instant captured")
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
	m.db.On("GetUserByID", mock.Anything, txSentinel, int64(123)).Return(&record.User{ID: 123, OTPConfigGeneration: 5}, nil).Once()

	result, removed, err := m.manager.StartNewUserSession(context.Background(), 7,
		Authentication{
			UserID: 123, AuthMethods: "pwd otp", ACRLevel: record.ACRLevel2Mandatory, AuthTime: &at, PasswordAuthTime: &at,
			OTPClaim: otpcredential.OTPClaim{Claimed: true, Generation: &generation},
		},
		0, &generation, thisBrowser(), "192.168.1.50", nil, &record.Settings{})

	require.ErrorIs(t, err, otpcredential.ErrAuthenticatorRemoved)
	require.ErrorIs(t, stub.BodyErr, otpcredential.ErrAuthenticatorRemoved)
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
					AuthTime: &at, PasswordAuthTime: &at, KeepSignedIn: tc.keepSignedIn,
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
			session.ACRLevel, session.AuthMethods, session.AuthTime, session.PasswordAuthTime =
				record.ACRLevel1, "pwd", old, old
			session.KeepSignedIn = tc.initialKeep

			datamocks.ExpectRunInTransaction(database, txSentinel)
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
					auth.PasswordAuthTime = &signedIn
				}
				result, err = manager.BindUserSession(context.Background(), bumpSessionIdentifier, 456, auth, tc.replace, "")
			}

			require.NoError(t, err)
			require.NotNil(t, result)
			assert.Equal(t, tc.wantKeepAfter, writtenKeep)
			assert.Equal(t, tc.wantKeepAfter, result.KeepSignedIn)
		})
	}
}
