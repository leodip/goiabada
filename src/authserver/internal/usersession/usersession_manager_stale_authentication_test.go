package usersession

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// The ordering rule of the reuse arm (#538): a bind whose credential was accepted before the
// session's current auth_time writes nothing. These cases pin the two orderings the issue names,
// at the transaction the bind runs in, against the row the transaction locked.
//
// WITHOUT THE ORDERING RULE. The two writes were already one transaction (#542), so the wrong
// result each ordering produced before #538 was not a torn write but the wrong winner: the bump
// raised the session to the older step-up's level, or a prompt=login replaced it with an
// authentication earlier than the one it held. Without the rule both binds succeed and the
// session ends up describing the older sign-in, which is what these tests fail on before the fix.

// A step-up completing after a newer prompt=login wrote the session is refused: the session keeps
// the newer sign-in's level and methods, and the older step-up answers ErrStaleAuthentication
// rather than raising level 2 and "pwd otp" over what the newer authentication set. This is the
// issue's second ordering, at the write itself.
func TestBindUserSession_AnOlderStepUpDoesNotRaiseTheSessionOverANewerSignIn(t *testing.T) {
	database := datamocks.NewDatabase(t)
	manager := &Manager{database: database}

	newer := time.Date(2026, 10, 10, 9, 0, 0, 0, time.UTC)
	older := newer.Add(-2 * time.Minute)

	// The row the transaction locked already describes the newer sign-in.
	session := bumpedSession()
	session.ACRLevel, session.AuthMethods, session.AuthTime, session.Level1AuthTime =
		record.ACRLevel1, "pwd", newer, newer

	datamocks.ExpectRunInTransaction(database, txSentinel)
	database.On("GetUserByIDForUpdate", mock.Anything, txSentinel, int64(123)).Return(&record.User{ID: 123}, nil).Once()
	database.On("AcquireUserSessionRow", mock.Anything, txSentinel, bumpSessionIdentifier).Return(true, nil).Once()
	database.On("GetUserSessionBySessionIdentifier", mock.Anything, txSentinel, bumpSessionIdentifier).Return(session, nil).Once()

	// The step-up ceremony accepted its code before the newer sign-in's password.
	olderInstant := older
	captured := int64(4)
	result, err := manager.BindUserSession(context.Background(), bumpSessionIdentifier, 456, Authentication{
		UserID: 123, AuthMethods: "pwd otp", ACRLevel: record.ACRLevel2Mandatory,
		AuthTime: &olderInstant,
	}, false, &captured, "")

	require.ErrorIs(t, err, ErrStaleAuthentication)
	assert.Nil(t, result)

	// Nothing was written: the session row, its clients, its OTP generation and none of the writes ran.
	database.AssertNotCalled(t, "UserSessionLoadClients", mock.Anything, mock.Anything, mock.Anything)
	database.AssertNotCalled(t, "UpdateUserSession", mock.Anything, mock.Anything, mock.Anything)
	database.AssertNotCalled(t, "PromoteUserSessionLevel2Generation", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	database.AssertNotCalled(t, "CreateUserSessionClient", mock.Anything, mock.Anything, mock.Anything)
	database.AssertNotCalled(t, "UpdateUserSessionClient", mock.Anything, mock.Anything, mock.Anything)
}

// A prompt=login whose password was accepted before a newer sign-in is refused too: replace is
// the arm that writes the sign-in's level and methods over the session, and an older sign-in
// must not do that over a newer one. This is the issue's first ordering, the step-up Tab B won
// being the thing Tab A's replace would have lost.
func TestBindUserSession_AnOlderReplaceDoesNotWriteOverANewerSignIn(t *testing.T) {
	database := datamocks.NewDatabase(t)
	manager := &Manager{database: database}

	newer := time.Date(2026, 10, 10, 9, 0, 0, 0, time.UTC)
	older := newer.Add(-2 * time.Minute)

	session := bumpedSession()
	session.ACRLevel, session.AuthMethods, session.AuthTime, session.Level1AuthTime =
		record.ACRLevel2Mandatory, "pwd otp", newer, newer
	session.KeepSignedIn = true

	datamocks.ExpectRunInTransaction(database, txSentinel)
	database.On("GetUserByIDForUpdate", mock.Anything, txSentinel, int64(123)).Return(&record.User{ID: 123}, nil).Once()
	database.On("AcquireUserSessionRow", mock.Anything, txSentinel, bumpSessionIdentifier).Return(true, nil).Once()
	database.On("GetUserSessionBySessionIdentifier", mock.Anything, txSentinel, bumpSessionIdentifier).Return(session, nil).Once()

	olderInstant := older
	captured := int64(4)
	result, err := manager.BindUserSession(context.Background(), bumpSessionIdentifier, 456, Authentication{
		UserID: 123, AuthMethods: "pwd", ACRLevel: record.ACRLevel1,
		AuthTime: &olderInstant, Level1AuthTime: &olderInstant, KeepSignedIn: false,
	}, true, &captured, "")

	require.ErrorIs(t, err, ErrStaleAuthentication)
	assert.Nil(t, result)
	assert.True(t, session.KeepSignedIn, "the newer sign-in's KeepSignedIn stands untouched")

	database.AssertNotCalled(t, "UserSessionLoadClients", mock.Anything, mock.Anything, mock.Anything)
	database.AssertNotCalled(t, "UpdateUserSession", mock.Anything, mock.Anything, mock.Anything)
	database.AssertNotCalled(t, "PromoteUserSessionLevel2Generation", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	database.AssertNotCalled(t, "CreateUserSessionClient", mock.Anything, mock.Anything, mock.Anything)
	database.AssertNotCalled(t, "UpdateUserSessionClient", mock.Anything, mock.Anything, mock.Anything)
}

// The newer authentication of each pair takes the session: the ordering refuses the older one
// only, so the write the newer sign-in makes still happens, whichever arm it arrives on. A bind
// whose instant is exactly the session's own auth_time is current, not stale: that is the sign-in
// the session already describes, binding again, and refusing it would turn that sign-in away from
// its own session.
func TestBindUserSession_ANewerSignInStillBindsAndAnEqualInstantIsCurrent(t *testing.T) {
	older := time.Date(2026, 10, 10, 9, 0, 0, 0, time.UTC)
	newer := older.Add(2 * time.Minute)

	for _, tc := range []struct {
		name      string
		instant   time.Time
		replace   bool
		methods   string
		level     record.ACRLevel
		wantLevel record.ACRLevel
	}{
		{"a newer step-up raises the session", newer, false, "pwd otp", record.ACRLevel2Mandatory, record.ACRLevel2Mandatory},
		{"a newer replace writes its own authentication", newer, true, "pwd", record.ACRLevel1, record.ACRLevel1},
		{"an equal instant is current, not stale", older, false, "pwd", record.ACRLevel1, record.ACRLevel1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			manager := &Manager{database: database}

			session := bumpedSession()
			session.ACRLevel, session.AuthMethods, session.AuthTime, session.Level1AuthTime =
				record.ACRLevel1, "pwd", older, older

			datamocks.ExpectRunInTransaction(database, txSentinel)
			if tc.replace || signinmethods.Default().ProofCompletesLevel2(tc.methods) {
				database.On("GetUserByIDForUpdate", mock.Anything, txSentinel, int64(123)).Return(&record.User{ID: 123}, nil).Once()
			}
			database.On("AcquireUserSessionRow", mock.Anything, txSentinel, bumpSessionIdentifier).Return(true, nil).Once()
			database.On("GetUserSessionBySessionIdentifier", mock.Anything, txSentinel, bumpSessionIdentifier).Return(session, nil).Once()
			database.On("UserSessionLoadClients", mock.Anything, txSentinel, session).Return(nil).Once()
			database.On("UpdateUserSession", mock.Anything, txSentinel, session).Return(nil).Once()
			database.On("CreateUserSessionClient", mock.Anything, txSentinel, mock.Anything).Return(nil).Once()

			instant := tc.instant
			auth := Authentication{
				UserID: 123, AuthMethods: tc.methods, ACRLevel: tc.level,
				AuthTime: &instant,
			}
			if tc.replace {
				auth.Level1AuthTime = &instant
			}

			result, err := manager.BindUserSession(context.Background(), bumpSessionIdentifier, 456, auth, tc.replace, nil, "")

			require.NoError(t, err)
			require.NotNil(t, result)
			assert.Equal(t, tc.wantLevel, result.ACRLevel)
			assert.Equal(t, tc.instant, result.AuthTime)
			database.AssertExpectations(t)
		})
	}
}

// A session with no auth_time yet -- a legacy row, or one no bind has stamped -- has no newer
// authentication for an arriving sign-in to be older than: the first bind that carries an instant
// takes it, however old the instant is. And a bump that carries neither an instant nor an adopted
// one -- the token endpoint's, or prompt=none's -- claims no authentication and cannot be stale:
// it writes neither auth_time nor the level of a ceremony that authenticated nothing. An SSO
// bind, which carries the instant its ceremony adopted, is the test below.
func TestBindUserSession_NoAuthTimeTakesAnyInstantAndACarrylessBumpIsNeverStale(t *testing.T) {
	staleInstant := time.Date(2026, 10, 10, 6, 0, 0, 0, time.UTC)

	for _, tc := range []struct {
		name string
		auth Authentication
	}{
		{"a legacy row with no auth_time takes any instant",
			Authentication{UserID: 123, AuthMethods: "pwd otp", ACRLevel: record.ACRLevel2Mandatory, AuthTime: &staleInstant}},
		{"a carryless bump that adopted nothing is never stale",
			Authentication{UserID: 123, AuthMethods: "pwd", ACRLevel: record.ACRLevel1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			manager := &Manager{database: database}

			// The row has zero auth_time: never stamped.
			session := bumpedSession()
			require.True(t, session.AuthTime.IsZero())

			datamocks.ExpectRunInTransaction(database, txSentinel)
			if signinmethods.Default().ProofCompletesLevel2(tc.auth.AuthMethods) {
				database.On("GetUserByIDForUpdate", mock.Anything, txSentinel, int64(123)).Return(&record.User{ID: 123}, nil).Once()
			}
			database.On("AcquireUserSessionRow", mock.Anything, txSentinel, bumpSessionIdentifier).Return(true, nil).Once()
			database.On("GetUserSessionBySessionIdentifier", mock.Anything, txSentinel, bumpSessionIdentifier).Return(session, nil).Once()
			database.On("UserSessionLoadClients", mock.Anything, txSentinel, session).Return(nil).Once()
			database.On("UpdateUserSession", mock.Anything, txSentinel, session).Return(nil).Once()
			database.On("CreateUserSessionClient", mock.Anything, txSentinel, mock.Anything).Return(nil).Once()

			result, err := manager.BindUserSession(context.Background(), bumpSessionIdentifier, 456, tc.auth, false, nil, "")

			require.NoError(t, err)
			require.NotNil(t, result)
			database.AssertExpectations(t)
		})
	}
}

// The adopted instant of #538's SSO case. A bind whose ceremony adopted the session compares the
// auth_time it adopted with the row the transaction locks, so a session a newer sign-in has
// reached since the adoption is not one the ceremony may still write: merging its adopted methods
// back would raise the session with an authentication older than the one it holds now, and the
// bind answers ErrStaleAuthentication and writes nothing. A session that still holds the adopted
// instant is exactly what the ceremony was built on, so the bind takes it and, entering no
// credential of its own, leaves auth_time where the row had it.
//
// The comparison runs whenever the adopted instant is set, so an SSO ceremony that then stepped up
// is refused on a moved session even though its own code is newer than the row's auth_time: the
// methods it would merge beside that code came from the session it adopted. And a legacy row
// adopted with no auth_time still holds that zero, so it takes the bind.
func TestBindUserSession_AnSSOBindWhoseSessionMovedIsRefused(t *testing.T) {
	adopted := time.Date(2026, 10, 10, 9, 0, 0, 0, time.UTC)
	moved := adopted.Add(2 * time.Minute)
	steppedUp := moved.Add(time.Minute)

	for _, tc := range []struct {
		name            string
		sessionAuthTime time.Time
		adopted         time.Time
		ownInstant      *time.Time
		wantStale       bool
	}{
		{"a session a newer sign-in has reached refuses the SSO bind", moved, adopted, nil, true},
		{"a session that still holds the adopted instant takes the SSO bind", adopted, adopted, nil, false},
		{"an SSO ceremony that stepped up is refused on a moved session, its newer code notwithstanding", moved, adopted, &steppedUp, true},
		{"a legacy row adopted with no auth_time takes the SSO bind", time.Time{}, time.Time{}, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			manager := &Manager{database: database}

			session := bumpedSession()
			session.ACRLevel, session.AuthMethods, session.AuthTime, session.Level1AuthTime =
				record.ACRLevel1, "pwd", tc.sessionAuthTime, tc.sessionAuthTime

			datamocks.ExpectRunInTransaction(database, txSentinel)
			database.On("GetUserByIDForUpdate", mock.Anything, txSentinel, int64(123)).Return(&record.User{ID: 123}, nil).Once()
			database.On("AcquireUserSessionRow", mock.Anything, txSentinel, bumpSessionIdentifier).Return(true, nil).Once()
			database.On("GetUserSessionBySessionIdentifier", mock.Anything, txSentinel, bumpSessionIdentifier).Return(session, nil).Once()

			if !tc.wantStale {
				database.On("UserSessionLoadClients", mock.Anything, txSentinel, session).Return(nil).Once()
				database.On("UpdateUserSession", mock.Anything, txSentinel, session).Return(nil).Once()
				database.On("CreateUserSessionClient", mock.Anything, txSentinel, mock.Anything).Return(nil).Once()
			}

			// The SSO bind: the methods and level its ceremony adopted from the session, and the
			// instant it adopted them at, with the instant of a code it entered when it stepped up.
			adoptedInstant := tc.adopted
			var promote *int64
			if tc.wantStale {
				gen := int64(4)
				promote = &gen
			}
			result, err := manager.BindUserSession(context.Background(), bumpSessionIdentifier, 456,
				Authentication{UserID: 123, AuthMethods: "pwd otp", ACRLevel: record.ACRLevel2Mandatory,
					AuthTime: tc.ownInstant, AdoptedAuthTime: &adoptedInstant}, false, promote, "")

			if tc.wantStale {
				require.ErrorIs(t, err, ErrStaleAuthentication)
				assert.Nil(t, result)
				database.AssertNotCalled(t, "UserSessionLoadClients", mock.Anything, mock.Anything, mock.Anything)
				database.AssertNotCalled(t, "UpdateUserSession", mock.Anything, mock.Anything, mock.Anything)
				database.AssertNotCalled(t, "PromoteUserSessionLevel2Generation", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
				database.AssertNotCalled(t, "CreateUserSessionClient", mock.Anything, mock.Anything, mock.Anything)
				database.AssertNotCalled(t, "UpdateUserSessionClient", mock.Anything, mock.Anything, mock.Anything)
			} else {
				require.NoError(t, err)
				require.NotNil(t, result)
				assert.Truef(t, result.AuthTime.Equal(tc.sessionAuthTime),
					"a bind that entered no credential leaves auth_time where the row had it: %v", result.AuthTime)
				database.AssertExpectations(t)
			}
		})
	}
}

// A ceremony's instants and the row it wrote are equal at the auth_time column's precision, a
// microsecond, and never exactly: the ceremony carries the clock's nanoseconds, and the row what
// the engine kept, truncated or rounded. And a ceremony that adopted the session and then entered a
// code moved auth_time to that code with its own first bind, so its second bind, a reload of
// /auth/completed after a step that failed once the bind had committed, finds its own instant there
// rather than the adopted one. Both are the authentication the session already describes, and
// neither is stale; an instant a microsecond away, or one belonging to someone else, still is.
func TestStaleAuthentication_TheCeremonysOwnInstantAtTheColumnsPrecision(t *testing.T) {
	adopted := time.Date(2026, 10, 10, 9, 0, 0, 0, time.UTC)
	// A code instant with nanoseconds the column does not keep.
	code := adopted.Add(time.Minute + 1600*time.Nanosecond)
	truncated := code.Truncate(time.Microsecond)
	roundedUp := truncated.Add(time.Microsecond)
	someoneElse := code.Add(time.Minute)

	ptr := func(at time.Time) *time.Time { return &at }

	for _, tc := range []struct {
		name        string
		row         time.Time
		rowPassword time.Time
		adopted     *time.Time
		own         *time.Time
		ownPassword *time.Time
		wantStale   bool
	}{
		{"an SSO step-up binds again over its own first bind, truncated", truncated, time.Time{}, ptr(adopted), ptr(code), nil, false},
		{"an SSO step-up binds again over its own first bind, rounded up", roundedUp, time.Time{}, ptr(adopted), ptr(code), nil, false},
		{"an SSO step-up whose row moved to another sign-in is refused", someoneElse, time.Time{}, ptr(adopted), ptr(code), nil, true},
		{"a credential's retry over the row it truncated is current", truncated, time.Time{}, nil, ptr(code), nil, false},
		{"a credential's retry over the row it rounded up is current", roundedUp, time.Time{}, nil, ptr(code), nil, false},
		{"a credential a microsecond older than the row is refused", code.Add(time.Microsecond), time.Time{}, nil, ptr(code), nil, true},
		{"an adopted instant read back from the row matches it", adopted, time.Time{}, ptr(adopted), nil, nil, false},
		{"an older password with a later second factor is refused", adopted.Add(30 * time.Second), adopted.Add(30 * time.Second), nil, ptr(code), ptr(adopted), true},
		{"a password retry over the row it truncated is current", code, truncated, nil, ptr(code), ptr(code), false},
		{"a password retry over the row it rounded up is current", code, roundedUp, nil, ptr(code), ptr(code), false},
		{"a password a microsecond older than the row is refused even with a newer second factor", code, code.Add(time.Microsecond), nil, ptr(someoneElse), ptr(code), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			session := bumpedSession()
			session.AuthTime = tc.row
			session.Level1AuthTime = tc.rowPassword

			stale := staleAuthentication(session, Authentication{
				AuthTime:        tc.own,
				Level1AuthTime:  tc.ownPassword,
				AdoptedAuthTime: tc.adopted,
			})

			assert.Equal(t, tc.wantStale, stale)
		})
	}
}

// AuthenticationIsStale is the ordering rule asked of the session row as it is now, with no lock
// and no write, which /auth/completed asks before it rotates the browser session's identifier. A
// session that is gone is answered as the bind answers it, before anything is rotated for it, and a
// failed read is returned rather than read as either answer.
func TestAuthenticationIsStale_AsksTheRuleOfTheRowAsItIsNow(t *testing.T) {
	adopted := time.Date(2026, 10, 10, 9, 0, 0, 0, time.UTC)
	moved := adopted.Add(2 * time.Minute)
	readFailure := errors.New("read failed")

	for _, tc := range []struct {
		name      string
		row       *record.UserSession
		readErr   error
		wantStale bool
		wantErr   error
	}{
		{"a row a newer sign-in has reached is stale", &record.UserSession{UserID: 123, AuthTime: moved}, nil, true, nil},
		{"a row that still holds the adopted instant is not", &record.UserSession{UserID: 123, AuthTime: adopted}, nil, false, nil},
		{"a session that is gone is answered as gone", nil, nil, false, ErrSessionGone},
		{"a failed read is returned", nil, readFailure, false, readFailure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			manager := &Manager{database: database}

			database.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), bumpSessionIdentifier).
				Return(tc.row, tc.readErr).Once()

			adoptedInstant := adopted
			stale, err := manager.AuthenticationIsStale(context.Background(), bumpSessionIdentifier,
				Authentication{UserID: 123, AuthMethods: "pwd otp", AdoptedAuthTime: &adoptedInstant})

			require.ErrorIs(t, err, tc.wantErr)
			assert.Equal(t, tc.wantStale, stale)

			// It writes nothing and locks nothing.
			database.AssertNotCalled(t, "AcquireUserSessionRow", mock.Anything, mock.Anything, mock.Anything)
			database.AssertNotCalled(t, "UpdateUserSession", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

// A stale step-up or stale fresh-password replacement against a marked session refuses the bind
// and never clears the newer session's remembered_browser_management_id (#538, #1172 decision 7).
func TestBindUserSession_StaleBindDoesNotClearMarkedSessionAssociation(t *testing.T) {
	const mgmtID = "fedcba9876543210fedcba9876543210"
	newer := time.Date(2026, 12, 13, 16, 0, 0, 0, time.UTC)
	older := newer.Add(-2 * time.Minute)

	for _, tc := range []struct {
		name    string
		replace bool
		auth    Authentication
	}{
		{
			name:    "stale OTP step-up",
			replace: false,
			auth: Authentication{
				UserID: 123, AuthMethods: "pwd otp", ACRLevel: record.ACRLevel2Mandatory,
				AuthTime: &older,
			},
		},
		{
			name:    "stale fresh password replace",
			replace: true,
			auth: Authentication{
				UserID: 123, AuthMethods: "pwd", ACRLevel: record.ACRLevel1,
				AuthTime: &older, Level1AuthTime: &older,
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			manager := &Manager{database: database}

			session := bumpedSession()
			session.ID = 9
			session.UserID = 123
			session.ACRLevel = record.ACRLevel2Optional
			session.AuthMethods = "pwd remembered_browser"
			session.AuthTime = newer
			session.Level1AuthTime = newer
			session.RememberedBrowserManagementID = sql.NullString{String: mgmtID, Valid: true}

			datamocks.ExpectRunInTransaction(database, txSentinel)
			database.On("GetUserByIDForUpdate", mock.Anything, txSentinel, int64(123)).
				Return(&record.User{ID: 123, Enabled: true, OTPEnabled: true}, nil).Once()
			database.On("AcquireUserSessionRow", mock.Anything, txSentinel, bumpSessionIdentifier).Return(true, nil).Once()
			database.On("GetUserSessionBySessionIdentifier", mock.Anything, txSentinel, bumpSessionIdentifier).Return(session, nil).Once()

			gen := int64(4)
			result, err := manager.BindUserSession(context.Background(), bumpSessionIdentifier, 456, tc.auth, tc.replace, &gen, "")

			require.ErrorIs(t, err, ErrStaleAuthentication)
			assert.Nil(t, result)
			assert.True(t, session.RememberedBrowserManagementID.Valid)
			assert.Equal(t, mgmtID, session.RememberedBrowserManagementID.String)
			database.AssertNotCalled(t, "UpdateUserSession", mock.Anything, mock.Anything, mock.Anything)
			database.AssertNotCalled(t, "PromoteUserSessionLevel2Generation", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
			database.AssertNotCalled(t, "ClearUserSessionRememberedBrowserManagementID", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		})
	}
}
