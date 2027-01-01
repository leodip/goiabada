package authflow

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/backchannel"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberbrowser"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/sessionkeys"
	"github.com/leodip/goiabada/authserver/internal/usersession"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// A later password entry over the user's own session reuses it only when it was still valid under
// the lifetimes it had before the entry (with ownership and max_age) AND stays valid under the
// lifetimes the entry's answer gives it; otherwise a new session replaces it, judging whether its
// apps are told by the lifetimes it had before the entry and without max_age (#1107 decision 5).

type recordingLogoutSender struct {
	deliveries []backchannel.Delivery
}

func (s *recordingLogoutSender) Send(_ context.Context, _ string, deliveries []backchannel.Delivery) {
	s.deliveries = append(s.deliveries, deliveries...)
}

func TestCompletion_KeepSignedInReuseOrReplaceAtPasswordEntry(t *testing.T) {
	ticked, unticked := true, false
	const (
		regularIdle = 7200    // 2 hours
		regularMax  = 86400   // 24 hours
		keptIdle    = 604800  // 7 days
		keptMax     = 2592000 // 30 days
	)
	now := time.Now().UTC().Truncate(time.Second)

	tests := []struct {
		name               string
		mode               record.KeepSignedIn
		existingKeep       bool
		startedAgo         time.Duration
		lastAccessedAgo    time.Duration
		authTimeAgo        time.Duration
		maxAge             string
		passwordEntered    bool
		boxAnswer          *bool
		heldScopes         []string
		wantReused         bool
		wantStoredKeep     bool
		wantLogoutNotified bool
		wantBrowserNever   bool
		wantBrowserAnswer  *bool
	}{
		{
			name:               "unticked then ticked within regular lifetimes reuses session and keeps original start",
			mode:               record.KeepSignedInAsk,
			existingKeep:       false,
			startedAgo:         time.Hour,
			lastAccessedAgo:    30 * time.Minute,
			authTimeAgo:        time.Hour,
			passwordEntered:    true,
			boxAnswer:          &ticked,
			wantReused:         true,
			wantStoredKeep:     true,
			wantLogoutNotified: false,
			wantBrowserAnswer:  &ticked,
		},
		{
			name:               "unticked then ticked past regular idle timeout replaces session without reviving or notifying apps",
			mode:               record.KeepSignedInAsk,
			existingKeep:       false,
			startedAgo:         4 * time.Hour,
			lastAccessedAgo:    3 * time.Hour, // > 2h regular idle, < 7d kept idle
			authTimeAgo:        4 * time.Hour,
			passwordEntered:    true,
			boxAnswer:          &ticked,
			wantReused:         false,
			wantStoredKeep:     true,
			wantLogoutNotified: false,
			wantBrowserAnswer:  &ticked,
		},
		{
			name:               "unticked then ticked past regular maximum lifetime replaces session without reviving or notifying apps",
			mode:               record.KeepSignedInAsk,
			existingKeep:       false,
			startedAgo:         25 * time.Hour, // > 24h regular max, < 30d kept max
			lastAccessedAgo:    10 * time.Minute,
			authTimeAgo:        25 * time.Hour,
			passwordEntered:    true,
			boxAnswer:          &ticked,
			wantReused:         false,
			wantStoredKeep:     true,
			wantLogoutNotified: false,
			wantBrowserAnswer:  &ticked,
		},
		{
			name:               "ticked then unticked within regular lifetimes reuses session and becomes regular",
			mode:               record.KeepSignedInAsk,
			existingKeep:       true,
			startedAgo:         time.Hour,
			lastAccessedAgo:    30 * time.Minute,
			authTimeAgo:        time.Hour,
			passwordEntered:    true,
			boxAnswer:          &unticked,
			wantReused:         true,
			wantStoredKeep:     false,
			wantLogoutNotified: false,
			wantBrowserAnswer:  &unticked,
		},
		{
			name:               "ticked then unticked past regular idle timeout replaces session and notifies apps of live kept session",
			mode:               record.KeepSignedInAsk,
			existingKeep:       true,
			startedAgo:         4 * time.Hour,
			lastAccessedAgo:    3 * time.Hour, // > 2h regular idle, < 7d kept idle
			authTimeAgo:        4 * time.Hour,
			passwordEntered:    true,
			boxAnswer:          &unticked,
			wantReused:         false,
			wantStoredKeep:     false,
			wantLogoutNotified: true,
			wantBrowserAnswer:  &unticked,
		},
		{
			name:               "ticked then unticked past regular maximum lifetime replaces session and notifies apps of live kept session",
			mode:               record.KeepSignedInAsk,
			existingKeep:       true,
			startedAgo:         25 * time.Hour, // > 24h regular max, < 30d kept max
			lastAccessedAgo:    10 * time.Minute,
			authTimeAgo:        25 * time.Hour,
			passwordEntered:    true,
			boxAnswer:          &unticked,
			wantReused:         false,
			wantStoredKeep:     false,
			wantLogoutNotified: true,
			wantBrowserAnswer:  &unticked,
		},
		{
			name:               "ticked then unticked past max_age and regular idle replaces session and notifies apps without max_age",
			mode:               record.KeepSignedInAsk,
			existingKeep:       true,
			startedAgo:         4 * time.Hour,
			lastAccessedAgo:    3 * time.Hour,
			authTimeAgo:        4 * time.Hour,
			maxAge:             "60",
			passwordEntered:    true,
			boxAnswer:          &unticked,
			wantReused:         false,
			wantStoredKeep:     false,
			wantLogoutNotified: true,
			wantBrowserAnswer:  &unticked,
		},
		{
			name:               "ticked then ticked past regular lifetimes when user gained admin permission replaces session and notifies apps",
			mode:               record.KeepSignedInAsk,
			existingKeep:       true,
			startedAgo:         25 * time.Hour,
			lastAccessedAgo:    3 * time.Hour,
			authTimeAgo:        25 * time.Hour,
			passwordEntered:    true,
			boxAnswer:          &ticked,
			heldScopes:         []string{"authserver:manage"},
			wantReused:         false,
			wantStoredKeep:     false,
			wantLogoutNotified: true,
			wantBrowserNever:   true,
			wantBrowserAnswer:  nil,
		},
		{
			name:               "ticked then ticked past kept idle timeout replaces session without notifying apps",
			mode:               record.KeepSignedInAsk,
			existingKeep:       true,
			startedAgo:         10 * 24 * time.Hour,
			lastAccessedAgo:    8 * 24 * time.Hour, // > 7d kept idle
			authTimeAgo:        10 * 24 * time.Hour,
			passwordEntered:    true,
			boxAnswer:          &ticked,
			wantReused:         false,
			wantStoredKeep:     true,
			wantLogoutNotified: false,
			wantBrowserAnswer:  &ticked,
		},
		{
			name:               "single sign-on without password over kept session past regular lifetimes reuses session and keeps answer",
			mode:               record.KeepSignedInAsk,
			existingKeep:       true,
			startedAgo:         25 * time.Hour,
			lastAccessedAgo:    3 * time.Hour,
			authTimeAgo:        25 * time.Hour,
			passwordEntered:    false,
			boxAnswer:          nil,
			wantReused:         true,
			wantStoredKeep:     true,
			wantLogoutNotified: false,
			wantBrowserAnswer:  &ticked,
		},
		{
			name:               "password entry with no box under Always over ticked session within regular lifetimes reuses and unticks",
			mode:               record.KeepSignedInAlways,
			existingKeep:       true,
			startedAgo:         time.Hour,
			lastAccessedAgo:    30 * time.Minute,
			authTimeAgo:        time.Hour,
			passwordEntered:    true,
			boxAnswer:          nil,
			wantReused:         true,
			wantStoredKeep:     false,
			wantLogoutNotified: false,
			wantBrowserAnswer:  nil,
		},
		{
			name:               "password entry with no box under Never over ticked session past regular idle replaces without notifying apps",
			mode:               record.KeepSignedInNever,
			existingKeep:       true,
			startedAgo:         4 * time.Hour,
			lastAccessedAgo:    3 * time.Hour,
			authTimeAgo:        4 * time.Hour,
			passwordEntered:    true,
			boxAnswer:          nil,
			wantReused:         false,
			wantStoredKeep:     false,
			wantLogoutNotified: false,
			wantBrowserAnswer:  nil,
		},
		{
			name:               "carried yes under Always over ticked session within regular lifetimes reuses, unticks and removes prior browser answer",
			mode:               record.KeepSignedInAlways,
			existingKeep:       true,
			startedAgo:         time.Hour,
			lastAccessedAgo:    30 * time.Minute,
			authTimeAgo:        time.Hour,
			passwordEntered:    true,
			boxAnswer:          &ticked,
			wantReused:         true,
			wantStoredKeep:     false,
			wantLogoutNotified: false,
			wantBrowserAnswer:  nil,
		},
		{
			name:               "carried yes under Never over ticked session within regular lifetimes reuses, unticks and removes prior browser answer",
			mode:               record.KeepSignedInNever,
			existingKeep:       true,
			startedAgo:         time.Hour,
			lastAccessedAgo:    30 * time.Minute,
			authTimeAgo:        time.Hour,
			passwordEntered:    true,
			boxAnswer:          &ticked,
			wantReused:         true,
			wantStoredKeep:     false,
			wantLogoutNotified: false,
			wantBrowserAnswer:  nil,
		},
		{
			name:               "carried yes under Always over ticked session past regular idle replaces without notifying apps and discards answer",
			mode:               record.KeepSignedInAlways,
			existingKeep:       true,
			startedAgo:         4 * time.Hour,
			lastAccessedAgo:    3 * time.Hour,
			authTimeAgo:        4 * time.Hour,
			passwordEntered:    true,
			boxAnswer:          &ticked,
			wantReused:         false,
			wantStoredKeep:     false,
			wantLogoutNotified: false,
			wantBrowserAnswer:  nil,
		},
		{
			name:               "carried yes under Never over ticked session past regular idle replaces without notifying apps and discards answer",
			mode:               record.KeepSignedInNever,
			existingKeep:       true,
			startedAgo:         4 * time.Hour,
			lastAccessedAgo:    3 * time.Hour,
			authTimeAgo:        4 * time.Hour,
			passwordEntered:    true,
			boxAnswer:          &ticked,
			wantReused:         false,
			wantStoredKeep:     false,
			wantLogoutNotified: false,
			wantBrowserAnswer:  nil,
		},
		{
			name:               "carried yes under Always when user gained admin permission within regular lifetimes reuses with admin mark",
			mode:               record.KeepSignedInAlways,
			existingKeep:       true,
			startedAgo:         time.Hour,
			lastAccessedAgo:    30 * time.Minute,
			authTimeAgo:        time.Hour,
			passwordEntered:    true,
			boxAnswer:          &ticked,
			heldScopes:         []string{"authserver:manage"},
			wantReused:         true,
			wantStoredKeep:     false,
			wantLogoutNotified: false,
			wantBrowserNever:   true,
			wantBrowserAnswer:  nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			ceremonies, store := newRealAuthServerSessionStore(t, database)

			settings := &record.Settings{
				SignInMethodsLevel1:              `["pwd"]`,
				SignInMethodsLevel2:              `["otp"]`,
				KeepSignedIn:                     tc.mode,
				UserSessionIdleTimeoutInSeconds:  regularIdle,
				UserSessionMaxLifetimeInSeconds:  regularMax,
				KeepSignedInIdleTimeoutInSeconds: keptIdle,
				KeepSignedInMaxLifetimeInSeconds: keptMax,
				MaxUserSessionsPerUser:           20,
				Issuer:                           "https://auth.example",
			}

			existingStarted := now.Add(-tc.startedAgo)
			existingAuthTime := now.Add(-tc.authTimeAgo)
			existingRow := record.UserSession{
				ID:                5,
				UserID:            10,
				SessionIdentifier: "existing-sid",
				Started:           existingStarted,
				LastAccessed:      now.Add(-tc.lastAccessedAgo),
				ACRLevel:          record.ACRLevel1,
				AuthMethods:       "pwd",
				AuthTime:          existingAuthTime,
				Level1AuthTime:    existingAuthTime,
				KeepSignedIn:      tc.existingKeep,
				Clients:           []record.UserSessionClient{{ID: 1, ClientID: 1, UserSessionID: 5}},
			}

			reqMeta := ceremony.Request{
				CeremonyID: "ceremony-reuse-decision-5",
				ClientID:   "test-client",
				MaxAge:     tc.maxAge,
			}
			ac := ceremony.NewAuthContext(reqMeta)
			ac.UserID = 10
			ac.AuthState = ceremony.AuthStateAuthenticationCompleted
			ac.Scope = "openid"
			ac.AuthMethods = "pwd"
			var pwdAt time.Time
			if tc.passwordEntered {
				pwdAt = now.Add(-2 * time.Minute)
				authAt := now.Add(-time.Minute)
				ac.Level1AuthCompleted = true
				ac.AuthenticatedAt = &authAt
				ac.Level1VerifiedAt = &pwdAt
				ac.KeepSignedIn = tc.boxAnswer
			} else {
				ac.Level1AuthCompleted = false
				ac.AdoptedSessionAuthTime = &existingAuthTime
			}

			seedReq := httptest.NewRequest(http.MethodGet, "/", nil)
			seedReq = seedReq.WithContext(reqctx.WithSettings(seedReq.Context(), settings))
			seedRec := httptest.NewRecorder()
			require.NoError(t, ceremonies.AddAuthContext(seedRec, seedReq, ac))
			sess, err := store.Get(seedReq, sessionkeys.AuthServerSessionName)
			require.NoError(t, err)
			sess.Values[sessionkeys.SessionIdentifier] = existingRow.SessionIdentifier
			sess.Values[sessionkeys.KeepSignedIn] = tc.existingKeep
			require.NoError(t, sess.Save(seedReq, seedRec))
			seedCookies := seedRec.Result().Cookies()

			req := httptest.NewRequest(http.MethodGet, "/auth/completed?ceremony="+reqMeta.CeremonyID, nil)
			req = req.WithContext(reqctx.WithSettings(req.Context(), settings))
			req.AddCookie(seedCookies[len(seedCookies)-1])
			rr := httptest.NewRecorder()

			tx := &sql.Tx{}
			datamocks.ExpectRunInTransaction(database, tx)
			database.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), existingRow.SessionIdentifier).
				Return(func(context.Context, *sql.Tx, string) *record.UserSession { c := existingRow; return &c }, nil)
			database.On("UserSessionLoadUser", mock.Anything, (*sql.Tx)(nil), mock.Anything).Return(nil)
			database.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), "test-client").Return(
				&record.Client{ID: 1, ClientIdentifier: "test-client", DefaultACRLevel: record.ACRLevel1, AuthorizationCodeEnabled: true}, nil)
			database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(10)).Return(
				&record.User{ID: 10, Subject: "sub-10", Enabled: true}, nil)
			if tc.passwordEntered {
				database.On("GetUserPermissionScopes", mock.Anything, (*sql.Tx)(nil), int64(10)).
					Return(tc.heldScopes, nil).Once()
			}

			var updatedRow *record.UserSession
			var createdRow *record.UserSession
			var deletedID int64

			if tc.wantReused {
				if tc.passwordEntered {
					database.On("GetUserByIDForUpdate", mock.Anything, tx, int64(10)).Return(
						&record.User{ID: 10, Subject: "sub-10", Enabled: true}, nil).Once()
				}
				database.On("AcquireUserSessionRow", mock.Anything, tx, existingRow.SessionIdentifier).Return(true, nil).Once()
				database.On("GetUserSessionBySessionIdentifier", mock.Anything, tx, existingRow.SessionIdentifier).
					Return(func(context.Context, *sql.Tx, string) *record.UserSession { c := existingRow; return &c }, nil).Once()
				database.On("UserSessionLoadClients", mock.Anything, tx, mock.Anything).Return(nil).Once()
				database.On("UpdateUserSession", mock.Anything, tx, mock.Anything).Return(nil).Once().
					Run(func(args mock.Arguments) {
						c := *args.Get(2).(*record.UserSession)
						updatedRow = &c
					})
				database.On("UpdateUserSessionClient", mock.Anything, tx, mock.Anything).Return(nil).Once()
			} else {
				database.On("AcquireUserSessionRow", mock.Anything, tx, existingRow.SessionIdentifier).Return(true, nil).Once()
				database.On("GetUserSessionBySessionIdentifier", mock.Anything, tx, existingRow.SessionIdentifier).
					Return(func(context.Context, *sql.Tx, string) *record.UserSession { c := existingRow; return &c }, nil).Once()
				database.On("AcquireUserRow", mock.Anything, tx, int64(10)).Return(nil).Once()
				database.On("CreateUserSession", mock.Anything, tx, mock.Anything).Return(nil).Once().
					Run(func(args mock.Arguments) {
						us := args.Get(2).(*record.UserSession)
						us.ID = 99
						c := *us
						createdRow = &c
					})
				database.On("CreateUserSessionClient", mock.Anything, tx, mock.Anything).Return(nil).Once()
				database.On("GetUserSessionsByUserID", mock.Anything, tx, int64(10)).
					Return([]record.UserSession{existingRow}, nil).Once()
				if tc.wantLogoutNotified {
					database.On("GetCommittedUserSessionClients", mock.Anything, tx, existingRow.ID).Return([]record.UserSessionClient{
						{
							ID:            1,
							UserSessionID: existingRow.ID,
							ClientID:      2,
							Client: record.Client{
								ID:                   2,
								ClientIdentifier:     "app-on-old-session",
								BackchannelLogoutURI: "https://app.example/backchannel-logout",
							},
						},
					}, nil).Once()
				}
				database.On("DeleteUserSession", mock.Anything, tx, existingRow.ID).Return(nil).Once().
					Run(func(args mock.Arguments) { deletedID = args.Get(2).(int64) })
			}

			mgr := usersession.NewManager(database)
			logoutSender := &recordingLogoutSender{}
			op := NewCompletion(database, mgr, &afterBindAudit{},
				passThroughScopes{}, noLegalDocuments{}, logoutSender, rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false)))

			browser := &adminTestBrowser{
				store:  ceremonies,
				w:      rr,
				r:      req,
				device: usersession.Device{Identifier: "device-1", New: true},
			}

			res, err := op.Run(req.Context(), browser, settings, ac, existingRow.SessionIdentifier, "127.0.0.1")
			require.NoError(t, err)
			require.Equal(t, "/auth/issue", res.NextStep)
			require.NoError(t, res.SaveErr)

			if tc.wantReused {
				require.NotNil(t, updatedRow, "expected the existing session to be reused")
				assert.Nil(t, createdRow, "must not start a new session when reusing")
				assert.Equal(t, tc.wantStoredKeep, updatedRow.KeepSignedIn)
				assert.True(t, updatedRow.Started.Equal(existingStarted), "reused session keeps its original start instant")
				assert.Empty(t, logoutSender.deliveries)
			} else {
				require.NotNil(t, createdRow, "expected a new session to replace the old one")
				assert.Nil(t, updatedRow, "must not reuse the old session when replacing")
				assert.Equal(t, existingRow.ID, deletedID, "old session is deleted")
				assert.Equal(t, tc.wantStoredKeep, createdRow.KeepSignedIn)
				if tc.wantLogoutNotified {
					require.Len(t, logoutSender.deliveries, 1, "replaced live session must notify its apps")
					assert.Equal(t, "app-on-old-session", logoutSender.deliveries[0].ClientIdentifier)
					assert.Equal(t, existingRow.SessionIdentifier, logoutSender.deliveries[0].SessionIdentifier)
				} else {
					assert.Empty(t, logoutSender.deliveries, "expired replaced session must notify nobody")
				}
			}

			readCookie := seedCookies[len(seedCookies)-1]
			if respCookies := rr.Result().Cookies(); len(respCookies) > 0 {
				readCookie = respCookies[len(respCookies)-1]
			}
			readReq := httptest.NewRequest(http.MethodGet, "/", nil)
			readReq = readReq.WithContext(reqctx.WithSettings(readReq.Context(), settings))
			readReq.AddCookie(readCookie)
			stored, err := store.Get(readReq, sessionkeys.AuthServerSessionName)
			require.NoError(t, err)
			if tc.wantBrowserNever {
				assert.Equal(t, true, stored.Values[sessionkeys.NeverKeepSignedIn], "never-outlives mark is recorded")
				assert.NotContains(t, stored.Values, sessionkeys.KeepSignedIn)
			} else {
				assert.NotContains(t, stored.Values, sessionkeys.NeverKeepSignedIn)
				if tc.wantBrowserAnswer == nil {
					assert.NotContains(t, stored.Values, sessionkeys.KeepSignedIn, "prior browser answer is removed")
				} else {
					assert.Equal(t, *tc.wantBrowserAnswer, stored.Values[sessionkeys.KeepSignedIn])
				}
			}
			if tc.passwordEntered {
				assert.Equal(t, pwdAt.UTC().Format(time.RFC3339Nano), stored.Values[sessionkeys.KeepSignedInPasswordAt],
					"original password verification instant is stamped")
			} else {
				assert.NotContains(t, stored.Values, sessionkeys.KeepSignedInPasswordAt, "SSO stamps no password instant")
			}
			database.AssertExpectations(t)
		})
	}
}
