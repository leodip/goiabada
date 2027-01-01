package authflow

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/backchannel"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/legaldocuments"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberbrowser"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/sessionbackend"
	"github.com/leodip/goiabada/authserver/internal/sessionkeys"
	"github.com/leodip/goiabada/authserver/internal/usersession"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/sessionstore"
	"github.com/leodip/goiabada/core/sessionstore/sessiontest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// A user holding any of the auth server's administrative permissions (directly, through a role, or
// through a group) is never kept signed in (#778, #1107 decision 7, #1116 decision 10): on every
// password entry (new session or reused
// session), user_sessions.keep_signed_in is recorded as false and the browser session records the
// never-outlives mark, so the cookie ends with the browser under every mode. A single sign-on reads
// no permissions and keeps what the last password entry recorded; a later password entry sets or
// clears the mark anew under the existing ordering of two entries.

type passThroughScopes struct{}

func (passThroughScopes) FilterOutScopesWhereUserIsNotAuthorized(_ context.Context, scope string, _ *record.User) (string, error) {
	return scope, nil
}

type noLegalDocuments struct{}

func (noLegalDocuments) Owed(context.Context, *record.Client, int64) ([]legaldocuments.InEffect, error) {
	return nil, nil
}

type noopLogoutSender struct{}

func (noopLogoutSender) Send(context.Context, string, []backchannel.Delivery) {}

type adminTestBrowser struct {
	store             *ceremony.Store
	w                 *httptest.ResponseRecorder
	r                 *http.Request
	device            usersession.Device
	deviceMaxLifetime int
}

func (b *adminTestBrowser) SaveAuthContext(ac *ceremony.AuthContext) error {
	return b.store.SaveAuthContext(b.w, b.r, ac)
}
func (b *adminTestBrowser) SaveAuthContextIfExpected(expected ceremony.RememberBrowserExpectation, ac *ceremony.AuthContext) error {
	return b.store.SaveAuthContextIfExpected(b.w, b.r, expected, ac)
}
func (b *adminTestBrowser) ConsumeRememberedBrowserWork(expected ceremony.RememberBrowserExpectation) (ceremony.ConsumedRememberedBrowserWork, error) {
	return b.store.ConsumeRememberedBrowserWork(b.w, b.r, expected)
}
func (b *adminTestBrowser) ClearAuthContext(id string) error {
	return b.store.ClearAuthContext(b.w, b.r, id)
}
func (b *adminTestBrowser) RegenerateSession(id string, user int64) error {
	return b.store.RegenerateSession(b.w, b.r, id, user)
}
func (b *adminTestBrowser) ConfirmCeremony(id string) error {
	return b.store.ConfirmCeremony(b.w, b.r, id)
}
func (b *adminTestBrowser) RegenerateSessionAndBind(id string, user int64, sid string, keep ceremony.KeepSignedIn) error {
	return b.store.RegenerateSessionAndBind(b.w, b.r, id, user, sid, keep)
}
func (b *adminTestBrowser) RecordKeepSignedIn(id string, keep ceremony.KeepSignedIn) error {
	return b.store.RecordKeepSignedIn(b.w, b.r, id, keep)
}
func (b *adminTestBrowser) Device() usersession.Device { return b.device }
func (b *adminTestBrowser) WriteDeviceCookie(_ string, maxLifetime int) {
	b.deviceMaxLifetime = maxLifetime
}
func (*adminTestBrowser) ReadRememberedBrowserCookie() (rememberedbrowser.Secret, bool) {
	return rememberedbrowser.Secret{}, false
}
func (*adminTestBrowser) PublishRememberedBrowserOptIn(context.Context, int64, rememberedbrowser.OptInResult, bool, error) (bool, error) {
	return false, nil
}

func newRealAuthServerSessionStore(t *testing.T, database sessionbackend.KeepSignedInDatabase) (*ceremony.Store, *sessionstore.ConditionalStore) {
	t.Helper()
	backend := sessiontest.NewMemoryBackend()
	base, err := sessionstore.NewServerSideStore(backend, sessionkeys.SessionIdentifier, false,
		sessionstore.PersistentCookie(sessionbackend.NewKeepSignedIn(database)), sessionstore.KeyPair{
			AuthenticationKey: []byte("12345678901234567890123456789012"),
			EncryptionKey:     []byte("abcdefghijklmnopqrstuvwxyz123456"),
		}, nil)
	require.NoError(t, err)
	store, err := sessionstore.NewConditionalStore(base, backend)
	require.NoError(t, err)
	return ceremony.NewStore(store, sessionkeys.AuthServerSessionName), store
}

func TestCompletion_AdministratorPasswordEntryOnNewSessionIsNeverKeptSignedIn(t *testing.T) {
	ticked, unticked := true, false
	const (
		regularIdle = 7200
		regularMax  = 86400
		keptIdle    = 604800
		keptMax     = 2592000
	)
	adminScopes := []string{
		builtin.AuthServerResourceIdentifier + ":" + builtin.ManagePermissionIdentifier,
		builtin.AuthServerResourceIdentifier + ":" + builtin.AdminReadPermissionIdentifier,
		builtin.AuthServerResourceIdentifier + ":" + builtin.ManageUsersPermissionIdentifier,
		builtin.AuthServerResourceIdentifier + ":" + builtin.ManageClientsPermissionIdentifier,
		builtin.AuthServerResourceIdentifier + ":" + builtin.ManageSettingsPermissionIdentifier,
		builtin.AuthServerResourceIdentifier + ":" + builtin.BrowserSessionsPermissionIdentifier,
	}

	type testCase struct {
		name                   string
		mode                   record.KeepSignedIn
		boxAnswer              *bool
		heldScopes             []string
		priorKeepSignedIn      *bool
		priorNeverMark         bool
		wantSession            bool
		wantNeverMark          bool
		wantBrowserAnswer      *bool
		wantCookieKept         bool
		wantCookieKeptLaterAsk bool
		wantDeviceMax          int
	}

	var cases []testCase
	for _, scope := range adminScopes {
		cases = append(cases,
			testCase{
				name:                   "admin " + scope + " ticked under ask",
				mode:                   record.KeepSignedInAsk,
				boxAnswer:              &ticked,
				heldScopes:             []string{builtin.AuthServerResourceIdentifier + ":" + builtin.ManageAccountPermissionIdentifier, scope},
				priorKeepSignedIn:      &ticked,
				wantSession:            false,
				wantNeverMark:          true,
				wantBrowserAnswer:      nil,
				wantCookieKept:         false,
				wantCookieKeptLaterAsk: false,
				wantDeviceMax:          regularMax,
			},
			testCase{
				name:                   "admin " + scope + " under always",
				mode:                   record.KeepSignedInAlways,
				boxAnswer:              nil,
				heldScopes:             []string{scope},
				priorKeepSignedIn:      &ticked,
				wantSession:            false,
				wantNeverMark:          true,
				wantBrowserAnswer:      nil,
				wantCookieKept:         false,
				wantCookieKeptLaterAsk: false,
				wantDeviceMax:          regularMax,
			},
		)
	}
	cases = append(cases,
		testCase{
			name:                   "admin with carried yes under always keeps never-outlives mark and removes prior browser answer",
			mode:                   record.KeepSignedInAlways,
			boxAnswer:              &ticked,
			heldScopes:             []string{builtin.AuthServerResourceIdentifier + ":" + builtin.ManageUsersPermissionIdentifier},
			priorKeepSignedIn:      &ticked,
			wantSession:            false,
			wantNeverMark:          true,
			wantBrowserAnswer:      nil,
			wantCookieKept:         false,
			wantCookieKeptLaterAsk: false,
			wantDeviceMax:          regularMax,
		},
		testCase{
			name:                   "admin with carried yes under never keeps never-outlives mark and removes prior browser answer",
			mode:                   record.KeepSignedInNever,
			boxAnswer:              &ticked,
			heldScopes:             []string{builtin.AuthServerResourceIdentifier + ":" + builtin.ManageSettingsPermissionIdentifier},
			priorKeepSignedIn:      &ticked,
			wantSession:            false,
			wantNeverMark:          true,
			wantBrowserAnswer:      nil,
			wantCookieKept:         false,
			wantCookieKeptLaterAsk: false,
			wantDeviceMax:          regularMax,
		},
		testCase{
			name:                   "non-admin with manage-account and custom permissions ticked under ask",
			mode:                   record.KeepSignedInAsk,
			boxAnswer:              &ticked,
			heldScopes:             []string{"authserver:manage-account", "authserver:custom-perm", "other-api:manage"},
			priorNeverMark:         true,
			wantSession:            true,
			wantNeverMark:          false,
			wantBrowserAnswer:      &ticked,
			wantCookieKept:         true,
			wantCookieKeptLaterAsk: true,
			wantDeviceMax:          keptMax,
		},
		testCase{
			name:                   "non-admin unticked under ask clears prior answer and admin mark",
			mode:                   record.KeepSignedInAsk,
			boxAnswer:              &unticked,
			heldScopes:             nil,
			priorKeepSignedIn:      &ticked,
			priorNeverMark:         true,
			wantSession:            false,
			wantNeverMark:          false,
			wantBrowserAnswer:      &unticked,
			wantCookieKept:         false,
			wantCookieKeptLaterAsk: false,
			wantDeviceMax:          regularMax,
		},
		testCase{
			name:                   "non-admin with no permissions under always",
			mode:                   record.KeepSignedInAlways,
			boxAnswer:              nil,
			heldScopes:             nil,
			priorKeepSignedIn:      &ticked,
			priorNeverMark:         true,
			wantSession:            false,
			wantNeverMark:          false,
			wantBrowserAnswer:      nil,
			wantCookieKept:         true,
			wantCookieKeptLaterAsk: false,
			wantDeviceMax:          regularMax,
		},
		testCase{
			name:                   "non-admin with carried yes under never discards answer and removes prior browser answer",
			mode:                   record.KeepSignedInNever,
			boxAnswer:              &ticked,
			heldScopes:             nil,
			priorKeepSignedIn:      &ticked,
			priorNeverMark:         true,
			wantSession:            false,
			wantNeverMark:          false,
			wantBrowserAnswer:      nil,
			wantCookieKept:         false,
			wantCookieKeptLaterAsk: false,
			wantDeviceMax:          regularMax,
		},
		testCase{
			name:                   "non-admin with carried yes under always discards answer and removes prior browser answer",
			mode:                   record.KeepSignedInAlways,
			boxAnswer:              &ticked,
			heldScopes:             nil,
			priorKeepSignedIn:      &ticked,
			priorNeverMark:         true,
			wantSession:            false,
			wantNeverMark:          false,
			wantBrowserAnswer:      nil,
			wantCookieKept:         true,
			wantCookieKeptLaterAsk: false,
			wantDeviceMax:          regularMax,
		},
		testCase{
			name:                   "non-admin with carried no under always discards answer and removes prior browser answer",
			mode:                   record.KeepSignedInAlways,
			boxAnswer:              &unticked,
			heldScopes:             nil,
			priorKeepSignedIn:      &ticked,
			wantSession:            false,
			wantNeverMark:          false,
			wantBrowserAnswer:      nil,
			wantCookieKept:         true,
			wantCookieKeptLaterAsk: false,
			wantDeviceMax:          regularMax,
		},
		testCase{
			name:                   "non-admin with carried no under never discards answer and removes prior browser answer",
			mode:                   record.KeepSignedInNever,
			boxAnswer:              &unticked,
			heldScopes:             nil,
			priorKeepSignedIn:      &ticked,
			wantSession:            false,
			wantNeverMark:          false,
			wantBrowserAnswer:      nil,
			wantCookieKept:         false,
			wantCookieKeptLaterAsk: false,
			wantDeviceMax:          regularMax,
		},
	)

	for _, tc := range cases {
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

			now := time.Now().UTC().Truncate(time.Second)
			pwdAt := now.Add(-2 * time.Minute)
			ac := ceremony.NewAuthContext(ceremony.Request{
				CeremonyID: "ceremony-new",
				ClientID:   "test-client",
			})
			ac.UserID = 10
			ac.AuthState = ceremony.AuthStateAuthenticationCompleted
			ac.Scope = "openid"
			ac.AuthMethods = "pwd"
			ac.Level1AuthCompleted = true
			ac.AuthenticatedAt = &now
			ac.Level1VerifiedAt = &pwdAt
			ac.KeepSignedIn = tc.boxAnswer

			seedReq := httptest.NewRequest(http.MethodGet, "/auth/authorize", nil)
			seedReq = seedReq.WithContext(reqctx.WithSettings(seedReq.Context(), settings))
			seedRec := httptest.NewRecorder()
			require.NoError(t, ceremonies.AddAuthContext(seedRec, seedReq, ac))
			if tc.priorKeepSignedIn != nil || tc.priorNeverMark {
				sess, err := store.Get(seedReq, sessionkeys.AuthServerSessionName)
				require.NoError(t, err)
				if tc.priorKeepSignedIn != nil {
					sess.Values[sessionkeys.KeepSignedIn] = *tc.priorKeepSignedIn
				}
				if tc.priorNeverMark {
					sess.Values[sessionkeys.NeverKeepSignedIn] = true
				}
				require.NoError(t, sess.Save(seedReq, seedRec))
			}
			seedCookies := seedRec.Result().Cookies()
			require.NotEmpty(t, seedCookies)

			req := httptest.NewRequest(http.MethodGet, "/auth/completed?ceremony=ceremony-new", nil)
			req = req.WithContext(reqctx.WithSettings(req.Context(), settings))
			req.AddCookie(seedCookies[len(seedCookies)-1])
			rr := httptest.NewRecorder()

			tx := &sql.Tx{}
			datamocks.ExpectRunInTransaction(database, tx)
			var created record.UserSession
			database.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), "").Return(nil, nil)
			database.On("UserSessionLoadUser", mock.Anything, (*sql.Tx)(nil), (*record.UserSession)(nil)).Return(nil)
			database.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), "test-client").Return(
				&record.Client{ID: 1, ClientIdentifier: "test-client", DefaultACRLevel: record.ACRLevel1, AuthorizationCodeEnabled: true}, nil)
			database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(10)).Return(
				&record.User{ID: 10, Subject: "sub-10", Enabled: true}, nil)
			database.On("GetUserPermissionScopes", mock.Anything, (*sql.Tx)(nil), int64(10)).
				Return(tc.heldScopes, nil).Once()
			database.On("AcquireUserRow", mock.Anything, tx, int64(10)).Return(nil).Once()
			database.On("CreateUserSession", mock.Anything, tx, mock.Anything).Return(nil).
				Run(func(args mock.Arguments) {
					us := args.Get(2).(*record.UserSession)
					us.ID = 99
					created = *us
				})
			database.On("CreateUserSessionClient", mock.Anything, tx, mock.Anything).Return(nil)
			database.On("GetUserSessionsByUserID", mock.Anything, tx, int64(10)).Return(nil, nil)

			op := NewCompletion(database, usersession.NewManager(database), &afterBindAudit{},
				passThroughScopes{}, noLegalDocuments{}, noopLogoutSender{}, rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false)))
			browser := &adminTestBrowser{
				store:  ceremonies,
				w:      rr,
				r:      req,
				device: usersession.Device{Identifier: "device-1", New: true},
			}

			res, err := op.Run(req.Context(), browser, settings, ac, "", "127.0.0.1")
			require.NoError(t, err)
			require.Equal(t, "/auth/issue", res.NextStep)
			require.NoError(t, res.SaveErr)

			assert.Equal(t, tc.wantSession, created.KeepSignedIn, "user_sessions.keep_signed_in")
			assert.Equal(t, tc.wantDeviceMax, browser.deviceMaxLifetime, "device cookie max lifetime")

			cookies := rr.Result().Cookies()
			require.NotEmpty(t, cookies)
			latestCookie := cookies[len(cookies)-1]
			if tc.wantCookieKept {
				assert.Positive(t, latestCookie.MaxAge, "cookie outlives browser under current mode")
			} else {
				assert.Zero(t, latestCookie.MaxAge, "cookie has no Max-Age")
				assert.True(t, latestCookie.Expires.IsZero(), "cookie has no Expires")
			}

			// Verify stored browser session values, password stamp and later rewrites under Always and Ask.
			alwaysSettings := &record.Settings{
				SignInMethodsLevel1:             `["pwd"]`,
				SignInMethodsLevel2:             `["otp"]`,
				KeepSignedIn:                    record.KeepSignedInAlways,
				UserSessionIdleTimeoutInSeconds: regularIdle,
				UserSessionMaxLifetimeInSeconds: regularMax,
			}
			laterReq := httptest.NewRequest(http.MethodGet, "/auth/logout/declined", nil)
			laterReq = laterReq.WithContext(reqctx.WithSettings(laterReq.Context(), alwaysSettings))
			laterReq.AddCookie(latestCookie)
			stored, err := store.Get(laterReq, sessionkeys.AuthServerSessionName)
			require.NoError(t, err)
			assert.Equal(t, pwdAt.UTC().Format(time.RFC3339Nano), stored.Values[sessionkeys.KeepSignedInPasswordAt],
				"original password verification instant is stamped")
			if tc.wantNeverMark {
				assert.Equal(t, true, stored.Values[sessionkeys.NeverKeepSignedIn], "never-outlives mark is recorded")
				assert.NotContains(t, stored.Values, sessionkeys.KeepSignedIn, "administrator does not store KeepSignedIn")
			} else {
				assert.NotContains(t, stored.Values, sessionkeys.NeverKeepSignedIn, "non-administrator has no never-outlives mark")
				if tc.wantBrowserAnswer == nil {
					assert.NotContains(t, stored.Values, sessionkeys.KeepSignedIn, "no KeepSignedIn browser answer is stored")
				} else {
					assert.Equal(t, *tc.wantBrowserAnswer, stored.Values[sessionkeys.KeepSignedIn], "browser KeepSignedIn answer")
				}
			}

			rewriteRec := httptest.NewRecorder()
			require.NoError(t, stored.Save(laterReq, rewriteRec))
			rewritten := rewriteRec.Result().Cookies()
			require.Len(t, rewritten, 1)
			if tc.wantNeverMark {
				assert.Zero(t, rewritten[0].MaxAge, "later cookie write under Always still ends with the browser")
				assert.True(t, rewritten[0].Expires.IsZero())
			} else {
				assert.Positive(t, rewritten[0].MaxAge, "later cookie write under Always outlives the browser for a non-administrator")
			}

			askSettings := &record.Settings{
				SignInMethodsLevel1:              `["pwd"]`,
				SignInMethodsLevel2:              `["otp"]`,
				KeepSignedIn:                     record.KeepSignedInAsk,
				UserSessionIdleTimeoutInSeconds:  regularIdle,
				UserSessionMaxLifetimeInSeconds:  regularMax,
				KeepSignedInIdleTimeoutInSeconds: keptIdle,
				KeepSignedInMaxLifetimeInSeconds: keptMax,
			}
			askReq := httptest.NewRequest(http.MethodGet, "/auth/logout/declined", nil)
			askReq = askReq.WithContext(reqctx.WithSettings(askReq.Context(), askSettings))
			askReq.AddCookie(latestCookie)
			askStored, err := store.Get(askReq, sessionkeys.AuthServerSessionName)
			require.NoError(t, err)
			askRec := httptest.NewRecorder()
			require.NoError(t, askStored.Save(askReq, askRec))
			askRewritten := askRec.Result().Cookies()
			require.Len(t, askRewritten, 1)
			if tc.wantCookieKeptLaterAsk {
				assert.Positive(t, askRewritten[0].MaxAge, "later cookie write under Ask stays persistent")
			} else {
				assert.Zero(t, askRewritten[0].MaxAge, "later cookie write under Ask ends with the browser (discarded Yes cannot revive)")
				assert.True(t, askRewritten[0].Expires.IsZero())
			}
		})
	}
}

func TestCompletion_ReusedSessionSetsOrClearsAdminMarkAtPasswordEntryAndLeavesItOnSSO(t *testing.T) {
	ticked := true

	t.Run("non-admin gaining admin permission sets mark and unticks session on prompt=login", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		ceremonies, store := newRealAuthServerSessionStore(t, database)
		settings := &record.Settings{
			SignInMethodsLevel1:              `["pwd"]`,
			SignInMethodsLevel2:              `["otp"]`,
			KeepSignedIn:                     record.KeepSignedInAsk,
			UserSessionIdleTimeoutInSeconds:  7200,
			UserSessionMaxLifetimeInSeconds:  86400,
			KeepSignedInIdleTimeoutInSeconds: 604800,
			KeepSignedInMaxLifetimeInSeconds: 2592000,
		}

		now := time.Now().UTC().Truncate(time.Second)
		ac := ceremony.NewAuthContext(ceremony.Request{CeremonyID: "ceremony-reuse", ClientID: "test-client"})
		ac.UserID = 10
		ac.AuthState = ceremony.AuthStateAuthenticationCompleted
		ac.Scope = "openid"
		ac.AuthMethods = "pwd"
		ac.Level1AuthCompleted = true
		ac.AuthenticatedAt = &now
		ac.Level1VerifiedAt = &now
		ac.KeepSignedIn = &ticked

		seedReq := httptest.NewRequest(http.MethodGet, "/", nil)
		seedReq = seedReq.WithContext(reqctx.WithSettings(seedReq.Context(), settings))
		seedRec := httptest.NewRecorder()
		require.NoError(t, ceremonies.AddAuthContext(seedRec, seedReq, ac))
		sess, err := store.Get(seedReq, sessionkeys.AuthServerSessionName)
		require.NoError(t, err)
		sess.Values[sessionkeys.SessionIdentifier] = "reused-sid"
		sess.Values[sessionkeys.KeepSignedIn] = true
		require.NoError(t, sess.Save(seedReq, seedRec))
		seedCookies := seedRec.Result().Cookies()
		cookie := seedCookies[len(seedCookies)-1]

		req := httptest.NewRequest(http.MethodGet, "/auth/completed?ceremony=ceremony-reuse", nil)
		req = req.WithContext(reqctx.WithSettings(req.Context(), settings))
		req.AddCookie(cookie)
		rr := httptest.NewRecorder()

		tx := &sql.Tx{}
		datamocks.ExpectRunInTransaction(database, tx)
		row := record.UserSession{
			ID: 5, UserID: 10, SessionIdentifier: "reused-sid",
			Started: now.Add(-time.Minute), LastAccessed: now.Add(-time.Minute),
			ACRLevel: record.ACRLevel1, AuthMethods: "pwd", AuthTime: now.Add(-time.Minute),
			KeepSignedIn: true,
			Clients:      []record.UserSessionClient{{ID: 1, ClientID: 1, UserSessionID: 5}},
		}
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), "reused-sid").
			Return(&row, nil)
		database.On("UserSessionLoadUser", mock.Anything, (*sql.Tx)(nil), mock.Anything).Return(nil)
		database.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), "test-client").Return(
			&record.Client{ID: 1, ClientIdentifier: "test-client", DefaultACRLevel: record.ACRLevel1, AuthorizationCodeEnabled: true}, nil)
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(10)).Return(
			&record.User{ID: 10, Subject: "sub-10", Enabled: true}, nil)
		database.On("GetUserPermissionScopes", mock.Anything, (*sql.Tx)(nil), int64(10)).
			Return([]string{"authserver:manage-users"}, nil).Maybe()
		database.On("GetUserByIDForUpdate", mock.Anything, tx, int64(10)).Return(
			&record.User{ID: 10, Subject: "sub-10", Enabled: true}, nil)
		database.On("AcquireUserSessionRow", mock.Anything, tx, "reused-sid").Return(true, nil)
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, tx, "reused-sid").
			Return(func(context.Context, *sql.Tx, string) *record.UserSession { c := row; return &c }, nil)
		database.On("UserSessionLoadClients", mock.Anything, tx, mock.Anything).Return(nil)
		database.On("UpdateUserSession", mock.Anything, tx, mock.Anything).Return(nil).
			Run(func(args mock.Arguments) { row = *args.Get(2).(*record.UserSession) })
		database.On("UpdateUserSessionClient", mock.Anything, tx, mock.Anything).Return(nil)

		op := NewCompletion(database, usersession.NewManager(database), &afterBindAudit{},
			passThroughScopes{}, noLegalDocuments{}, noopLogoutSender{}, rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false)))
		browser := &adminTestBrowser{store: ceremonies, w: rr, r: req}

		res, err := op.Run(req.Context(), browser, settings, ac, "reused-sid", "127.0.0.1")
		require.NoError(t, err)
		require.Equal(t, "/auth/issue", res.NextStep)

		assert.False(t, row.KeepSignedIn, "reused session is recorded as unticked for administrator")
		stored, err := store.Get(req, sessionkeys.AuthServerSessionName)
		require.NoError(t, err)
		assert.Equal(t, true, stored.Values[sessionkeys.NeverKeepSignedIn], "never-outlives mark is set")
		assert.NotContains(t, stored.Values, sessionkeys.KeepSignedIn)
		for _, c := range rr.Result().Cookies() {
			assert.Zero(t, c.MaxAge, "reused session cookie ends with browser")
			assert.True(t, c.Expires.IsZero())
		}
	})

	t.Run("admin losing admin permission clears mark on next password entry", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		ceremonies, store := newRealAuthServerSessionStore(t, database)
		settings := &record.Settings{
			SignInMethodsLevel1:              `["pwd"]`,
			SignInMethodsLevel2:              `["otp"]`,
			KeepSignedIn:                     record.KeepSignedInAsk,
			UserSessionIdleTimeoutInSeconds:  7200,
			UserSessionMaxLifetimeInSeconds:  86400,
			KeepSignedInIdleTimeoutInSeconds: 604800,
			KeepSignedInMaxLifetimeInSeconds: 2592000,
		}

		now := time.Now().UTC().Truncate(time.Second)
		ac := ceremony.NewAuthContext(ceremony.Request{CeremonyID: "ceremony-clear", ClientID: "test-client"})
		ac.UserID = 10
		ac.AuthState = ceremony.AuthStateAuthenticationCompleted
		ac.Scope = "openid"
		ac.AuthMethods = "pwd"
		ac.Level1AuthCompleted = true
		ac.AuthenticatedAt = &now
		ac.Level1VerifiedAt = &now
		ac.KeepSignedIn = &ticked

		seedReq := httptest.NewRequest(http.MethodGet, "/", nil)
		seedReq = seedReq.WithContext(reqctx.WithSettings(seedReq.Context(), settings))
		seedRec := httptest.NewRecorder()
		require.NoError(t, ceremonies.AddAuthContext(seedRec, seedReq, ac))
		sess, err := store.Get(seedReq, sessionkeys.AuthServerSessionName)
		require.NoError(t, err)
		sess.Values[sessionkeys.SessionIdentifier] = "reused-sid"
		sess.Values[sessionkeys.NeverKeepSignedIn] = true
		require.NoError(t, sess.Save(seedReq, seedRec))
		seedCookies := seedRec.Result().Cookies()
		cookie := seedCookies[len(seedCookies)-1]

		req := httptest.NewRequest(http.MethodGet, "/auth/completed?ceremony=ceremony-clear", nil)
		req = req.WithContext(reqctx.WithSettings(req.Context(), settings))
		req.AddCookie(cookie)
		rr := httptest.NewRecorder()

		tx := &sql.Tx{}
		datamocks.ExpectRunInTransaction(database, tx)
		row := record.UserSession{
			ID: 5, UserID: 10, SessionIdentifier: "reused-sid",
			Started: now.Add(-time.Minute), LastAccessed: now.Add(-time.Minute),
			ACRLevel: record.ACRLevel1, AuthMethods: "pwd", AuthTime: now.Add(-time.Minute),
			KeepSignedIn: false,
			Clients:      []record.UserSessionClient{{ID: 1, ClientID: 1, UserSessionID: 5}},
		}
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), "reused-sid").
			Return(&row, nil)
		database.On("UserSessionLoadUser", mock.Anything, (*sql.Tx)(nil), mock.Anything).Return(nil)
		database.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), "test-client").Return(
			&record.Client{ID: 1, ClientIdentifier: "test-client", DefaultACRLevel: record.ACRLevel1, AuthorizationCodeEnabled: true}, nil)
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(10)).Return(
			&record.User{ID: 10, Subject: "sub-10", Enabled: true}, nil)
		database.On("GetUserPermissionScopes", mock.Anything, (*sql.Tx)(nil), int64(10)).
			Return([]string{"authserver:manage-account"}, nil).Maybe()
		database.On("GetUserByIDForUpdate", mock.Anything, tx, int64(10)).Return(
			&record.User{ID: 10, Subject: "sub-10", Enabled: true}, nil)
		database.On("AcquireUserSessionRow", mock.Anything, tx, "reused-sid").Return(true, nil)
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, tx, "reused-sid").
			Return(func(context.Context, *sql.Tx, string) *record.UserSession { c := row; return &c }, nil)
		database.On("UserSessionLoadClients", mock.Anything, tx, mock.Anything).Return(nil)
		database.On("UpdateUserSession", mock.Anything, tx, mock.Anything).Return(nil).
			Run(func(args mock.Arguments) { row = *args.Get(2).(*record.UserSession) })
		database.On("UpdateUserSessionClient", mock.Anything, tx, mock.Anything).Return(nil)

		op := NewCompletion(database, usersession.NewManager(database), &afterBindAudit{},
			passThroughScopes{}, noLegalDocuments{}, noopLogoutSender{}, rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false)))
		browser := &adminTestBrowser{store: ceremonies, w: rr, r: req}

		res, err := op.Run(req.Context(), browser, settings, ac, "reused-sid", "127.0.0.1")
		require.NoError(t, err)
		require.Equal(t, "/auth/issue", res.NextStep)

		assert.True(t, row.KeepSignedIn, "reused session records ticked once admin permission is gone")
		stored, err := store.Get(req, sessionkeys.AuthServerSessionName)
		require.NoError(t, err)
		assert.NotContains(t, stored.Values, sessionkeys.NeverKeepSignedIn, "never-outlives mark is cleared")
		assert.Equal(t, true, stored.Values[sessionkeys.KeepSignedIn])
		cookies := rr.Result().Cookies()
		require.NotEmpty(t, cookies)
		assert.Positive(t, cookies[len(cookies)-1].MaxAge, "cookie now outlives browser")
	})

	t.Run("single sign-on reads no permission and keeps the recorded never-outlives mark", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		ceremonies, store := newRealAuthServerSessionStore(t, database)
		settings := &record.Settings{
			SignInMethodsLevel1:             `["pwd"]`,
			SignInMethodsLevel2:             `["otp"]`,
			KeepSignedIn:                    record.KeepSignedInAlways,
			UserSessionIdleTimeoutInSeconds: 7200,
			UserSessionMaxLifetimeInSeconds: 86400,
		}

		now := time.Now().UTC().Truncate(time.Second)
		adoptedAt := now.Add(-time.Minute)
		ac := ceremony.NewAuthContext(ceremony.Request{CeremonyID: "ceremony-sso", ClientID: "test-client"})
		ac.UserID = 10
		ac.AuthState = ceremony.AuthStateAuthenticationCompleted
		ac.Scope = "openid"
		ac.AuthMethods = "pwd"
		ac.Level1AuthCompleted = false
		ac.AdoptedSessionAuthTime = &adoptedAt

		seedReq := httptest.NewRequest(http.MethodGet, "/", nil)
		seedReq = seedReq.WithContext(reqctx.WithSettings(seedReq.Context(), settings))
		seedRec := httptest.NewRecorder()
		require.NoError(t, ceremonies.AddAuthContext(seedRec, seedReq, ac))
		sess, err := store.Get(seedReq, sessionkeys.AuthServerSessionName)
		require.NoError(t, err)
		sess.Values[sessionkeys.SessionIdentifier] = "reused-sid"
		sess.Values[sessionkeys.NeverKeepSignedIn] = true
		require.NoError(t, sess.Save(seedReq, seedRec))
		seedCookies := seedRec.Result().Cookies()
		cookie := seedCookies[len(seedCookies)-1]

		req := httptest.NewRequest(http.MethodGet, "/auth/completed?ceremony=ceremony-sso", nil)
		req = req.WithContext(reqctx.WithSettings(req.Context(), settings))
		req.AddCookie(cookie)
		rr := httptest.NewRecorder()

		tx := &sql.Tx{}
		datamocks.ExpectRunInTransaction(database, tx)
		row := record.UserSession{
			ID: 5, UserID: 10, SessionIdentifier: "reused-sid",
			Started: adoptedAt, LastAccessed: adoptedAt,
			ACRLevel: record.ACRLevel1, AuthMethods: "pwd", AuthTime: adoptedAt,
			KeepSignedIn: false,
			Clients:      []record.UserSessionClient{{ID: 1, ClientID: 1, UserSessionID: 5}},
		}
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), "reused-sid").
			Return(&row, nil)
		database.On("UserSessionLoadUser", mock.Anything, (*sql.Tx)(nil), mock.Anything).Return(nil)
		database.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), "test-client").Return(
			&record.Client{ID: 1, ClientIdentifier: "test-client", DefaultACRLevel: record.ACRLevel1, AuthorizationCodeEnabled: true}, nil)
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(10)).Return(
			&record.User{ID: 10, Subject: "sub-10", Enabled: true}, nil)
		database.On("AcquireUserSessionRow", mock.Anything, tx, "reused-sid").Return(true, nil)
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, tx, "reused-sid").
			Return(func(context.Context, *sql.Tx, string) *record.UserSession { c := row; return &c }, nil)
		database.On("UserSessionLoadClients", mock.Anything, tx, mock.Anything).Return(nil)
		database.On("UpdateUserSession", mock.Anything, tx, mock.Anything).Return(nil).
			Run(func(args mock.Arguments) { row = *args.Get(2).(*record.UserSession) })
		database.On("UpdateUserSessionClient", mock.Anything, tx, mock.Anything).Return(nil)

		op := NewCompletion(database, usersession.NewManager(database), &afterBindAudit{},
			passThroughScopes{}, noLegalDocuments{}, noopLogoutSender{}, rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false)))
		browser := &adminTestBrowser{store: ceremonies, w: rr, r: req}

		res, err := op.Run(req.Context(), browser, settings, ac, "reused-sid", "127.0.0.1")
		require.NoError(t, err)
		require.Equal(t, "/auth/issue", res.NextStep)

		database.AssertNotCalled(t, "GetUserPermissionScopes", mock.Anything, mock.Anything, mock.Anything)
		stored, err := store.Get(req, sessionkeys.AuthServerSessionName)
		require.NoError(t, err)
		assert.Equal(t, true, stored.Values[sessionkeys.NeverKeepSignedIn], "SSO preserves the mark")
		for _, c := range rr.Result().Cookies() {
			assert.Zero(t, c.MaxAge, "SSO under Always still respects the recorded mark")
			assert.True(t, c.Expires.IsZero())
		}
	})

	t.Run("permission read failure stops before creating or binding a session", func(t *testing.T) {
		cause := errors.New("permission lookup failed")
		database := datamocks.NewDatabase(t)
		ceremonies, _ := newRealAuthServerSessionStore(t, database)
		settings := &record.Settings{
			SignInMethodsLevel1:             `["pwd"]`,
			SignInMethodsLevel2:             `["otp"]`,
			KeepSignedIn:                    record.KeepSignedInAsk,
			UserSessionIdleTimeoutInSeconds: 7200,
			UserSessionMaxLifetimeInSeconds: 86400,
		}

		now := time.Now().UTC().Truncate(time.Second)
		ac := ceremony.NewAuthContext(ceremony.Request{CeremonyID: "ceremony-err", ClientID: "test-client"})
		ac.UserID = 10
		ac.AuthState = ceremony.AuthStateAuthenticationCompleted
		ac.Scope = "openid"
		ac.AuthMethods = "pwd"
		ac.Level1AuthCompleted = true
		ac.AuthenticatedAt = &now
		ac.Level1VerifiedAt = &now
		ac.KeepSignedIn = &ticked

		seedReq := httptest.NewRequest(http.MethodGet, "/", nil)
		seedReq = seedReq.WithContext(reqctx.WithSettings(seedReq.Context(), settings))
		seedRec := httptest.NewRecorder()
		require.NoError(t, ceremonies.AddAuthContext(seedRec, seedReq, ac))
		seedCookies := seedRec.Result().Cookies()

		req := httptest.NewRequest(http.MethodGet, "/auth/completed?ceremony=ceremony-err", nil)
		req = req.WithContext(reqctx.WithSettings(req.Context(), settings))
		req.AddCookie(seedCookies[len(seedCookies)-1])

		database.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), "").Return(nil, nil)
		database.On("UserSessionLoadUser", mock.Anything, (*sql.Tx)(nil), (*record.UserSession)(nil)).Return(nil)
		database.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), "test-client").Return(
			&record.Client{ID: 1, ClientIdentifier: "test-client", DefaultACRLevel: record.ACRLevel1, AuthorizationCodeEnabled: true}, nil)
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(10)).Return(
			&record.User{ID: 10, Subject: "sub-10", Enabled: true}, nil)
		database.On("GetUserPermissionScopes", mock.Anything, (*sql.Tx)(nil), int64(10)).
			Return(nil, cause).Maybe()

		op := NewCompletion(database, usersession.NewManager(database), &afterBindAudit{},
			passThroughScopes{}, noLegalDocuments{}, noopLogoutSender{}, rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false)))
		browser := &adminTestBrowser{
			store:  ceremonies,
			w:      httptest.NewRecorder(),
			r:      req,
			device: usersession.Device{Identifier: "device-1", New: true},
		}

		_, err := op.Run(req.Context(), browser, settings, ac, "", "127.0.0.1")
		require.ErrorIs(t, err, cause)
		database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
	})

	t.Run("carried yes outside ask on password reuse discards answer, removes prior browser answer and prevents revival", func(t *testing.T) {
		for _, tc := range []struct {
			name           string
			mode           record.KeepSignedIn
			heldScopes     []string
			wantNeverMark  bool
			wantCookieKept bool
		}{
			{
				name:           "non-admin under never",
				mode:           record.KeepSignedInNever,
				heldScopes:     nil,
				wantNeverMark:  false,
				wantCookieKept: false,
			},
			{
				name:           "non-admin under always",
				mode:           record.KeepSignedInAlways,
				heldScopes:     nil,
				wantNeverMark:  false,
				wantCookieKept: true,
			},
			{
				name:           "admin under always keeps never-outlives precedence",
				mode:           record.KeepSignedInAlways,
				heldScopes:     []string{"authserver:manage-users"},
				wantNeverMark:  true,
				wantCookieKept: false,
			},
			{
				name:           "admin under never keeps never-outlives precedence",
				mode:           record.KeepSignedInNever,
				heldScopes:     []string{"authserver:manage-settings"},
				wantNeverMark:  true,
				wantCookieKept: false,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				ceremonies, store := newRealAuthServerSessionStore(t, database)
				settings := &record.Settings{
					SignInMethodsLevel1:              `["pwd"]`,
					SignInMethodsLevel2:              `["otp"]`,
					KeepSignedIn:                     tc.mode,
					UserSessionIdleTimeoutInSeconds:  7200,
					UserSessionMaxLifetimeInSeconds:  86400,
					KeepSignedInIdleTimeoutInSeconds: 604800,
					KeepSignedInMaxLifetimeInSeconds: 2592000,
				}

				now := time.Now().UTC().Truncate(time.Second)
				pwdAt := now.Add(-2 * time.Minute)
				ac := ceremony.NewAuthContext(ceremony.Request{CeremonyID: "ceremony-discard-reuse", ClientID: "test-client"})
				ac.UserID = 10
				ac.AuthState = ceremony.AuthStateAuthenticationCompleted
				ac.Scope = "openid"
				ac.AuthMethods = "pwd"
				ac.Level1AuthCompleted = true
				ac.AuthenticatedAt = &now
				ac.Level1VerifiedAt = &pwdAt
				ac.KeepSignedIn = &ticked

				seedReq := httptest.NewRequest(http.MethodGet, "/", nil)
				seedReq = seedReq.WithContext(reqctx.WithSettings(seedReq.Context(), settings))
				seedRec := httptest.NewRecorder()
				require.NoError(t, ceremonies.AddAuthContext(seedRec, seedReq, ac))
				sess, err := store.Get(seedReq, sessionkeys.AuthServerSessionName)
				require.NoError(t, err)
				sess.Values[sessionkeys.SessionIdentifier] = "reused-sid"
				sess.Values[sessionkeys.KeepSignedIn] = true
				sess.Values[sessionkeys.NeverKeepSignedIn] = true
				require.NoError(t, sess.Save(seedReq, seedRec))
				seedCookies := seedRec.Result().Cookies()
				cookie := seedCookies[len(seedCookies)-1]

				req := httptest.NewRequest(http.MethodGet, "/auth/completed?ceremony=ceremony-discard-reuse", nil)
				req = req.WithContext(reqctx.WithSettings(req.Context(), settings))
				req.AddCookie(cookie)
				rr := httptest.NewRecorder()

				tx := &sql.Tx{}
				datamocks.ExpectRunInTransaction(database, tx)
				row := record.UserSession{
					ID: 5, UserID: 10, SessionIdentifier: "reused-sid",
					Started: now.Add(-time.Hour), LastAccessed: now.Add(-30 * time.Minute),
					ACRLevel: record.ACRLevel1, AuthMethods: "pwd", AuthTime: now.Add(-time.Hour),
					KeepSignedIn: true,
					Clients:      []record.UserSessionClient{{ID: 1, ClientID: 1, UserSessionID: 5}},
				}
				database.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), "reused-sid").
					Return(&row, nil)
				database.On("UserSessionLoadUser", mock.Anything, (*sql.Tx)(nil), mock.Anything).Return(nil)
				database.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), "test-client").Return(
					&record.Client{ID: 1, ClientIdentifier: "test-client", DefaultACRLevel: record.ACRLevel1, AuthorizationCodeEnabled: true}, nil)
				database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(10)).Return(
					&record.User{ID: 10, Subject: "sub-10", Enabled: true}, nil)
				database.On("GetUserPermissionScopes", mock.Anything, (*sql.Tx)(nil), int64(10)).
					Return(tc.heldScopes, nil).Once()
				database.On("GetUserByIDForUpdate", mock.Anything, tx, int64(10)).Return(
					&record.User{ID: 10, Subject: "sub-10", Enabled: true}, nil)
				database.On("AcquireUserSessionRow", mock.Anything, tx, "reused-sid").Return(true, nil)
				database.On("GetUserSessionBySessionIdentifier", mock.Anything, tx, "reused-sid").
					Return(func(context.Context, *sql.Tx, string) *record.UserSession { c := row; return &c }, nil)
				database.On("UserSessionLoadClients", mock.Anything, tx, mock.Anything).Return(nil)
				database.On("UpdateUserSession", mock.Anything, tx, mock.Anything).Return(nil).
					Run(func(args mock.Arguments) { row = *args.Get(2).(*record.UserSession) })
				database.On("UpdateUserSessionClient", mock.Anything, tx, mock.Anything).Return(nil)

				op := NewCompletion(database, usersession.NewManager(database), &afterBindAudit{},
					passThroughScopes{}, noLegalDocuments{}, noopLogoutSender{}, rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false)))
				browser := &adminTestBrowser{store: ceremonies, w: rr, r: req}

				res, err := op.Run(req.Context(), browser, settings, ac, "reused-sid", "127.0.0.1")
				require.NoError(t, err)
				require.Equal(t, "/auth/issue", res.NextStep)

				assert.False(t, row.KeepSignedIn, "reused session records false outside Ask")
				stored, err := store.Get(req, sessionkeys.AuthServerSessionName)
				require.NoError(t, err)
				assert.Equal(t, pwdAt.UTC().Format(time.RFC3339Nano), stored.Values[sessionkeys.KeepSignedInPasswordAt],
					"original password verification instant is stamped")
				assert.NotContains(t, stored.Values, sessionkeys.KeepSignedIn, "prior and carried browser answer are removed")
				if tc.wantNeverMark {
					assert.Equal(t, true, stored.Values[sessionkeys.NeverKeepSignedIn], "admin mark stands")
				} else {
					assert.NotContains(t, stored.Values, sessionkeys.NeverKeepSignedIn, "prior admin mark is cleared")
				}

				cookies := rr.Result().Cookies()
				require.NotEmpty(t, cookies)
				latestCookie := cookies[len(cookies)-1]
				if tc.wantCookieKept {
					assert.Positive(t, latestCookie.MaxAge, "non-admin cookie persists under Always")
				} else {
					assert.Zero(t, latestCookie.MaxAge, "cookie ends with browser")
					assert.True(t, latestCookie.Expires.IsZero())
				}

				// Switching back to Ask must not revive the discarded Yes answer.
				askSettings := &record.Settings{
					SignInMethodsLevel1:              `["pwd"]`,
					SignInMethodsLevel2:              `["otp"]`,
					KeepSignedIn:                     record.KeepSignedInAsk,
					UserSessionIdleTimeoutInSeconds:  7200,
					UserSessionMaxLifetimeInSeconds:  86400,
					KeepSignedInIdleTimeoutInSeconds: 604800,
					KeepSignedInMaxLifetimeInSeconds: 2592000,
				}
				askReq := httptest.NewRequest(http.MethodGet, "/auth/logout/declined", nil)
				askReq = askReq.WithContext(reqctx.WithSettings(askReq.Context(), askSettings))
				askReq.AddCookie(latestCookie)
				askStored, err := store.Get(askReq, sessionkeys.AuthServerSessionName)
				require.NoError(t, err)
				askRec := httptest.NewRecorder()
				require.NoError(t, askStored.Save(askReq, askRec))
				askCookies := askRec.Result().Cookies()
				require.Len(t, askCookies, 1)
				assert.Zero(t, askCookies[0].MaxAge, "later cookie write under Ask ends with browser")
				assert.True(t, askCookies[0].Expires.IsZero())
			})
		}
	})

	t.Run("permission read failure on password reuse stops before binding", func(t *testing.T) {
		cause := errors.New("permission lookup failed on reuse")
		database := datamocks.NewDatabase(t)
		ceremonies, store := newRealAuthServerSessionStore(t, database)
		settings := &record.Settings{
			SignInMethodsLevel1:             `["pwd"]`,
			SignInMethodsLevel2:             `["otp"]`,
			KeepSignedIn:                    record.KeepSignedInNever,
			UserSessionIdleTimeoutInSeconds: 7200,
			UserSessionMaxLifetimeInSeconds: 86400,
		}

		now := time.Now().UTC().Truncate(time.Second)
		ac := ceremony.NewAuthContext(ceremony.Request{CeremonyID: "ceremony-reuse-err", ClientID: "test-client"})
		ac.UserID = 10
		ac.AuthState = ceremony.AuthStateAuthenticationCompleted
		ac.Scope = "openid"
		ac.AuthMethods = "pwd"
		ac.Level1AuthCompleted = true
		ac.AuthenticatedAt = &now
		ac.Level1VerifiedAt = &now
		ac.KeepSignedIn = &ticked

		seedReq := httptest.NewRequest(http.MethodGet, "/", nil)
		seedReq = seedReq.WithContext(reqctx.WithSettings(seedReq.Context(), settings))
		seedRec := httptest.NewRecorder()
		require.NoError(t, ceremonies.AddAuthContext(seedRec, seedReq, ac))
		sess, err := store.Get(seedReq, sessionkeys.AuthServerSessionName)
		require.NoError(t, err)
		sess.Values[sessionkeys.SessionIdentifier] = "reused-sid"
		sess.Values[sessionkeys.KeepSignedIn] = true
		require.NoError(t, sess.Save(seedReq, seedRec))
		seedCookies := seedRec.Result().Cookies()

		req := httptest.NewRequest(http.MethodGet, "/auth/completed?ceremony=ceremony-reuse-err", nil)
		req = req.WithContext(reqctx.WithSettings(req.Context(), settings))
		req.AddCookie(seedCookies[len(seedCookies)-1])

		row := record.UserSession{
			ID: 5, UserID: 10, SessionIdentifier: "reused-sid",
			Started: now.Add(-time.Minute), LastAccessed: now.Add(-time.Minute),
			ACRLevel: record.ACRLevel1, AuthMethods: "pwd", AuthTime: now.Add(-time.Minute),
			KeepSignedIn: true,
		}
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), "reused-sid").Return(&row, nil)
		database.On("UserSessionLoadUser", mock.Anything, (*sql.Tx)(nil), mock.Anything).Return(nil)
		database.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), "test-client").Return(
			&record.Client{ID: 1, ClientIdentifier: "test-client", DefaultACRLevel: record.ACRLevel1, AuthorizationCodeEnabled: true}, nil)
		database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(10)).Return(
			&record.User{ID: 10, Subject: "sub-10", Enabled: true}, nil)
		database.On("GetUserPermissionScopes", mock.Anything, (*sql.Tx)(nil), int64(10)).Return(nil, cause).Once()

		op := NewCompletion(database, usersession.NewManager(database), &afterBindAudit{},
			passThroughScopes{}, noLegalDocuments{}, noopLogoutSender{}, rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false)))
		browser := &adminTestBrowser{store: ceremonies, w: httptest.NewRecorder(), r: req}

		_, err = op.Run(req.Context(), browser, settings, ac, "reused-sid", "127.0.0.1")
		require.ErrorIs(t, err, cause)
		database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
		stored, err := store.Get(req, sessionkeys.AuthServerSessionName)
		require.NoError(t, err)
		assert.Equal(t, true, stored.Values[sessionkeys.KeepSignedIn], "prior browser answer is left untouched on error")
	})
}
