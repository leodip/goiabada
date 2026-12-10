package authflow

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/ceremony"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/sessionkeys"
	"github.com/leodip/goiabada/authserver/internal/usersession"
	"github.com/leodip/goiabada/core/sessionstore"
	"github.com/leodip/goiabada/core/sessionstore/sessiontest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// Two password entries of one user can both be held by the browser and both bind the session it
// arrived with, and the reuse arm's bind and its record of the Keep me signed in answer are separate
// writes. The newer password entry's answer replaces the older one's (#743 decision 2) whatever
// order the two completions' writes land in, so an older ticked box cannot make the cookie outlive
// the browser after a newer unticked one.

// orderBrowser is the handler's per-request adapter over the real ceremony store, for one request.
type orderBrowser struct {
	store *ceremony.Store
	w     http.ResponseWriter
	r     *http.Request
}

func (b *orderBrowser) SaveAuthContext(ac *ceremony.AuthContext) error {
	return b.store.SaveAuthContext(b.w, b.r, ac)
}
func (b *orderBrowser) ClearAuthContext(id string) error {
	return b.store.ClearAuthContext(b.w, b.r, id)
}
func (b *orderBrowser) RegenerateSession(id string, user int64) error {
	return b.store.RegenerateSession(b.w, b.r, id, user)
}
func (b *orderBrowser) ConfirmCeremony(id string) error { return b.store.ConfirmCeremony(b.w, b.r, id) }
func (b *orderBrowser) RegenerateSessionAndBind(id string, user int64, sid string, keep ceremony.KeepSignedIn) error {
	return b.store.RegenerateSessionAndBind(b.w, b.r, id, user, sid, keep)
}
func (b *orderBrowser) RecordKeepSignedIn(id string, keep ceremony.KeepSignedIn) error {
	return b.store.RecordKeepSignedIn(b.w, b.r, id, keep)
}
func (*orderBrowser) Device() usersession.Device    { return usersession.Device{} }
func (*orderBrowser) WriteDeviceCookie(string, int) {}

// afterBindAudit runs afterBind once, at the first audit event: the reuse arm's bump, which it logs
// after its bind has committed and before it records the answer.
type afterBindAudit struct{ afterBind func() }

func (a *afterBindAudit) Log(context.Context, string, map[string]interface{}) {
	if f := a.afterBind; f != nil {
		a.afterBind = nil
		f()
	}
}

func TestBindReusedSession_AnOlderCompletionLeavesTheNewerPasswordEntrysAnswer(t *testing.T) {
	ticked, unticked := true, false
	for _, tc := range []struct {
		name          string
		older, newer  *bool
		olderScopes   []string
		newerScopes   []string
		wantPersisted bool
		wantNeverMark bool
	}{
		{"unticked after ticked", &ticked, &unticked, nil, nil, false, false},
		{"no box after ticked", &ticked, nil, nil, nil, false, false},
		{"ticked after unticked", &unticked, &ticked, nil, nil, true, false},
		{"admin after non-admin ticked", &ticked, &ticked, nil, []string{"authserver:manage"}, false, true},
		{"non-admin ticked after admin", &ticked, &ticked, []string{"authserver:manage"}, nil, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			backend := sessiontest.NewMemoryBackend()
			keep := func(_ context.Context, v map[string]any) (bool, error) {
				if never, _ := v[sessionkeys.NeverKeepSignedIn].(bool); never {
					return false, nil
				}
				answer, _ := v[sessionkeys.KeepSignedIn].(bool)
				return answer, nil
			}
			base, err := sessionstore.NewServerSideStore(backend, sessionkeys.SessionIdentifier, false,
				sessionstore.PersistentCookie(keep), sessionstore.KeyPair{
					AuthenticationKey: []byte("12345678901234567890123456789012"),
					EncryptionKey:     []byte("abcdefghijklmnopqrstuvwxyz123456"),
				}, nil)
			require.NoError(t, err)
			store, err := sessionstore.NewConditionalStore(base, backend)
			require.NoError(t, err)
			ceremonies := ceremony.NewStore(store, sessionkeys.AuthServerSessionName)

			olderAt := time.Now().UTC().Add(-2 * time.Minute).Truncate(time.Second)
			newerAt := olderAt.Add(time.Minute)
			completed := func(id string, at time.Time, answer *bool) *ceremony.AuthContext {
				ac := ceremony.NewAuthContext(ceremony.Request{CeremonyID: id, ClientID: "the-client"})
				ac.UserID = 1
				ac.AuthState = ceremony.AuthStateAuthenticationCompleted
				ac.AuthMethods = "pwd"
				ac.Level1AuthCompleted = true
				ac.AuthenticatedAt = &at
				ac.PasswordVerifiedAt = &at
				ac.KeepSignedIn = answer
				return ac
			}
			older := completed("ceremony-older", olderAt, tc.older)
			newer := completed("ceremony-newer", newerAt, tc.newer)

			// A browser session signed in to the-user-session, holding both ceremonies.
			seedReq := httptest.NewRequest(http.MethodGet, "/", nil)
			seedRec := httptest.NewRecorder()
			require.NoError(t, ceremonies.AddAuthContext(seedRec, seedReq, older))
			require.NoError(t, ceremonies.AddAuthContext(seedRec, seedReq, newer))
			session, err := store.Get(seedReq, sessionkeys.AuthServerSessionName)
			require.NoError(t, err)
			session.Values[sessionkeys.SessionIdentifier] = "the-user-session"
			require.NoError(t, session.Save(seedReq, seedRec))
			seeded := seedRec.Result().Cookies()
			cookie := seeded[len(seeded)-1]
			browser := func() *orderBrowser {
				r := httptest.NewRequest(http.MethodGet, "/auth/completed", nil)
				r.AddCookie(cookie)
				return &orderBrowser{store: ceremonies, r: r, w: httptest.NewRecorder()}
			}

			// The real binding over a database that runs each transaction body on one tx and keeps the
			// row each bind writes.
			database := datamocks.NewDatabase(t)
			tx := &sql.Tx{}
			datamocks.ExpectRunInTransaction(database, tx)
			datamocks.ExpectRunInTransaction(database, tx)
			database.On("GetUserPermissionScopes", mock.Anything, (*sql.Tx)(nil), int64(1)).Return(tc.olderScopes, nil).Once()
			database.On("GetUserPermissionScopes", mock.Anything, (*sql.Tx)(nil), int64(1)).Return(tc.newerScopes, nil).Once()
			row := record.UserSession{ID: 1, UserID: 1, SessionIdentifier: "the-user-session",
				ACRLevel: record.ACRLevel1, AuthMethods: "pwd", AuthTime: olderAt.Add(-time.Hour),
				Clients: []record.UserSessionClient{{ID: 1, ClientID: 1, UserSessionID: 1}}}
			database.On("AcquireUserSessionRow", mock.Anything, tx, "the-user-session").Return(true, nil)
			database.On("GetUserSessionBySessionIdentifier", mock.Anything, tx, "the-user-session").
				Return(func(context.Context, *sql.Tx, string) *record.UserSession { copied := row; return &copied }, nil)
			database.On("UserSessionLoadClients", mock.Anything, tx, mock.Anything).Return(nil)
			database.On("UpdateUserSession", mock.Anything, tx, mock.Anything).Return(nil).
				Run(func(args mock.Arguments) { row = *args.Get(2).(*record.UserSession) })
			database.On("UpdateUserSessionClient", mock.Anything, tx, mock.Anything).Return(nil)

			// The newer completion runs whole between the older one's bind and its record: bind older,
			// bind newer, record newer, record older.
			audit := &afterBindAudit{}
			op := &Completion{database: database, sessions: usersession.NewManager(database), auditLogger: audit}
			plan := reuseSession(false, true, true, false)
			client := &record.Client{ID: 1}
			newerBrowser := browser()
			audit.afterBind = func() {
				_, bindErr := op.bindReusedSession(context.Background(), newerBrowser, plan, newer, client,
					"the-user-session", record.ACRLevel1, "", nil)
				require.NoError(t, bindErr)
			}
			_, err = op.bindReusedSession(context.Background(), browser(), plan, older, client,
				"the-user-session", record.ACRLevel1, "", nil)
			require.NoError(t, err)
			require.True(t, row.AuthTime.Equal(newerAt), "the session row holds the newer authentication")
			assert.Equal(t, tc.wantPersisted, row.KeepSignedIn, "the session row holds the newer password entry's answer")

			readReq := httptest.NewRequest(http.MethodGet, "/", nil)
			readReq.AddCookie(cookie)
			stored, err := store.Get(readReq, sessionkeys.AuthServerSessionName)
			require.NoError(t, err)
			if tc.wantNeverMark {
				assert.Equal(t, true, stored.Values[sessionkeys.NeverKeepSignedIn], "the newer admin mark stands")
				assert.NotContains(t, stored.Values, sessionkeys.KeepSignedIn)
			} else {
				assert.NotContains(t, stored.Values, sessionkeys.NeverKeepSignedIn, "any earlier admin mark is cleared")
				if tc.newer == nil {
					assert.NotContains(t, stored.Values, sessionkeys.KeepSignedIn, "the newer entry showed no box")
				} else {
					assert.Equal(t, *tc.newer, stored.Values[sessionkeys.KeepSignedIn], "the newer entry's answer")
				}
			}

			nextWrite := httptest.NewRecorder()
			require.NoError(t, stored.Save(readReq, nextWrite))
			next := nextWrite.Result().Cookies()
			require.Len(t, next, 1)
			if tc.wantPersisted {
				assert.Positive(t, next[0].MaxAge, "the newer ticked box keeps the cookie past the browser")
			} else {
				assert.Zero(t, next[0].MaxAge, "the cookie ends with the browser, as the newer entry asked")
				assert.True(t, next[0].Expires.IsZero())
			}
		})
	}
}

// When the newer password entry finishes its bind first and the older one arrives second, the
// ordering rule refuses the older bind as stale: neither the user session's keep_signed_in nor the
// browser session's answer is overwritten by the older entry (#538, #1107 decision 3).
func TestBindReusedSession_AnOlderPasswordEntryArrivingAfterANewerOneIsRefusedAndLeavesItsAnswer(t *testing.T) {
	ticked, unticked := true, false
	for _, tc := range []struct {
		name         string
		older, newer *bool
		wantKept     bool
	}{
		{"unticked after ticked", &ticked, &unticked, false},
		{"no box after ticked", &ticked, nil, false},
		{"ticked after unticked", &unticked, &ticked, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			backend := sessiontest.NewMemoryBackend()
			keep := func(_ context.Context, v map[string]any) (bool, error) {
				answer, _ := v[sessionkeys.KeepSignedIn].(bool)
				return answer, nil
			}
			base, err := sessionstore.NewServerSideStore(backend, sessionkeys.SessionIdentifier, false,
				sessionstore.PersistentCookie(keep), sessionstore.KeyPair{
					AuthenticationKey: []byte("12345678901234567890123456789012"),
					EncryptionKey:     []byte("abcdefghijklmnopqrstuvwxyz123456"),
				}, nil)
			require.NoError(t, err)
			store, err := sessionstore.NewConditionalStore(base, backend)
			require.NoError(t, err)
			ceremonies := ceremony.NewStore(store, sessionkeys.AuthServerSessionName)

			olderAt := time.Now().UTC().Add(-2 * time.Minute).Truncate(time.Second)
			newerAt := olderAt.Add(time.Minute)
			completed := func(id string, at time.Time, answer *bool) *ceremony.AuthContext {
				ac := ceremony.NewAuthContext(ceremony.Request{CeremonyID: id, ClientID: "the-client"})
				ac.UserID = 1
				ac.AuthState = ceremony.AuthStateAuthenticationCompleted
				ac.AuthMethods = "pwd"
				ac.Level1AuthCompleted = true
				ac.AuthenticatedAt = &at
				ac.PasswordVerifiedAt = &at
				ac.KeepSignedIn = answer
				return ac
			}
			older := completed("ceremony-older", olderAt, tc.older)
			newer := completed("ceremony-newer", newerAt, tc.newer)

			seedReq := httptest.NewRequest(http.MethodGet, "/", nil)
			seedRec := httptest.NewRecorder()
			require.NoError(t, ceremonies.AddAuthContext(seedRec, seedReq, older))
			require.NoError(t, ceremonies.AddAuthContext(seedRec, seedReq, newer))
			session, err := store.Get(seedReq, sessionkeys.AuthServerSessionName)
			require.NoError(t, err)
			session.Values[sessionkeys.SessionIdentifier] = "the-user-session"
			require.NoError(t, session.Save(seedReq, seedRec))
			seeded := seedRec.Result().Cookies()
			cookie := seeded[len(seeded)-1]
			browser := func() *orderBrowser {
				r := httptest.NewRequest(http.MethodGet, "/auth/completed", nil)
				r.AddCookie(cookie)
				return &orderBrowser{store: ceremonies, r: r, w: httptest.NewRecorder()}
			}

			database := datamocks.NewDatabase(t)
			tx := &sql.Tx{}
			datamocks.ExpectRunInTransaction(database, tx)
			datamocks.ExpectRunInTransaction(database, tx)
			row := record.UserSession{ID: 1, UserID: 1, SessionIdentifier: "the-user-session",
				ACRLevel: record.ACRLevel1, AuthMethods: "pwd", AuthTime: olderAt.Add(-time.Hour),
				Clients: []record.UserSessionClient{{ID: 1, ClientID: 1, UserSessionID: 1}}}
			database.On("AcquireUserSessionRow", mock.Anything, tx, "the-user-session").Return(true, nil)
			database.On("GetUserSessionBySessionIdentifier", mock.Anything, tx, "the-user-session").
				Return(func(context.Context, *sql.Tx, string) *record.UserSession { copied := row; return &copied }, nil)
			database.On("UserSessionLoadClients", mock.Anything, tx, mock.Anything).Return(nil).Once()
			database.On("UpdateUserSession", mock.Anything, tx, mock.Anything).Return(nil).Once().
				Run(func(args mock.Arguments) { row = *args.Get(2).(*record.UserSession) })
			database.On("UpdateUserSessionClient", mock.Anything, tx, mock.Anything).Return(nil).Once()

			database.On("GetUserPermissionScopes", mock.Anything, (*sql.Tx)(nil), int64(1)).Return(nil, nil)
			op := &Completion{database: database, sessions: usersession.NewManager(database), auditLogger: &afterBindAudit{}}
			plan := reuseSession(false, true, true, false)
			client := &record.Client{ID: 1}

			// Newer binds first, then older arrives and is refused as stale.
			_, err = op.bindReusedSession(context.Background(), browser(), plan, newer, client,
				"the-user-session", record.ACRLevel1, "", nil)
			require.NoError(t, err)
			_, err = op.bindReusedSession(context.Background(), browser(), plan, older, client,
				"the-user-session", record.ACRLevel1, "", nil)
			require.ErrorIs(t, err, usersession.ErrStaleAuthentication)

			assert.True(t, row.AuthTime.Equal(newerAt), "the session row holds the newer authentication")
			assert.Equal(t, tc.wantKept, row.KeepSignedIn, "the session row keeps the newer password entry's answer")
		})
	}
}

// A kept session past the regular maximum lifetime (25h > 24h) can accept a newer ticked password
// entry through reuse (keeping the session identifier and not rotating the browser session), then
// receive an older unticked password entry still held in the browser — either password-only or
// with a second factor (OTP or recovery code) verified after the newer password entry. Because the
// unticked answer falls outside the regular maximum, Completion.Run routes the older entry to
// same-user replacement; the authentication ordering rule must refuse that replacement under the
// session row lock so the newer session and its ticked answer stand and no back-channel logout
// delivery is sent (#538, #1107 decisions 5 and 7).
func TestCompletion_OlderUntickedEntryDoesNotReplaceKeptSessionReusedByNewerTickedEntry(t *testing.T) {
	ticked, unticked := true, false
	now := time.Now().UTC().Truncate(time.Second)
	olderPwdAt := now.Add(-3 * time.Minute)
	newerPwdAt := now.Add(-2 * time.Minute)
	laterCodeAt := now.Add(-time.Minute)
	started := now.Add(-25 * time.Hour)

	settings := &record.Settings{
		KeepSignedIn:                     record.KeepSignedInAsk,
		UserSessionIdleTimeoutInSeconds:  7200,
		UserSessionMaxLifetimeInSeconds:  86400,
		KeepSignedInIdleTimeoutInSeconds: 604800,
		KeepSignedInMaxLifetimeInSeconds: 2592000,
		MaxUserSessionsPerUser:           20,
		Issuer:                           "https://auth.example",
	}

	for _, tc := range []struct {
		name               string
		secondFactorMethod string
	}{
		{"password only", ""},
		{"older password with later OTP", "otp"},
		{"older password with later recovery code", "recovery_code"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			ceremonies, store := newRealAuthServerSessionStore(t, database)

			user := &record.User{
				ID:                  10,
				Subject:             "sub-10",
				Enabled:             true,
				OTPEnabled:          tc.secondFactorMethod != "",
				OTPConfigGeneration: 1,
			}

			older := ceremony.NewAuthContext(ceremony.Request{CeremonyID: "ceremony-older-unticked", ClientID: "test-client"})
			older.Scope = "openid"
			older.RecordPasswordVerified(user, olderPwdAt, &unticked)
			switch tc.secondFactorMethod {
			case "otp":
				older.RecordOTPVerified(laterCodeAt, user.OTPConfigGeneration, false)
			case "recovery_code":
				older.RecordRecoveryCodeVerified(laterCodeAt, user.OTPConfigGeneration)
			default:
				older.AuthState = ceremony.AuthStateAuthenticationCompleted
			}

			newer := ceremony.NewAuthContext(ceremony.Request{CeremonyID: "ceremony-newer-ticked", ClientID: "test-client"})
			newer.Scope = "openid"
			newer.RecordPasswordVerified(user, newerPwdAt, &ticked)
			newer.AuthState = ceremony.AuthStateAuthenticationCompleted

			row := record.UserSession{
				ID:                5,
				UserID:            10,
				SessionIdentifier: "kept-session-sid",
				Started:           started,
				LastAccessed:      now.Add(-5 * time.Minute),
				ACRLevel:          record.ACRLevel1,
				AuthMethods:       "pwd",
				AuthTime:          started,
				PasswordAuthTime:  started,
				KeepSignedIn:      true,
				Clients:           []record.UserSessionClient{{ID: 1, ClientID: 1, UserSessionID: 5}},
			}

			seedReq := httptest.NewRequest(http.MethodGet, "/", nil)
			seedReq = seedReq.WithContext(reqctx.WithSettings(seedReq.Context(), settings))
			seedRec := httptest.NewRecorder()
			require.NoError(t, ceremonies.AddAuthContext(seedRec, seedReq, older))
			require.NoError(t, ceremonies.AddAuthContext(seedRec, seedReq, newer))
			sess, err := store.Get(seedReq, sessionkeys.AuthServerSessionName)
			require.NoError(t, err)
			sess.Values[sessionkeys.SessionIdentifier] = row.SessionIdentifier
			sess.Values[sessionkeys.KeepSignedIn] = true
			require.NoError(t, sess.Save(seedReq, seedRec))
			seedCookies := seedRec.Result().Cookies()
			cookie := seedCookies[len(seedCookies)-1]

			tx := &sql.Tx{}
			datamocks.ExpectRunInTransaction(database, tx)
			datamocks.ExpectRunInTransaction(database, tx)

			database.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), row.SessionIdentifier).
				Return(func(context.Context, *sql.Tx, string) *record.UserSession { c := row; return &c }, nil)
			database.On("UserSessionLoadUser", mock.Anything, (*sql.Tx)(nil), mock.Anything).Return(nil)
			database.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), "test-client").Return(
				&record.Client{ID: 1, ClientIdentifier: "test-client", DefaultACRLevel: record.ACRLevel1, AuthorizationCodeEnabled: true}, nil)
			database.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(10)).Return(user, nil)
			database.On("GetUserPermissionScopes", mock.Anything, (*sql.Tx)(nil), int64(10)).Return(nil, nil)

			if tc.secondFactorMethod != "" {
				database.On("AcquireUserRow", mock.Anything, tx, int64(10)).Return(nil).Once()
				database.On("GetUserByID", mock.Anything, tx, int64(10)).Return(user, nil).Once()
			}
			database.On("AcquireUserSessionRow", mock.Anything, tx, row.SessionIdentifier).Return(true, nil)
			database.On("GetUserSessionBySessionIdentifier", mock.Anything, tx, row.SessionIdentifier).
				Return(func(context.Context, *sql.Tx, string) *record.UserSession { c := row; return &c }, nil)
			database.On("UserSessionLoadClients", mock.Anything, tx, mock.Anything).Return(nil).Once()
			database.On("UpdateUserSession", mock.Anything, tx, mock.Anything).Return(nil).Once().
				Run(func(args mock.Arguments) { row = *args.Get(2).(*record.UserSession) })
			database.On("UpdateUserSessionClient", mock.Anything, tx, mock.Anything).Return(nil).Once()

			// Stub create/delete/logout paths ONLY so that before the fix, the test fails on its assertions
			// rather than panicking on unexpected mocks; after the fix, AssertNotCalled verifies none ran.
			database.On("CreateUserSession", mock.Anything, tx, mock.Anything).Return(nil).Maybe().
				Run(func(args mock.Arguments) { args.Get(2).(*record.UserSession).ID = 99 })
			database.On("CreateUserSessionClient", mock.Anything, tx, mock.Anything).Return(nil).Maybe()
			database.On("GetUserSessionsByUserID", mock.Anything, tx, int64(10)).
				Return(func(context.Context, *sql.Tx, int64) []record.UserSession { return []record.UserSession{row} }, nil).Maybe()
			database.On("GetCommittedUserSessionClients", mock.Anything, tx, row.ID).Return([]record.UserSessionClient{
				{
					ID:            1,
					UserSessionID: row.ID,
					ClientID:      2,
					Client: record.Client{
						ID:                   2,
						ClientIdentifier:     "app-on-kept-session",
						BackchannelLogoutURI: "https://app.example/backchannel-logout",
					},
				},
			}, nil).Maybe()
			database.On("DeleteUserSession", mock.Anything, tx, row.ID).Return(nil).Maybe()

			logoutSender := &recordingLogoutSender{}
			op := NewCompletion(database, usersession.NewManager(database), &afterBindAudit{},
				passThroughScopes{}, noLegalDocuments{}, logoutSender)

			makeBrowser := func(cid string) (*http.Request, *adminTestBrowser) {
				r := httptest.NewRequest(http.MethodGet, "/auth/completed?ceremony="+cid, nil)
				r = r.WithContext(reqctx.WithSettings(r.Context(), settings))
				r.AddCookie(cookie)
				return r, &adminTestBrowser{
					store:  ceremonies,
					w:      httptest.NewRecorder(),
					r:      r,
					device: usersession.Device{Identifier: "order-test-device", New: true},
				}
			}

			// 1. Newer ticked entry finishes first and reuses the kept session.
			newerReq, newerBrowser := makeBrowser(newer.Request().CeremonyID)
			newerRes, err := op.Run(newerReq.Context(), newerBrowser, settings, newer, row.SessionIdentifier, "127.0.0.1")
			require.NoError(t, err)
			require.Equal(t, "/auth/issue", newerRes.NextStep)
			require.NoError(t, newerRes.SaveErr)
			require.True(t, row.AuthTime.Equal(newerPwdAt), "newer ticked entry updated the session's auth_time")
			require.True(t, row.PasswordAuthTime.Equal(newerPwdAt), "newer ticked entry updated the session's password_auth_time")
			require.True(t, row.KeepSignedIn, "newer ticked entry kept the session ticked")

			// 2. Older unticked entry arrives second; it must be refused as stale instead of replacing the session.
			olderReq, olderBrowser := makeBrowser(older.Request().CeremonyID)
			olderRes, err := op.Run(olderReq.Context(), olderBrowser, settings, older, row.SessionIdentifier, "127.0.0.1")
			require.NoError(t, err)
			assert.True(t, olderRes.Stale, "older unticked entry must be refused as stale")

			assert.True(t, row.AuthTime.Equal(newerPwdAt), "the newer session's auth_time stands")
			assert.True(t, row.PasswordAuthTime.Equal(newerPwdAt), "the newer session's password_auth_time stands")
			assert.True(t, row.KeepSignedIn, "the newer ticked answer stands on the user session")
			assert.Empty(t, logoutSender.deliveries, "no back-channel logout delivery is sent")
			database.AssertNotCalled(t, "CreateUserSession", mock.Anything, mock.Anything, mock.Anything)
			database.AssertNotCalled(t, "DeleteUserSession", mock.Anything, mock.Anything, mock.Anything)

			readReq := httptest.NewRequest(http.MethodGet, "/", nil)
			readReq.AddCookie(cookie)
			stored, err := store.Get(readReq, sessionkeys.AuthServerSessionName)
			require.NoError(t, err)
			assert.Equal(t, row.SessionIdentifier, stored.Values[sessionkeys.SessionIdentifier], "browser still names the newer session")
			assert.Equal(t, true, stored.Values[sessionkeys.KeepSignedIn], "browser session still holds the newer ticked answer")
		})
	}
}
