package handlers

import (
	"database/sql"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberbrowser"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestHandleAuthLevel1CompletedGet_RememberBrowserSSO(t *testing.T) {
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	const validRawSecret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	validSecret, ok := rememberedbrowser.ParseSecret(validRawSecret)
	require.True(t, ok)
	const mgmtID = "0123456789abcdef0123456789abcdef"

	enabledPolicy := rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(true))
	httpPolicy := rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false))

	newFixture := func(t *testing.T, policy rememberbrowser.SignInPolicy, client *record.Client,
		reqSpec ceremony.Request, session *record.UserSession, user *record.User, rawCookies ...string) (
		http.HandlerFunc, *httptest.ResponseRecorder, *http.Request, *datamocks.Database,
		*handlersmocks.CeremonyStore, *handlersmocks.UserSessionManager, *handlersmocks.AuditLogger, *ceremony.AuthContext,
	) {
		t.Helper()
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		handler := buildAuthLevel1CompletedGet(authLevel1CompletedGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			auditLogger:        auditLogger,
			rememberBrowser:    &policy,
			now:                func() time.Time { return now },
		})

		ac := ceremony.NewAuthContext(reqSpec)
		if session != nil {
			ac.AdoptSession(session)
			ac.AuthState = ceremony.AuthStateLevel1ExistingSession
		}

		httpReq := httptest.NewRequest(http.MethodGet, "/auth/level1completed?"+ceremony.QueryParameter+"="+reqSpec.CeremonyID, nil)
		for _, v := range rawCookies {
			httpReq.AddCookie(&http.Cookie{Name: rememberedBrowserCookieName, Value: v})
		}
		ctx := reqctx.WithSettings(httpReq.Context(), &record.Settings{
			SignInMethodsLevel1:             `["pwd"]`,
			SignInMethodsLevel2:             `["otp"]`,
			ID:                              1,
			Issuer:                          "https://auth.example.com",
			RememberBrowserEnabled:          true,
			RememberBrowserLifetimeDays:     30,
			UserSessionIdleTimeoutInSeconds: 3600,
			UserSessionMaxLifetimeInSeconds: 86400,
		})
		if session != nil {
			ctx = reqctx.WithSessionIdentifier(ctx, session.SessionIdentifier)
		}
		httpReq = httpReq.WithContext(ctx)
		rr := httptest.NewRecorder()
		return handler, rr, httpReq, database, ceremonyStore, userSessionManager, auditLogger, ac
	}

	makeUser := func() *record.User {
		return &record.User{
			ID:                  7,
			Subject:             "sub-7",
			Enabled:             true,
			OTPEnabled:          true,
			OTPSecretEncrypted:  []byte("enc"),
			AuthStateGeneration: 1,
			Level2Generation:    2,
		}
	}
	makeMarkedSession := func(user *record.User) *record.UserSession {
		return &record.UserSession{
			ID:                            10,
			SessionIdentifier:             "sess-marked",
			UserID:                        user.ID,
			ACRLevel:                      record.ACRLevel2Optional,
			AuthMethods:                   "pwd " + oidc.AMRRememberedBrowser,
			AuthTime:                      now.Add(-5 * time.Minute),
			Level1AuthTime:                now.Add(-5 * time.Minute),
			Started:                       now.Add(-5 * time.Minute),
			LastAccessed:                  now.Add(-time.Minute),
			AuthStateGeneration:           user.AuthStateGeneration,
			Level2Generation:              user.Level2Generation,
			RememberedBrowserManagementID: sql.NullString{String: mgmtID, Valid: true},
		}
	}
	makeParticipatingClient := func() *record.Client {
		return &record.Client{
			ID:                       2,
			ClientIdentifier:         "app-opt",
			Enabled:                  true,
			AuthorizationCodeEnabled: true,
			DefaultACRLevel:          record.ACRLevel2Optional,
			AllowRememberedBrowser:   true,
		}
	}
	makeReq := func(clientID string, target record.ACRLevel, maxDays int) ceremony.Request {
		return ceremony.Request{
			CeremonyID:             testCeremonyID,
			ClientID:               clientID,
			RedirectURI:            "https://app.example/cb",
			ResponseType:           "code",
			RequestedScope:         "openid",
			TargetACRLevel:         target.String(),
			RememberBrowserMaxDays: maxDays,
		}
	}

	t.Run("permitted marked optional SSO with matching active entry routes to /auth/completed", func(t *testing.T) {
		t.Parallel()
		user := makeUser()
		session := makeMarkedSession(user)
		client := makeParticipatingClient()
		handler, rr, httpReq, db, cs, usm, _, ac := newFixture(t, enabledPolicy, client,
			makeReq(client.ClientIdentifier, record.ACRLevel2Optional, 30), session, user, validRawSecret)

		cs.On("GetAuthContext", httpReq).Return(ac, nil).Once()
		db.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), session.SessionIdentifier).Return(session, nil).Once()
		usm.On("HasValidUserSession", session, mock.Anything, mock.Anything, (*int64)(nil)).Return(true).Once()
		db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
		db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), client.ClientIdentifier).Return(client, nil).Once()
		db.On("GetRememberedBrowserBySecretHash", mock.Anything, (*sql.Tx)(nil), validSecret.Digest()).Return(makeActiveRememberedRow(user, now, mgmtID), nil).Once()
		cs.On("SaveAuthContext", rr, httpReq, mock.MatchedBy(func(saved *ceremony.AuthContext) bool {
			return saved.AuthState == ceremony.AuthStateAuthenticationCompleted
		})).Return(nil).Once()

		handler.ServeHTTP(rr, httpReq)

		require.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, testCeremonyID, assertStepLocation(t, rr.Header().Get("Location"), "/auth/completed"))
	})

	t.Run("strict optional client requires /auth/level2 without reading remembered_browsers", func(t *testing.T) {
		t.Parallel()
		user := makeUser()
		session := makeMarkedSession(user)
		client := makeParticipatingClient()
		client.AllowRememberedBrowser = false
		handler, rr, httpReq, db, cs, usm, _, ac := newFixture(t, enabledPolicy, client,
			makeReq(client.ClientIdentifier, record.ACRLevel2Optional, 0), session, user, validRawSecret)

		cs.On("GetAuthContext", httpReq).Return(ac, nil).Once()
		db.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), session.SessionIdentifier).Return(session, nil).Once()
		usm.On("HasValidUserSession", session, mock.Anything, mock.Anything, (*int64)(nil)).Return(true).Once()
		db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
		db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), client.ClientIdentifier).Return(client, nil).Once()
		cs.On("SaveAuthContext", rr, httpReq, mock.MatchedBy(func(saved *ceremony.AuthContext) bool {
			return saved.AuthState == ceremony.AuthStateRequiresLevel2
		})).Return(nil).Once()

		handler.ServeHTTP(rr, httpReq)

		require.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, testCeremonyID, assertStepLocation(t, rr.Header().Get("Location"), "/auth/level2"))
		db.AssertNotCalled(t, "GetRememberedBrowserBySecretHash", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("plain HTTP denies marked optional SSO even with valid cookie and positive snapshot", func(t *testing.T) {
		t.Parallel()
		user := makeUser()
		session := makeMarkedSession(user)
		client := makeParticipatingClient()
		handler, rr, httpReq, db, cs, usm, _, ac := newFixture(t, httpPolicy, client,
			makeReq(client.ClientIdentifier, record.ACRLevel2Optional, 30), session, user, validRawSecret)

		cs.On("GetAuthContext", httpReq).Return(ac, nil).Once()
		db.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), session.SessionIdentifier).Return(session, nil).Once()
		usm.On("HasValidUserSession", session, mock.Anything, mock.Anything, (*int64)(nil)).Return(true).Once()
		db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
		db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), client.ClientIdentifier).Return(client, nil).Once()
		cs.On("SaveAuthContext", rr, httpReq, mock.MatchedBy(func(saved *ceremony.AuthContext) bool {
			return saved.AuthState == ceremony.AuthStateRequiresLevel2
		})).Return(nil).Once()

		handler.ServeHTTP(rr, httpReq)

		require.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, testCeremonyID, assertStepLocation(t, rr.Header().Get("Location"), "/auth/level2"))
		db.AssertNotCalled(t, "GetRememberedBrowserBySecretHash", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("missing cookie, duplicate cookie, foreign entry, mismatched management id, expired entry, locked authenticator, and invalidated adoption route to /auth/level2", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name        string
			cookies     []string
			expectQuery bool
			rowFn       func(user *record.User) *record.RememberedBrowser
			mutate      func(user *record.User, session *record.UserSession, ac *ceremony.AuthContext)
		}{
			{
				name:    "missing cookie",
				cookies: nil,
			},
			{
				name:    "duplicate cookie",
				cookies: []string{validRawSecret, validRawSecret},
			},
			{
				name:        "unknown entry",
				cookies:     []string{validRawSecret},
				expectQuery: true,
				rowFn:       func(*record.User) *record.RememberedBrowser { return nil },
			},
			{
				name:        "foreign entry",
				cookies:     []string{validRawSecret},
				expectQuery: true,
				rowFn: func(user *record.User) *record.RememberedBrowser {
					row := makeActiveRememberedRow(user, now, mgmtID)
					row.UserID = 999
					return row
				},
			},
			{
				name:        "mismatched management id",
				cookies:     []string{validRawSecret},
				expectQuery: true,
				rowFn: func(user *record.User) *record.RememberedBrowser {
					return makeActiveRememberedRow(user, now, "fedcba9876543210fedcba9876543210")
				},
			},
			{
				name:        "expired entry at equality boundary",
				cookies:     []string{validRawSecret},
				expectQuery: true,
				rowFn: func(user *record.User) *record.RememberedBrowser {
					row := makeActiveRememberedRow(user, now, mgmtID)
					row.ExpiresAt = now
					return row
				},
			},
			{
				name:    "locked authenticator",
				cookies: []string{validRawSecret},
				mutate: func(user *record.User, _ *record.UserSession, _ *ceremony.AuthContext) {
					user.OTPConsecutiveFailures = record.OTPConsecutiveFailureLimit
				},
			},
			{
				name:    "invalidated adoption (session auth_time moved)",
				cookies: []string{validRawSecret},
				mutate: func(_ *record.User, session *record.UserSession, _ *ceremony.AuthContext) {
					session.AuthTime = session.AuthTime.Add(5 * time.Second)
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				user := makeUser()
				session := makeMarkedSession(user)
				client := makeParticipatingClient()
				handler, rr, httpReq, db, cs, usm, _, ac := newFixture(t, enabledPolicy, client,
					makeReq(client.ClientIdentifier, record.ACRLevel2Optional, 30), session, user, tc.cookies...)
				if tc.mutate != nil {
					tc.mutate(user, session, ac)
				}

				cs.On("GetAuthContext", httpReq).Return(ac, nil).Once()
				db.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), session.SessionIdentifier).Return(session, nil).Once()
				usm.On("HasValidUserSession", session, mock.Anything, mock.Anything, (*int64)(nil)).Return(true).Once()
				db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
				db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), client.ClientIdentifier).Return(client, nil).Once()
				if tc.expectQuery {
					db.On("GetRememberedBrowserBySecretHash", mock.Anything, (*sql.Tx)(nil), validSecret.Digest()).Return(tc.rowFn(user), nil).Once()
				}
				cs.On("SaveAuthContext", rr, httpReq, mock.MatchedBy(func(saved *ceremony.AuthContext) bool {
					return saved.AuthState == ceremony.AuthStateRequiresLevel2
				})).Return(nil).Once()

				handler.ServeHTTP(rr, httpReq)

				require.Equal(t, http.StatusFound, rr.Code)
				assert.Equal(t, testCeremonyID, assertStepLocation(t, rr.Header().Get("Location"), "/auth/level2"))
			})
		}
	})

	t.Run("lookup error logs redacted warning without secret or digest and routes to /auth/level2", func(t *testing.T) {
		logs := logtest.CaptureSlog(t)
		user := makeUser()
		session := makeMarkedSession(user)
		client := makeParticipatingClient()
		handler, rr, httpReq, db, cs, usm, _, ac := newFixture(t, enabledPolicy, client,
			makeReq(client.ClientIdentifier, record.ACRLevel2Optional, 30), session, user, validRawSecret)

		cs.On("GetAuthContext", httpReq).Return(ac, nil).Once()
		db.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), session.SessionIdentifier).Return(session, nil).Once()
		usm.On("HasValidUserSession", session, mock.Anything, mock.Anything, (*int64)(nil)).Return(true).Once()
		db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
		db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), client.ClientIdentifier).Return(client, nil).Once()
		db.On("GetRememberedBrowserBySecretHash", mock.Anything, (*sql.Tx)(nil), validSecret.Digest()).Return(nil, errors.New("db timeout")).Once()
		cs.On("SaveAuthContext", rr, httpReq, mock.MatchedBy(func(saved *ceremony.AuthContext) bool {
			return saved.AuthState == ceremony.AuthStateRequiresLevel2
		})).Return(nil).Once()

		handler.ServeHTTP(rr, httpReq)

		require.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, testCeremonyID, assertStepLocation(t, rr.Header().Get("Location"), "/auth/level2"))
		assertRedactedRememberBrowserLog(t, logs, slog.LevelWarn, user.ID, validRawSecret, independentSHA256Hex(validRawSecret), mgmtID)
	})

	t.Run("proof-first routing restarts expired session and refuses disabled user before remembered-browser lookup", func(t *testing.T) {
		t.Parallel()

		t.Run("expired session restarts at /auth/level1", func(t *testing.T) {
			t.Parallel()
			user := makeUser()
			session := makeMarkedSession(user)
			client := makeParticipatingClient()
			handler, rr, httpReq, db, cs, usm, _, ac := newFixture(t, enabledPolicy, client,
				makeReq(client.ClientIdentifier, record.ACRLevel2Optional, 30), session, user, validRawSecret)

			cs.On("GetAuthContext", httpReq).Return(ac, nil).Once()
			db.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), session.SessionIdentifier).Return(session, nil).Once()
			usm.On("HasValidUserSession", session, mock.Anything, mock.Anything, (*int64)(nil)).Return(false).Once()
			cs.On("SaveAuthContext", rr, httpReq, mock.MatchedBy(func(saved *ceremony.AuthContext) bool {
				return saved.AuthState == ceremony.AuthStateRequiresLevel1
			})).Return(nil).Once()

			handler.ServeHTTP(rr, httpReq)

			require.Equal(t, http.StatusFound, rr.Code)
			assert.Equal(t, testCeremonyID, assertStepLocation(t, rr.Header().Get("Location"), "/auth/level1"))
			db.AssertNotCalled(t, "GetRememberedBrowserBySecretHash", mock.Anything, mock.Anything, mock.Anything)
		})

		t.Run("disabled user answers access_denied", func(t *testing.T) {
			t.Parallel()
			user := makeUser()
			user.Enabled = false
			session := makeMarkedSession(user)
			client := makeParticipatingClient()
			handler, rr, httpReq, db, cs, usm, al, ac := newFixture(t, enabledPolicy, client,
				makeReq(client.ClientIdentifier, record.ACRLevel2Optional, 30), session, user, validRawSecret)
			stubRegisteredRedirectURI(db, "https://app.example/cb")

			cs.On("GetAuthContext", httpReq).Return(ac, nil).Once()
			db.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), session.SessionIdentifier).Return(session, nil).Once()
			usm.On("HasValidUserSession", session, mock.Anything, mock.Anything, (*int64)(nil)).Return(true).Once()
			db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
			db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), client.ClientIdentifier).Return(client, nil).Once()
			al.On("Log", mock.Anything, audit.EventUserDisabled, map[string]interface{}{"user_id": user.ID}).Return().Once()
			cs.On("ClearAuthContext", rr, httpReq, testCeremonyID).Return(nil).Once()

			handler.ServeHTTP(rr, httpReq)

			require.Equal(t, http.StatusFound, rr.Code)
			assert.Contains(t, rr.Header().Get("Location"), "error=access_denied")
			db.AssertNotCalled(t, "GetRememberedBrowserBySecretHash", mock.Anything, mock.Anything, mock.Anything)
		})
	})

	t.Run("level 1 target over marked session and genuine stronger session route to /auth/completed without lookup", func(t *testing.T) {
		t.Parallel()

		t.Run("level 1 target requires no cookie or HTTPS policy", func(t *testing.T) {
			t.Parallel()
			user := makeUser()
			session := makeMarkedSession(user)
			client := &record.Client{
				ID:                       3,
				ClientIdentifier:         "app-l1",
				Enabled:                  true,
				AuthorizationCodeEnabled: true,
				DefaultACRLevel:          record.ACRLevel1,
				AllowRememberedBrowser:   false,
			}
			handler, rr, httpReq, db, cs, usm, _, ac := newFixture(t, httpPolicy, client,
				makeReq(client.ClientIdentifier, record.ACRLevel1, 0), session, user)

			cs.On("GetAuthContext", httpReq).Return(ac, nil).Once()
			db.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), session.SessionIdentifier).Return(session, nil).Once()
			usm.On("HasValidUserSession", session, mock.Anything, mock.Anything, (*int64)(nil)).Return(true).Once()
			db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
			db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), client.ClientIdentifier).Return(client, nil).Once()
			cs.On("SaveAuthContext", rr, httpReq, mock.MatchedBy(func(saved *ceremony.AuthContext) bool {
				return saved.AuthState == ceremony.AuthStateAuthenticationCompleted
			})).Return(nil).Once()

			handler.ServeHTTP(rr, httpReq)

			require.Equal(t, http.StatusFound, rr.Code)
			assert.Equal(t, testCeremonyID, assertStepLocation(t, rr.Header().Get("Location"), "/auth/completed"))
			db.AssertNotCalled(t, "GetRememberedBrowserBySecretHash", mock.Anything, mock.Anything, mock.Anything)
		})

		t.Run("genuine stronger mandatory session satisfies strict optional client", func(t *testing.T) {
			t.Parallel()
			user := makeUser()
			session := makeMarkedSession(user)
			session.ACRLevel = record.ACRLevel2Mandatory
			session.AuthMethods = "pwd otp"
			session.RememberedBrowserManagementID = sql.NullString{}
			client := makeParticipatingClient()
			client.AllowRememberedBrowser = false
			handler, rr, httpReq, db, cs, usm, _, ac := newFixture(t, enabledPolicy, client,
				makeReq(client.ClientIdentifier, record.ACRLevel2Optional, 0), session, user)

			cs.On("GetAuthContext", httpReq).Return(ac, nil).Once()
			db.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), session.SessionIdentifier).Return(session, nil).Once()
			usm.On("HasValidUserSession", session, mock.Anything, mock.Anything, (*int64)(nil)).Return(true).Once()
			db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), user.ID).Return(user, nil).Once()
			db.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), client.ClientIdentifier).Return(client, nil).Once()
			cs.On("SaveAuthContext", rr, httpReq, mock.MatchedBy(func(saved *ceremony.AuthContext) bool {
				return saved.AuthState == ceremony.AuthStateAuthenticationCompleted
			})).Return(nil).Once()

			handler.ServeHTTP(rr, httpReq)

			require.Equal(t, http.StatusFound, rr.Code)
			assert.Equal(t, testCeremonyID, assertStepLocation(t, rr.Header().Get("Location"), "/auth/completed"))
			db.AssertNotCalled(t, "GetRememberedBrowserBySecretHash", mock.Anything, mock.Anything, mock.Anything)
		})
	})
}
