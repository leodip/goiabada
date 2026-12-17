package handlers

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/issuance"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberbrowser"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

type markedIssueFixture struct {
	pageRenderer   *handlersmocks.PageRenderer
	ceremonyStore  *handlersmocks.CeremonyStore
	codeIssuer     *handlersmocks.CodeIssuer
	implicitIssuer *handlersmocks.ImplicitTokenIssuer
	sessionManager *handlersmocks.UserSessionManager
	permChecker    *handlersmocks.PermissionChecker
	database       *datamocks.Database
	auditLogger    *handlersmocks.AuditLogger
	settings       *record.Settings
	client         *record.Client
	user           *record.User
	session        *record.UserSession
	authContext    *ceremony.AuthContext
	policy         rememberbrowser.SignInPolicy
	now            time.Time
	cookieValue    string
	req            *http.Request
	rr             *httptest.ResponseRecorder
	serve          func()
}

func newMarkedIssueFixture(t *testing.T, freshBound bool, prompt string) *markedIssueFixture {
	t.Helper()

	const (
		callback = "https://example.com/callback"
		mgmtID   = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		sid      = liveSessionIdentifier
	)
	now := time.Date(2026, 12, 13, 14, 0, 0, 0, time.UTC)
	// Password verified 45 minutes ago (beyond the 30-minute pre-bind cap) while session remains valid.
	pwdAt := now.Add(-45 * time.Minute)
	secret := rememberedbrowser.MintSecret()
	cookieVal := strings.Repeat("a", 64)
	if parsed, ok := rememberedbrowser.ParseSecret(cookieVal); ok {
		secret = parsed
	}
	_ = secret

	settings := &record.Settings{
		SignInMethodsLevel1:             `["pwd"]`,
		SignInMethodsLevel2:             `["otp"]`,
		ID:                              1,
		RememberBrowserEnabled:          true,
		RememberBrowserLifetimeDays:     30,
		UserSessionIdleTimeoutInSeconds: 3600,
		UserSessionMaxLifetimeInSeconds: 86400,
	}
	allowImplicit := true
	client := &record.Client{
		ID:                       10,
		ClientIdentifier:         "test-client",
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
		ImplicitGrantEnabled:     &allowImplicit,
		DefaultACRLevel:          record.ACRLevel2Optional,
		AllowRememberedBrowser:   true,
	}
	user := &record.User{
		ID:                  123,
		Subject:             "user-sub-123",
		Enabled:             true,
		OTPEnabled:          true,
		OTPSecretEncrypted:  []byte("sealed-totp"),
		AuthStateGeneration: 5,
		Level2Generation:    3,
	}
	session := &record.UserSession{
		ID:                            55,
		SessionIdentifier:             sid,
		UserID:                        user.ID,
		Started:                       pwdAt,
		LastAccessed:                  now.Add(-2 * time.Minute),
		AuthTime:                      pwdAt,
		Level1AuthTime:                pwdAt,
		ACRLevel:                      record.ACRLevel2Optional,
		AuthMethods:                   oidc.AuthMethodPassword.String() + " " + oidc.AMRRememberedBrowser,
		AuthStateGeneration:           user.AuthStateGeneration,
		Level2Generation:              user.Level2Generation,
		RememberedBrowserManagementID: sql.NullString{String: mgmtID, Valid: true},
	}

	ceremonyReq := ceremony.Request{
		CeremonyID:             testCeremonyID,
		ClientID:               client.ClientIdentifier,
		ResponseType:           "code",
		RedirectURI:            callback,
		RequestedScope:         "openid profile",
		State:                  "test-state",
		Nonce:                  "test-nonce",
		Prompt:                 prompt,
		RememberBrowserMaxDays: 30,
	}
	ceremonyReq.SetTargetACRLevel(record.ACRLevel2Optional)

	ac := ceremony.NewAuthContext(ceremonyReq)
	ac.Scope = "openid profile"
	if freshBound {
		ac.RecordLevel1Verified(signinmethods.IDPassword, user, pwdAt)
		ac.ACRLevel = record.ACRLevel2Optional
		ac.AuthMethods = session.AuthMethods
		ac.AuthenticatedAt = &pwdAt
		ac.RememberBrowserSpent = true
		bound, ok := ac.NewRememberBrowserBoundSkip(session)
		require.True(t, ok)
		ac.RememberBrowserBoundSkip = bound
	} else {
		ac.AdoptSession(session)
		ac.AuthenticatedAt = &pwdAt
	}
	ac.AuthState = ceremony.AuthStateReadyToIssueCode

	f := &markedIssueFixture{
		pageRenderer:   handlersmocks.NewPageRenderer(t),
		ceremonyStore:  handlersmocks.NewCeremonyStore(t),
		codeIssuer:     handlersmocks.NewCodeIssuer(t),
		implicitIssuer: handlersmocks.NewImplicitTokenIssuer(t),
		sessionManager: handlersmocks.NewUserSessionManager(t),
		permChecker:    handlersmocks.NewPermissionChecker(t),
		database:       datamocks.NewDatabase(t),
		auditLogger:    handlersmocks.NewAuditLogger(t),
		settings:       settings,
		client:         client,
		user:           user,
		session:        session,
		authContext:    ac,
		policy:         rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(true)),
		now:            now,
		cookieValue:    cookieVal,
		rr:             httptest.NewRecorder(),
	}

	f.ceremonyStore.On("GetAuthContext", mock.Anything).Return(ac, nil).Maybe()
	f.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, client.ClientIdentifier).Return(client, nil).Maybe()
	f.database.On("ClientLoadRedirectURIs", mock.Anything, mock.Anything, client).Run(func(args mock.Arguments) {
		args.Get(2).(*record.Client).RedirectURIs = []record.RedirectURI{{URI: callback}}
	}).Return(nil).Maybe()
	f.database.On("GetRedirectURIsByClientID", mock.Anything, mock.Anything, client.ID).
		Return([]record.RedirectURI{{URI: callback}}, nil).Maybe()
	f.database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, sid).Return(session, nil).Maybe()
	f.sessionManager.On("HasValidUserSession", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(true).Maybe()
	f.database.On("GetUserByID", mock.Anything, mock.Anything, user.ID).Return(user, nil).Maybe()
	f.permChecker.On("FilterOutScopesWhereUserIsNotAuthorized", mock.Anything, mock.Anything, user).
		Return("openid profile", nil).Maybe()

	f.req = httptest.NewRequest(http.MethodGet, "/auth/issue?ceremony="+testCeremonyID, nil)
	ctx := reqctx.WithSettings(f.req.Context(), settings)
	ctx = reqctx.WithSessionIdentifier(ctx, sid)
	f.req = f.req.WithContext(ctx)

	f.serve = func() {
		if f.cookieValue != "" {
			f.req.Header.Set("Cookie", rememberedBrowserCookieName+"="+f.cookieValue)
		}
		p := f.policy
		handler := buildIssueGet(issueGetDeps{
			pageRenderer:            f.pageRenderer,
			ceremonyStore:           f.ceremonyStore,
			codeIssuer:              f.codeIssuer,
			implicitTokenIssuer:     f.implicitIssuer,
			database:                f.database,
			auditLogger:             f.auditLogger,
			userSessionManager:      f.sessionManager,
			permissionChecker:       f.permChecker,
			rememberBrowser:         &p,
			rememberedBrowserCookie: NewRememberedBrowserCookie(p.TrustedInputs().CookieSecure).WithClock(func() time.Time { return f.now }),
			now:                     func() time.Time { return f.now },
		})
		handler.ServeHTTP(f.rr, f.req)
	}
	return f
}

func TestHandleIssueGet_MarkedOptionalPreparedCeremoniesBeyondPreBindCap(t *testing.T) {
	for _, tc := range []struct {
		name       string
		freshBound bool
		prompt     string
	}{
		{"prepared fresh-bound skip beyond 30-minute pre-bind cap", true, ""},
		{"prepared adopted marked SSO interactive", false, ""},
		{"prepared adopted marked SSO silent (prompt=none)", false, "none"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newMarkedIssueFixture(t, tc.freshBound, tc.prompt)

			var captured *issuance.CreateCodeInput
			f.codeIssuer.On("IssueAuthCodeTx", mock.Anything, mock.AnythingOfType("*issuance.CreateCodeInput")).
				Run(func(args mock.Arguments) {
					captured = args.Get(1).(*issuance.CreateCodeInput)
				}).
				Return(&record.Code{
					ID:          99,
					Code:        "issued-code-1",
					ClientID:    f.client.ID,
					RedirectURI: "https://example.com/callback",
					State:       "test-state",
				}, nil).Once()
			f.auditLogger.On("Log", mock.Anything, audit.EventCreatedAuthCode, mock.Anything).Return().Once()
			f.ceremonyStore.On("ClearAuthContext", mock.Anything, mock.Anything, testCeremonyID).Return(nil).Once()

			f.serve()

			require.Equal(t, http.StatusFound, f.rr.Code)
			loc, err := url.Parse(f.rr.Header().Get("Location"))
			require.NoError(t, err)
			assert.Equal(t, "issued-code-1", loc.Query().Get("code"))
			require.NotNil(t, captured)
			assert.Equal(t, record.ACRLevel2Optional, captured.ACRLevel)
			assert.Equal(t, "pwd remembered_browser", captured.AuthMethods)
			require.NotNil(t, captured.RememberedBrowser)
			assert.Equal(t, f.settings.ID, captured.RememberedBrowser.SettingsID)
			assert.Equal(t, f.client.ID, captured.RememberedBrowser.ClientRowID)
			assert.False(t, captured.RememberedBrowser.PresentedSecret.IsZero())

			// Verify EvaluatePolicy closure uses PurposeIssueBoundSkip (for fresh) or PurposeReuse (for adopted).
			assert.True(t, captured.RememberedBrowser.EvaluatePolicy(f.now, f.settings, f.client, f.user, f.session, true))
			drifted := *f.session
			drifted.AuthTime = drifted.AuthTime.Add(time.Microsecond)
			assert.False(t, captured.RememberedBrowser.EvaluatePolicy(f.now, f.settings, f.client, f.user, &drifted, true),
				"locked EvaluatePolicy must reject drifted session auth_time without borrowing a newer login")
		})
	}
}

func TestHandleIssueGet_MarkedOptionalPreTransactionDenials(t *testing.T) {
	t.Run("plain HTTP denies fresh-bound and adopted ceremonies without calling IssueAuthCodeTx", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			freshBound bool
			prompt     string
		}{
			{"interactive fresh-bound", true, ""},
			{"interactive adopted", false, ""},
			{"silent adopted", false, "none"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				f := newMarkedIssueFixture(t, tc.freshBound, tc.prompt)
				f.policy = rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false))

				switch {
				case tc.prompt == "none":
					f.ceremonyStore.On("ClearAuthContext", mock.Anything, mock.Anything, testCeremonyID).Return(nil).Once()
				case tc.freshBound:
					f.ceremonyStore.On("SaveAuthContextIfExpected", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
				default:
					f.ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
				}

				f.serve()

				require.Equal(t, http.StatusFound, f.rr.Code)
				loc, err := url.Parse(f.rr.Header().Get("Location"))
				require.NoError(t, err)
				if tc.prompt == "none" {
					assert.Equal(t, oidc.ErrorInteractionRequired, loc.Query().Get("error"))
					assert.Equal(t, "Higher authentication level required", loc.Query().Get("error_description"))
				} else {
					assert.Equal(t, "/auth/level1", loc.Path)
					assert.Equal(t, ceremony.AuthStateRequiresLevel1, f.authContext.AuthState)
					assert.Nil(t, f.authContext.RememberBrowserBoundSkip)
				}
				f.codeIssuer.AssertNotCalled(t, "IssueAuthCodeTx", mock.Anything, mock.Anything)
			})
		}
	})

	t.Run("missing cookie, missing bound snapshot, stale adoption, locked authenticator, and disallowed policy deny before IssueAuthCodeTx", func(t *testing.T) {
		cases := []struct {
			name       string
			freshBound bool
			prompt     string
			mutate     func(*markedIssueFixture)
		}{
			{"missing cookie on fresh-bound", true, "", func(f *markedIssueFixture) { f.cookieValue = "" }},
			{"missing cookie on silent adopted", false, "none", func(f *markedIssueFixture) { f.cookieValue = "" }},
			{"missing RememberBrowserBoundSkip on fresh-bound", true, "", func(f *markedIssueFixture) { f.authContext.RememberBrowserBoundSkip = nil }},
			{"mismatched session identifier on bound snapshot", true, "", func(f *markedIssueFixture) { f.authContext.RememberBrowserBoundSkip.SessionIdentifier = "sess-other" }},
			{"stale adopted session auth_time", false, "none", func(f *markedIssueFixture) { f.session.AuthTime = f.session.AuthTime.Add(time.Minute) }},
			{"locked authenticator", true, "", func(f *markedIssueFixture) { f.user.OTPConsecutiveFailures = record.OTPConsecutiveFailureLimit }},
			{"moved OTP config generation", false, "none", func(f *markedIssueFixture) { f.user.Level2Generation++ }},
			{"client disallowed remembering", true, "", func(f *markedIssueFixture) { f.client.AllowRememberedBrowser = false }},
			{"deployment disabled remembering", false, "none", func(f *markedIssueFixture) { f.settings.RememberBrowserEnabled = false }},
			{"session association missing", false, "", func(f *markedIssueFixture) { f.session.RememberedBrowserManagementID = sql.NullString{} }},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				f := newMarkedIssueFixture(t, tc.freshBound, tc.prompt)
				tc.mutate(f)

				switch {
				case tc.prompt == "none":
					f.ceremonyStore.On("ClearAuthContext", mock.Anything, mock.Anything, testCeremonyID).Return(nil).Once()
				case tc.freshBound:
					f.ceremonyStore.On("SaveAuthContextIfExpected", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
				default:
					f.ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
				}

				f.serve()

				require.Equal(t, http.StatusFound, f.rr.Code)
				loc, err := url.Parse(f.rr.Header().Get("Location"))
				require.NoError(t, err)
				if tc.prompt == "none" {
					assert.Equal(t, oidc.ErrorInteractionRequired, loc.Query().Get("error"))
					assert.Equal(t, "Higher authentication level required", loc.Query().Get("error_description"))
				} else {
					assert.Equal(t, "/auth/level1", loc.Path)
					assert.Equal(t, ceremony.AuthStateRequiresLevel1, f.authContext.AuthState)
				}
				f.codeIssuer.AssertNotCalled(t, "IssueAuthCodeTx", mock.Anything, mock.Anything)
			})
		}
	})
}

func TestHandleIssueGet_MarkedOptionalLateRefusalFromIssueAuthCodeTx(t *testing.T) {
	t.Run("interactive fresh-bound late denial restarts at level 1 using conditional save", func(t *testing.T) {
		f := newMarkedIssueFixture(t, true, "")
		f.codeIssuer.On("IssueAuthCodeTx", mock.Anything, mock.Anything).Return(nil, issuance.ErrIssuingRememberedBrowserDenied).Once()
		f.ceremonyStore.On("SaveAuthContextIfExpected", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()

		f.serve()

		require.Equal(t, http.StatusFound, f.rr.Code)
		loc, err := url.Parse(f.rr.Header().Get("Location"))
		require.NoError(t, err)
		assert.Equal(t, "/auth/level1", loc.Path)
		assert.Equal(t, ceremony.AuthStateRequiresLevel1, f.authContext.AuthState)
		assert.Nil(t, f.authContext.RememberBrowserBoundSkip)
	})

	t.Run("silent late remembered-browser denial returns interaction_required", func(t *testing.T) {
		f := newMarkedIssueFixture(t, false, "none")
		f.codeIssuer.On("IssueAuthCodeTx", mock.Anything, mock.Anything).Return(nil, issuance.ErrIssuingRememberedBrowserDenied).Once()
		f.ceremonyStore.On("ClearAuthContext", mock.Anything, mock.Anything, testCeremonyID).Return(nil).Once()

		f.serve()

		require.Equal(t, http.StatusFound, f.rr.Code)
		loc, err := url.Parse(f.rr.Header().Get("Location"))
		require.NoError(t, err)
		assert.Equal(t, oidc.ErrorInteractionRequired, loc.Query().Get("error"))
		assert.Equal(t, "Higher authentication level required", loc.Query().Get("error_description"))
	})

	t.Run("silent late invalid session returns login_required", func(t *testing.T) {
		f := newMarkedIssueFixture(t, false, "none")
		f.codeIssuer.On("IssueAuthCodeTx", mock.Anything, mock.Anything).Return(nil, issuance.ErrIssuingSessionInvalid).Once()
		f.ceremonyStore.On("ClearAuthContext", mock.Anything, mock.Anything, testCeremonyID).Return(nil).Once()

		f.serve()

		require.Equal(t, http.StatusFound, f.rr.Code)
		loc, err := url.Parse(f.rr.Header().Get("Location"))
		require.NoError(t, err)
		assert.Equal(t, oidc.ErrorLoginRequired, loc.Query().Get("error"))
	})

	t.Run("late user disabled audits and returns access_denied", func(t *testing.T) {
		f := newMarkedIssueFixture(t, false, "none")
		f.codeIssuer.On("IssueAuthCodeTx", mock.Anything, mock.Anything).Return(nil, issuance.ErrIssuingUserDisabled).Once()
		f.auditLogger.On("Log", mock.Anything, audit.EventUserDisabled, map[string]interface{}{"user_id": f.user.ID}).Return().Once()
		f.ceremonyStore.On("ClearAuthContext", mock.Anything, mock.Anything, testCeremonyID).Return(nil).Once()

		f.serve()

		require.Equal(t, http.StatusFound, f.rr.Code)
		loc, err := url.Parse(f.rr.Header().Get("Location"))
		require.NoError(t, err)
		assert.Equal(t, "access_denied", loc.Query().Get("error"))
	})
}

func TestHandleIssueGet_ImplicitMarkedOptionalShortcutRefused(t *testing.T) {
	for _, prompt := range []string{"", "none"} {
		t.Run("prompt="+prompt, func(t *testing.T) {
			f := newMarkedIssueFixture(t, false, prompt)
			req := f.authContext.Request()
			req.ResponseType = "id_token token"
			ac := ceremony.NewAuthContext(req)
			ac.Scope = "openid profile"
			ac.AdoptSession(f.session)
			ac.AuthenticatedAt = &f.session.AuthTime
			ac.AuthState = ceremony.AuthStateReadyToIssueCode
			f.authContext = ac
			f.ceremonyStore.ExpectedCalls = nil
			f.ceremonyStore.On("GetAuthContext", mock.Anything).Return(ac, nil).Maybe()

			if prompt == "none" {
				f.ceremonyStore.On("ClearAuthContext", mock.Anything, mock.Anything, testCeremonyID).Return(nil).Once()
			} else {
				f.ceremonyStore.On("SaveAuthContext", mock.Anything, mock.Anything, mock.Anything).Return(nil).Once()
			}

			f.serve()

			require.Equal(t, http.StatusFound, f.rr.Code)
			loc, err := url.Parse(f.rr.Header().Get("Location"))
			require.NoError(t, err)
			if prompt == "none" {
				frag, err := url.ParseQuery(loc.Fragment)
				require.NoError(t, err)
				assert.Equal(t, oidc.ErrorInteractionRequired, frag.Get("error"))
			} else {
				assert.Equal(t, "/auth/level1", loc.Path)
			}
			f.implicitIssuer.AssertNotCalled(t, "IssueImplicitTx", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

func TestHandleIssueGet_Level1ProjectionIndependentOfEntryAndPolicy(t *testing.T) {
	f := newMarkedIssueFixture(t, false, "")
	f.policy = rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(false)) // plain HTTP
	f.cookieValue = ""                                                                      // no remembered-browser cookie
	f.settings.RememberBrowserEnabled = false
	f.client.AllowRememberedBrowser = false
	f.authContext.ACRLevel = record.ACRLevel1
	f.authContext.AuthMethods = oidc.AuthMethodPassword.String() + " " + oidc.AMRRememberedBrowser

	var captured *issuance.CreateCodeInput
	f.codeIssuer.On("IssueAuthCodeTx", mock.Anything, mock.AnythingOfType("*issuance.CreateCodeInput")).
		Run(func(args mock.Arguments) {
			captured = args.Get(1).(*issuance.CreateCodeInput)
		}).
		Return(&record.Code{
			ID:          100,
			Code:        "level1-projected-code",
			ClientID:    f.client.ID,
			RedirectURI: "https://example.com/callback",
			State:       "test-state",
		}, nil).Once()
	f.auditLogger.On("Log", mock.Anything, audit.EventCreatedAuthCode, mock.Anything).Return().Once()
	f.ceremonyStore.On("ClearAuthContext", mock.Anything, mock.Anything, testCeremonyID).Return(nil).Once()

	f.serve()

	require.Equal(t, http.StatusFound, f.rr.Code)
	loc, err := url.Parse(f.rr.Header().Get("Location"))
	require.NoError(t, err)
	assert.Equal(t, "level1-projected-code", loc.Query().Get("code"))
	require.NotNil(t, captured)
	assert.Equal(t, record.ACRLevel1, captured.ACRLevel)
	assert.Equal(t, "pwd remembered_browser", captured.AuthMethods)
	assert.Equal(t, f.session.Level1AuthTime, *captured.AuthenticatedAt)
	assert.Nil(t, captured.RememberedBrowser, "level 1 projection must not require a remembered-browser entry")
}

func TestHandleIssueGet_MandatoryWithRememberedBrowserStillRefusedBy199(t *testing.T) {
	f := newMarkedIssueFixture(t, false, "none")
	f.authContext.ACRLevel = record.ACRLevel2Mandatory
	f.authContext.AuthMethods = oidc.AuthMethodPassword.String() + " " + oidc.AMRRememberedBrowser
	f.ceremonyStore.On("ClearAuthContext", mock.Anything, mock.Anything, testCeremonyID).Return(nil).Once()

	f.serve()

	require.Equal(t, http.StatusFound, f.rr.Code)
	loc, err := url.Parse(f.rr.Header().Get("Location"))
	require.NoError(t, err)
	assert.Equal(t, oidc.ErrorLoginRequired, loc.Query().Get("error"))
	f.codeIssuer.AssertNotCalled(t, "IssueAuthCodeTx", mock.Anything, mock.Anything)
}

func TestHandleIssueGet_MarkedOptionalSilentRefusalPrecedence(t *testing.T) {
	t.Run("disabled user wins over missing cookie with access_denied", func(t *testing.T) {
		f := newMarkedIssueFixture(t, false, "none")
		f.user.Enabled = false
		f.cookieValue = ""
		f.auditLogger.On("Log", mock.Anything, audit.EventUserDisabled, map[string]interface{}{"user_id": f.user.ID}).Return().Once()
		f.ceremonyStore.On("ClearAuthContext", mock.Anything, mock.Anything, testCeremonyID).Return(nil).Once()

		f.serve()

		require.Equal(t, http.StatusFound, f.rr.Code)
		loc, err := url.Parse(f.rr.Header().Get("Location"))
		require.NoError(t, err)
		assert.Equal(t, "access_denied", loc.Query().Get("error"))
		f.codeIssuer.AssertNotCalled(t, "IssueAuthCodeTx", mock.Anything, mock.Anything)
	})

	t.Run("id_token_hint mismatch wins over missing cookie with login_required", func(t *testing.T) {
		f := newMarkedIssueFixture(t, false, "none")
		req := f.authContext.Request()
		req.IDTokenHintSub = "other-subject"
		ac := ceremony.NewAuthContext(req)
		ac.Scope = "openid profile"
		ac.AdoptSession(f.session)
		ac.AuthenticatedAt = &f.session.AuthTime
		ac.AuthState = ceremony.AuthStateReadyToIssueCode
		f.authContext = ac
		f.cookieValue = ""
		f.ceremonyStore.ExpectedCalls = nil
		f.ceremonyStore.On("GetAuthContext", mock.Anything).Return(ac, nil).Maybe()
		f.ceremonyStore.On("ClearAuthContext", mock.Anything, mock.Anything, testCeremonyID).Return(nil).Once()

		f.serve()

		require.Equal(t, http.StatusFound, f.rr.Code)
		loc, err := url.Parse(f.rr.Header().Get("Location"))
		require.NoError(t, err)
		assert.Equal(t, oidc.ErrorLoginRequired, loc.Query().Get("error"))
		f.codeIssuer.AssertNotCalled(t, "IssueAuthCodeTx", mock.Anything, mock.Anything)
	})

	t.Run("expired session wins over missing cookie with login_required", func(t *testing.T) {
		f := newMarkedIssueFixture(t, false, "none")
		f.cookieValue = ""
		f.sessionManager.ExpectedCalls = nil
		f.sessionManager.On("HasValidUserSession", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(false).Once()
		f.auditLogger.On("Log", mock.Anything, audit.EventIssuanceRefusedSessionInvalid, mock.Anything).Return().Once()
		f.ceremonyStore.On("ClearAuthContext", mock.Anything, mock.Anything, testCeremonyID).Return(nil).Once()

		f.serve()

		require.Equal(t, http.StatusFound, f.rr.Code)
		loc, err := url.Parse(f.rr.Header().Get("Location"))
		require.NoError(t, err)
		assert.Equal(t, oidc.ErrorLoginRequired, loc.Query().Get("error"))
		f.codeIssuer.AssertNotCalled(t, "IssueAuthCodeTx", mock.Anything, mock.Anything)
	})

	t.Run("missing cookie wins over empty effective scope with interaction_required and skips permission check", func(t *testing.T) {
		f := newMarkedIssueFixture(t, false, "none")
		f.cookieValue = ""
		f.ceremonyStore.On("ClearAuthContext", mock.Anything, mock.Anything, testCeremonyID).Return(nil).Once()

		f.serve()

		require.Equal(t, http.StatusFound, f.rr.Code)
		loc, err := url.Parse(f.rr.Header().Get("Location"))
		require.NoError(t, err)
		assert.Equal(t, oidc.ErrorInteractionRequired, loc.Query().Get("error"))
		assert.Equal(t, "Higher authentication level required", loc.Query().Get("error_description"))
		f.permChecker.AssertNotCalled(t, "FilterOutScopesWhereUserIsNotAuthorized", mock.Anything, mock.Anything, mock.Anything)
		f.codeIssuer.AssertNotCalled(t, "IssueAuthCodeTx", mock.Anything, mock.Anything)
	})
}
