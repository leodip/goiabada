package handlers

import (
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"testing/fstest"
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
	"github.com/leodip/goiabada/authserver/internal/usersession"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func TestHandlePromptNone_RememberBrowser(t *testing.T) {
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	const validRawSecret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	validSecret, ok := rememberedbrowser.ParseSecret(validRawSecret)
	require.True(t, ok)
	const mgmtID = "0123456789abcdef0123456789abcdef"

	enabledPolicy := rememberbrowser.NewSignInPolicy(rememberbrowser.EnabledGate(), rememberbrowser.DefaultTrustedInputs(true))
	closedPolicy := rememberbrowser.ClosedSignInPolicy(true)

	newSilentRB := func(t *testing.T, policy rememberbrowser.SignInPolicy, query url.Values, client *record.Client,
		session *record.UserSession, rawCookies ...string) (
		http.HandlerFunc, *httptest.ResponseRecorder, *http.Request, *datamocks.Database,
		*handlersmocks.CeremonyStore, *handlersmocks.UserSessionManager, *handlersmocks.PermissionChecker,
		*handlersmocks.AuditLogger, *handlersmocks.PageRenderer,
	) {
		t.Helper()
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		authorizeValidator := handlersmocks.NewAuthorizeValidator(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		permissionChecker := handlersmocks.NewPermissionChecker(t)
		tokenParser := handlersmocks.NewTokenParser(t)

		handler := buildAuthorizeGet(authorizeGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			templateFS: fstest.MapFS{
				"form_post.html": {Data: []byte(`<form method="post" action="{{ .redirectURI }}"><input name="error" value="{{ .error }}"><input name="error_description" value="{{ .error_description }}"></form>`)},
			},
			authorizeValidator: authorizeValidator,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
			tokenParser:        tokenParser,
			cookieSecure:       true,
			rememberBrowser:    &policy,
			now:                func() time.Time { return now },
		})

		req := httptest.NewRequest(http.MethodGet, "/auth/authorize?"+query.Encode(), nil)
		for _, v := range rawCookies {
			req.AddCookie(&http.Cookie{Name: rememberedBrowserCookieName, Value: v})
		}
		ctx := reqctx.WithSettings(req.Context(), &record.Settings{
			ID:                              1,
			Issuer:                          "https://test-issuer.com",
			RememberBrowserEnabled:          true,
			RememberBrowserLifetimeDays:     30,
			UserSessionIdleTimeoutInSeconds: 3600,
			UserSessionMaxLifetimeInSeconds: 86400,
		})
		ctx = reqctx.WithSessionIdentifier(ctx, session.SessionIdentifier)
		req = req.WithContext(ctx)
		rr := httptest.NewRecorder()

		authorizeValidator.On("ValidateClientAndRedirectURI", mock.Anything, mock.AnythingOfType("*protocolvalidation.ValidateClientAndRedirectURIInput")).Return(nil)
		authorizeValidator.On("ValidateUnsupportedRequestParameters", mock.AnythingOfType("*protocolvalidation.ValidateUnsupportedRequestParametersInput")).Return(nil)
		authorizeValidator.On("ValidateRequest", mock.AnythingOfType("*protocolvalidation.ValidateRequestInput")).Return(nil)
		authorizeValidator.On("ValidateScopes", mock.Anything, query.Get("scope")).Return(nil)
		authorizeValidator.On("ValidatePrompt", "none").Return("none", nil)

		database.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), client.ClientIdentifier).Return(client, nil)
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), session.SessionIdentifier).Return(session, nil)
		database.On("UserSessionLoadUser", mock.Anything, (*sql.Tx)(nil), session).Return(nil)

		return handler, rr, req, database, ceremonyStore, userSessionManager, permissionChecker, auditLogger, pageRenderer
	}

	makeMarkedSession := func() *record.UserSession {
		pwdAt := now.Add(-10 * time.Minute)
		return &record.UserSession{
			ID:                            11,
			SessionIdentifier:             "sess-silent-rb",
			UserID:                        7,
			ACRLevel:                      record.ACRLevel2Optional,
			AuthMethods:                   "pwd " + oidc.AMRRememberedBrowser,
			Started:                       pwdAt,
			LastAccessed:                  now.Add(-time.Minute),
			AuthTime:                      pwdAt,
			PasswordAuthTime:              pwdAt,
			AuthStateGeneration:           1,
			OTPConfigGeneration:           2,
			RememberedBrowserManagementID: sql.NullString{String: mgmtID, Valid: true},
			User: record.User{
				ID:                  7,
				Subject:             "sub-7",
				Enabled:             true,
				OTPEnabled:          true,
				OTPSecretEncrypted:  []byte("enc"),
				AuthStateGeneration: 1,
				OTPConfigGeneration: 2,
			},
		}
	}

	makeOptionalClient := func(allow bool) *record.Client {
		return &record.Client{
			ID:                       2,
			ClientIdentifier:         "opt-client",
			Enabled:                  true,
			AuthorizationCodeEnabled: true,
			DefaultACRLevel:          record.ACRLevel2Optional,
			AllowRememberedBrowser:   allow,
		}
	}

	baseQuery := func(clientID string) url.Values {
		return url.Values{
			"client_id":     {clientID},
			"redirect_uri":  {"https://example.com/cb"},
			"response_type": {"code"},
			"scope":         {"openid"},
			"prompt":        {"none"},
		}
	}

	t.Run("permitted marked optional silent SSO uses locked BindUserSessionWithReuse and redirects to /auth/issue", func(t *testing.T) {
		t.Parallel()
		session := makeMarkedSession()
		client := makeOptionalClient(true)
		handler, rr, req, db, cs, usm, pc, al, _ := newSilentRB(t, enabledPolicy, baseQuery(client.ClientIdentifier), client, session, validRawSecret)

		usm.On("HasValidUserSession", session, mock.Anything, mock.Anything, (*int64)(nil)).Return(true).Once()
		db.On("GetRememberedBrowserBySecretHash", mock.Anything, (*sql.Tx)(nil), validSecret.Digest()).Return(makeActiveRememberedRow(&session.User, now, mgmtID), nil).Once()
		pc.On("FilterOutScopesWhereUserIsNotAuthorized", mock.Anything, "openid", &session.User).Return("openid", nil).Once()
		usm.On("BindUserSessionWithReuse", mock.Anything, session.SessionIdentifier, client.ID,
			mock.MatchedBy(func(auth usersession.Authentication) bool {
				return auth.UserID == session.UserID && auth.AdoptedAuthTime != nil && auth.AdoptedAuthTime.Equal(session.AuthTime)
			}),
			mock.AnythingOfType("string"),
			mock.MatchedBy(func(reuse *usersession.RememberedBrowserReuse) bool {
				return reuse != nil && reuse.SettingsID == 1 && reuse.PresentedSecret.Equal(validSecret)
			}),
		).Return(session, nil).Once()
		al.On("Log", mock.Anything, audit.EventBumpedUserSession, map[string]interface{}{
			"user_id":   session.UserID,
			"client_id": client.ID,
		}).Return().Once()
		var saved *ceremony.AuthContext
		cs.On("AddAuthContext", rr, req, mock.AnythingOfType("*ceremony.AuthContext")).Run(func(args mock.Arguments) {
			saved = args.Get(2).(*ceremony.AuthContext)
		}).Return(nil).Once()

		handler.ServeHTTP(rr, req)

		require.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, saved.Request().CeremonyID, assertStepLocation(t, rr.Header().Get("Location"), "/auth/issue"))
		assert.Equal(t, record.ACRLevel2Optional, saved.ACRLevel)
		assert.Equal(t, "pwd "+oidc.AMRRememberedBrowser, saved.AuthMethods)
		require.NotNil(t, saved.AuthenticatedAt)
		assert.Equal(t, session.PasswordAuthTime, *saved.AuthenticatedAt)
		usm.AssertNotCalled(t, "BumpUserSession", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("strict optional client, closed gate, missing cookie, and lookup failure refuse with interaction_required without bumping", func(t *testing.T) {
		t.Run("strict optional client in query mode", func(t *testing.T) {
			t.Parallel()
			session := makeMarkedSession()
			client := makeOptionalClient(false)
			handler, rr, req, db, cs, usm, pc, _, _ := newSilentRB(t, enabledPolicy, baseQuery(client.ClientIdentifier), client, session, validRawSecret)
			stubRegisteredRedirectURI(db, "https://example.com/cb")
			usm.On("HasValidUserSession", session, mock.Anything, mock.Anything, (*int64)(nil)).Return(true).Once()

			handler.ServeHTTP(rr, req)

			require.Equal(t, http.StatusFound, rr.Code)
			loc, err := url.Parse(rr.Header().Get("Location"))
			require.NoError(t, err)
			assert.Equal(t, oidc.ErrorInteractionRequired, loc.Query().Get("error"))
			assert.Equal(t, "Higher authentication level required", loc.Query().Get("error_description"))
			pc.AssertNotCalled(t, "FilterOutScopesWhereUserIsNotAuthorized", mock.Anything, mock.Anything, mock.Anything)
			usm.AssertNotCalled(t, "BindUserSessionWithReuse", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
			cs.AssertNotCalled(t, "AddAuthContext", mock.Anything, mock.Anything, mock.Anything)
		})

		t.Run("strict optional client preserves response_mode=form_post", func(t *testing.T) {
			t.Parallel()
			session := makeMarkedSession()
			client := makeOptionalClient(false)
			q := baseQuery(client.ClientIdentifier)
			q.Set("response_mode", "form_post")
			handler, rr, req, db, cs, usm, _, _, _ := newSilentRB(t, enabledPolicy, q, client, session, validRawSecret)
			stubRegisteredRedirectURI(db, "https://example.com/cb")
			usm.On("HasValidUserSession", session, mock.Anything, mock.Anything, (*int64)(nil)).Return(true).Once()

			handler.ServeHTTP(rr, req)

			require.Equal(t, http.StatusOK, rr.Code)
			assert.Contains(t, rr.Body.String(), `action="https://example.com/cb"`)
			assert.Contains(t, rr.Body.String(), `name="error" value="interaction_required"`)
			assert.Contains(t, rr.Body.String(), `name="error_description" value="Higher authentication level required"`)
			cs.AssertNotCalled(t, "AddAuthContext", mock.Anything, mock.Anything, mock.Anything)
		})

		t.Run("closed gate refuses marked optional silent SSO", func(t *testing.T) {
			t.Parallel()
			session := makeMarkedSession()
			client := makeOptionalClient(true)
			handler, rr, req, db, _, usm, _, _, _ := newSilentRB(t, closedPolicy, baseQuery(client.ClientIdentifier), client, session, validRawSecret)
			stubRegisteredRedirectURI(db, "https://example.com/cb")
			usm.On("HasValidUserSession", session, mock.Anything, mock.Anything, (*int64)(nil)).Return(true).Once()

			handler.ServeHTTP(rr, req)

			require.Equal(t, http.StatusFound, rr.Code)
			loc, err := url.Parse(rr.Header().Get("Location"))
			require.NoError(t, err)
			assert.Equal(t, oidc.ErrorInteractionRequired, loc.Query().Get("error"))
			assert.Equal(t, "Higher authentication level required", loc.Query().Get("error_description"))
		})

		t.Run("lookup error logs redacted warning and answers interaction_required", func(t *testing.T) {
			logs := logtest.CaptureSlog(t)
			session := makeMarkedSession()
			client := makeOptionalClient(true)
			handler, rr, req, db, _, usm, _, _, _ := newSilentRB(t, enabledPolicy, baseQuery(client.ClientIdentifier), client, session, validRawSecret)
			stubRegisteredRedirectURI(db, "https://example.com/cb")
			usm.On("HasValidUserSession", session, mock.Anything, mock.Anything, (*int64)(nil)).Return(true).Once()
			db.On("GetRememberedBrowserBySecretHash", mock.Anything, (*sql.Tx)(nil), validSecret.Digest()).Return(nil, errors.New("read error")).Once()

			handler.ServeHTTP(rr, req)

			require.Equal(t, http.StatusFound, rr.Code)
			loc, err := url.Parse(rr.Header().Get("Location"))
			require.NoError(t, err)
			assert.Equal(t, oidc.ErrorInteractionRequired, loc.Query().Get("error"))
			assert.Equal(t, "Higher authentication level required", loc.Query().Get("error_description"))
			assert.NotContains(t, logs.Text(), validRawSecret)
			assert.NotContains(t, logs.Text(), validSecret.Digest().String())
		})
	})

	t.Run("locked silent bump denial races map to exact OIDC errors without saving ceremony", func(t *testing.T) {
		t.Parallel()

		raceCases := []struct {
			name            string
			bumpErr         error
			wantCode        string
			wantDescription string
			wantDisabledLog bool
			want500         bool
		}{
			{
				name:            "reuse declined under lock returns interaction_required",
				bumpErr:         usersession.ErrRememberedBrowserReuseDeclined,
				wantCode:        oidc.ErrorInteractionRequired,
				wantDescription: "Higher authentication level required",
			},
			{
				name:            "session invalid under lock returns login_required",
				bumpErr:         usersession.ErrRememberedBrowserSessionInvalid,
				wantCode:        oidc.ErrorLoginRequired,
				wantDescription: "User authentication is required",
			},
			{
				name:            "stale authentication under lock returns login_required",
				bumpErr:         usersession.ErrStaleAuthentication,
				wantCode:        oidc.ErrorLoginRequired,
				wantDescription: "User authentication is required",
			},
			{
				name:            "user disabled under lock audits and returns access_denied",
				bumpErr:         usersession.ErrRememberedBrowserUserDisabled,
				wantCode:        "access_denied",
				wantDescription: "The user account is disabled",
				wantDisabledLog: true,
			},
			{
				name:    "database write error answers 500",
				bumpErr: errors.New("tx failed"),
				want500: true,
			},
		}

		for _, tc := range raceCases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				session := makeMarkedSession()
				client := makeOptionalClient(true)
				handler, rr, req, db, cs, usm, pc, al, pr := newSilentRB(t, enabledPolicy, baseQuery(client.ClientIdentifier), client, session, validRawSecret)

				usm.On("HasValidUserSession", session, mock.Anything, mock.Anything, (*int64)(nil)).Return(true).Once()
				db.On("GetRememberedBrowserBySecretHash", mock.Anything, (*sql.Tx)(nil), validSecret.Digest()).Return(makeActiveRememberedRow(&session.User, now, mgmtID), nil).Once()
				pc.On("FilterOutScopesWhereUserIsNotAuthorized", mock.Anything, "openid", &session.User).Return("openid", nil).Once()
				usm.On("BindUserSessionWithReuse", mock.Anything, session.SessionIdentifier, client.ID, mock.Anything, mock.Anything, mock.Anything).Return(nil, tc.bumpErr).Once()

				if tc.wantDisabledLog {
					al.On("Log", mock.Anything, audit.EventUserDisabled, map[string]interface{}{"user_id": session.UserID}).Return().Once()
				}
				if tc.want500 {
					pr.On("InternalServerError", rr, req, mock.MatchedBy(func(err error) bool {
						return errors.Is(err, tc.bumpErr)
					})).Return().Once()
				} else {
					stubRegisteredRedirectURI(db, "https://example.com/cb")
				}

				handler.ServeHTTP(rr, req)

				if tc.want500 {
					assert.Empty(t, rr.Header().Get("Location"))
				} else {
					require.Equal(t, http.StatusFound, rr.Code)
					loc, err := url.Parse(rr.Header().Get("Location"))
					require.NoError(t, err)
					assert.Equal(t, tc.wantCode, loc.Query().Get("error"))
					assert.Equal(t, tc.wantDescription, loc.Query().Get("error_description"))
				}
				al.AssertNotCalled(t, "Log", mock.Anything, audit.EventBumpedUserSession, mock.Anything)
				cs.AssertNotCalled(t, "AddAuthContext", mock.Anything, mock.Anything, mock.Anything)
			})
		}
	})

	t.Run("level 1 target on marked session projects level 1 and uses ordinary BumpUserSession without cookie or entry", func(t *testing.T) {
		t.Parallel()
		session := makeMarkedSession()
		client := &record.Client{
			ID:                       3,
			ClientIdentifier:         "l1-client",
			Enabled:                  true,
			AuthorizationCodeEnabled: true,
			DefaultACRLevel:          record.ACRLevel1,
			AllowRememberedBrowser:   false,
		}
		handler, rr, req, db, cs, usm, pc, al, _ := newSilentRB(t, closedPolicy, baseQuery(client.ClientIdentifier), client, session)

		usm.On("HasValidUserSession", session, mock.Anything, mock.Anything, (*int64)(nil)).Return(true).Once()
		pc.On("FilterOutScopesWhereUserIsNotAuthorized", mock.Anything, "openid", &session.User).Return("openid", nil).Once()
		usm.On("BumpUserSession", mock.Anything, session.SessionIdentifier, client.ID, "", record.ACRLevel(""), mock.Anything).Return(session, nil).Once()
		al.On("Log", mock.Anything, audit.EventBumpedUserSession, map[string]interface{}{
			"user_id":   session.UserID,
			"client_id": client.ID,
		}).Return().Once()
		var saved *ceremony.AuthContext
		cs.On("AddAuthContext", rr, req, mock.AnythingOfType("*ceremony.AuthContext")).Run(func(args mock.Arguments) {
			saved = args.Get(2).(*ceremony.AuthContext)
		}).Return(nil).Once()

		handler.ServeHTTP(rr, req)

		require.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, record.ACRLevel1, saved.ACRLevel)
		assert.Equal(t, "pwd "+oidc.AMRRememberedBrowser, saved.AuthMethods)
		require.NotNil(t, saved.AuthenticatedAt)
		assert.Equal(t, session.PasswordAuthTime, *saved.AuthenticatedAt)
		db.AssertNotCalled(t, "GetRememberedBrowserBySecretHash", mock.Anything, mock.Anything, mock.Anything)
		usm.AssertNotCalled(t, "BindUserSessionWithReuse", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("genuine stronger mandatory session reuses silently at strict optional client via ordinary BumpUserSession", func(t *testing.T) {
		t.Parallel()
		session := makeMarkedSession()
		session.ACRLevel = record.ACRLevel2Mandatory
		session.AuthMethods = "pwd otp"
		session.RememberedBrowserManagementID = sql.NullString{}
		client := makeOptionalClient(false)
		handler, rr, req, db, cs, usm, pc, al, _ := newSilentRB(t, enabledPolicy, baseQuery(client.ClientIdentifier), client, session)

		usm.On("HasValidUserSession", session, mock.Anything, mock.Anything, (*int64)(nil)).Return(true).Once()
		pc.On("FilterOutScopesWhereUserIsNotAuthorized", mock.Anything, "openid", &session.User).Return("openid", nil).Once()
		usm.On("BumpUserSession", mock.Anything, session.SessionIdentifier, client.ID, "", record.ACRLevel(""), mock.Anything).Return(session, nil).Once()
		al.On("Log", mock.Anything, audit.EventBumpedUserSession, mock.Anything).Return().Once()
		cs.On("AddAuthContext", rr, req, mock.MatchedBy(func(saved *ceremony.AuthContext) bool {
			return saved.ACRLevel == record.ACRLevel2Mandatory && saved.AuthMethods == "pwd otp"
		})).Return(nil).Once()

		handler.ServeHTTP(rr, req)

		require.Equal(t, http.StatusFound, rr.Code)
		db.AssertNotCalled(t, "GetRememberedBrowserBySecretHash", mock.Anything, mock.Anything, mock.Anything)
		usm.AssertNotCalled(t, "BindUserSessionWithReuse", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
	})
}
