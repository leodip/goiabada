package handlers

import (
	"context"
	"database/sql"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"testing/fstest"

	"github.com/leodip/goiabada/authserver/internal/errcode"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/issuance"
	"github.com/leodip/goiabada/authserver/internal/protocolvalidation"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/authserver/web"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
)

// Seam 4 of #437 for /auth/issue's re-checks and for the implicit grant's transaction: each outcome
// decideIssuance reaches (its own table is handler_auth_issue_decide_test.go's) arrives at the act
// it names, and the acts keep the order every refusal here owes, the clear before the answer
// (#141). Nothing is issued in any refusal below, and that is enforced rather than asserted: the
// two issuers are strict mocks with no expectation, so reaching either fails the case on its own.

// recheckGeneration is the authentication generation the ceremonies below authenticated at, and the
// one their user holds unless a case moves it.
const recheckGeneration = 5

type recheckFixture struct {
	pageRenderer   *handlersmocks.PageRenderer
	ceremonyStore  *handlersmocks.CeremonyStore
	codeIssuer     *handlersmocks.CodeIssuer
	implicitIssuer *handlersmocks.ImplicitTokenIssuer
	database       *datamocks.Database
	auditLogger    *handlersmocks.AuditLogger
	settings       *record.Settings
	client         *record.Client
	user           *record.User
	authContext    *ceremony.AuthContext
	req            *http.Request
	rr             *httptest.ResponseRecorder
	// templateFS is the form_post page's templates, none unless a case renders the page.
	templateFS fs.FS
	serve      func()
}

// newRecheckFixture is a ceremony that passes every check: an enabled client allowed both flows, an
// enabled user at the generation the ceremony authenticated at, and a live, owned, valid session.
// Every read is Maybe(), because a case refused early reaches none of the later ones; a case that
// must not reach one says so with AssertNotCalled. A case edits f.client, f.user, f.settings or
// f.templateFS before f.serve(): the mocks hand out those pointers, and the handler is built there.
func newRecheckFixture(t *testing.T, responseType string, prompt string, adjust ...func(*ceremony.Request)) *recheckFixture {
	t.Helper()
	return newRecheckFixtureFor(t, responseType, prompt, liveSessionIdentifier, adjust...)
}

// newRecheckFixtureFor is newRecheckFixture for a request that resolved the given session identifier,
// none when it is empty.
func newRecheckFixtureFor(t *testing.T, responseType string, prompt string, sessionIdentifier string, adjust ...func(*ceremony.Request)) *recheckFixture {
	t.Helper()

	const callback = "https://example.com/callback"

	ceremonyReq := ceremony.Request{
		CeremonyID:     testCeremonyID,
		ClientID:       "test-client",
		ResponseType:   responseType,
		RedirectURI:    callback,
		RequestedScope: "openid",
		State:          "test-state",
		Nonce:          "test-nonce",
		Prompt:         prompt,
	}
	for _, fn := range adjust {
		fn(&ceremonyReq)
	}
	authContext := ceremony.NewAuthContext(ceremonyReq)
	authContext.AuthState = ceremony.AuthStateReadyToIssueCode
	authContext.UserID = 123
	authContext.Scope = "openid"
	authContext.ACRLevel = record.ACRLevel1
	authContext.AuthMethods = "pwd"
	authContext.AuthStateGeneration = recheckGeneration
	authContext.AuthenticatedAt = &testIssueAuthTime

	f := &recheckFixture{
		pageRenderer:   handlersmocks.NewPageRenderer(t),
		ceremonyStore:  handlersmocks.NewCeremonyStore(t),
		codeIssuer:     handlersmocks.NewCodeIssuer(t),
		implicitIssuer: handlersmocks.NewImplicitTokenIssuer(t),
		database:       datamocks.NewDatabase(t),
		auditLogger:    handlersmocks.NewAuditLogger(t),
		settings: &record.Settings{
			SignInMethodsLevel1:             `["pwd"]`,
			SignInMethodsLevel2:             `["otp"]`,
			UserSessionIdleTimeoutInSeconds: testIdleTimeoutInSeconds,
			UserSessionMaxLifetimeInSeconds: testMaxLifetimeInSeconds,
		},
		client: &record.Client{ID: 1, ClientIdentifier: "test-client", Enabled: true,
			AuthorizationCodeEnabled: true, ImplicitGrantEnabled: &implicitAllowed},
		user: &record.User{ID: 123, Subject: "11111111-1111-1111-1111-111111111111", Enabled: true,
			AuthStateGeneration: recheckGeneration},
		authContext: authContext,
		rr:          httptest.NewRecorder(),
	}

	req, err := http.NewRequest("GET", "/auth/issue?ceremony="+testCeremonyID, nil)
	require.NoError(t, err)
	req = withSettings(req, f.settings)
	if sessionIdentifier != "" {
		req = req.WithContext(reqctx.WithSessionIdentifier(req.Context(), sessionIdentifier))
	}
	f.req = req
	f.ceremonyStore.On("GetAuthContext", f.req).Return(f.authContext, nil)

	f.database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").
		Return(f.client, nil).Maybe()
	f.database.On("ClientLoadRedirectURIs", mock.Anything, mock.Anything, mock.Anything).
		Run(func(args mock.Arguments) {
			args.Get(2).(*record.Client).RedirectURIs = []record.RedirectURI{{URI: callback}}
		}).Return(nil).Maybe()
	f.database.On("GetRedirectURIsByClientID", mock.Anything, mock.Anything, mock.Anything).
		Return([]record.RedirectURI{{URI: callback}}, nil).Maybe()
	f.database.On("GetUserByID", mock.Anything, mock.Anything, int64(123)).Return(f.user, nil).Maybe()
	f.database.On("GetUserSessionBySessionIdentifier", mock.Anything, (*sql.Tx)(nil), liveSessionIdentifier).
		Return(&record.UserSession{ID: 55, SessionIdentifier: liveSessionIdentifier, UserID: 123}, nil).Maybe()

	userSessionManager := handlersmocks.NewUserSessionManager(t)
	// As the real manager answers: a row that does not resolve is not valid.
	userSessionManager.On("HasValidUserSession", mock.Anything, testIdleTimeoutInSeconds, testMaxLifetimeInSeconds, mock.Anything).
		Return(func(session *record.UserSession, _ int, _ int, _ *int64) bool { return session != nil }).Maybe()
	permissionChecker := handlersmocks.NewPermissionChecker(t)
	permissionChecker.On("FilterOutScopesWhereUserIsNotAuthorized", mock.Anything, mock.Anything, mock.Anything).
		Return(func(_ context.Context, scope string, _ *record.User) string { return scope }, nil).Maybe()

	f.templateFS = fstest.MapFS{}
	f.serve = func() {
		buildIssueGet(issueGetDeps{
			pageRenderer:        f.pageRenderer,
			ceremonyStore:       f.ceremonyStore,
			templateFS:          f.templateFS,
			codeIssuer:          f.codeIssuer,
			implicitTokenIssuer: f.implicitIssuer,
			database:            f.database,
			auditLogger:         f.auditLogger,
			userSessionManager:  userSessionManager,
			permissionChecker:   permissionChecker,
		}).ServeHTTP(f.rr, f.req)
	}
	return f
}

// assertNothingIssued names what the strict mocks already enforce, and that a refusal reads nothing
// after the check that refused: the session and the user are the reads a later check would make.
func (f *recheckFixture) assertNothingIssued(t *testing.T) {
	t.Helper()
	f.codeIssuer.AssertNotCalled(t, "IssueAuthCodeTx", mock.Anything, mock.Anything)
	f.implicitIssuer.AssertNotCalled(t, "IssueImplicitTx", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
}

// answerParams is the parameters of the redirect the client was sent, from the fragment for an
// implicit ceremony and the query for a code one.
func answerParams(t *testing.T, location string, inFragment bool) url.Values {
	t.Helper()
	parsed, err := url.Parse(location)
	require.NoError(t, err)
	if inFragment {
		values, parseErr := url.ParseQuery(parsed.Fragment)
		require.NoError(t, parseErr)
		assert.Empty(t, parsed.RawQuery, "an implicit answer carries nothing in the query")
		return values
	}
	assert.Empty(t, parsed.Fragment, "a code answer carries nothing in the fragment")
	return parsed.Query()
}

// The client itself is refused, so the answer is the page /auth/authorize renders for a disabled
// client and never a redirect: answering the client is what disabling it stops (decision 17). It
// is cleared first, as every refusal here is, and the page is rendered whether or not the clear
// succeeds, since it reaches no client.
func TestHandleIssueGet_ADisabledClientIsRefusedOnThePage(t *testing.T) {
	for _, responseType := range []string{"code", "token", "id_token token"} {
		t.Run(responseType+", the clear succeeds", func(t *testing.T) {
			f := newRecheckFixture(t, responseType, "")
			f.client.Enabled = false

			var order []string
			f.ceremonyStore.On("ClearAuthContext", f.rr, f.req, testCeremonyID).
				Run(func(mock.Arguments) { order = append(order, "clear") }).Return(nil).Once()
			wantMessage := i18n.NewLocalizedError(errcode.AuthorizeClientDisabled, nil).Localize(f.req.Context())
			f.pageRenderer.On("RenderTemplate", f.rr, f.req, "/layouts/no_menu_layout.html", "/auth_error.html",
				mock.MatchedBy(func(bind map[string]interface{}) bool {
					return bind["error"] == wantMessage && bind["_httpStatus"] == http.StatusOK
				})).Run(func(mock.Arguments) { order = append(order, "render") }).Return(nil).Once()

			f.serve()

			assert.Equal(t, []string{"clear", "render"}, order)
			assert.Contains(t, wantMessage, "disabled", "the page says why")
			assert.Empty(t, f.rr.Header().Get("Location"), "the client is not answered")
			f.assertNothingIssued(t)
			f.auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
			// Nothing after the check that refused was read: not the user, not the session.
			f.database.AssertNotCalled(t, "GetUserByID", mock.Anything, mock.Anything, mock.Anything)
			f.database.AssertNotCalled(t, "GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, mock.Anything)
			f.pageRenderer.AssertExpectations(t)
			f.ceremonyStore.AssertExpectations(t)
		})
	}

	t.Run("a failed clear still renders the page, and says so", func(t *testing.T) {
		f := newRecheckFixture(t, "code", "")
		f.client.Enabled = false
		logs := logtest.CaptureSlog(t)

		f.ceremonyStore.On("ClearAuthContext", f.rr, f.req, testCeremonyID).Return(errs.New("the store is unreachable")).Once()
		f.pageRenderer.On("RenderTemplate", f.rr, f.req, "/layouts/no_menu_layout.html", "/auth_error.html", mock.Anything).
			Return(nil).Once()

		f.serve()

		assert.Empty(t, f.rr.Header().Get("Location"))
		var logged bool
		for _, logRecord := range logs.Records() {
			logged = logged || (logRecord.Level.String() == "ERROR" &&
				logRecord.Message == "unable to clear the auth context while refusing a disabled client, rendering the refusal anyway")
		}
		assert.True(t, logged, "the failed clear is an Error record")
		f.pageRenderer.AssertExpectations(t)
	})
}

// A flow the operator switched off for the client since the ceremony began is answered
// unauthorized_client by redirect, in the ceremony's own response mode and with the sentence the
// authorize and token endpoints give the same condition (decision 17).
func TestHandleIssueGet_AFlowSwitchedOffIsAnsweredUnauthorizedClient(t *testing.T) {
	off := false

	testCases := []struct {
		name         string
		responseType string
		edit         func(f *recheckFixture)
		description  string
		inFragment   bool
	}{
		{
			name: "implicit, off for this client while on globally", responseType: "token",
			edit: func(f *recheckFixture) {
				f.client.ImplicitGrantEnabled = &off
				f.settings.ImplicitFlowEnabled = true
			},
			description: protocolvalidation.ImplicitNotAuthorizedErrorMsg, inFragment: true,
		},
		{
			name: "implicit, off globally and the client sets no override", responseType: "id_token",
			edit: func(f *recheckFixture) {
				f.client.ImplicitGrantEnabled = nil
				f.settings.ImplicitFlowEnabled = false
			},
			description: protocolvalidation.ImplicitNotAuthorizedErrorMsg, inFragment: true,
		},
		{
			name: "implicit, both tokens", responseType: "id_token token",
			edit:        func(f *recheckFixture) { f.client.ImplicitGrantEnabled = &off },
			description: protocolvalidation.ImplicitNotAuthorizedErrorMsg, inFragment: true,
		},
		{
			name: "the authorization code flow", responseType: "code",
			edit:        func(f *recheckFixture) { f.client.AuthorizationCodeEnabled = false },
			description: protocolvalidation.AuthorizationCodeNotSupportedErrorMsg, inFragment: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name+", the client is answered and the context is cleared first", func(t *testing.T) {
			f := newRecheckFixture(t, tc.responseType, "")
			tc.edit(f)

			var order []string
			f.ceremonyStore.On("ClearAuthContext", f.rr, f.req, testCeremonyID).
				Run(func(mock.Arguments) { order = append(order, "clear") }).Return(nil).Once()

			f.serve()

			require.Equal(t, http.StatusFound, f.rr.Code)
			params := answerParams(t, f.rr.Header().Get("Location"), tc.inFragment)
			assert.Equal(t, "unauthorized_client", params.Get("error"))
			assert.Equal(t, tc.description, params.Get("error_description"))
			assert.Equal(t, "test-state", params.Get("state"))
			assert.Equal(t, []string{"clear"}, order)
			f.assertNothingIssued(t)
			f.auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
			f.database.AssertNotCalled(t, "GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, mock.Anything)
			f.ceremonyStore.AssertExpectations(t)
		})

		t.Run(tc.name+", a failed clear answers server_error instead", func(t *testing.T) {
			f := newRecheckFixture(t, tc.responseType, "")
			tc.edit(f)

			f.ceremonyStore.On("ClearAuthContext", f.rr, f.req, testCeremonyID).Return(errs.New("the store is unreachable")).Once()

			f.serve()

			require.Equal(t, http.StatusFound, f.rr.Code)
			params := answerParams(t, f.rr.Header().Get("Location"), tc.inFragment)
			assert.Equal(t, "server_error", params.Get("error"))
			f.assertNothingIssued(t)
		})
	}

	// One switch never refuses the other flow's ceremony (decision 17: each ceremony is checked
	// against its own flow), so a code ceremony issues with the implicit grant off, and an implicit
	// one with the code flow off.
	t.Run("the implicit grant off does not refuse a code ceremony", func(t *testing.T) {
		f := newRecheckFixture(t, "code", "")
		f.client.ImplicitGrantEnabled = &off

		f.codeIssuer.On("IssueAuthCodeTx", mock.Anything, mock.Anything).
			Return(&record.Code{ID: 1, Code: "the-code", ClientID: 1, RedirectURI: "https://example.com/callback",
				State: "test-state"}, nil).Once()
		f.auditLogger.On("Log", mock.Anything, audit.EventCreatedAuthCode, mock.Anything).Return().Once()
		f.ceremonyStore.On("ClearAuthContext", f.rr, f.req, testCeremonyID).Return(nil).Once()

		f.serve()

		assert.Contains(t, f.rr.Header().Get("Location"), "code=the-code")
		f.codeIssuer.AssertExpectations(t)
	})

	t.Run("the code flow off does not refuse an implicit ceremony", func(t *testing.T) {
		f := newRecheckFixture(t, "token", "")
		f.client.AuthorizationCodeEnabled = false

		f.implicitIssuer.On("IssueImplicitTx", mock.Anything, mock.Anything, mock.Anything, true, false).
			Return(&issuance.ImplicitGrantResponse{AccessToken: "the-token", TokenType: "Bearer", ExpiresIn: 60, Scope: "openid"}, nil).Once()
		f.auditLogger.On("Log", mock.Anything, audit.EventTokenIssuedImplicitResponse, mock.Anything).Return().Once()
		f.ceremonyStore.On("ClearAuthContext", f.rr, f.req, testCeremonyID).Return(nil).Once()

		f.serve()

		assert.Contains(t, f.rr.Header().Get("Location"), "access_token=the-token")
		f.implicitIssuer.AssertExpectations(t)
	})
}

// A client switched to "Require DPoP for token requests" while a user sat on a step is refused the
// access token an implicit ceremony would put in the redirect, unauthorized_client by redirect with
// the sentence /auth/authorize gives the same condition, after the clear and with nothing issued
// (#42 decision 13). "id_token" alone returns no access token and is issued as before, and so is a
// code ceremony: its tokens come from the token endpoint, which takes the proof.
func TestHandleIssueGet_AClientRequiringDPoPIsRefusedAnImplicitAccessToken(t *testing.T) {
	for _, responseType := range []string{"token", "id_token token"} {
		t.Run(responseType, func(t *testing.T) {
			f := newRecheckFixture(t, responseType, "")
			f.client.DPoPBoundAccessTokens = true

			var order []string
			f.ceremonyStore.On("ClearAuthContext", f.rr, f.req, testCeremonyID).
				Run(func(mock.Arguments) { order = append(order, "clear") }).Return(nil).Once()

			f.serve()

			require.Equal(t, http.StatusFound, f.rr.Code)
			params := answerParams(t, f.rr.Header().Get("Location"), true)
			assert.Equal(t, "unauthorized_client", params.Get("error"))
			assert.Equal(t, protocolvalidation.ImplicitDPoPRequiredErrorMsg, params.Get("error_description"))
			assert.Equal(t, "test-state", params.Get("state"))
			assert.Equal(t, []string{"clear"}, order)
			f.assertNothingIssued(t)
			f.database.AssertNotCalled(t, "GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, mock.Anything)
		})
	}

	t.Run("id_token alone is issued", func(t *testing.T) {
		f := newRecheckFixture(t, "id_token", "")
		f.client.DPoPBoundAccessTokens = true

		f.implicitIssuer.On("IssueImplicitTx", mock.Anything, mock.Anything, mock.Anything, false, true).
			Return(&issuance.ImplicitGrantResponse{IDToken: "the-id-token"}, nil).Once()
		f.auditLogger.On("Log", mock.Anything, audit.EventTokenIssuedImplicitResponse, mock.Anything).Return().Once()
		f.ceremonyStore.On("ClearAuthContext", f.rr, f.req, testCeremonyID).Return(nil).Once()

		f.serve()

		assert.Contains(t, f.rr.Header().Get("Location"), "id_token=the-id-token")
		f.implicitIssuer.AssertExpectations(t)
	})

	t.Run("a code ceremony is issued its code", func(t *testing.T) {
		f := newRecheckFixture(t, "code", "")
		f.client.DPoPBoundAccessTokens = true

		f.codeIssuer.On("IssueAuthCodeTx", mock.Anything, mock.Anything).
			Return(&record.Code{ID: 1, Code: "the-code", ClientID: 1, RedirectURI: "https://example.com/callback",
				State: "test-state"}, nil).Once()
		f.auditLogger.On("Log", mock.Anything, audit.EventCreatedAuthCode, mock.Anything).Return().Once()
		f.ceremonyStore.On("ClearAuthContext", f.rr, f.req, testCeremonyID).Return(nil).Once()

		f.serve()

		assert.Contains(t, f.rr.Header().Get("Location"), "code=the-code")
		f.codeIssuer.AssertExpectations(t)
	})
}

// A user disabled since /auth/completed is answered access_denied by redirect, and the event is the
// one /auth/completed writes for the same condition, so an administrator reading the audit log
// finds one event wherever it was caught (decision 17).
func TestHandleIssueGet_ADisabledUserIsAnsweredAccessDenied(t *testing.T) {
	for _, tc := range []struct {
		responseType string
		inFragment   bool
	}{
		{"code", false},
		{"token", true},
		{"id_token token", true},
	} {
		t.Run(tc.responseType, func(t *testing.T) {
			f := newRecheckFixture(t, tc.responseType, "")
			f.user.Enabled = false

			var order []string
			f.auditLogger.On("Log", mock.Anything, audit.EventUserDisabled, map[string]interface{}{
				"user_id": int64(123),
			}).Run(func(mock.Arguments) { order = append(order, "audit") }).Return().Once()
			f.ceremonyStore.On("ClearAuthContext", f.rr, f.req, testCeremonyID).
				Run(func(mock.Arguments) { order = append(order, "clear") }).Return(nil).Once()

			f.serve()

			require.Equal(t, http.StatusFound, f.rr.Code)
			params := answerParams(t, f.rr.Header().Get("Location"), tc.inFragment)
			assert.Equal(t, "access_denied", params.Get("error"))
			assert.Equal(t, "The user account is disabled.", params.Get("error_description"))
			assert.Equal(t, "test-state", params.Get("state"))
			assert.Equal(t, []string{"audit", "clear"}, order)
			f.assertNothingIssued(t)
			f.auditLogger.AssertExpectations(t)
		})
	}
}

// A credential the user has changed since the ceremony authenticated is not honoured: the ceremony
// restarts at level 1, exactly as one whose session is gone does, or is answered login_required
// when the request forbids UI (decision 17).
func TestHandleIssueGet_AStaleGenerationRestartsTheCeremony(t *testing.T) {
	for _, tc := range []struct {
		name         string
		responseType string
		inFragment   bool
	}{
		{"code", "code", false},
		{"implicit", "id_token token", true},
	} {
		t.Run(tc.name+", interactive, restarts at level 1 and writes nothing to the client", func(t *testing.T) {
			f := newRecheckFixture(t, tc.responseType, "")
			f.user.AuthStateGeneration = recheckGeneration + 1
			logs := logtest.CaptureSlog(t)

			var saved *ceremony.AuthContext
			f.ceremonyStore.On("SaveAuthContext", f.rr, f.req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
				return ac.AuthState == ceremony.AuthStateRequiresLevel1
			})).Run(func(args mock.Arguments) { saved = args.Get(2).(*ceremony.AuthContext) }).Return(nil).Once()

			f.serve()

			require.Equal(t, http.StatusFound, f.rr.Code)
			assert.Equal(t, testCeremonyID, assertStepLocation(t, f.rr.Header().Get("Location"), "/auth/level1"))
			require.NotNil(t, saved)
			assert.Zero(t, saved.AuthStateGeneration, "the attempt is discarded with the restart")
			assert.Zero(t, saved.UserID, "whoever signs in next is not assumed to be this user")
			assert.Equal(t, "openid", saved.Scope, "the request survives the restart")
			f.assertNothingIssued(t)
			f.auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
			f.ceremonyStore.AssertNotCalled(t, "ClearAuthContext", mock.Anything, mock.Anything, mock.Anything)

			warning, ok := warningSaying(t, logs, "authentication generation has moved on")
			if ok {
				assert.EqualValues(t, 123, warning.Attrs["ceremony_user_id"])
			}
		})

		t.Run(tc.name+", silent, is answered login_required", func(t *testing.T) {
			f := newRecheckFixture(t, tc.responseType, "none")
			f.user.AuthStateGeneration = recheckGeneration + 1

			f.ceremonyStore.On("ClearAuthContext", f.rr, f.req, testCeremonyID).Return(nil).Once()

			f.serve()

			require.Equal(t, http.StatusFound, f.rr.Code)
			params := answerParams(t, f.rr.Header().Get("Location"), tc.inFragment)
			assert.Equal(t, "login_required", params.Get("error"))
			assert.Equal(t, "User authentication is required", params.Get("error_description"))
			assert.Equal(t, "test-state", params.Get("state"))
			f.assertNothingIssued(t)
			f.ceremonyStore.AssertNotCalled(t, "SaveAuthContext", mock.Anything, mock.Anything, mock.Anything)
			f.ceremonyStore.AssertExpectations(t)
		})
	}

	// The other direction: the token endpoint compares for equality, so a ceremony claiming a
	// generation the user has not reached is no more current than a stale one.
	t.Run("a ceremony ahead of the user's generation is refused as well", func(t *testing.T) {
		f := newRecheckFixture(t, "code", "")
		f.user.AuthStateGeneration = recheckGeneration - 1

		f.ceremonyStore.On("SaveAuthContext", f.rr, f.req, mock.Anything).Return(nil).Once()

		f.serve()

		assertStepLocation(t, f.rr.Header().Get("Location"), "/auth/level1")
		f.assertNothingIssued(t)
	})
}

// A ceremony naming a one-time code for a user whose authenticator was removed while it sat on a
// step is not issued: the code it names is from an authenticator that is gone, and removing one
// lowers the sessions but cannot reach a ceremony in flight. It restarts at level 1, or is answered
// login_required when the request forbids UI, as a stale generation is (#542 decision 1).
func TestHandleIssueGet_ARemovedAuthenticatorRestartsTheCeremony(t *testing.T) {
	for _, tc := range []struct {
		name         string
		responseType string
		inFragment   bool
	}{
		{"code", "code", false},
		{"implicit", "id_token token", true},
	} {
		t.Run(tc.name+", interactive, restarts at level 1 and writes nothing to the client", func(t *testing.T) {
			f := newRecheckFixture(t, tc.responseType, "")
			f.authContext.AuthMethods = "pwd otp"
			f.user.OTPEnabled = false
			logs := logtest.CaptureSlog(t)

			var saved *ceremony.AuthContext
			f.ceremonyStore.On("SaveAuthContext", f.rr, f.req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
				return ac.AuthState == ceremony.AuthStateRequiresLevel1
			})).Run(func(args mock.Arguments) { saved = args.Get(2).(*ceremony.AuthContext) }).Return(nil).Once()

			f.serve()

			require.Equal(t, http.StatusFound, f.rr.Code)
			assert.Equal(t, testCeremonyID, assertStepLocation(t, f.rr.Header().Get("Location"), "/auth/level1"))
			require.NotNil(t, saved)
			assert.Empty(t, saved.AuthMethods, "the attempt, and the code it named, are discarded with the restart")
			f.assertNothingIssued(t)
			f.ceremonyStore.AssertNotCalled(t, "ClearAuthContext", mock.Anything, mock.Anything, mock.Anything)

			warning, ok := warningSaying(t, logs, "a level 2 proof from a credential the user no longer holds at that generation")
			if ok {
				assert.EqualValues(t, 123, warning.Attrs["ceremony_user_id"])
			}
		})

		t.Run(tc.name+", silent, is answered login_required", func(t *testing.T) {
			f := newRecheckFixture(t, tc.responseType, "none")
			f.authContext.AuthMethods = "pwd otp"
			f.user.OTPEnabled = false

			f.ceremonyStore.On("ClearAuthContext", f.rr, f.req, testCeremonyID).Return(nil).Once()

			f.serve()

			require.Equal(t, http.StatusFound, f.rr.Code)
			params := answerParams(t, f.rr.Header().Get("Location"), tc.inFragment)
			assert.Equal(t, "login_required", params.Get("error"))
			assert.Equal(t, "User authentication is required", params.Get("error_description"))
			f.assertNothingIssued(t)
			f.ceremonyStore.AssertNotCalled(t, "SaveAuthContext", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

// A ceremony at urn:goiabada:level2_mandatory whose methods name neither otp nor recovery_code is not
// issued: its level claims a second factor nobody presented. It is answered as every ceremony whose
// claim no longer stands is, restarted at level 1 with a Warn record naming the user and no audit
// event, or answered login_required, in the response mode the request asked for, when it forbids UI
// (#199 decisions 6 and 7).
func TestHandleIssueGet_AnUnearnedLevelRestartsTheCeremony(t *testing.T) {
	for _, tc := range []struct {
		name         string
		responseType string
		inFragment   bool
	}{
		{"code", "code", false},
		{"implicit", "id_token token", true},
	} {
		t.Run(tc.name+", interactive, restarts at level 1 and writes nothing to the client", func(t *testing.T) {
			f := newRecheckFixture(t, tc.responseType, "")
			f.authContext.ACRLevel = record.ACRLevel2Mandatory
			f.authContext.AuthMethods = "pwd"
			logs := logtest.CaptureSlog(t)

			var saved *ceremony.AuthContext
			f.ceremonyStore.On("SaveAuthContext", f.rr, f.req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
				return ac.AuthState == ceremony.AuthStateRequiresLevel1
			})).Run(func(args mock.Arguments) { saved = args.Get(2).(*ceremony.AuthContext) }).Return(nil).Once()

			f.serve()

			require.Equal(t, http.StatusFound, f.rr.Code)
			assert.Equal(t, testCeremonyID, assertStepLocation(t, f.rr.Header().Get("Location"), "/auth/level1"))
			require.NotNil(t, saved)
			assert.Empty(t, saved.ACRLevel, "the attempt, and the level it claimed, are discarded with the restart")
			assert.Empty(t, saved.AuthMethods, "the sign-in that starts over earns its own methods")
			assert.Zero(t, saved.UserID, "whoever signs in next is not assumed to be this user")
			assert.Equal(t, "openid", saved.Scope, "the request survives the restart")
			f.assertNothingIssued(t)
			f.auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
			f.ceremonyStore.AssertNotCalled(t, "ClearAuthContext", mock.Anything, mock.Anything, mock.Anything)

			warning, ok := warningSaying(t, logs, "claims a second factor its methods do not name")
			if ok {
				assert.EqualValues(t, 123, warning.Attrs["ceremony_user_id"])
				assert.Contains(t, warning.Message, "restarting level 1")
			}
		})

		t.Run(tc.name+", silent, is answered login_required", func(t *testing.T) {
			f := newRecheckFixture(t, tc.responseType, "none")
			f.authContext.ACRLevel = record.ACRLevel2Mandatory
			f.authContext.AuthMethods = "pwd"
			logs := logtest.CaptureSlog(t)

			f.ceremonyStore.On("ClearAuthContext", f.rr, f.req, testCeremonyID).Return(nil).Once()

			f.serve()

			require.Equal(t, http.StatusFound, f.rr.Code)
			params := answerParams(t, f.rr.Header().Get("Location"), tc.inFragment)
			assert.Equal(t, "login_required", params.Get("error"))
			assert.Equal(t, "User authentication is required", params.Get("error_description"))
			assert.Equal(t, "test-state", params.Get("state"))
			assert.Empty(t, params.Get("code"), "no code")
			assert.Empty(t, params.Get("access_token"), "no access token")
			assert.Empty(t, params.Get("id_token"), "no ID token")
			f.assertNothingIssued(t)
			f.auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
			f.ceremonyStore.AssertNotCalled(t, "SaveAuthContext", mock.Anything, mock.Anything, mock.Anything)
			f.ceremonyStore.AssertExpectations(t)

			warning, ok := warningSaying(t, logs, "claims a second factor its methods do not name")
			if ok {
				assert.EqualValues(t, 123, warning.Attrs["ceremony_user_id"])
				assert.Contains(t, warning.Message, "returning login_required")
			}
		})
	}

	// The response mode the request asked for carries the answer: form_post renders the page that
	// posts it, and the client reads login_required from its fields.
	t.Run("code, silent, form_post, is answered login_required in the posted form", func(t *testing.T) {
		f := newRecheckFixture(t, "code", "none", func(r *ceremony.Request) {
			r.ResponseMode = "form_post"
		})
		f.authContext.ACRLevel = record.ACRLevel2Mandatory
		f.authContext.AuthMethods = ""
		f.templateFS = web.TemplateFS()

		f.ceremonyStore.On("ClearAuthContext", f.rr, f.req, testCeremonyID).Return(nil).Once()

		f.serve()

		require.Equal(t, http.StatusOK, f.rr.Code, "form_post answers with the page that posts the response")
		assert.Empty(t, f.rr.Header().Get("Location"))
		fields := map[string]string{}
		for _, field := range formPostFields(f.rr.Body.String()) {
			fields[field[0]] = field[1]
		}
		assert.Equal(t, "login_required", fields["error"])
		assert.Equal(t, "test-state", fields["state"])
		assert.NotContains(t, fields, "code", "no code")
		f.assertNothingIssued(t)
	})

	// The two second factors earn the level, for both flows: the check refuses only what no sign-in
	// could have performed.
	for _, methods := range []string{"pwd otp", "pwd recovery_code"} {
		for _, responseType := range []string{"code", "id_token token"} {
			t.Run(responseType+" at level 3 naming "+methods+" is issued", func(t *testing.T) {
				f := newRecheckFixture(t, responseType, "")
				f.authContext.ACRLevel = record.ACRLevel2Mandatory
				f.authContext.AuthMethods = methods
				generation := int64(2)
				f.authContext.Level2EvidenceGeneration = &generation
				f.user.OTPEnabled = true
				f.user.Level2Generation = generation

				if responseType == "code" {
					f.codeIssuer.On("IssueAuthCodeTx", mock.Anything, mock.MatchedBy(func(input *issuance.CreateCodeInput) bool {
						return input.ACRLevel == record.ACRLevel2Mandatory && input.AuthMethods == methods
					})).Return(&record.Code{ID: 9, Code: "c0de", ClientID: 1, RedirectURI: "https://example.com/callback",
						State: "test-state"}, nil).Once()
				} else {
					f.implicitIssuer.On("IssueImplicitTx", mock.Anything, mock.Anything, mock.MatchedBy(func(input *issuance.ImplicitGrantInput) bool {
						return input.ACRLevel == record.ACRLevel2Mandatory && input.AuthMethods == methods
					}), true, true).Return(&issuance.ImplicitGrantResponse{AccessToken: "access", IDToken: "id"}, nil).Once()
				}
				f.auditLogger.On("Log", mock.Anything, mock.Anything, mock.Anything).Return().Maybe()
				f.ceremonyStore.On("ClearAuthContext", f.rr, f.req, testCeremonyID).Return(nil).Once()

				f.serve()

				require.Equal(t, http.StatusFound, f.rr.Code)
				params := answerParams(t, f.rr.Header().Get("Location"), responseType != "code")
				assert.Empty(t, params.Get("error"), "a level its methods earn is issued")
				f.ceremonyStore.AssertNotCalled(t, "SaveAuthContext", mock.Anything, mock.Anything, mock.Anything)
			})
		}
	}
}

// The issuer asks the same question again under the user's row lock, so an authenticator removed
// after decideIssuance passed it refuses there: nothing was written or signed, and the answer is the
// one decideIssuance would have given, written after the issuer has rolled back (#542).
func TestHandleIssueGet_AnAuthenticatorRemovedAtTheIssuerIsAnsweredAsAtTheCheck(t *testing.T) {
	generation := int64(2)
	for _, tc := range []struct {
		name         string
		responseType string
		inFragment   bool
	}{
		{"code", "code", false},
		{"implicit", "id_token token", true},
	} {
		arm := func(f *recheckFixture, order *[]string) {
			f.authContext.AuthMethods = "pwd otp"
			f.authContext.Level2EvidenceGeneration = &generation
			f.user.OTPEnabled = true
			f.user.Level2Generation = generation
			refused := func(mock.Arguments) { *order = append(*order, "issuer") }
			if tc.responseType == "code" {
				f.codeIssuer.On("IssueAuthCodeTx", mock.Anything, mock.MatchedBy(func(input *issuance.CreateCodeInput) bool {
					return input.Level2Evidence.Claimed && input.Level2Evidence.Generation != nil && *input.Level2Evidence.Generation == generation
				})).Run(refused).Return(nil, errs.WithStack(signinmethods.ErrLevel2EvidenceStale)).Once()
				return
			}
			f.implicitIssuer.On("IssueImplicitTx", mock.Anything, mock.Anything, mock.MatchedBy(func(input *issuance.ImplicitGrantInput) bool {
				return input.Level2Evidence.Claimed && input.Level2Evidence.Generation != nil && *input.Level2Evidence.Generation == generation
			}), true, true).Run(refused).Return(nil, errs.WithStack(signinmethods.ErrLevel2EvidenceStale)).Once()
		}

		t.Run(tc.name+", interactive, restarts at level 1", func(t *testing.T) {
			f := newRecheckFixture(t, tc.responseType, "")
			var order []string
			arm(f, &order)
			f.ceremonyStore.On("SaveAuthContext", f.rr, f.req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
				return ac.AuthState == ceremony.AuthStateRequiresLevel1 && ac.AuthMethods == ""
			})).Run(func(mock.Arguments) { order = append(order, "save") }).Return(nil).Once()

			f.serve()

			require.Equal(t, http.StatusFound, f.rr.Code)
			assert.Equal(t, testCeremonyID, assertStepLocation(t, f.rr.Header().Get("Location"), "/auth/level1"))
			assert.Equal(t, []string{"issuer", "save"}, order)
			f.auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
			f.pageRenderer.AssertNotCalled(t, "InternalServerError", mock.Anything, mock.Anything, mock.Anything)
		})

		t.Run(tc.name+", silent, is answered login_required", func(t *testing.T) {
			f := newRecheckFixture(t, tc.responseType, "none")
			var order []string
			arm(f, &order)
			f.ceremonyStore.On("ClearAuthContext", f.rr, f.req, testCeremonyID).Return(nil).Once()

			f.serve()

			require.Equal(t, http.StatusFound, f.rr.Code)
			params := answerParams(t, f.rr.Header().Get("Location"), tc.inFragment)
			assert.Equal(t, "login_required", params.Get("error"))
			assert.Empty(t, params.Get("code"))
			assert.Empty(t, params.Get("access_token"))
			f.auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

// The implicit grant now signs inside a transaction that takes the session row first, so the
// session can be found gone at the signing as well as at the liveness read above it. The answer is
// the read's, written only after the issuer has returned (its rollback), and nothing is attested
// or cleared for tokens that were never signed (decision 16).
func TestHandleIssueGet_AnImplicitSessionEndedAtTheSigningIsAnsweredAsAGoneSession(t *testing.T) {
	t.Run("interactive, restarts at level 1", func(t *testing.T) {
		f := newRecheckFixture(t, "id_token token", "")

		var order []string
		f.implicitIssuer.On("IssueImplicitTx", mock.Anything, mock.Anything, mock.Anything, true, true).
			Run(func(mock.Arguments) { order = append(order, "issued") }).
			Return(nil, errs.WithStack(issuance.ErrIssuingSessionGone)).Once()
		f.ceremonyStore.On("SaveAuthContext", f.rr, f.req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.AuthState == ceremony.AuthStateRequiresLevel1
		})).Run(func(mock.Arguments) { order = append(order, "save") }).Return(nil).Once()

		f.serve()

		require.Equal(t, http.StatusFound, f.rr.Code)
		assert.Equal(t, testCeremonyID, assertStepLocation(t, f.rr.Header().Get("Location"), "/auth/level1"))
		assert.Equal(t, []string{"issued", "save"}, order, "the refusal writes the store only after the issuer has rolled back")
		f.auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		f.ceremonyStore.AssertNotCalled(t, "ClearAuthContext", mock.Anything, mock.Anything, mock.Anything)
		f.pageRenderer.AssertNotCalled(t, "InternalServerError", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("silent, is answered login_required in the fragment", func(t *testing.T) {
		f := newRecheckFixture(t, "token", "none")

		f.implicitIssuer.On("IssueImplicitTx", mock.Anything, mock.Anything, mock.Anything, true, false).
			Return(nil, errs.WithStack(issuance.ErrIssuingSessionGone)).Once()
		f.ceremonyStore.On("ClearAuthContext", f.rr, f.req, testCeremonyID).Return(nil).Once()

		f.serve()

		require.Equal(t, http.StatusFound, f.rr.Code)
		params := answerParams(t, f.rr.Header().Get("Location"), true)
		assert.Equal(t, "login_required", params.Get("error"))
		assert.Empty(t, params.Get("access_token"))
		f.auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		f.ceremonyStore.AssertNotCalled(t, "SaveAuthContext", mock.Anything, mock.Anything, mock.Anything)
	})

	// A statement that did not run has not established that the session is gone, so answering it
	// as though it had would restart a ceremony whose session is alive.
	t.Run("any other failure is a 500, not a refusal", func(t *testing.T) {
		f := newRecheckFixture(t, "token", "")
		boom := errs.New("connection refused")

		f.implicitIssuer.On("IssueImplicitTx", mock.Anything, mock.Anything, mock.Anything, true, false).
			Return(nil, boom).Once()
		f.pageRenderer.On("InternalServerError", f.rr, f.req, mock.MatchedBy(func(err error) bool {
			return errors.Is(err, boom)
		})).Return().Once()

		f.serve()

		assert.Empty(t, f.rr.Header().Get("Location"))
		f.auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		f.ceremonyStore.AssertNotCalled(t, "SaveAuthContext", mock.Anything, mock.Anything, mock.Anything)
		f.ceremonyStore.AssertNotCalled(t, "ClearAuthContext", mock.Anything, mock.Anything, mock.Anything)
		f.pageRenderer.AssertExpectations(t)
	})
}

// An implicit ceremony now needs the session the code flow needs (decision 16): with no identifier
// in the request it is the gone shape and the issuer is never reached. This is the case the
// exemption used to serve.
func TestHandleIssueGet_AnImplicitCeremonyWithNoSessionIdentifierIsNotIssued(t *testing.T) {
	f := newRecheckFixtureFor(t, "id_token token", "", "")

	f.ceremonyStore.On("SaveAuthContext", f.rr, f.req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
		return ac.AuthState == ceremony.AuthStateRequiresLevel1
	})).Return(nil).Once()

	f.serve()

	require.Equal(t, http.StatusFound, f.rr.Code)
	assertStepLocation(t, f.rr.Header().Get("Location"), "/auth/level1")
	f.assertNothingIssued(t)
}

// The issuer is handed the ceremony and the session the request resolved, and the attestation, the
// clear and the answer follow the issuer's return in that order: they attest to tokens that were
// signed and committed (decision 16).
func TestHandleIssueGet_TheImplicitIssuerIsHandedTheSessionAndAnswersAfterItsCommit(t *testing.T) {
	f := newRecheckFixture(t, "id_token token", "", func(r *ceremony.Request) {
		r.ResponseMode = "fragment"
	})

	var order []string
	var handed *issuance.ImplicitGrantInput
	f.implicitIssuer.On("IssueImplicitTx", mock.Anything, theseSettings(f.settings), mock.Anything, true, true).
		Run(func(args mock.Arguments) {
			order = append(order, "issued")
			handed = args.Get(2).(*issuance.ImplicitGrantInput)
		}).
		Return(&issuance.ImplicitGrantResponse{AccessToken: "the-token", IDToken: "the-id-token", TokenType: "Bearer",
			ExpiresIn: 60, Scope: "openid"}, nil).Once()
	f.auditLogger.On("Log", mock.Anything, audit.EventTokenIssuedImplicitResponse, mock.Anything).
		Run(func(mock.Arguments) { order = append(order, "audit") }).Return().Once()
	f.ceremonyStore.On("ClearAuthContext", f.rr, f.req, testCeremonyID).
		Run(func(mock.Arguments) { order = append(order, "clear") }).Return(nil).Once()

	f.serve()

	require.Equal(t, http.StatusFound, f.rr.Code)
	params := answerParams(t, f.rr.Header().Get("Location"), true)
	assert.Equal(t, "the-token", params.Get("access_token"))
	assert.Equal(t, "the-id-token", params.Get("id_token"))
	assert.Equal(t, []string{"issued", "audit", "clear"}, order)

	require.NotNil(t, handed)
	assert.Equal(t, liveSessionIdentifier, handed.SessionIdentifier,
		"the issuer takes the row of the session the request resolved, so handing it any other orders nothing")
	assert.Equal(t, int64(recheckGeneration), handed.AuthStateGeneration)
	assert.Equal(t, "test-nonce", handed.Nonce)
	assert.Equal(t, "openid", handed.Scope)
	assert.Same(t, f.client, handed.Client)
	assert.Same(t, f.user, handed.User)
}

// #907 / #903 decision 9: the last check before issuing refuses an implicit ID token ceremony
// whose scope to issue has no openid (for instance, one whose consent was submitted before an
// upgrade) with access_denied, "The user did not provide consent", signing no token, writing or
// removing no consent, and writing no audit event. response_type=token stays untouched.
func TestHandleIssueGet_AnImplicitIDTokenWithoutOpenIDIsRefusedAsDeclinedConsent(t *testing.T) {
	for _, responseType := range []string{"id_token", "id_token token", "token id_token"} {
		t.Run(responseType+" without openid is refused in the fragment", func(t *testing.T) {
			f := newRecheckFixture(t, responseType, "")
			f.authContext.Scope = "openid profile"
			f.authContext.ConsentedScope = "profile"
			logs := logtest.CaptureSlog(t)

			const clearedContextCookie = "cleared-auth-context"
			f.ceremonyStore.On("ClearAuthContext", f.rr, f.req, testCeremonyID).Run(func(args mock.Arguments) {
				args.Get(0).(http.ResponseWriter).Header().Set("Set-Cookie", clearedContextCookie)
			}).Return(nil).Once()

			f.serve()

			require.Equal(t, http.StatusFound, f.rr.Code)
			params := answerParams(t, f.rr.Header().Get("Location"), true)
			assert.Equal(t, "access_denied", params.Get("error"))
			assert.Equal(t, "The user did not provide consent", params.Get("error_description"))
			assert.Equal(t, "test-state", params.Get("state"))
			assert.Empty(t, params.Get("id_token"), "no ID token may be signed")
			assert.Empty(t, params.Get("access_token"), "no access token may be signed")
			assert.Equal(t, clearedContextCookie, f.rr.Result().Header.Get("Set-Cookie"),
				"the auth context must be cleared before the client response is committed")
			f.assertNothingIssued(t)
			f.auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
			f.ceremonyStore.AssertExpectations(t)

			warning, ok := warningSaying(t, logs, "without openid")
			if ok {
				assert.EqualValues(t, 123, warning.Attrs["user_id"])
				assert.Equal(t, "test-client", warning.Attrs["client_identifier"])
				assert.Equal(t, responseType, warning.Attrs["response_type"])
			}
		})
	}

	t.Run("id_token token without openid with form_post is refused in the posted form", func(t *testing.T) {
		f := newRecheckFixture(t, "id_token token", "", func(r *ceremony.Request) {
			r.ResponseMode = "form_post"
		})
		f.authContext.Scope = "openid profile"
		f.authContext.ConsentedScope = "profile"
		f.templateFS = web.TemplateFS()

		f.ceremonyStore.On("ClearAuthContext", f.rr, f.req, testCeremonyID).Return(nil).Once()

		f.serve()

		require.Equal(t, http.StatusOK, f.rr.Code)
		assert.Empty(t, f.rr.Header().Get("Location"))
		fields := map[string]string{}
		for _, field := range formPostFields(f.rr.Body.String()) {
			fields[field[0]] = field[1]
		}
		assert.Equal(t, "access_denied", fields["error"])
		assert.Equal(t, "The user did not provide consent", fields["error_description"])
		assert.Equal(t, "test-state", fields["state"])
		assert.NotContains(t, fields, "id_token")
		assert.NotContains(t, fields, "access_token")
		f.assertNothingIssued(t)
		f.auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("response_type=token without openid still issues its access token", func(t *testing.T) {
		f := newRecheckFixture(t, "token", "")
		f.authContext.Scope = "openid profile"
		f.authContext.ConsentedScope = "profile"

		f.implicitIssuer.On("IssueImplicitTx", mock.Anything, theseSettings(f.settings), mock.MatchedBy(func(input *issuance.ImplicitGrantInput) bool {
			return input.Scope == "profile"
		}), true, false).Return(&issuance.ImplicitGrantResponse{
			AccessToken: "the-access-token",
			TokenType:   "Bearer",
			ExpiresIn:   60,
			Scope:       "profile",
		}, nil).Once()
		f.auditLogger.On("Log", mock.Anything, audit.EventTokenIssuedImplicitResponse, mock.Anything).Return().Once()
		f.ceremonyStore.On("ClearAuthContext", f.rr, f.req, testCeremonyID).Return(nil).Once()

		f.serve()

		require.Equal(t, http.StatusFound, f.rr.Code)
		params := answerParams(t, f.rr.Header().Get("Location"), true)
		assert.Equal(t, "the-access-token", params.Get("access_token"))
		assert.Equal(t, "profile", params.Get("scope"))
		assert.Empty(t, params.Get("id_token"))
		assert.Empty(t, params.Get("error"))
		f.implicitIssuer.AssertExpectations(t)
	})
}
