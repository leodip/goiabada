package handlers

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/leodip/goiabada/authserver/internal/errcode"

	"github.com/golang-jwt/jwt/v5"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/authflow"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/protocolvalidation"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberbrowser"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/signingkeys"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
)

// stubAuthenticatedBrowser gives HandleAuthorizeGet a browser that has already authenticated.
//
// Since #213 the authorization endpoint parks a validation error and sends a logged-out visitor to
// /auth/level1 instead of redirecting them to the client, because RFC 9700 4.11.2 requires that the
// server authenticate the user before it redirects them. Every subtest that asserts the SHAPE of an
// error redirect (its code, description, response mode, state echo, and the clear-then-answer
// ordering around it) is asserting what a client receives, which is orthogonal to who is at the
// browser. Each of those keeps its assertions exactly as written and is handed a session here,
// rather than being retargeted at the login page and losing the coverage it exists for
// (#213 decision 6).
// stubRegisteredRedirectURI gives a ceremony's client the registrations the error emitter now reads
// before it will emit anything.
//
// Since #241 decision 11, RedirectWillBeEmitted weighs the destination against what the client has
// registered right now, not only against where the URI came from and whether it names a host. Every
// test below that asserts the SHAPE of an error redirect is asserting what a client receives, which
// is orthogonal to whether an administrator has since deleted the callback, so each is handed its
// own registration here and keeps its assertions exactly as written. It is the same move
// stubAuthenticatedBrowser made for #213's session requirement, and for the same reason.
//
// The gate's own answers are TestRedirectWillBeEmitted's table, which owns every one of them.
// Nothing here asserts the gate; this is the fixture that lets the cases about something else stay
// about that something else.
func stubRegisteredRedirectURI(database *datamocks.Database, registered ...string) {
	uris := make([]record.RedirectURI, 0, len(registered))
	for _, uri := range registered {
		uris = append(uris, record.RedirectURI{URI: uri})
	}
	database.On("GetRedirectURIsByClientID", mock.Anything, mock.Anything, mock.Anything).Return(uris, nil)
}

func stubAuthenticatedBrowser(database *datamocks.Database, userSessionManager *handlersmocks.UserSessionManager) {
	database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, mock.Anything).
		Return(&record.UserSession{ID: 1, UserID: 1}, nil)
	userSessionManager.On("HasValidUserSession", mock.Anything, mock.AnythingOfType("int"), mock.AnythingOfType("int"), mock.Anything).
		Return(true)
}

func TestHandleAuthorizeGet(t *testing.T) {
	t.Run("Valid request with existing session", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "https://example.com")
		authorizeValidator := handlersmocks.NewAuthorizeValidator(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		permissionChecker := handlersmocks.NewPermissionChecker(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		handler := buildAuthorizeGet(authorizeGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			authorizeValidator: authorizeValidator,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
			tokenParser:        tokenParser,
		})

		req, err := http.NewRequest("GET", "/authorize?client_id=test-client&redirect_uri=https://example.com&response_type=code&scope=openid", nil)
		require.NoError(t, err)

		// Add settings to context
		settings := &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`, PKCERequired: true}
		ctx := req.Context()
		ctx = reqctx.WithSettings(ctx, settings)
		req = req.WithContext(ctx)

		rr := httptest.NewRecorder()

		authorizeValidator.On("ValidateClientAndRedirectURI", mock.Anything, mock.AnythingOfType("*protocolvalidation.ValidateClientAndRedirectURIInput")).Return(nil)
		authorizeValidator.On("ValidateUnsupportedRequestParameters", mock.AnythingOfType("*protocolvalidation.ValidateUnsupportedRequestParametersInput")).Return(nil)

		// Client is now fetched before ValidateRequest to determine PKCE requirement
		client := &record.Client{
			ID:               1,
			ClientIdentifier: "test-client",
			DefaultACRLevel:  record.ACRLevel1,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		authorizeValidator.On("ValidateRequest", mock.AnythingOfType("*protocolvalidation.ValidateRequestInput")).Return(nil)
		authorizeValidator.On("ValidateScopes", mock.Anything, "openid").Return(nil)
		authorizeValidator.On("ValidatePrompt", "").Return("", nil)

		userSession := &record.UserSession{
			ID:     1,
			UserID: 123,
			// Deliberately conflicting and nonzero: the SESSION is at 7 while the user it
			// belongs to is at 9. The AuthContext must inherit 7, because reading the
			// user's current value here would launder an old ceremony into the generation a
			// later credential change established (#106 decision 11(d)).
			AuthStateGeneration: 7,
			User: record.User{
				ID:                  123,
				Enabled:             true,
				AuthStateGeneration: 9,
			},
		}
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, mock.AnythingOfType("string")).Return(userSession, nil)
		database.On("UserSessionLoadUser", mock.Anything, mock.Anything, userSession).Return(nil)

		userSessionManager.On("HasValidUserSession", userSession, mock.AnythingOfType("int"), mock.AnythingOfType("int"), mock.AnythingOfType("*int64")).Return(true)

		ceremonyStore.On("AddAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.AuthState == ceremony.AuthStateLevel1ExistingSession &&
				ac.UserID == 123 &&
				ac.ACRLevel == userSession.ACRLevel &&
				ac.AuthMethods == userSession.AuthMethods &&
				// From the session, not the user. Thin on purpose: the tables live in
				// issuance/auth_state_generation_test.go.
				ac.AuthStateGeneration == 7
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assertStepLocation(t, rr.Header().Get("Location"), "/auth/level1completed")

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		userSessionManager.AssertExpectations(t)
		database.AssertExpectations(t)
		authorizeValidator.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	t.Run("Valid request without existing session", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "https://example.com")
		authorizeValidator := handlersmocks.NewAuthorizeValidator(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		permissionChecker := handlersmocks.NewPermissionChecker(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		handler := buildAuthorizeGet(authorizeGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			authorizeValidator: authorizeValidator,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
			tokenParser:        tokenParser,
		})

		req, err := http.NewRequest("GET", "/authorize?client_id=test-client&redirect_uri=https://example.com&response_type=code&scope=openid", nil)
		require.NoError(t, err)

		// Add settings to context
		settings := &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`, PKCERequired: true}
		ctx := req.Context()
		ctx = reqctx.WithSettings(ctx, settings)
		req = req.WithContext(ctx)

		rr := httptest.NewRecorder()

		authorizeValidator.On("ValidateClientAndRedirectURI", mock.Anything, mock.AnythingOfType("*protocolvalidation.ValidateClientAndRedirectURIInput")).Return(nil)
		authorizeValidator.On("ValidateUnsupportedRequestParameters", mock.AnythingOfType("*protocolvalidation.ValidateUnsupportedRequestParametersInput")).Return(nil)

		// Client is now fetched before ValidateRequest to determine PKCE requirement
		client := &record.Client{
			ID:               1,
			ClientIdentifier: "test-client",
			DefaultACRLevel:  record.ACRLevel1,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		authorizeValidator.On("ValidateRequest", mock.AnythingOfType("*protocolvalidation.ValidateRequestInput")).Return(nil)
		authorizeValidator.On("ValidateScopes", mock.Anything, "openid").Return(nil)
		authorizeValidator.On("ValidatePrompt", "").Return("", nil)

		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, mock.AnythingOfType("string")).Return(nil, nil)

		database.On("UserSessionLoadUser", mock.Anything, mock.Anything, (*record.UserSession)(nil)).Return(nil)

		userSessionManager.On("HasValidUserSession", (*record.UserSession)(nil), mock.AnythingOfType("int"), mock.AnythingOfType("int"), mock.AnythingOfType("*int64")).Return(false)

		ceremonyStore.On("AddAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.AuthState == ceremony.AuthStateRequiresLevel1
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assertStepLocation(t, rr.Header().Get("Location"), "/auth/level1")

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		userSessionManager.AssertExpectations(t)
		database.AssertExpectations(t)
		authorizeValidator.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	t.Run("Invalid client and redirect URI", func(t *testing.T) {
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
			authorizeValidator: authorizeValidator,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
			tokenParser:        tokenParser,
		})

		req, err := http.NewRequest("GET", "/authorize?client_id=invalid-client&redirect_uri=https://example.com&response_type=code&scope=openid", nil)
		require.NoError(t, err)
		req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`}))

		rr := httptest.NewRecorder()

		// A LocalizedError, which is what this validator returns for all seven of its
		// conditions since #213: the refusal page is rendered rather than redirected, so it
		// is the one authorize surface that answers in the visitor's locale. Both bind
		// entries are computed the same way the handler computes them rather than written
		// as literals, so a catalog reword moves the page and the test together while a
		// handler that stopped localizing still fails.
		validationError := i18n.NewLocalizedError(errcode.AuthorizeClientNotFound, nil)
		authorizeValidator.On("ValidateClientAndRedirectURI", mock.Anything, mock.AnythingOfType("*protocolvalidation.ValidateClientAndRedirectURIInput")).Return(validationError)

		pageRenderer.On("RenderTemplate", rr, req, "/layouts/no_menu_layout.html", "/auth_error.html", mock.MatchedBy(func(data map[string]interface{}) bool {
			return data["title"] == i18n.T(req.Context(), "auth_error.unable_to_authorize.title") &&
				data["error"] == validationError.Localize(req.Context())
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		authorizeValidator.AssertExpectations(t)
	})

	// OIDC Core 3.1.2.6: "If the Response Mode value is not supported, the Authorization Server
	// returns an HTTP response code of 400 (Bad Request) without Error Response parameters." So
	// this one failure is answered on a page rather than becoming a redirect, immediate or deferred
	// (#213 decision 11).
	//
	// The mocks carry most of the assertion. All of them are strict, and none of the calls the rest
	// of the handler makes has an expectation here: the client load, the session lookup and all five
	// redirecting validations would each fail this test if the branch let the request through to
	// them. That is what pins the branch's position rather than merely its existence.
	t.Run("Unsupported response_mode is answered 400 on a page, above everything that redirects", func(t *testing.T) {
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
			authorizeValidator: authorizeValidator,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
			tokenParser:        tokenParser,
		})

		// jwt is JARM, which this server does not implement, and it is what a client asking for an
		// unsupported mode most plausibly asks for.
		req, err := http.NewRequest("GET", "/authorize?client_id=test-client&redirect_uri=https://example.com&response_type=code&scope=openid&response_mode=jwt", nil)
		require.NoError(t, err)
		req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`}))

		rr := httptest.NewRecorder()

		authorizeValidator.On("ValidateClientAndRedirectURI", mock.Anything, mock.AnythingOfType("*protocolvalidation.ValidateClientAndRedirectURIInput")).Return(nil)

		// _httpStatus is what RenderTemplate turns into the response code, so it is asserted here
		// rather than on the recorder: the helper is a mock and writes nothing. The integration
		// case asserts the 400 that actually reaches the wire.
		pageRenderer.On("RenderTemplate", rr, req, "/layouts/no_menu_layout.html", "/auth_error.html", mock.MatchedBy(func(data map[string]interface{}) bool {
			return data["title"] == i18n.T(req.Context(), "auth_error.unable_to_authorize.title") &&
				data["error"] == i18n.T(req.Context(), "auth_error.unsupported_response_mode.message") &&
				data["_httpStatus"] == http.StatusBadRequest
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		// Neither the client nor the login page: an error that cannot be encoded in the requested
		// mode must not be deferred either, which is the half of this that #213 introduced.
		assert.Empty(t, rr.Result().Header.Get("Location"))

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		authorizeValidator.AssertExpectations(t)
	})

	// A mode this server does implement is not answered by the branch above: query is encodable, so
	// an implicit request asking for it falls through to the ordinary validation and its refusal
	// reaches the client as a redirect.
	//
	// In the fragment, where an implicit client reads its responses. RFC 6749 section 4.2.2.1, the
	// implicit grant's own error response, says the authorization server "informs the client by
	// adding the following parameters to the fragment component of the redirection URI using the
	// 'application/x-www-form-urlencoded' format", and OAuth 2.0 Multiple Response Type Encoding
	// Practices section 3 says of id_token that "the default Response Mode for this Response Type
	// is the fragment encoding and the query encoding MUST NOT be used". This case pinned the
	// refusal arriving in the query component until #231 (decision 15) moved it: the emitter
	// answers an implicit request in the fragment whatever mode was asked for, form_post apart.
	t.Run("A supported response_mode the request may not use still reaches the client, in the fragment", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "https://example.com")
		authorizeValidator := handlersmocks.NewAuthorizeValidator(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		permissionChecker := handlersmocks.NewPermissionChecker(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		handler := buildAuthorizeGet(authorizeGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			authorizeValidator: authorizeValidator,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
			tokenParser:        tokenParser,
		})
		stubAuthenticatedBrowser(database, userSessionManager)

		req, err := http.NewRequest("GET", "/authorize?client_id=test-client&redirect_uri=https://example.com&response_type=token&scope=openid&response_mode=query", nil)
		require.NoError(t, err)

		settings := &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`, PKCERequired: true}
		ctx := req.Context()
		ctx = reqctx.WithSettings(ctx, settings)
		req = req.WithContext(ctx)

		rr := httptest.NewRecorder()

		authorizeValidator.On("ValidateClientAndRedirectURI", mock.Anything, mock.AnythingOfType("*protocolvalidation.ValidateClientAndRedirectURIInput")).Return(nil)
		authorizeValidator.On("ValidateUnsupportedRequestParameters", mock.AnythingOfType("*protocolvalidation.ValidateUnsupportedRequestParametersInput")).Return(nil)

		client := &record.Client{
			ID:               1,
			ClientIdentifier: "test-client",
			DefaultACRLevel:  record.ACRLevel1,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		authorizeValidator.On("ValidateRequest", mock.AnythingOfType("*protocolvalidation.ValidateRequestInput")).Return(
			oauth.NewErrorDetailWithHTTPStatus("invalid_request",
				"Implicit flow does not support response_mode=query. Use response_mode=fragment (the default for implicit flow) or response_mode=form_post.",
				http.StatusBadRequest))

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		location := rr.Result().Header.Get("Location")
		assert.Contains(t, location, "https://example.com#error=invalid_request")
		assert.Contains(t, location, "Implicit+flow+does+not+support+response_mode%3Dquery")
		assert.NotContains(t, location, "?", "the refusal must not be written into the query component")

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		authorizeValidator.AssertExpectations(t)
	})

	// This is the only place an auth context is created, so it is the only place a ceremony id
	// can be minted. Every bound form renders it and every bound POST checks it, so a context
	// saved without one would render forms whose every submission is refused (#79).
	//
	// The request takes the no-session path, the commonest exit that saves: a refused request saves
	// nothing since #436, so the id is read off the one context the ceremony's first hop stores.
	t.Run("The saved auth context names a fresh ceremony", func(t *testing.T) {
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
			authorizeValidator: authorizeValidator,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
			tokenParser:        tokenParser,
		})

		stubRegisteredRedirectURI(database, "https://example.com")
		client := &record.Client{ID: 1, ClientIdentifier: "test-client", DefaultACRLevel: record.ACRLevel1}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, mock.Anything).Return(nil, nil)
		database.On("UserSessionLoadUser", mock.Anything, mock.Anything, (*record.UserSession)(nil)).Return(nil)
		userSessionManager.On("HasValidUserSession", (*record.UserSession)(nil), mock.AnythingOfType("int"), mock.AnythingOfType("int"), mock.Anything).Return(false)
		authorizeValidator.On("ValidateClientAndRedirectURI", mock.Anything, mock.Anything).Return(nil)
		authorizeValidator.On("ValidateUnsupportedRequestParameters", mock.Anything).Return(nil)
		authorizeValidator.On("ValidateRequest", mock.Anything).Return(nil)
		authorizeValidator.On("ValidateScopes", mock.Anything, "openid").Return(nil)
		authorizeValidator.On("ValidatePrompt", "").Return("", nil)

		seen := map[string]bool{}
		for i := 0; i < 2; i++ {
			req, err := http.NewRequest("GET", "/authorize?client_id=test-client&redirect_uri=https://example.com&response_type=code&scope=openid", nil)
			require.NoError(t, err)
			req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`}))
			rr := httptest.NewRecorder()

			var saved *ceremony.AuthContext
			ceremonyStore.On("AddAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
				saved = ac
				return ac.AuthState == ceremony.AuthStateRequiresLevel1
			})).Return(nil).Once()

			handler.ServeHTTP(rr, req)
			assertStepLocation(t, rr.Header().Get("Location"), "/auth/level1")

			if assert.NotNil(t, saved) {
				assert.Len(t, saved.Request().CeremonyID, ceremony.IDLength,
					"the ceremony id must be generated at the full length, not left empty")
				// A ceremony id shared between two authorization requests would bind neither:
				// the second request's form would satisfy the first's check.
				assert.False(t, seen[saved.Request().CeremonyID], "each authorization request gets its own ceremony id")
				seen[saved.Request().CeremonyID] = true
			}
		}

		ceremonyStore.AssertExpectations(t)
		authorizeValidator.AssertExpectations(t)
	})

	t.Run("Invalid request", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "https://example.com")
		authorizeValidator := handlersmocks.NewAuthorizeValidator(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		permissionChecker := handlersmocks.NewPermissionChecker(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		handler := buildAuthorizeGet(authorizeGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			authorizeValidator: authorizeValidator,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
			tokenParser:        tokenParser,
		})
		stubAuthenticatedBrowser(database, userSessionManager)

		req, err := http.NewRequest("GET", "/authorize?client_id=test-client&redirect_uri=https://example.com&response_type=invalid&scope=openid", nil)
		require.NoError(t, err)

		// Add settings to context
		settings := &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`, PKCERequired: true}
		ctx := req.Context()
		ctx = reqctx.WithSettings(ctx, settings)
		req = req.WithContext(ctx)

		rr := httptest.NewRecorder()

		authorizeValidator.On("ValidateClientAndRedirectURI", mock.Anything, mock.AnythingOfType("*protocolvalidation.ValidateClientAndRedirectURIInput")).Return(nil)
		authorizeValidator.On("ValidateUnsupportedRequestParameters", mock.AnythingOfType("*protocolvalidation.ValidateUnsupportedRequestParametersInput")).Return(nil)

		// Client is now fetched before ValidateRequest to determine PKCE requirement
		client := &record.Client{
			ID:               1,
			ClientIdentifier: "test-client",
			DefaultACRLevel:  record.ACRLevel1,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		validationError := oauth.NewErrorDetail("", "Invalid response type")
		authorizeValidator.On("ValidateRequest", mock.AnythingOfType("*protocolvalidation.ValidateRequestInput")).Return(validationError)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Contains(t, rr.Header().Get("Location"), "https://example.com?error=")

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		authorizeValidator.AssertExpectations(t)
	})

	t.Run("Invalid scopes", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "https://example.com")
		authorizeValidator := handlersmocks.NewAuthorizeValidator(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		permissionChecker := handlersmocks.NewPermissionChecker(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		handler := buildAuthorizeGet(authorizeGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			authorizeValidator: authorizeValidator,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
			tokenParser:        tokenParser,
		})
		stubAuthenticatedBrowser(database, userSessionManager)

		req, err := http.NewRequest("GET", "/authorize?client_id=test-client&redirect_uri=https://example.com&response_type=code&scope=invalid", nil)
		require.NoError(t, err)

		// Add settings to context
		settings := &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`, PKCERequired: true}
		ctx := req.Context()
		ctx = reqctx.WithSettings(ctx, settings)
		req = req.WithContext(ctx)

		rr := httptest.NewRecorder()

		authorizeValidator.On("ValidateClientAndRedirectURI", mock.Anything, mock.AnythingOfType("*protocolvalidation.ValidateClientAndRedirectURIInput")).Return(nil)
		authorizeValidator.On("ValidateUnsupportedRequestParameters", mock.AnythingOfType("*protocolvalidation.ValidateUnsupportedRequestParametersInput")).Return(nil)

		// Client is now fetched before ValidateRequest to determine PKCE requirement
		client := &record.Client{
			ID:               1,
			ClientIdentifier: "test-client",
			DefaultACRLevel:  record.ACRLevel1,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		authorizeValidator.On("ValidateRequest", mock.AnythingOfType("*protocolvalidation.ValidateRequestInput")).Return(nil)
		validationError := oauth.NewErrorDetail("", "Invalid scope")
		authorizeValidator.On("ValidateScopes", mock.Anything, "invalid").Return(validationError)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Contains(t, rr.Header().Get("Location"), "https://example.com?error=")
		assert.Empty(t, rr.Result().Header.Get("Set-Cookie"),
			"an error answered at once writes nothing to the browser (#246)")

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		authorizeValidator.AssertExpectations(t)
	})

	t.Run("Invalid scopes with an unusable form_post template - 500 when the refusal itself cannot be sent", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "https://example.com")
		authorizeValidator := handlersmocks.NewAuthorizeValidator(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		permissionChecker := handlersmocks.NewPermissionChecker(t)
		tokenParser := handlersmocks.NewTokenParser(t)

		templateFS := fstest.MapFS{
			"form_post.html": {Data: []byte(`<form action="{{ .redirectURI`)},
		}
		handler := buildAuthorizeGet(authorizeGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			templateFS:         templateFS,
			authorizeValidator: authorizeValidator,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
			tokenParser:        tokenParser,
		})
		stubAuthenticatedBrowser(database, userSessionManager)

		req, err := http.NewRequest("GET", "/authorize?client_id=test-client&redirect_uri=https://example.com&response_type=code&response_mode=form_post&scope=invalid", nil)
		require.NoError(t, err)

		settings := &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`, PKCERequired: true}
		ctx := req.Context()
		ctx = reqctx.WithSettings(ctx, settings)
		req = req.WithContext(ctx)

		rr := httptest.NewRecorder()

		// The other half of the same family: here the clear succeeds and it is the ordinary
		// refusal that cannot be committed. This is the closure's second and pre-existing 500,
		// pinned separately so a future edit cannot delete either copy unnoticed.

		pageRenderer.On("InternalServerError", rr, req, mock.MatchedBy(func(err error) bool {
			return strings.Contains(err.Error(), "unable to parse template")
		})).Once()

		authorizeValidator.On("ValidateClientAndRedirectURI", mock.Anything, mock.AnythingOfType("*protocolvalidation.ValidateClientAndRedirectURIInput")).Return(nil)
		authorizeValidator.On("ValidateUnsupportedRequestParameters", mock.AnythingOfType("*protocolvalidation.ValidateUnsupportedRequestParametersInput")).Return(nil)

		client := &record.Client{
			ID:               1,
			ClientIdentifier: "test-client",
			DefaultACRLevel:  record.ACRLevel1,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		authorizeValidator.On("ValidateRequest", mock.AnythingOfType("*protocolvalidation.ValidateRequestInput")).Return(nil)
		authorizeValidator.On("ValidateScopes", mock.Anything, "invalid").Return(oauth.NewErrorDetail("", "Invalid scope"))

		handler.ServeHTTP(rr, req)

		assert.Empty(t, rr.Result().Header.Get("Location"))

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		authorizeValidator.AssertExpectations(t)
	})

	t.Run("Disabled user account", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "https://example.com")
		authorizeValidator := handlersmocks.NewAuthorizeValidator(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		permissionChecker := handlersmocks.NewPermissionChecker(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		handler := buildAuthorizeGet(authorizeGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			authorizeValidator: authorizeValidator,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
			tokenParser:        tokenParser,
		})

		req, err := http.NewRequest("GET", "/authorize?client_id=test-client&redirect_uri=https://example.com&response_type=code&scope=openid", nil)
		require.NoError(t, err)

		// Add settings to context
		settings := &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`, PKCERequired: true}
		ctx := req.Context()
		ctx = reqctx.WithSettings(ctx, settings)
		req = req.WithContext(ctx)

		rr := httptest.NewRecorder()

		authorizeValidator.On("ValidateClientAndRedirectURI", mock.Anything, mock.AnythingOfType("*protocolvalidation.ValidateClientAndRedirectURIInput")).Return(nil)
		authorizeValidator.On("ValidateUnsupportedRequestParameters", mock.AnythingOfType("*protocolvalidation.ValidateUnsupportedRequestParametersInput")).Return(nil)

		// Client is now fetched before ValidateRequest to determine PKCE requirement
		client := &record.Client{
			ID:               1,
			ClientIdentifier: "test-client",
			DefaultACRLevel:  record.ACRLevel1,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		authorizeValidator.On("ValidateRequest", mock.AnythingOfType("*protocolvalidation.ValidateRequestInput")).Return(nil)
		authorizeValidator.On("ValidateScopes", mock.Anything, "openid").Return(nil)
		authorizeValidator.On("ValidatePrompt", "").Return("", nil)

		userSession := &record.UserSession{
			ID:     1,
			UserID: 123,
			User: record.User{
				ID:      123,
				Enabled: false,
			},
		}
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, mock.AnythingOfType("string")).Return(userSession, nil)
		database.On("UserSessionLoadUser", mock.Anything, mock.Anything, userSession).Return(nil)

		userSessionManager.On("HasValidUserSession", userSession, mock.AnythingOfType("int"), mock.AnythingOfType("int"), mock.AnythingOfType("*int64")).Return(true)

		auditLogger.On("Log", mock.Anything, audit.EventUserDisabled, map[string]interface{}{
			"user_id": int64(123),
		}).Return()

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Contains(t, rr.Header().Get("Location"), "https://example.com?error=access_denied")

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		userSessionManager.AssertExpectations(t)
		database.AssertExpectations(t)
		authorizeValidator.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	t.Run("A failed save answers 500 and sends the browser nowhere", func(t *testing.T) {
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
			authorizeValidator: authorizeValidator,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
			tokenParser:        tokenParser,
		})

		req, err := http.NewRequest("GET", "/authorize?client_id=test-client&redirect_uri=https://example.com&response_type=code&scope=openid", nil)
		require.NoError(t, err)
		req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`}))

		rr := httptest.NewRecorder()

		stubRegisteredRedirectURI(database, "https://example.com")
		client := &record.Client{ID: 1, ClientIdentifier: "test-client", DefaultACRLevel: record.ACRLevel1}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, mock.Anything).Return(nil, nil)
		database.On("UserSessionLoadUser", mock.Anything, mock.Anything, (*record.UserSession)(nil)).Return(nil)
		userSessionManager.On("HasValidUserSession", (*record.UserSession)(nil), mock.AnythingOfType("int"), mock.AnythingOfType("int"), mock.Anything).Return(false)
		authorizeValidator.On("ValidateClientAndRedirectURI", mock.Anything, mock.Anything).Return(nil)
		authorizeValidator.On("ValidateUnsupportedRequestParameters", mock.Anything).Return(nil)
		authorizeValidator.On("ValidateRequest", mock.Anything).Return(nil)
		authorizeValidator.On("ValidateScopes", mock.Anything, "openid").Return(nil)
		authorizeValidator.On("ValidatePrompt", "").Return("", nil)

		saveErr := errors.New("the session store is unreachable")
		ceremonyStore.On("AddAuthContext", rr, req, mock.AnythingOfType("*ceremony.AuthContext")).Return(saveErr).Once()

		pageRenderer.On("InternalServerError", rr, req, mock.MatchedBy(func(err error) bool {
			return errors.Is(err, saveErr)
		})).Once()

		handler.ServeHTTP(rr, req)

		assert.Empty(t, rr.Header().Get("Location"))
		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
	})

	t.Run("Valid request with ACRLevel2Optional", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "https://example.com")
		authorizeValidator := handlersmocks.NewAuthorizeValidator(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		permissionChecker := handlersmocks.NewPermissionChecker(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		handler := buildAuthorizeGet(authorizeGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			authorizeValidator: authorizeValidator,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
			tokenParser:        tokenParser,
		})

		req, err := http.NewRequest("GET", "/authorize?client_id=test-client&redirect_uri=https://example.com&response_type=code&scope=openid", nil)
		require.NoError(t, err)

		// Add settings to context
		settings := &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`, PKCERequired: true}
		ctx := req.Context()
		ctx = reqctx.WithSettings(ctx, settings)
		req = req.WithContext(ctx)

		rr := httptest.NewRecorder()

		authorizeValidator.On("ValidateClientAndRedirectURI", mock.Anything, mock.AnythingOfType("*protocolvalidation.ValidateClientAndRedirectURIInput")).Return(nil)
		authorizeValidator.On("ValidateUnsupportedRequestParameters", mock.AnythingOfType("*protocolvalidation.ValidateUnsupportedRequestParametersInput")).Return(nil)

		// Client is now fetched before ValidateRequest to determine PKCE requirement
		client := &record.Client{
			ID:               1,
			ClientIdentifier: "test-client",
			DefaultACRLevel:  record.ACRLevel2Optional,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		authorizeValidator.On("ValidateRequest", mock.AnythingOfType("*protocolvalidation.ValidateRequestInput")).Return(nil)
		authorizeValidator.On("ValidateScopes", mock.Anything, "openid").Return(nil)
		authorizeValidator.On("ValidatePrompt", "").Return("", nil)

		userSession := &record.UserSession{
			ID:          1,
			UserID:      123,
			ACRLevel:    record.ACRLevel1, // Set this to the appropriate level
			AuthMethods: "pwd",            // Set this to the appropriate method(s)
			User: record.User{
				ID:      123,
				Enabled: true,
			},
		}
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, mock.AnythingOfType("string")).Return(userSession, nil)
		database.On("UserSessionLoadUser", mock.Anything, mock.Anything, userSession).Return(nil)

		userSessionManager.On("HasValidUserSession", userSession, mock.AnythingOfType("int"), mock.AnythingOfType("int"), mock.AnythingOfType("*int64")).Return(true)

		ceremonyStore.On("AddAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.AuthState == ceremony.AuthStateLevel1ExistingSession &&
				ac.UserID == 123 &&
				ac.Request().ClientID == "test-client" &&
				ac.Request().RedirectURI == "https://example.com" &&
				ac.Request().ResponseType == "code" &&
				ac.Scope == "openid"
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assertStepLocation(t, rr.Header().Get("Location"), "/auth/level1completed")

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		userSessionManager.AssertExpectations(t)
		database.AssertExpectations(t)
		authorizeValidator.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	t.Run("POST request with form body succeeds", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "https://example.com")
		authorizeValidator := handlersmocks.NewAuthorizeValidator(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		permissionChecker := handlersmocks.NewPermissionChecker(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		handler := buildAuthorizeGet(authorizeGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			authorizeValidator: authorizeValidator,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
			tokenParser:        tokenParser,
		})

		form := url.Values{}
		form.Set("client_id", "test-client")
		form.Set("redirect_uri", "https://example.com")
		form.Set("response_type", "code")
		form.Set("scope", "openid")

		req, err := http.NewRequest(http.MethodPost, "/authorize", strings.NewReader(form.Encode()))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

		settings := &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`, PKCERequired: true}
		ctx := req.Context()
		ctx = reqctx.WithSettings(ctx, settings)
		req = req.WithContext(ctx)

		rr := httptest.NewRecorder()

		authorizeValidator.On("ValidateClientAndRedirectURI", mock.Anything, mock.AnythingOfType("*protocolvalidation.ValidateClientAndRedirectURIInput")).Return(nil)
		authorizeValidator.On("ValidateUnsupportedRequestParameters", mock.AnythingOfType("*protocolvalidation.ValidateUnsupportedRequestParametersInput")).Return(nil)

		client := &record.Client{
			ID:               1,
			ClientIdentifier: "test-client",
			DefaultACRLevel:  record.ACRLevel1,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		authorizeValidator.On("ValidateRequest", mock.AnythingOfType("*protocolvalidation.ValidateRequestInput")).Return(nil)
		authorizeValidator.On("ValidateScopes", mock.Anything, "openid").Return(nil)
		authorizeValidator.On("ValidatePrompt", "").Return("", nil)

		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, mock.AnythingOfType("string")).Return(nil, nil)
		database.On("UserSessionLoadUser", mock.Anything, mock.Anything, (*record.UserSession)(nil)).Return(nil)
		userSessionManager.On("HasValidUserSession", (*record.UserSession)(nil), mock.AnythingOfType("int"), mock.AnythingOfType("int"), mock.AnythingOfType("*int64")).Return(false)

		ceremonyStore.On("AddAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.AuthState == ceremony.AuthStateRequiresLevel1
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusSeeOther, rr.Code)
		assertStepLocation(t, rr.Header().Get("Location"), "/auth/level1")

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		userSessionManager.AssertExpectations(t)
		database.AssertExpectations(t)
		authorizeValidator.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	t.Run("POST validation error redirects with form-body params", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "https://example.com")
		authorizeValidator := handlersmocks.NewAuthorizeValidator(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		permissionChecker := handlersmocks.NewPermissionChecker(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		handler := buildAuthorizeGet(authorizeGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			authorizeValidator: authorizeValidator,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
			tokenParser:        tokenParser,
		})
		stubAuthenticatedBrowser(database, userSessionManager)

		form := url.Values{}
		form.Set("client_id", "test-client")
		form.Set("redirect_uri", "https://example.com")
		form.Set("response_type", "invalid")
		form.Set("scope", "openid")
		form.Set("state", "abc123")

		req, err := http.NewRequest(http.MethodPost, "/authorize", strings.NewReader(form.Encode()))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

		settings := &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`, PKCERequired: true}
		ctx := req.Context()
		ctx = reqctx.WithSettings(ctx, settings)
		req = req.WithContext(ctx)

		rr := httptest.NewRecorder()

		authorizeValidator.On("ValidateClientAndRedirectURI", mock.Anything, mock.AnythingOfType("*protocolvalidation.ValidateClientAndRedirectURIInput")).Return(nil)
		authorizeValidator.On("ValidateUnsupportedRequestParameters", mock.AnythingOfType("*protocolvalidation.ValidateUnsupportedRequestParametersInput")).Return(nil)

		client := &record.Client{
			ID:               1,
			ClientIdentifier: "test-client",
			DefaultACRLevel:  record.ACRLevel1,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		validationError := oauth.NewErrorDetail("invalid_request", "Invalid response type")
		authorizeValidator.On("ValidateRequest", mock.AnythingOfType("*protocolvalidation.ValidateRequestInput")).Return(validationError)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusSeeOther, rr.Code)
		// Confirms redirect_uri and state were re-read from the POST body in the
		// error closure (not from an empty query string).
		location := rr.Header().Get("Location")
		assert.Contains(t, location, "https://example.com?error=invalid_request")
		assert.Contains(t, location, "state=abc123")

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		authorizeValidator.AssertExpectations(t)
	})

	t.Run("Captures ui_locales from query string into AuthContext", func(t *testing.T) {
		// Canary for the regression this work is meant to prevent: an OIDC
		// ui_locales hint passed on the authorize request must land on the
		// AuthContext that's persisted to the session, so subsequent steps
		// of the multi-step auth flow (/auth/pwd, /auth/otp, /auth/consent)
		// see the same locale preference.
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "https://example.com")
		authorizeValidator := handlersmocks.NewAuthorizeValidator(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		permissionChecker := handlersmocks.NewPermissionChecker(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		handler := buildAuthorizeGet(authorizeGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			authorizeValidator: authorizeValidator,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
			tokenParser:        tokenParser,
		})

		req, err := http.NewRequest("GET",
			"/authorize?client_id=test-client&redirect_uri=https://example.com&response_type=code&scope=openid&ui_locales=pt-BR%20es",
			nil)
		require.NoError(t, err)

		settings := &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`, PKCERequired: true}
		ctx := reqctx.WithSettings(req.Context(), settings)
		req = req.WithContext(ctx)

		rr := httptest.NewRecorder()

		hasUILocales := func(ac *ceremony.AuthContext) bool {
			return len(ac.Request().UILocales) == 2 && ac.Request().UILocales[0] == "pt-BR" && ac.Request().UILocales[1] == "es"
		}

		authorizeValidator.On("ValidateClientAndRedirectURI", mock.Anything, mock.Anything).Return(nil)
		authorizeValidator.On("ValidateUnsupportedRequestParameters", mock.Anything).Return(nil)

		client := &record.Client{ID: 1, ClientIdentifier: "test-client", DefaultACRLevel: record.ACRLevel1}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		authorizeValidator.On("ValidateRequest", mock.Anything).Return(nil)
		authorizeValidator.On("ValidateScopes", mock.Anything, "openid").Return(nil)
		authorizeValidator.On("ValidatePrompt", "").Return("", nil)

		// The one save, on the way to /auth/level1, carries the captured UILocales. The request
		// pointer changes when the handler refines the localizer to the ui_locales it just
		// captured, so mock.Anything stands in the request slot.
		ceremonyStore.On("AddAuthContext", rr, mock.Anything, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.AuthState == ceremony.AuthStateRequiresLevel1 && hasUILocales(ac)
		})).Return(nil).Once()

		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, mock.Anything).Return(nil, nil)
		database.On("UserSessionLoadUser", mock.Anything, mock.Anything, (*record.UserSession)(nil)).Return(nil)
		userSessionManager.On("HasValidUserSession", (*record.UserSession)(nil), mock.AnythingOfType("int"), mock.AnythingOfType("int"), mock.Anything).Return(false)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assertStepLocation(t, rr.Header().Get("Location"), "/auth/level1")

		ceremonyStore.AssertExpectations(t)
		authorizeValidator.AssertExpectations(t)
		database.AssertExpectations(t)
		userSessionManager.AssertExpectations(t)
	})

	t.Run("Captures ui_locales from form body (POST)", func(t *testing.T) {
		// Same as the query-string canary, but ui_locales arrives in the POST
		// body. r.FormValue covers both, so the same code path runs — but this
		// pins behaviour that's easy to break if anything in the request
		// pre-processing chain consumes the body.
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "https://example.com")
		authorizeValidator := handlersmocks.NewAuthorizeValidator(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		permissionChecker := handlersmocks.NewPermissionChecker(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		handler := buildAuthorizeGet(authorizeGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			authorizeValidator: authorizeValidator,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
			tokenParser:        tokenParser,
		})

		form := url.Values{}
		form.Set("client_id", "test-client")
		form.Set("redirect_uri", "https://example.com")
		form.Set("response_type", "code")
		form.Set("scope", "openid")
		form.Set("ui_locales", "pt-BR es")

		req, err := http.NewRequest(http.MethodPost, "/authorize", strings.NewReader(form.Encode()))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

		settings := &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`, PKCERequired: true}
		ctx := reqctx.WithSettings(req.Context(), settings)
		req = req.WithContext(ctx)

		rr := httptest.NewRecorder()

		hasUILocales := func(ac *ceremony.AuthContext) bool {
			return len(ac.Request().UILocales) == 2 && ac.Request().UILocales[0] == "pt-BR" && ac.Request().UILocales[1] == "es"
		}

		authorizeValidator.On("ValidateClientAndRedirectURI", mock.Anything, mock.Anything).Return(nil)
		authorizeValidator.On("ValidateUnsupportedRequestParameters", mock.Anything).Return(nil)

		client := &record.Client{ID: 1, ClientIdentifier: "test-client", DefaultACRLevel: record.ACRLevel1}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		authorizeValidator.On("ValidateRequest", mock.Anything).Return(nil)
		authorizeValidator.On("ValidateScopes", mock.Anything, "openid").Return(nil)
		authorizeValidator.On("ValidatePrompt", "").Return("", nil)

		ceremonyStore.On("AddAuthContext", rr, mock.Anything, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.AuthState == ceremony.AuthStateRequiresLevel1 && hasUILocales(ac)
		})).Return(nil).Once()

		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, mock.Anything).Return(nil, nil)
		database.On("UserSessionLoadUser", mock.Anything, mock.Anything, (*record.UserSession)(nil)).Return(nil)
		userSessionManager.On("HasValidUserSession", (*record.UserSession)(nil), mock.AnythingOfType("int"), mock.AnythingOfType("int"), mock.Anything).Return(false)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusSeeOther, rr.Code)

		ceremonyStore.AssertExpectations(t)
	})
}

// stubClientProvenanceLookup answers the client load that a handler performs before dispatching an
// error redirect, so that the redirect knows whose redirect URI it is about to use. It answers with
// an administrator-created client, the case in which weighing provenance changes nothing, so a
// refusal case still asserts the redirect it was written to assert (#108).
func stubClientProvenanceLookup(database *datamocks.Database) {
	database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, mock.Anything).
		Return(&record.Client{ID: 1, ClientIdentifier: "test-client", Enabled: true,
			AuthorizationCodeEnabled: true, ImplicitGrantEnabled: &implicitAllowed}, nil)
}

// testRegisteredDatabase gives the emitter's registration gate a client whose current
// registrations are the URIs named, which is what every case below that asserts a Location: needs
// since #241 decision 11: the gate reads them and withholds the redirect when the destination is
// not among them.
//
// It is deliberately the ONLY expectation on the mock. A case that reaches the emitter and does not
// reach this read is a case where one of the two older gates refused first, and those are handed a
// bare datamocks.NewDatabase(t) instead, so a gate reordered above the read fails loudly rather
// than passing on a stub that answers everything.
func testRegisteredDatabase(t *testing.T, registered ...string) *datamocks.Database {
	database := datamocks.NewDatabase(t)

	uris := make([]record.RedirectURI, 0, len(registered))
	for _, uri := range registered {
		uris = append(uris, record.RedirectURI{URI: uri})
	}
	database.On("GetRedirectURIsByClientID", mock.Anything, mock.Anything, mock.Anything).Return(uris, nil)

	return database
}

// testRedirectError builds the input the cases below vary, naming an administrator-created client.
// Every one of them is about the shape of the response an error takes, and the error redirect now
// also carries the client it is answering so that its provenance can be weighed; an
// administrator-created client is the case in which that weighing changes nothing, which is what
// keeps these cases about the response (#108).
//
// It is also why every case below passes nil for pageRenderer: the renderer is reached only when the
// redirect is withheld, so a nil there says this input never withholds one. Seam 6 owns the case
// that does, at the integration tier, where a rendered page can actually be read.
func testRedirectError(code string, description string, responseMode string, redirectURI string,
	state string, responseType string) redirectErrorInput {

	return redirectErrorInput{
		client:       &record.Client{ClientIdentifier: "test-client"},
		code:         code,
		description:  description,
		responseMode: responseMode,
		redirectURI:  redirectURI,
		state:        state,
		responseType: responseType,
	}
}

// redirectErrorFromAuthContext is what fourteen of the sixteen error redirects are built by, and
// the client it carries is the whole reason it exists: the redirect weighs where the redirect URI
// came from before using it. Nothing downstream reads that client yet, so a version of this
// function that quietly dropped it would pass every other test in this package. It is pure, so a
// table here is the cheapest place to say it must not (#108).
func TestRedirectErrorFromAuthContext(t *testing.T) {
	authContext := ceremony.NewAuthContext(ceremony.Request{
		ResponseMode: "form_post",
		RedirectURI:  "https://example.com/callback",
		State:        "test-state",
		ResponseType: "id_token token",
	})

	t.Run("carries the client it was handed", func(t *testing.T) {
		client := &record.Client{ID: 7, ClientIdentifier: "test-client"}

		input := redirectErrorFromAuthContext(authContext, client, "access_denied", "Access denied")

		assert.Same(t, client, input.client)
	})

	t.Run("carries nil when provenance could not be resolved", func(t *testing.T) {
		// The handlers that cannot resolve a client hand nil rather than skipping the redirect,
		// and nil has to survive the trip as nil: it means "unknown", which is the untrusted case.
		input := redirectErrorFromAuthContext(authContext, nil, "access_denied", "Access denied")

		assert.Nil(t, input.client)
	})

	t.Run("takes the response parameters from the ceremony and the error from its arguments", func(t *testing.T) {
		input := redirectErrorFromAuthContext(authContext, nil, "server_error", "Internal server error")

		assert.Equal(t, "server_error", input.code)
		assert.Equal(t, "Internal server error", input.description)
		assert.Equal(t, "form_post", input.responseMode)
		assert.Equal(t, "https://example.com/callback", input.redirectURI)
		assert.Equal(t, "test-state", input.state)
		assert.Equal(t, "id_token token", input.responseType)
	})
}

// The form_post arm is the only one that can fail after the redirect URI has been validated, and it
// can fail in two different places. A template that will not parse fails before anything is written,
// which the per-site last-resort cases cover. A template that parses and then fails part way through
// execution is the other member. The page is always the built-in one (#576), so no shipped template
// fails that way, and the buffer is kept so that a later change to the page cannot ship one that
// does. Rendering straight to the ResponseWriter would commit a partial 200 the instant the
// template emitted its first byte, and the caller's last-resort InternalServerError could then no
// longer change the status the client sees. The render therefore goes to a buffer and reaches w only
// once Execute has returned successfully (#141).
func TestRedirToClientWithError_FormPostExecutionFailureLeavesResponseUncommitted(t *testing.T) {
	w := httptest.NewRecorder()
	r := withResponseIssuer(httptest.NewRequest("GET", "/authorize", nil))

	// Parses cleanly. "missing" is absent from the map, so index yields an untyped nil, and
	// indexing that fails at execution time, after the <form> prefix has been emitted.
	templateFS := fstest.MapFS{
		"form_post.html": {Data: []byte(`<form>{{index . "missing" 0}}</form>`)},
	}

	err := testClientErrorResponder(testRegisteredDatabase(t, "https://example.com/callback"), nil, templateFS).redirToClientWithError(w, r, testRedirectError("server_error", "Internal server error",
		"form_post", "https://example.com/callback", "def456", "code"))

	require.Error(t, err)
	assert.Contains(t, err.Error(), "unable to execute template")

	// Nothing may have reached the client yet, or the caller's last resort is not a last resort.
	assert.Empty(t, w.Body.String(), "a failed render must not put a partial body on the wire")

	w.WriteHeader(http.StatusInternalServerError)
	assert.Equal(t, http.StatusInternalServerError, w.Result().StatusCode,
		"the caller must still be able to answer 500 after the form_post render failed")
}

// The third and last way the form_post arm can fail: the render succeeds and the connection does
// not. Buffering cannot help here and is not meant to, since a client that cannot receive the page
// cannot receive a 500 either. What it must still do is report the failure rather than swallow it,
// so the caller logs something instead of treating a dead connection as a delivered refusal (#141).
func TestRedirToClientWithError_FormPostWriteFailureIsReported(t *testing.T) {
	w := &failingResponseWriter{}
	r := withResponseIssuer(httptest.NewRequest("GET", "/authorize", nil))

	templateFS := fstest.MapFS{
		"form_post.html": {Data: []byte(`<form class="auth-status" method="post" action="{{.redirectURI}}" data-auto-submit></form>`)},
	}

	err := testClientErrorResponder(testRegisteredDatabase(t, "https://example.com/callback"), nil, templateFS).redirToClientWithError(w, r, testRedirectError("server_error", "Internal server error",
		"form_post", "https://example.com/callback", "def456", "code"))

	require.Error(t, err)
	assert.Contains(t, err.Error(), "unable to write the form_post response")
}

func TestRedirToClientWithError_DefaultToQueryResponseMode(t *testing.T) {
	w := httptest.NewRecorder()
	r := withResponseIssuer(httptest.NewRequest("GET", "/authorize", nil))

	err := testClientErrorResponder(testRegisteredDatabase(t, "https://example.com/callback"), nil, nil).redirToClientWithError(w, r, testRedirectError("server_error", "Internal server error", "", "https://example.com/callback", "ghi789", "code"))

	require.NoError(t, err)
	assert.Equal(t, http.StatusFound, w.Code)
	assert.Equal(t, "https://example.com/callback?error=server_error&error_description=Internal+server+error&state=ghi789&iss=https%3A%2F%2Fissuer.example", w.Header().Get("Location"))
}

// Implicit flow error response tests

func TestRedirToClientWithError_ImplicitFlow_DefaultsToFragment(t *testing.T) {
	tests := []struct {
		name         string
		responseType string
	}{
		{"token response type", "token"},
		{"id_token response type", "id_token"},
		{"id_token token response type", "id_token token"},
		{"token id_token response type (reversed)", "token id_token"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			r := withResponseIssuer(httptest.NewRequest("GET", "/authorize", nil))

			// No response_mode specified, should default to fragment for implicit flow
			err := testClientErrorResponder(testRegisteredDatabase(t, "https://example.com/callback"), nil, nil).redirToClientWithError(w, r, testRedirectError("access_denied", "Access denied", "", "https://example.com/callback", "state123", tt.responseType))

			require.NoError(t, err)
			assert.Equal(t, http.StatusFound, w.Code)
			location := w.Header().Get("Location")
			assert.Contains(t, location, "https://example.com/callback#")
			assert.Contains(t, location, "error=access_denied")
			assert.Contains(t, location, "error_description=Access+denied")
			assert.Contains(t, location, "state=state123")
		})
	}
}

func TestRedirToClientWithError_ImplicitFlow_ExplicitResponseModeRespected(t *testing.T) {
	// Even for implicit flow, explicit response_mode should be respected
	t.Run("fragment response mode explicit", func(t *testing.T) {
		w := httptest.NewRecorder()
		r := withResponseIssuer(httptest.NewRequest("GET", "/authorize", nil))

		err := testClientErrorResponder(testRegisteredDatabase(t, "https://example.com/callback"), nil, nil).redirToClientWithError(w, r, testRedirectError("invalid_request", "Invalid request", "fragment", "https://example.com/callback", "state123", "token"))

		require.NoError(t, err)
		assert.Equal(t, http.StatusFound, w.Code)
		assert.Contains(t, w.Header().Get("Location"), "https://example.com/callback#")
	})

	t.Run("form_post response mode for implicit flow", func(t *testing.T) {
		w := httptest.NewRecorder()
		r := withResponseIssuer(httptest.NewRequest("GET", "/authorize", nil))

		templateFS := fstest.MapFS{
			"form_post.html": {Data: []byte(`<form class="auth-status" method="post" action="{{.redirectURI}}" data-auto-submit>
					<input type="hidden" name="error" value="{{.error}}">
					<input type="hidden" name="error_description" value="{{.error_description}}">
					<input type="hidden" name="state" value="{{.state}}">
				</form>`)},
		}

		err := testClientErrorResponder(testRegisteredDatabase(t, "https://example.com/callback"), nil, templateFS).redirToClientWithError(w, r, testRedirectError("access_denied", "Access denied", "form_post", "https://example.com/callback", "state123", "id_token token"))

		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, w.Code)
		assert.Contains(t, w.Body.String(), `<form class="auth-status" method="post" action="https://example.com/callback" data-auto-submit>`)
		assert.Contains(t, w.Body.String(), `<input type="hidden" name="error" value="access_denied">`)
	})
}

func TestRedirToClientWithError_HybridFlow_UsesQuery(t *testing.T) {
	// Hybrid flows (containing "code") should use query by default
	tests := []struct {
		name         string
		responseType string
	}{
		{"code token (hybrid)", "code token"},
		{"code id_token (hybrid)", "code id_token"},
		{"code id_token token (hybrid)", "code id_token token"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			r := withResponseIssuer(httptest.NewRequest("GET", "/authorize", nil))

			// No response_mode specified, should default to query for hybrid flow (contains code)
			err := testClientErrorResponder(testRegisteredDatabase(t, "https://example.com/callback"), nil, nil).redirToClientWithError(w, r, testRedirectError("access_denied", "Access denied", "", "https://example.com/callback", "state123", tt.responseType))

			require.NoError(t, err)
			assert.Equal(t, http.StatusFound, w.Code)
			location := w.Header().Get("Location")
			assert.Contains(t, location, "https://example.com/callback?")
			assert.Contains(t, location, "error=access_denied")
		})
	}
}

// Emptiness is the whole of the rule, and it is the whole of it in both directions. RFC 6749
// section 3.1 makes "?state=" and "?state" requests that carried no state, so nothing is echoed;
// Appendix A.5's "state = 1*VSCHAR" says the same of the response. But space is %x20, so it is
// VSCHAR, and a whitespace-only state is a value the client chose and this server must return
// unaltered per 4.1.2.1's "the exact value received from the client".
//
// The second subtest asserted the opposite until #146: the emitter guarded on
// len(strings.TrimSpace(state)) > 0, so "   " was dropped entirely and an RP that sent it got a
// response with no state to check at all.
func TestRedirToClientWithError_NoState(t *testing.T) {
	t.Run("empty state not included", func(t *testing.T) {
		w := httptest.NewRecorder()
		r := withResponseIssuer(httptest.NewRequest("GET", "/authorize", nil))

		err := testClientErrorResponder(testRegisteredDatabase(t, "https://example.com/callback"), nil, nil).redirToClientWithError(w, r, testRedirectError("access_denied", "Access denied", "query", "https://example.com/callback", "", "code"))

		require.NoError(t, err)
		location := w.Header().Get("Location")
		assert.NotContains(t, location, "state=")
	})

	t.Run("whitespace-only state echoed exactly", func(t *testing.T) {
		w := httptest.NewRecorder()
		r := withResponseIssuer(httptest.NewRequest("GET", "/authorize", nil))

		err := testClientErrorResponder(testRegisteredDatabase(t, "https://example.com/callback"), nil, nil).redirToClientWithError(w, r, testRedirectError("access_denied", "Access denied", "fragment", "https://example.com/callback", "   ", "token"))

		require.NoError(t, err)
		assert.Equal(t, "https://example.com/callback#error=access_denied&error_description=Access+denied&state=+++&iss=https%3A%2F%2Fissuer.example",
			w.Header().Get("Location"))
	})
}

// The defect the issue is named for, at the emitter that reports it. A client may register a
// redirect URI carrying a query (RFC 6749 3.1.2, and site/src/content/docs/concepts/clients.mdx
// documents it as permitted), and the error branch used to seed url.Values from that query and Add
// on top of it, so a registered "?state=fixed" came back alongside the state the client actually
// sent. url.Values.Get returns the first of two, which is the registered value, so an RP following
// RFC 9700 2.1 compared its CSRF token against a string it never generated.
//
// The registered-query shapes themselves are seam 1's exhaustive table, in
// authorization_response_test.go. What these cases add is that the emitter reaches it: a version of
// redirToClientWithError that went back to Query() and Encode() would pass every case in that table
// and fail every one of these.
func TestRedirToClientWithError_RegisteredQuery(t *testing.T) {
	t.Run("query mode replaces a registered state and keeps the rest", func(t *testing.T) {
		w := httptest.NewRecorder()
		r := withResponseIssuer(httptest.NewRequest("GET", "/authorize", nil))

		err := testClientErrorResponder(testRegisteredDatabase(t, "https://example.com/callback?state=fixed&lang=en"), nil, nil).redirToClientWithError(w, r, testRedirectError("access_denied", "Access denied",
			"query", "https://example.com/callback?state=fixed&lang=en", "client-csrf-token", "code"))

		require.NoError(t, err)
		// Whole-string, not url.Values: parsing is the step that hid the duplicate, since Get
		// answers with the first of the two and reports nothing wrong.
		assert.Equal(t, "https://example.com/callback?lang=en&error=access_denied&error_description=Access+denied&state=client-csrf-token&iss=https%3A%2F%2Fissuer.example",
			w.Header().Get("Location"))
	})

	t.Run("query mode preserves a registered query that does not round-trip", func(t *testing.T) {
		w := httptest.NewRecorder()
		r := withResponseIssuer(httptest.NewRequest("GET", "/authorize", nil))

		// The retention half of the fix, which has nothing to do with state. url.Query discards
		// ParseQuery's error, so this field used to be deleted outright and the client was sent to
		// a URI it had not registered.
		err := testClientErrorResponder(testRegisteredDatabase(t, "https://example.com/callback?lang=en;mode=dark"), nil, nil).redirToClientWithError(w, r, testRedirectError("access_denied", "Access denied",
			"query", "https://example.com/callback?lang=en;mode=dark", "abc123", "code"))

		require.NoError(t, err)
		assert.Equal(t, "https://example.com/callback?lang=en;mode=dark&error=access_denied&error_description=Access+denied&state=abc123&iss=https%3A%2F%2Fissuer.example",
			w.Header().Get("Location"))
	})

	t.Run("fragment mode leaves the registered query alone", func(t *testing.T) {
		w := httptest.NewRecorder()
		r := withResponseIssuer(httptest.NewRequest("GET", "/authorize", nil))

		// The two branches construct differently and that difference is observable here: a
		// registered "state=fixed" in the query is NOT replaced, because the response parameters
		// are going into the fragment and the query is not the field list being written.
		err := testClientErrorResponder(testRegisteredDatabase(t, "https://example.com/callback?state=fixed&lang=en"), nil, nil).redirToClientWithError(w, r, testRedirectError("access_denied", "Access denied",
			"fragment", "https://example.com/callback?state=fixed&lang=en", "client-csrf-token", "token"))

		require.NoError(t, err)
		assert.Equal(t, "https://example.com/callback?state=fixed&lang=en#error=access_denied&error_description=Access+denied&state=client-csrf-token&iss=https%3A%2F%2Fissuer.example",
			w.Header().Get("Location"))
	})

	// The reserved set reaches this emitter. Both cases turn on a name the error response does
	// not itself emit, so filtering only what is being written leaves the registered field in
	// place and both assertions fail (#146, decision 13).
	t.Run("query mode drops a registered state the request did not supply", func(t *testing.T) {
		w := httptest.NewRecorder()
		r := withResponseIssuer(httptest.NewRequest("GET", "/authorize", nil))

		err := testClientErrorResponder(testRegisteredDatabase(t, "https://example.com/callback?state=fixed&lang=en"), nil, nil).redirToClientWithError(w, r, testRedirectError("access_denied", "Access denied",
			"query", "https://example.com/callback?state=fixed&lang=en", "", "code"))

		require.NoError(t, err)
		// No state is emitted, because the request carried none, and the registered one does not
		// stand in for it: a state on this redirect is the client's own or it is absent.
		assert.Equal(t, "https://example.com/callback?lang=en&error=access_denied&error_description=Access+denied&iss=https%3A%2F%2Fissuer.example",
			w.Header().Get("Location"))
	})

	t.Run("query mode drops a registered code from an error response", func(t *testing.T) {
		w := httptest.NewRecorder()
		r := withResponseIssuer(httptest.NewRequest("GET", "/authorize", nil))

		err := testClientErrorResponder(testRegisteredDatabase(t, "https://example.com/callback?code=stale&lang=en"), nil, nil).redirToClientWithError(w, r, testRedirectError("access_denied", "Access denied",
			"query", "https://example.com/callback?code=stale&lang=en", "client-csrf-token", "code"))

		require.NoError(t, err)
		// Otherwise a refusal arrives carrying an authorization code, and an RP that reads "code"
		// before "error" tries to redeem a value this server never issued on this request.
		assert.Equal(t, "https://example.com/callback?lang=en&error=access_denied&error_description=Access+denied&state=client-csrf-token&iss=https%3A%2F%2Fissuer.example",
			w.Header().Get("Location"))
	})
}

// RFC 6749 4.1.2.1 and 4.2.2.1 both require "the exact value received from the client", so every
// byte a client can legally put in a state has to survive the trip. The characters below are the
// ones a construction built out of string concatenation gets wrong: "+" decodes back as a space,
// "/" and "=" are what base64 state values are full of, "#" truncates a query, and "&" splits one
// field into two (#109 for the logout endpoint, #146 here).
func TestRedirToClientWithError_ByteExactState(t *testing.T) {
	const state = "a b+c/d=e#f&g=h"

	t.Run("query mode", func(t *testing.T) {
		w := httptest.NewRecorder()
		r := withResponseIssuer(httptest.NewRequest("GET", "/authorize", nil))

		err := testClientErrorResponder(testRegisteredDatabase(t, "https://example.com/callback"), nil, nil).redirToClientWithError(w, r, testRedirectError("access_denied", "Access denied",
			"query", "https://example.com/callback", state, "code"))

		require.NoError(t, err)
		assert.Equal(t, "https://example.com/callback?error=access_denied&error_description=Access+denied&state=a+b%2Bc%2Fd%3De%23f%26g%3Dh&iss=https%3A%2F%2Fissuer.example",
			w.Header().Get("Location"))
	})

	t.Run("fragment mode", func(t *testing.T) {
		w := httptest.NewRecorder()
		r := withResponseIssuer(httptest.NewRequest("GET", "/authorize", nil))

		err := testClientErrorResponder(testRegisteredDatabase(t, "https://example.com/callback"), nil, nil).redirToClientWithError(w, r, testRedirectError("access_denied", "Access denied",
			"fragment", "https://example.com/callback", state, "token"))

		require.NoError(t, err)
		assert.Equal(t, "https://example.com/callback#error=access_denied&error_description=Access+denied&state=a+b%2Bc%2Fd%3De%23f%26g%3Dh&iss=https%3A%2F%2Fissuer.example",
			w.Header().Get("Location"))
	})

	t.Run("form_post mode", func(t *testing.T) {
		w := httptest.NewRecorder()
		r := withResponseIssuer(httptest.NewRequest("GET", "/authorize", nil))

		// form_post carries the value in a form field rather than a URI, so what has to survive is
		// the raw string reaching the template, HTML-escaped by html/template and nothing else.
		templateFS := fstest.MapFS{
			"form_post.html": {Data: []byte(`<input name="state" value="{{.state}}">`)},
		}

		err := testClientErrorResponder(testRegisteredDatabase(t, "https://example.com/callback"), nil, templateFS).redirToClientWithError(w, r, testRedirectError("access_denied", "Access denied",
			"form_post", "https://example.com/callback", state, "code"))

		require.NoError(t, err)
		// html/template escapes "+" as &#43; and "&" as &amp; in an attribute; both decode back to
		// the byte the client sent, which is what "exact value" asks for in this transport.
		assert.Equal(t, `<input name="state" value="a b&#43;c/d=e#f&amp;g=h">`, w.Body.String())
	})
}

// The form_post response mode's own requirement, which neither branch met. OAuth 2.0 Form Post
// Response Mode section 2: "Because the Authorization Response is intended to be used only once,
// the Authorization Server MUST instruct the User Agent (and any intermediaries) not to store or
// reuse the content of the response." The page carries the client's state, and its twin on the
// success path carries an authorization code, and both were returned as a plain cacheable 200 with
// no cache header anywhere on the /auth routes to supply one (#146).
func TestRedirToClientWithError_FormPostIsNotCacheable(t *testing.T) {
	t.Run("both headers are set on a rendered page", func(t *testing.T) {
		w := httptest.NewRecorder()
		r := withResponseIssuer(httptest.NewRequest("GET", "/authorize", nil))

		templateFS := fstest.MapFS{
			"form_post.html": {Data: []byte(`<form class="auth-status" method="post" action="{{.redirectURI}}" data-auto-submit></form>`)},
		}

		err := testClientErrorResponder(testRegisteredDatabase(t, "https://example.com/callback"), nil, templateFS).redirToClientWithError(w, r, testRedirectError("access_denied", "Access denied",
			"form_post", "https://example.com/callback", "abc123", "code"))

		require.NoError(t, err)
		assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))
		assert.Equal(t, "no-cache", w.Header().Get("Pragma"))
	})

	t.Run("neither header is set when the render failed", func(t *testing.T) {
		w := httptest.NewRecorder()
		r := withResponseIssuer(httptest.NewRequest("GET", "/authorize", nil))

		// The companion to the uncommitted-response case above. A failed render must leave the
		// response completely untouched, headers included, so the caller's last-resort 500 is
		// answering with its own headers rather than with those of a form_post page that was never
		// sent. Setting these two above the Execute would break that (#141).
		templateFS := fstest.MapFS{
			"form_post.html": {Data: []byte(`<form>{{index . "missing" 0}}</form>`)},
		}

		err := testClientErrorResponder(testRegisteredDatabase(t, "https://example.com/callback"), nil, templateFS).redirToClientWithError(w, r, testRedirectError("server_error", "Internal server error",
			"form_post", "https://example.com/callback", "abc123", "code"))

		require.Error(t, err)
		assert.Empty(t, w.Header().Get("Cache-Control"))
		assert.Empty(t, w.Header().Get("Pragma"))
	})
}

// The form_post branch's "state" bind key is pinned in handler_auth_issue_test.go, by
// TestFormPostBindMapOmitsAnAbsentState, together with its twin on the success path: the property
// belongs to both emitters and to the shared template, so the cases live together rather than half
// here.
//
// It is there rather than here because it was first written off as impossible. The reasoning was
// that to a template a map key that is absent and a key holding "" are the same thing, which holds
// for {{.state}} and {{if .state}} and is false in general: a template that ranges over the map
// yields the key only when it is present. The mutation that makes the guard unconditional survives
// every assertion against a rendered page and is caught by the key-set assertion (#146).

// Gate 4's third site (#122). An error redirect is the open-redirect vector on this endpoint: the
// request has already been refused, and forwarding the browser anyway is this server sending a user
// somewhere on the strength of a stored string. #108's guard above covers only clients that
// registered themselves, so a client an administrator created, holding a row stored before these
// rules existed, walks straight past it.
//
// Every case below therefore carries the administrator-created client testRedirectError supplies. A
// case built on a nil or self-registered client would render the same page for #108's reason and go
// on passing with this guard deleted.
//
// These are also the only cases in this file that reach the renderer, which is why they are the only
// ones with a real pageRenderer: its ten siblings pass nil precisely to say they never withhold a
// redirect.
func TestRedirToClientWithError_NonAbsoluteRedirectURIRendersTheBlockedPage(t *testing.T) {
	for _, tc := range []struct {
		name        string
		redirectURI string
		destination string
		why         string
	}{
		{
			name:        "scheme-relative",
			redirectURI: "//evil.example/cb",
			destination: "evil.example",
			why:         "url.Parse reads the authority, so the page names the host the browser would have gone to",
		},
		{
			name:        "https with no authority",
			redirectURI: "https:///evil.example/cb",
			destination: "https:///evil.example/cb",
			why: "decision 8's family. redirectDestinationLabel falls back to the whole URI when url.Parse " +
				"finds no host, which is what happens here, so the page shows the registered string rather " +
				"than evil.example. That is the documented fallback rather than a defect, and it still " +
				"puts the host in front of the user",
		},
		{
			name:        "carrying a fragment",
			redirectURI: "https://legit.example/cb#frag",
			destination: "legit.example",
			why:         "a legitimate host whose callback the fragment breaks, so the redirect is withheld and the host named",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pageRenderer := handlersmocks.NewPageRenderer(t)
			w := httptest.NewRecorder()
			r := withResponseIssuer(httptest.NewRequest("GET", "/authorize", nil))

			pageRenderer.On("RenderTemplate", w, r, "/layouts/no_menu_layout.html", "/auth_redirect_blocked.html",
				mock.MatchedBy(func(data map[string]interface{}) bool {
					return data["destination"] == tc.destination
				})).Return(nil)

			err := testClientErrorResponder(datamocks.NewDatabase(t), pageRenderer, nil).redirToClientWithError(w, r, testRedirectError("access_denied", "Access denied", "query", tc.redirectURI, "abc123", "code"))

			require.NoError(t, err)
			assert.Empty(t, w.Header().Get("Location"), "a withheld redirect must never become a Location: %s", tc.why)
			pageRenderer.AssertExpectations(t)
		})
	}
}

// RedirectWillBeEmitted is the one definition of "would an error response to this client actually
// leave the server", and it now has two readers: the emitter, which withholds the redirect and
// renders the interstitial, and the handler, which asks the same question earlier to decide whether
// anything has to be authenticated first. Two call sites that must agree is exactly the shape a
// later edit gets out of step, so the provenance, insecure-http, emittability and registration table lives here,
// once, and the handler-level tests stay thin on purpose. It is also why #241 decision 11 put its
// registration check in this predicate rather than at the seven sites that answer a client from a
// ceremony in progress: seven copies of a security gate is seven chances for one of them to be
// forgotten.
//
// Every negative varies exactly one thing from the accepted row, so none of them can pass with all
// the gates removed (#108, #122, #213, #241).
//
// The database is the row's own, and its ABSENCE is an assertion. A row whose gate refuses before
// the registration read is handed a datamocks.NewDatabase(t) carrying no expectation at all, so a
// read that happens anyway fails the case instead of being absorbed by a permissive stub. That is
// the ordering claim, and it is a claim about this function rather than about the database: the two
// older gates cost nothing and the third costs a query, so the cheap refusals must stay above it.
func TestRedirectWillBeEmitted(t *testing.T) {
	// registeredDatabase answers the registration read with the URIs given. Declared here rather
	// than reused from testRegisteredDatabase because these rows need the empty list too, and an
	// empty variadic call reads as "no registrations" in one place and "no expectation" in the
	// other; saying which is meant is the point of the whole table.
	registeredDatabase := func(t *testing.T, registered ...string) *datamocks.Database {
		database := datamocks.NewDatabase(t)

		uris := make([]record.RedirectURI, 0, len(registered))
		for _, uri := range registered {
			uris = append(uris, record.RedirectURI{URI: uri})
		}
		database.On("GetRedirectURIsByClientID", mock.Anything, mock.Anything, mock.Anything).Return(uris, nil)

		return database
	}

	// The rows whose gate refuses above the read use this: a mock with no expectation, so a call
	// that reaches it fails the case.
	noReadExpected := func(t *testing.T) *datamocks.Database {
		return datamocks.NewDatabase(t)
	}

	failingDatabase := func(t *testing.T) *datamocks.Database {
		database := datamocks.NewDatabase(t)
		database.On("GetRedirectURIsByClientID", mock.Anything, mock.Anything, mock.Anything).
			Return(nil, errors.New("the database is unavailable"))
		return database
	}

	for _, tc := range []struct {
		name         string
		database     func(t *testing.T) *datamocks.Database
		client       *record.Client
		redirectURI  string
		responseType string
		want         bool
		why          string
	}{
		{
			name: "administrator-registered client with an absolute, registered redirect URI",
			database: func(t *testing.T) *datamocks.Database {
				return registeredDatabase(t, "https://legit.example/cb")
			},
			client:       &record.Client{ClientIdentifier: "test-client", CreatedViaDCR: false},
			redirectURI:  "https://legit.example/cb",
			responseType: "code",
			want:         true,
			why:          "a human vetted this redirect URI at registration and the client still holds it, so all four gates are answered",
		},
		{
			name: "self-registered client",
			// No expectation: the provenance gate refuses above the read.
			database:     noReadExpected,
			client:       &record.Client{ClientIdentifier: "dcr-client", CreatedViaDCR: true},
			redirectURI:  "https://legit.example/cb",
			responseType: "code",
			want:         false,
			why:          "the provenance gate: the client chose its own redirect URI, which is the source RFC 9700 4.11.2 names (#108)",
		},
		{
			name:         "unresolved client",
			database:     noReadExpected,
			client:       nil,
			redirectURI:  "https://legit.example/cb",
			responseType: "code",
			want:         false,
			why: "the provenance gate again. nil means the handler could not find out where the redirect URI " +
				"came from, and that is the untrusted case rather than an exempt one (#108). There is also no " +
				"client id to read registrations for, so the read could not happen even if the order changed",
		},
		{
			name: "administrator-registered client with an unemittable redirect URI",
			// No expectation: the emittability gate refuses above the read.
			database:     noReadExpected,
			client:       &record.Client{ClientIdentifier: "test-client", CreatedViaDCR: false},
			redirectURI:  "//evil.example/cb",
			responseType: "code",
			want:         false,
			why: "the emittability gate: provenance passes and the string still cannot name the host it " +
				"appears to, which is the row an old client can hold and the gate above cannot cover (#122)",
		},
		{
			name: "administrator-registered client with a registered plain-http redirect URI off loopback",
			// No expectation: the insecure-http gate refuses above the read.
			database:     noReadExpected,
			client:       &record.Client{ClientIdentifier: "test-client", CreatedViaDCR: false},
			redirectURI:  "http://legit.example/cb",
			responseType: "code",
			want:         false,
			why: "the insecure-http gate: RFC 9700 section 2.6 forbids an authorization response over " +
				"cleartext, and an error response is one (RFC 6749 4.1.2.1). A row stored before intake " +
				"refused the shape still names its host, so only this gate can withhold it (#590)",
		},
		{
			name:         "an uppercase http scheme off loopback",
			database:     noReadExpected,
			client:       &record.Client{ClientIdentifier: "test-client", CreatedViaDCR: false},
			redirectURI:  "HTTP://legit.example/cb",
			responseType: "code",
			want:         false,
			why:          "the scheme is case-insensitive, so the rule cannot be dodged by its case (#590)",
		},
		{
			name: "http on localhost is still answered",
			database: func(t *testing.T) *datamocks.Database {
				return registeredDatabase(t, "http://localhost:8080/cb")
			},
			client:       &record.Client{ClientIdentifier: "native-client", CreatedViaDCR: false},
			redirectURI:  "http://localhost:8080/cb",
			responseType: "token",
			want:         true,
			why:          "RFC 8252 section 7.3's loopback exception: the insecure-http gate refuses off loopback only (#590)",
		},
		{
			name: "registered redirect URI deleted from the client",
			database: func(t *testing.T) *datamocks.Database {
				return registeredDatabase(t, "https://other.example/cb")
			},
			client:       &record.Client{ClientIdentifier: "test-client", CreatedViaDCR: false},
			redirectURI:  "https://legit.example/cb",
			responseType: "code",
			want:         false,
			why: "the registration gate. Provenance and emittability both pass, exactly as they did when the " +
				"ceremony began, and the only thing that changed is that an administrator deleted this " +
				"callback while it ran (#241 decision 11)",
		},
		{
			name: "client with no registrations at all",
			database: func(t *testing.T) *datamocks.Database {
				return registeredDatabase(t)
			},
			client:       &record.Client{ClientIdentifier: "test-client", CreatedViaDCR: false},
			redirectURI:  "https://legit.example/cb",
			responseType: "code",
			want:         false,
			why: "an empty list covers nothing, and this is the shape a client whose last callback was " +
				"removed actually has. RedirectURIIsRegistered answers false on it rather than treating " +
				"\"nothing registered\" as \"no restriction\"",
		},
		{
			name:         "registration read fails",
			database:     failingDatabase,
			client:       &record.Client{ClientIdentifier: "test-client", CreatedViaDCR: false},
			redirectURI:  "https://legit.example/cb",
			responseType: "code",
			want:         false,
			why: "an unresolved registration is the untrusted case, matching clientProvenance: the caller is " +
				"already answering an error, so a failed lookup withholds the redirect rather than turning a " +
				"working refusal into a 500",
		},
		{
			name: "loopback port flexibility IS granted on a code request",
			database: func(t *testing.T) *datamocks.Database {
				return registeredDatabase(t, "http://127.0.0.1/cb")
			},
			client:       &record.Client{ClientIdentifier: "native-client", CreatedViaDCR: false},
			redirectURI:  "http://127.0.0.1:49152/cb",
			responseType: "code",
			want:         true,
			why: "RFC 8252 section 7.3: \"The authorization server MUST allow any port to be specified at the " +
				"time of the request for loopback IP redirect URIs\". So the ephemeral port IS registered, and " +
				"RFC 6749 4.1.2.1 then requires the error to be delivered there rather than withheld. Refusing " +
				"it made a native app's errors vanish with nothing on the wire (#41, #241)",
		},
		{
			name: "loopback port flexibility is NOT granted on an implicit request",
			database: func(t *testing.T) *datamocks.Database {
				return registeredDatabase(t, "http://127.0.0.1/cb")
			},
			client:       &record.Client{ClientIdentifier: "native-client", CreatedViaDCR: false},
			redirectURI:  "http://127.0.0.1:49152/cb",
			responseType: "token",
			want:         false,
			why: "the same token-sequence test /auth/authorize and /auth/issue apply: flexibility is scoped to " +
				"the authorization code flow, because an implicit response carries tokens in the fragment where " +
				"PKCE cannot mitigate interception. /auth/authorize refused this URI at the front door on the " +
				"same rule, so the ceremony cannot legitimately be here (#41)",
		},
		{
			name: "a multi-token response type buys no loopback port",
			database: func(t *testing.T) *datamocks.Database {
				return registeredDatabase(t, "http://127.0.0.1/cb")
			},
			client:       &record.Client{ClientIdentifier: "native-client", CreatedViaDCR: false},
			redirectURI:  "http://127.0.0.1:49152/cb",
			responseType: "code code",
			want:         false,
			why: "IsCodeOnly is true for the exact type \"code\" and for nothing that merely contains it: the " +
				"parser reports \"code code\" as repeated and \"code foo\" as unrecognised (#244), so neither " +
				"buys an arbitrary port. The same reasoning as the validator's own gate",
		},
		{
			name: "an unrecognised token beside code buys no loopback port",
			database: func(t *testing.T) *datamocks.Database {
				return registeredDatabase(t, "http://127.0.0.1/cb")
			},
			client:       &record.Client{ClientIdentifier: "native-client", CreatedViaDCR: false},
			redirectURI:  "http://127.0.0.1:49152/cb",
			responseType: "code foo",
			want:         false,
			why:          "the unrecognised word is what refuses it, since the same row with the word removed is the code flow",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := testClientErrorResponder(tc.database(t), nil, nil).RedirectWillBeEmitted(context.Background(), tc.client, tc.redirectURI, tc.responseType,
				"TestRedirectWillBeEmitted")

			assert.Equal(t, tc.want, got, tc.why)
		})
	}
}

// An error response from a ceremony in progress, consent declined among them, to a redirect URI
// that is plain http off loopback is withheld for the refusal page, "You have not been sent
// anywhere", exactly as one to a deregistered callback is (#590 decision 7). The Warn record names
// the client and never the URI (#159), and the database is never read: the mock carries no
// expectation.
func TestRedirToClientWithError_WithholdsAnErrorFromAPlainHTTPRedirectURI(t *testing.T) {
	pageRenderer := handlersmocks.NewPageRenderer(t)
	w := httptest.NewRecorder()
	r := withResponseIssuer(httptest.NewRequest("GET", "/auth/consent", nil))

	pageRenderer.On("RenderTemplate", w, r, "/layouts/no_menu_layout.html", "/auth_redirect_blocked.html",
		mock.MatchedBy(func(data map[string]interface{}) bool {
			return data["destination"] == "app.example.com" && data["clientName"] == "legacy-client"
		})).Return(nil).Once()

	input := testRedirectError("access_denied", "The user did not consent.", "query",
		"http://app.example.com/cb?marker=do-not-log", "abc123", "code")
	input.client = &record.Client{ID: 7, ClientIdentifier: "legacy-client"}

	logs := logtest.CaptureSlog(t)
	err := testClientErrorResponder(datamocks.NewDatabase(t), pageRenderer, nil).redirToClientWithError(w, r, input)

	require.NoError(t, err)
	assert.Empty(t, w.Header().Get("Location"), "no error response may travel to a plain-http redirect URI")

	var warnings []logtest.CapturedRecord
	for _, rec := range logs.Records() {
		if rec.Level == slog.LevelWarn && strings.Contains(rec.Message, "plain http") {
			warnings = append(warnings, rec)
		}
	}
	require.Len(t, warnings, 1)
	assert.Equal(t, "legacy-client", warnings[0].Attrs["client_identifier"])
	assert.NotContains(t, logs.Text(), "do-not-log", "the redirect URI is never logged")
	for _, rec := range logs.Records() {
		assert.NotEqual(t, slog.LevelError, rec.Level,
			"a ceremony from before the upgrade is expected, not a bypassed gate: %s", rec.Message)
	}
	pageRenderer.AssertExpectations(t)
}

// The predicate reads the database, so the two answers one authorization request gets from it need
// not agree, and only one direction of disagreement is safe. This is the unsafe one: the pre-routing
// reader was refused, which is what made answering the client at once safe under RFC 9700 4.11.2,
// and the emitter must not then discard that refusal because its own read succeeded or saw the
// callback re-added.
//
// Asserted at the emitter rather than end to end because that is where the floor is enforced and
// where a later edit would drop it. The end-to-end shape is the sequential-read case in
// TestHandleAuthorizeGet_RegistrationReadFailsThenSucceeds (#241).
func TestRedirToClientWithError_HonoursAnEarlierRefusal(t *testing.T) {
	pageRenderer := handlersmocks.NewPageRenderer(t)
	w := httptest.NewRecorder()
	r := withResponseIssuer(httptest.NewRequest("GET", "/authorize", nil))

	pageRenderer.On("RenderTemplate", w, r, "/layouts/no_menu_layout.html", "/auth_redirect_blocked.html",
		mock.MatchedBy(func(data map[string]interface{}) bool {
			// The host, not the URI: redirectDestinationLabel reduces it, as its own table pins.
			return data["destination"] == "legit.example"
		})).Return(nil)

	input := testRedirectError("invalid_scope", "Invalid scope", "query", "https://legit.example/cb",
		"abc123", "code")
	input.redirectAlreadyWithheld = true

	// No expectation on the database at all: the floor must short-circuit above the live gates, so
	// a registration read reaching this mock fails the case. That is the ordering claim, and it is
	// what stops a "helpful" edit from re-asking and taking the newer answer.
	err := testClientErrorResponder(datamocks.NewDatabase(t), pageRenderer, nil).redirToClientWithError(w, r, input)

	require.NoError(t, err)
	assert.Empty(t, w.Header().Get("Location"),
		"a refusal already given must never be overturned by a second read: that is attack 1 of RFC 9700 4.11.2")
	pageRenderer.AssertExpectations(t)
}

// The four gates live in RedirectWillBeEmitted and TestRedirectWillBeEmitted's table owns their
// answers. What the table cannot see is whether the emitter actually HANDS it the ceremony's
// response type, because it calls the predicate directly. This is that seam: the same loopback
// rows, driven through redirToClientWithError, so an edit that stopped propagating input's
// response type into the gate is caught here rather than silently withholding a native client's
// errors.
//
// RFC 8252 section 7.3 is the requirement being propagated: "The authorization server MUST allow
// any port to be specified at the time of the request for loopback IP redirect URIs". It is scoped
// to the code flow, so the flexibility has to travel with the response type rather than be assumed
// (#41, #241).
func TestRedirToClientWithError_PassesTheResponseTypeIntoTheGate(t *testing.T) {
	for _, tc := range []struct {
		name         string
		responseType string
		wantLocation string
		why          string
	}{
		{
			name:         "code request reaches the ephemeral loopback port",
			responseType: "code",
			wantLocation: "http://127.0.0.1:49152/cb?error=invalid_scope",
			why: "the registration is portless and the request names a port, so the error arrives only if " +
				"the emitter passed \"code\" down to the gate. An empty or dropped response type refuses " +
				"the port and the native app's error vanishes with nothing on the wire (RFC 8252 7.3)",
		},
		{
			name:         "implicit request does not",
			responseType: "token",
			wantLocation: "",
			why: "flexibility is scoped to the code flow, so the same portless registration must NOT admit " +
				"the ephemeral port here. This row is what stops the fix for the row above from being " +
				"\"always pass true\"",
		},
		{
			name:         "a duplicated code token does not",
			responseType: "code code",
			wantLocation: "",
			why: "the gate is ParseResponseType's IsCodeOnly, which reports the duplicate (#244), and this row " +
				"proves the emitter hands over the raw string rather than a re-derived boolean that would " +
				"collapse it",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pageRenderer := handlersmocks.NewPageRenderer(t)
			w := httptest.NewRecorder()
			r := withResponseIssuer(httptest.NewRequest("GET", "/authorize", nil))

			database := datamocks.NewDatabase(t)
			stubRegisteredRedirectURI(database, "http://127.0.0.1/cb")

			if tc.wantLocation == "" {
				pageRenderer.On("RenderTemplate", w, r, "/layouts/no_menu_layout.html",
					"/auth_redirect_blocked.html", mock.Anything).Return(nil)
			}

			input := testRedirectError("invalid_scope", "Invalid scope", "query",
				"http://127.0.0.1:49152/cb", "", tc.responseType)

			err := testClientErrorResponder(database, pageRenderer, nil).redirToClientWithError(w, r, input)

			require.NoError(t, err)
			if tc.wantLocation == "" {
				assert.Empty(t, w.Header().Get("Location"), tc.why)
			} else {
				assert.Contains(t, w.Header().Get("Location"), tc.wantLocation, tc.why)
			}
			pageRenderer.AssertExpectations(t)
		})
	}
}

// answerClientAfterClear builds its fallback as a copy of the caller's own input with the code and
// description swapped, so every OTHER field has to survive the swap. Nothing above reaches that
// copy: the clear succeeds in the cases that assert redirect shape, and the cases where it fails
// carry an ordinary registered callback, no earlier refusal and a code response type, so erasing
// any of those three fields changes nothing they assert.
//
// These are the three fields whose erasure survived a mutation of the copy. The other three,
// client, response mode and redirect URI, are already caught by the prompt=none clear-failure
// cases in TestHandleAuthorizeGet_PromptNone (#241).
func TestAnswerClientAfterStepClear_TheFallbackPreservesWhatItDoesNotSwap(t *testing.T) {
	// newRequest is per-subtest because the mocks key their expectations on the exact w and r.
	setup := func(t *testing.T) (*handlersmocks.PageRenderer, *handlersmocks.CeremonyStore,
		*httptest.ResponseRecorder, *http.Request) {

		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		w := httptest.NewRecorder()
		r := withResponseIssuer(httptest.NewRequest("GET", "/authorize", nil))

		// The clear fails, which is the only path that builds the fallback at all.
		ceremonyStore.On("ClearAuthContext", w, r, testCeremonyID).Return(errors.New("the session store is unreachable"))

		return pageRenderer, ceremonyStore, w, r
	}

	t.Run("an earlier refusal survives, and is not re-asked", func(t *testing.T) {
		pageRenderer, ceremonyStore, w, r := setup(t)

		pageRenderer.On("RenderTemplate", w, r, "/layouts/no_menu_layout.html",
			"/auth_redirect_blocked.html", mock.MatchedBy(func(data map[string]interface{}) bool {
				return data["destination"] == "legit.example"
			})).Return(nil)

		input := testRedirectError("invalid_scope", "Invalid scope", "query", "https://legit.example/cb",
			"abc123", "code")
		input.redirectAlreadyWithheld = true

		// No expectation on the database at all, exactly as TestRedirToClientWithError_HonoursAnEarlierRefusal
		// does: a registration read reaching this mock fails the case. That is stronger than stubbing a
		// recovered read and asserting it was ignored, because it proves the second read never happens.
		answerClientAfterStepClear(w, r, testCeremonyBoundary(pageRenderer, ceremonyStore, nil), testClientErrorResponder(datamocks.NewDatabase(t), pageRenderer, nil), input,
			ceremonyStore.ClearAuthContext(w, r, testCeremonyID))

		assert.Empty(t, w.Header().Get("Location"),
			"swapping the code for server_error must not launder away a refusal the request already earned: "+
				"a failing clear is a server fault, and it cannot be what buys the client its redirect back "+
				"(RFC 9700 4.11.2 attack 1)")
		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
	})

	t.Run("the response type survives, so a native client still gets server_error", func(t *testing.T) {
		pageRenderer, ceremonyStore, w, r := setup(t)

		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "http://127.0.0.1/cb")

		input := testRedirectError("invalid_scope", "Invalid scope", "query",
			"http://127.0.0.1:49152/cb", "", "code")

		answerClientAfterStepClear(w, r, testCeremonyBoundary(pageRenderer, ceremonyStore, nil), testClientErrorResponder(database, pageRenderer, nil), input,
			ceremonyStore.ClearAuthContext(w, r, testCeremonyID))

		assert.Contains(t, w.Header().Get("Location"), "http://127.0.0.1:49152/cb?error=server_error",
			"the fallback runs the registration gate again with its own copy, so a dropped response type "+
				"refuses the ephemeral port and the one error a native app most needs to see, the server's "+
				"own fault, is the one it never receives (RFC 8252 7.3, RFC 6749 4.1.2.1)")
		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
	})

	t.Run("state survives", func(t *testing.T) {
		pageRenderer, ceremonyStore, w, r := setup(t)

		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "https://legit.example/cb")

		input := testRedirectError("invalid_scope", "Invalid scope", "query", "https://legit.example/cb",
			"abc123", "code")

		answerClientAfterStepClear(w, r, testCeremonyBoundary(pageRenderer, ceremonyStore, nil), testClientErrorResponder(database, pageRenderer, nil), input,
			ceremonyStore.ClearAuthContext(w, r, testCeremonyID))

		location := w.Header().Get("Location")
		assert.Contains(t, location, "error=server_error")
		assert.Contains(t, location, "state=abc123",
			"RFC 6749 4.1.2.1 requires state to be echoed on the error response when the request carried "+
				"it, and the fallback swaps only the code and the description. Without it the client cannot "+
				"match the failure to the request it made, which is the CSRF binding the parameter exists for")
		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
	})
}

func TestHandleAuthorizeGet_ImplicitFlow(t *testing.T) {
	t.Run("Valid implicit flow request with token response type", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "https://example.com")
		authorizeValidator := handlersmocks.NewAuthorizeValidator(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		permissionChecker := handlersmocks.NewPermissionChecker(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		handler := buildAuthorizeGet(authorizeGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			authorizeValidator: authorizeValidator,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
			tokenParser:        tokenParser,
		})

		req, err := http.NewRequest("GET", "/authorize?client_id=test-client&redirect_uri=https://example.com&response_type=token&scope=openid&nonce=test-nonce", nil)
		require.NoError(t, err)

		// Add settings to context with implicit flow enabled
		settings := &record.Settings{
			SignInMethodsLevel1: `["pwd"]`,
			SignInMethodsLevel2: `["otp"]`,
			PKCERequired:        true,
			ImplicitFlowEnabled: true,
		}
		ctx := req.Context()
		ctx = reqctx.WithSettings(ctx, settings)
		req = req.WithContext(ctx)

		rr := httptest.NewRecorder()

		authorizeValidator.On("ValidateClientAndRedirectURI", mock.Anything, mock.MatchedBy(func(input *protocolvalidation.ValidateClientAndRedirectURIInput) bool {
			return input.ResponseType == "token"
		})).Return(nil)
		authorizeValidator.On("ValidateUnsupportedRequestParameters", mock.AnythingOfType("*protocolvalidation.ValidateUnsupportedRequestParametersInput")).Return(nil)

		// Client with implicit flow enabled
		client := &record.Client{
			ID:                   1,
			ClientIdentifier:     "test-client",
			DefaultACRLevel:      record.ACRLevel1,
			ImplicitGrantEnabled: nil, // Uses global setting
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		authorizeValidator.On("ValidateRequest", mock.MatchedBy(func(input *protocolvalidation.ValidateRequestInput) bool {
			return input.ResponseType == "token" && input.ImplicitGrantEnabled == true
		})).Return(nil)
		authorizeValidator.On("ValidateScopes", mock.Anything, "openid").Return(nil)
		authorizeValidator.On("ValidatePrompt", "").Return("", nil)

		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, mock.AnythingOfType("string")).Return(nil, nil)
		database.On("UserSessionLoadUser", mock.Anything, mock.Anything, (*record.UserSession)(nil)).Return(nil)

		userSessionManager.On("HasValidUserSession", (*record.UserSession)(nil), mock.AnythingOfType("int"), mock.AnythingOfType("int"), mock.AnythingOfType("*int64")).Return(false)

		ceremonyStore.On("AddAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.AuthState == ceremony.AuthStateRequiresLevel1
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assertStepLocation(t, rr.Header().Get("Location"), "/auth/level1")

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		authorizeValidator.AssertExpectations(t)
	})

	t.Run("Valid implicit flow request with id_token token response type", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "https://example.com")
		authorizeValidator := handlersmocks.NewAuthorizeValidator(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		permissionChecker := handlersmocks.NewPermissionChecker(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		handler := buildAuthorizeGet(authorizeGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			authorizeValidator: authorizeValidator,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
			tokenParser:        tokenParser,
		})

		req, err := http.NewRequest("GET", "/authorize?client_id=test-client&redirect_uri=https://example.com&response_type=id_token%20token&scope=openid&nonce=test-nonce", nil)
		require.NoError(t, err)

		settings := &record.Settings{
			SignInMethodsLevel1: `["pwd"]`,
			SignInMethodsLevel2: `["otp"]`,
			PKCERequired:        false,
			ImplicitFlowEnabled: true,
		}
		ctx := req.Context()
		ctx = reqctx.WithSettings(ctx, settings)
		req = req.WithContext(ctx)

		rr := httptest.NewRecorder()

		authorizeValidator.On("ValidateClientAndRedirectURI", mock.Anything, mock.MatchedBy(func(input *protocolvalidation.ValidateClientAndRedirectURIInput) bool {
			return input.ResponseType == "id_token token"
		})).Return(nil)
		authorizeValidator.On("ValidateUnsupportedRequestParameters", mock.AnythingOfType("*protocolvalidation.ValidateUnsupportedRequestParametersInput")).Return(nil)

		client := &record.Client{
			ID:                   1,
			ClientIdentifier:     "test-client",
			DefaultACRLevel:      record.ACRLevel1,
			ImplicitGrantEnabled: nil,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		authorizeValidator.On("ValidateRequest", mock.MatchedBy(func(input *protocolvalidation.ValidateRequestInput) bool {
			return input.ResponseType == "id_token token" && input.ImplicitGrantEnabled == true && input.Nonce == "test-nonce"
		})).Return(nil)
		authorizeValidator.On("ValidateScopes", mock.Anything, "openid").Return(nil)
		authorizeValidator.On("ValidatePrompt", "").Return("", nil)

		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, mock.AnythingOfType("string")).Return(nil, nil)
		database.On("UserSessionLoadUser", mock.Anything, mock.Anything, (*record.UserSession)(nil)).Return(nil)

		userSessionManager.On("HasValidUserSession", (*record.UserSession)(nil), mock.AnythingOfType("int"), mock.AnythingOfType("int"), mock.AnythingOfType("*int64")).Return(false)

		ceremonyStore.On("AddAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.AuthState == ceremony.AuthStateRequiresLevel1
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		authorizeValidator.AssertExpectations(t)
	})

	t.Run("Implicit flow disabled - validation error redirects with fragment", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "https://example.com")
		authorizeValidator := handlersmocks.NewAuthorizeValidator(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		permissionChecker := handlersmocks.NewPermissionChecker(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		handler := buildAuthorizeGet(authorizeGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			authorizeValidator: authorizeValidator,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
			tokenParser:        tokenParser,
		})
		stubAuthenticatedBrowser(database, userSessionManager)

		req, err := http.NewRequest("GET", "/authorize?client_id=test-client&redirect_uri=https://example.com&response_type=token&scope=openid", nil)
		require.NoError(t, err)

		settings := &record.Settings{
			SignInMethodsLevel1: `["pwd"]`,
			SignInMethodsLevel2: `["otp"]`,
			PKCERequired:        false,
			ImplicitFlowEnabled: false, // Disabled globally
		}
		ctx := req.Context()
		ctx = reqctx.WithSettings(ctx, settings)
		req = req.WithContext(ctx)

		rr := httptest.NewRecorder()

		authorizeValidator.On("ValidateClientAndRedirectURI", mock.Anything, mock.AnythingOfType("*protocolvalidation.ValidateClientAndRedirectURIInput")).Return(nil)
		authorizeValidator.On("ValidateUnsupportedRequestParameters", mock.AnythingOfType("*protocolvalidation.ValidateUnsupportedRequestParametersInput")).Return(nil)

		client := &record.Client{
			ID:                   1,
			ClientIdentifier:     "test-client",
			DefaultACRLevel:      record.ACRLevel1,
			ImplicitGrantEnabled: nil, // Uses global setting (disabled)
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		// Validator returns error because implicit flow is disabled
		validationError := oauth.NewErrorDetail("unauthorized_client", "This client is not authorized for the implicit grant flow.")
		authorizeValidator.On("ValidateRequest", mock.MatchedBy(func(input *protocolvalidation.ValidateRequestInput) bool {
			return input.ResponseType == "token" && input.ImplicitGrantEnabled == false
		})).Return(validationError)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		location := rr.Header().Get("Location")
		// For implicit flow response type, error should be in fragment
		assert.Contains(t, location, "https://example.com#")
		assert.Contains(t, location, "error=unauthorized_client")

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		authorizeValidator.AssertExpectations(t)
	})

	t.Run("Client explicitly enables implicit flow overriding global", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "https://example.com")
		authorizeValidator := handlersmocks.NewAuthorizeValidator(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		permissionChecker := handlersmocks.NewPermissionChecker(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		handler := buildAuthorizeGet(authorizeGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			authorizeValidator: authorizeValidator,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
			tokenParser:        tokenParser,
		})

		req, err := http.NewRequest("GET", "/authorize?client_id=test-client&redirect_uri=https://example.com&response_type=token&scope=openid&nonce=test-nonce", nil)
		require.NoError(t, err)

		settings := &record.Settings{
			SignInMethodsLevel1: `["pwd"]`,
			SignInMethodsLevel2: `["otp"]`,
			PKCERequired:        false,
			ImplicitFlowEnabled: false, // Disabled globally
		}
		ctx := req.Context()
		ctx = reqctx.WithSettings(ctx, settings)
		req = req.WithContext(ctx)

		rr := httptest.NewRecorder()

		authorizeValidator.On("ValidateClientAndRedirectURI", mock.Anything, mock.AnythingOfType("*protocolvalidation.ValidateClientAndRedirectURIInput")).Return(nil)
		authorizeValidator.On("ValidateUnsupportedRequestParameters", mock.AnythingOfType("*protocolvalidation.ValidateUnsupportedRequestParametersInput")).Return(nil)

		// Client explicitly enables implicit flow
		implicitEnabled := true
		client := &record.Client{
			ID:                   1,
			ClientIdentifier:     "test-client",
			DefaultACRLevel:      record.ACRLevel1,
			ImplicitGrantEnabled: &implicitEnabled, // Client override
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		authorizeValidator.On("ValidateRequest", mock.MatchedBy(func(input *protocolvalidation.ValidateRequestInput) bool {
			// Client override should take effect
			return input.ResponseType == "token" && input.ImplicitGrantEnabled == true
		})).Return(nil)
		authorizeValidator.On("ValidateScopes", mock.Anything, "openid").Return(nil)
		authorizeValidator.On("ValidatePrompt", "").Return("", nil)

		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, mock.AnythingOfType("string")).Return(nil, nil)
		database.On("UserSessionLoadUser", mock.Anything, mock.Anything, (*record.UserSession)(nil)).Return(nil)

		userSessionManager.On("HasValidUserSession", (*record.UserSession)(nil), mock.AnythingOfType("int"), mock.AnythingOfType("int"), mock.AnythingOfType("*int64")).Return(false)

		ceremonyStore.On("AddAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.AuthState == ceremony.AuthStateRequiresLevel1
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assertStepLocation(t, rr.Header().Get("Location"), "/auth/level1")

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		authorizeValidator.AssertExpectations(t)
	})
}

func TestHandleAuthorizeGet_IDTokenHint(t *testing.T) {
	t.Run("Invalid id_token_hint bad signature - invalid_request", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "https://example.com")
		authorizeValidator := handlersmocks.NewAuthorizeValidator(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		permissionChecker := handlersmocks.NewPermissionChecker(t)
		tokenParser := handlersmocks.NewTokenParser(t)

		handler := buildAuthorizeGet(authorizeGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			authorizeValidator: authorizeValidator,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
			tokenParser:        tokenParser,
		})
		stubAuthenticatedBrowser(database, userSessionManager)

		req, err := http.NewRequest("GET", "/authorize?client_id=test-client&redirect_uri=https://example.com&response_type=code&scope=openid&id_token_hint=bad-jwt-token", nil)
		require.NoError(t, err)

		settings := &record.Settings{
			SignInMethodsLevel1: `["pwd"]`,
			SignInMethodsLevel2: `["otp"]`,
			PKCERequired:        true,
			Issuer:              "https://test-issuer.com",
		}
		ctx := req.Context()
		ctx = reqctx.WithSettings(ctx, settings)
		req = req.WithContext(ctx)

		rr := httptest.NewRecorder()

		authorizeValidator.On("ValidateClientAndRedirectURI", mock.Anything, mock.AnythingOfType("*protocolvalidation.ValidateClientAndRedirectURIInput")).Return(nil)
		authorizeValidator.On("ValidateUnsupportedRequestParameters", mock.AnythingOfType("*protocolvalidation.ValidateUnsupportedRequestParametersInput")).Return(nil)

		client := &record.Client{
			ID:               1,
			ClientIdentifier: "test-client",
			DefaultACRLevel:  record.ACRLevel1,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		authorizeValidator.On("ValidateRequest", mock.AnythingOfType("*protocolvalidation.ValidateRequestInput")).Return(nil)
		authorizeValidator.On("ValidateScopes", mock.Anything, "openid").Return(nil)
		authorizeValidator.On("ValidatePrompt", "").Return("", nil)

		tokenParser.On("DecodeAndValidateTokenString", mock.Anything, "bad-jwt-token", false).
			Return(nil, fmt.Errorf("token signature is invalid: %w", signingkeys.ErrTokenRefused))

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		location := rr.Header().Get("Location")
		assert.Contains(t, location, "https://example.com?error=invalid_request")
		assert.Contains(t, location, "error_description=")

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		authorizeValidator.AssertExpectations(t)
		tokenParser.AssertExpectations(t)
	})

	// A hint the parser could not check, because the signing keys could not be read, says nothing
	// about the hint: the server error page, as a failed client lookup gets, and no redirect telling
	// the client a hint that may be good is invalid (#680).
	t.Run("id_token_hint the parser could not check - server error page", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "https://example.com")
		authorizeValidator := handlersmocks.NewAuthorizeValidator(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		permissionChecker := handlersmocks.NewPermissionChecker(t)
		tokenParser := handlersmocks.NewTokenParser(t)

		handler := buildAuthorizeGet(authorizeGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			authorizeValidator: authorizeValidator,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
			tokenParser:        tokenParser,
		})
		stubAuthenticatedBrowser(database, userSessionManager)

		req, err := http.NewRequest("GET", "/authorize?client_id=test-client&redirect_uri=https://example.com&response_type=code&scope=openid&id_token_hint=unchecked-jwt-token", nil)
		require.NoError(t, err)
		req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{
			SignInMethodsLevel1: `["pwd"]`,
			SignInMethodsLevel2: `["otp"]`,
			PKCERequired:        true,
			Issuer:              "https://test-issuer.com",
		}))

		rr := httptest.NewRecorder()

		authorizeValidator.On("ValidateClientAndRedirectURI", mock.Anything, mock.AnythingOfType("*protocolvalidation.ValidateClientAndRedirectURIInput")).Return(nil)
		authorizeValidator.On("ValidateUnsupportedRequestParameters", mock.AnythingOfType("*protocolvalidation.ValidateUnsupportedRequestParametersInput")).Return(nil)
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(&record.Client{
			ID:               1,
			ClientIdentifier: "test-client",
			DefaultACRLevel:  record.ACRLevel1,
		}, nil)
		authorizeValidator.On("ValidateRequest", mock.AnythingOfType("*protocolvalidation.ValidateRequestInput")).Return(nil)
		authorizeValidator.On("ValidateScopes", mock.Anything, "openid").Return(nil)
		authorizeValidator.On("ValidatePrompt", "").Return("", nil)

		keyStoreDown := errors.New("the signing keys could not be read")
		tokenParser.On("DecodeAndValidateTokenString", mock.Anything, "unchecked-jwt-token", false).Return(nil, keyStoreDown)
		pageRenderer.On("InternalServerError", rr, mock.Anything, mock.MatchedBy(func(err error) bool {
			return errors.Is(err, keyStoreDown)
		})).Return().Once()

		handler.ServeHTTP(rr, req)

		assert.Empty(t, rr.Header().Get("Location"), "a fault answers nobody by redirect")

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		authorizeValidator.AssertExpectations(t)
		tokenParser.AssertExpectations(t)
	})

	t.Run("id_token_hint with wrong issuer - invalid_request", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "https://example.com")
		authorizeValidator := handlersmocks.NewAuthorizeValidator(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		permissionChecker := handlersmocks.NewPermissionChecker(t)
		tokenParser := handlersmocks.NewTokenParser(t)

		handler := buildAuthorizeGet(authorizeGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			authorizeValidator: authorizeValidator,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
			tokenParser:        tokenParser,
		})
		stubAuthenticatedBrowser(database, userSessionManager)

		req, err := http.NewRequest("GET", "/authorize?client_id=test-client&redirect_uri=https://example.com&response_type=code&scope=openid&id_token_hint=valid-jwt-wrong-issuer", nil)
		require.NoError(t, err)

		settings := &record.Settings{
			SignInMethodsLevel1: `["pwd"]`,
			SignInMethodsLevel2: `["otp"]`,
			PKCERequired:        true,
			Issuer:              "https://correct-issuer.com",
		}
		ctx := req.Context()
		ctx = reqctx.WithSettings(ctx, settings)
		req = req.WithContext(ctx)

		rr := httptest.NewRecorder()

		authorizeValidator.On("ValidateClientAndRedirectURI", mock.Anything, mock.AnythingOfType("*protocolvalidation.ValidateClientAndRedirectURIInput")).Return(nil)
		authorizeValidator.On("ValidateUnsupportedRequestParameters", mock.AnythingOfType("*protocolvalidation.ValidateUnsupportedRequestParametersInput")).Return(nil)

		client := &record.Client{
			ID:               1,
			ClientIdentifier: "test-client",
			DefaultACRLevel:  record.ACRLevel1,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		authorizeValidator.On("ValidateRequest", mock.AnythingOfType("*protocolvalidation.ValidateRequestInput")).Return(nil)
		authorizeValidator.On("ValidateScopes", mock.Anything, "openid").Return(nil)
		authorizeValidator.On("ValidatePrompt", "").Return("", nil)

		wrongIssuerToken := &oauth.JWTToken{
			TokenBase64: "valid-jwt-wrong-issuer",
			Header:      idTokenHeader(),
			Claims: jwt.MapClaims{
				"iss": "https://wrong-issuer.com",
				"sub": "user-123",
			},
		}
		tokenParser.On("DecodeAndValidateTokenString", mock.Anything, "valid-jwt-wrong-issuer", false).Return(wrongIssuerToken, nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		location := rr.Header().Get("Location")
		assert.Contains(t, location, "https://example.com?error=invalid_request")
		assert.Contains(t, location, "error_description=")

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		authorizeValidator.AssertExpectations(t)
		tokenParser.AssertExpectations(t)
	})

	// An access token of this server, with the right issuer and a real sub, is not an ID Token:
	// refused and answered as the unparseable hint above is (#401).
	t.Run("id_token_hint that is an access token - invalid_request", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "https://example.com")
		authorizeValidator := handlersmocks.NewAuthorizeValidator(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		permissionChecker := handlersmocks.NewPermissionChecker(t)
		tokenParser := handlersmocks.NewTokenParser(t)

		handler := buildAuthorizeGet(authorizeGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			authorizeValidator: authorizeValidator,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
			tokenParser:        tokenParser,
		})
		stubAuthenticatedBrowser(database, userSessionManager)

		req, err := http.NewRequest("GET", "/authorize?client_id=test-client&redirect_uri=https://example.com&response_type=code&scope=openid&id_token_hint=an-access-token", nil)
		require.NoError(t, err)

		settings := &record.Settings{
			SignInMethodsLevel1: `["pwd"]`,
			SignInMethodsLevel2: `["otp"]`,
			PKCERequired:        true,
			Issuer:              "https://test-issuer.com",
		}
		ctx := req.Context()
		ctx = reqctx.WithSettings(ctx, settings)
		req = req.WithContext(ctx)

		rr := httptest.NewRecorder()

		authorizeValidator.On("ValidateClientAndRedirectURI", mock.Anything, mock.AnythingOfType("*protocolvalidation.ValidateClientAndRedirectURIInput")).Return(nil)
		authorizeValidator.On("ValidateUnsupportedRequestParameters", mock.AnythingOfType("*protocolvalidation.ValidateUnsupportedRequestParametersInput")).Return(nil)

		client := &record.Client{
			ID:               1,
			ClientIdentifier: "test-client",
			DefaultACRLevel:  record.ACRLevel1,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		authorizeValidator.On("ValidateRequest", mock.AnythingOfType("*protocolvalidation.ValidateRequestInput")).Return(nil)
		authorizeValidator.On("ValidateScopes", mock.Anything, "openid").Return(nil)
		authorizeValidator.On("ValidatePrompt", "").Return("", nil)

		accessToken := &oauth.JWTToken{
			TokenBase64: "an-access-token",
			Header:      idTokenHeader(),
			Claims: jwt.MapClaims{
				"iss": "https://test-issuer.com",
				"sub": "user-123",
				"typ": "Bearer",
				"aud": "authserver",
			},
		}
		tokenParser.On("DecodeAndValidateTokenString", mock.Anything, "an-access-token", false).Return(accessToken, nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		location, err := url.Parse(rr.Header().Get("Location"))
		require.NoError(t, err)
		assert.Equal(t, "invalid_request", location.Query().Get("error"))
		assert.Equal(t, "The id_token_hint is invalid.", location.Query().Get("error_description"))

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		authorizeValidator.AssertExpectations(t)
		tokenParser.AssertExpectations(t)
	})

	t.Run("id_token_hint missing sub claim - invalid_request", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "https://example.com")
		authorizeValidator := handlersmocks.NewAuthorizeValidator(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		permissionChecker := handlersmocks.NewPermissionChecker(t)
		tokenParser := handlersmocks.NewTokenParser(t)

		handler := buildAuthorizeGet(authorizeGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			authorizeValidator: authorizeValidator,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
			tokenParser:        tokenParser,
		})
		stubAuthenticatedBrowser(database, userSessionManager)

		req, err := http.NewRequest("GET", "/authorize?client_id=test-client&redirect_uri=https://example.com&response_type=code&scope=openid&id_token_hint=valid-jwt-no-sub", nil)
		require.NoError(t, err)

		settings := &record.Settings{
			SignInMethodsLevel1: `["pwd"]`,
			SignInMethodsLevel2: `["otp"]`,
			PKCERequired:        true,
			Issuer:              "https://test-issuer.com",
		}
		ctx := req.Context()
		ctx = reqctx.WithSettings(ctx, settings)
		req = req.WithContext(ctx)

		rr := httptest.NewRecorder()

		authorizeValidator.On("ValidateClientAndRedirectURI", mock.Anything, mock.AnythingOfType("*protocolvalidation.ValidateClientAndRedirectURIInput")).Return(nil)
		authorizeValidator.On("ValidateUnsupportedRequestParameters", mock.AnythingOfType("*protocolvalidation.ValidateUnsupportedRequestParametersInput")).Return(nil)

		client := &record.Client{
			ID:               1,
			ClientIdentifier: "test-client",
			DefaultACRLevel:  record.ACRLevel1,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		authorizeValidator.On("ValidateRequest", mock.AnythingOfType("*protocolvalidation.ValidateRequestInput")).Return(nil)
		authorizeValidator.On("ValidateScopes", mock.Anything, "openid").Return(nil)
		authorizeValidator.On("ValidatePrompt", "").Return("", nil)

		noSubToken := &oauth.JWTToken{
			TokenBase64: "valid-jwt-no-sub",
			Header:      idTokenHeader(),
			Claims: jwt.MapClaims{
				"iss": "https://test-issuer.com",
			},
		}
		tokenParser.On("DecodeAndValidateTokenString", mock.Anything, "valid-jwt-no-sub", false).Return(noSubToken, nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		location := rr.Header().Get("Location")
		assert.Contains(t, location, "https://example.com?error=invalid_request")
		assert.Contains(t, location, "error_description=")

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		authorizeValidator.AssertExpectations(t)
		tokenParser.AssertExpectations(t)
	})

	t.Run("SSO with id_token_hint matching session user - proceeds without checking expiry", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "https://example.com")
		authorizeValidator := handlersmocks.NewAuthorizeValidator(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		permissionChecker := handlersmocks.NewPermissionChecker(t)
		tokenParser := handlersmocks.NewTokenParser(t)

		handler := buildAuthorizeGet(authorizeGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			authorizeValidator: authorizeValidator,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
			tokenParser:        tokenParser,
		})

		userSubject := fake.UUID()
		req, err := http.NewRequest("GET", "/authorize?client_id=test-client&redirect_uri=https://example.com&response_type=code&scope=openid&id_token_hint=hint-jwt-token", nil)
		require.NoError(t, err)

		settings := &record.Settings{
			SignInMethodsLevel1: `["pwd"]`,
			SignInMethodsLevel2: `["otp"]`,
			PKCERequired:        true,
			Issuer:              "https://test-issuer.com",
		}
		ctx := req.Context()
		ctx = reqctx.WithSettings(ctx, settings)
		ctx = reqctx.WithSessionIdentifier(ctx, "session-123")
		req = req.WithContext(ctx)

		rr := httptest.NewRecorder()

		authorizeValidator.On("ValidateClientAndRedirectURI", mock.Anything, mock.AnythingOfType("*protocolvalidation.ValidateClientAndRedirectURIInput")).Return(nil)
		authorizeValidator.On("ValidateUnsupportedRequestParameters", mock.AnythingOfType("*protocolvalidation.ValidateUnsupportedRequestParametersInput")).Return(nil)

		client := &record.Client{
			ID:               1,
			ClientIdentifier: "test-client",
			DefaultACRLevel:  record.ACRLevel1,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		authorizeValidator.On("ValidateRequest", mock.AnythingOfType("*protocolvalidation.ValidateRequestInput")).Return(nil)
		authorizeValidator.On("ValidateScopes", mock.Anything, "openid").Return(nil)
		authorizeValidator.On("ValidatePrompt", "").Return("", nil)

		hintToken := &oauth.JWTToken{
			TokenBase64: "hint-jwt-token",
			Header:      idTokenHeader(),
			Claims: jwt.MapClaims{
				"iss": "https://test-issuer.com",
				"sub": userSubject,
			},
		}
		// validateExpiration is false per OIDC Core 1.0 section 3.1.2.1 (expired hints are accepted).
		tokenParser.On("DecodeAndValidateTokenString", mock.Anything, "hint-jwt-token", false).Return(hintToken, nil)

		userSession := &record.UserSession{
			ID:          1,
			UserID:      123,
			ACRLevel:    record.ACRLevel1,
			AuthMethods: "pwd",
			User: record.User{
				ID:      123,
				Enabled: true,
				Subject: userSubject,
			},
		}
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "session-123").Return(userSession, nil)
		database.On("UserSessionLoadUser", mock.Anything, mock.Anything, userSession).Return(nil)

		userSessionManager.On("HasValidUserSession", userSession, mock.AnythingOfType("int"), mock.AnythingOfType("int"), mock.AnythingOfType("*int64")).Return(true)

		ceremonyStore.On("AddAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.AuthState == ceremony.AuthStateLevel1ExistingSession && ac.UserID == 123 && ac.Request().IDTokenHintSub == userSubject
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assertStepLocation(t, rr.Header().Get("Location"), "/auth/level1completed")

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		authorizeValidator.AssertExpectations(t)
		tokenParser.AssertExpectations(t)
		userSessionManager.AssertExpectations(t)
	})

	t.Run("SSO with id_token_hint different user - forces re-auth", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "https://example.com")
		authorizeValidator := handlersmocks.NewAuthorizeValidator(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		permissionChecker := handlersmocks.NewPermissionChecker(t)
		tokenParser := handlersmocks.NewTokenParser(t)

		handler := buildAuthorizeGet(authorizeGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			authorizeValidator: authorizeValidator,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
			tokenParser:        tokenParser,
		})

		hintSubject := fake.UUID()
		sessionSubject := fake.UUID()

		req, err := http.NewRequest("GET", "/authorize?client_id=test-client&redirect_uri=https://example.com&response_type=code&scope=openid&id_token_hint=different-user-jwt", nil)
		require.NoError(t, err)

		settings := &record.Settings{
			SignInMethodsLevel1: `["pwd"]`,
			SignInMethodsLevel2: `["otp"]`,
			PKCERequired:        true,
			Issuer:              "https://test-issuer.com",
		}
		ctx := req.Context()
		ctx = reqctx.WithSettings(ctx, settings)
		ctx = reqctx.WithSessionIdentifier(ctx, "session-456")
		req = req.WithContext(ctx)

		rr := httptest.NewRecorder()

		authorizeValidator.On("ValidateClientAndRedirectURI", mock.Anything, mock.AnythingOfType("*protocolvalidation.ValidateClientAndRedirectURIInput")).Return(nil)
		authorizeValidator.On("ValidateUnsupportedRequestParameters", mock.AnythingOfType("*protocolvalidation.ValidateUnsupportedRequestParametersInput")).Return(nil)

		client := &record.Client{
			ID:               1,
			ClientIdentifier: "test-client",
			DefaultACRLevel:  record.ACRLevel1,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		authorizeValidator.On("ValidateRequest", mock.AnythingOfType("*protocolvalidation.ValidateRequestInput")).Return(nil)
		authorizeValidator.On("ValidateScopes", mock.Anything, "openid").Return(nil)
		authorizeValidator.On("ValidatePrompt", "").Return("", nil)

		differentUserToken := &oauth.JWTToken{
			TokenBase64: "different-user-jwt",
			Header:      idTokenHeader(),
			Claims: jwt.MapClaims{
				"iss": "https://test-issuer.com",
				"sub": hintSubject,
			},
		}
		tokenParser.On("DecodeAndValidateTokenString", mock.Anything, "different-user-jwt", false).Return(differentUserToken, nil)

		userSession := &record.UserSession{
			ID:          1,
			UserID:      456,
			ACRLevel:    record.ACRLevel1,
			AuthMethods: "pwd",
			User: record.User{
				ID:      456,
				Enabled: true,
				Subject: sessionSubject,
			},
		}
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "session-456").Return(userSession, nil)
		database.On("UserSessionLoadUser", mock.Anything, mock.Anything, userSession).Return(nil)

		userSessionManager.On("HasValidUserSession", userSession, mock.AnythingOfType("int"), mock.AnythingOfType("int"), mock.AnythingOfType("*int64")).Return(true)

		ceremonyStore.On("AddAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.AuthState == ceremony.AuthStateRequiresLevel1 && ac.Request().IDTokenHintSub == hintSubject
		})).Return(nil)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assertStepLocation(t, rr.Header().Get("Location"), "/auth/level1")

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		authorizeValidator.AssertExpectations(t)
		tokenParser.AssertExpectations(t)
		userSessionManager.AssertExpectations(t)
	})

	t.Run("prompt=none with valid id_token_hint matching session user - succeeds", func(t *testing.T) {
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
			authorizeValidator: authorizeValidator,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
			tokenParser:        tokenParser,
		})

		userSubject := fake.UUID()
		req, err := http.NewRequest("GET", "/authorize?client_id=test-client&redirect_uri=https://example.com&response_type=code&scope=openid&prompt=none&id_token_hint=valid-jwt-token", nil)
		require.NoError(t, err)
		// The silent reuse bumps the session with the browser's address, read as the rest of the
		// server reads it, so the session records the latest address it was seen from (#243).
		req.RemoteAddr = "203.0.113.7:4444"

		settings := &record.Settings{
			SignInMethodsLevel1: `["pwd"]`,
			SignInMethodsLevel2: `["otp"]`,
			PKCERequired:        true,
			Issuer:              "https://test-issuer.com",
		}
		ctx := req.Context()
		ctx = reqctx.WithSettings(ctx, settings)
		ctx = reqctx.WithSessionIdentifier(ctx, "session-789")
		req = req.WithContext(ctx)

		rr := httptest.NewRecorder()

		// The context's address, which the authorization code is later written with, is read by
		// the same reader as the session's: the IP without the port, not r.RemoteAddr as is (#435).
		authorizeValidator.On("ValidateClientAndRedirectURI", mock.Anything, mock.AnythingOfType("*protocolvalidation.ValidateClientAndRedirectURIInput")).Return(nil)
		authorizeValidator.On("ValidateUnsupportedRequestParameters", mock.AnythingOfType("*protocolvalidation.ValidateUnsupportedRequestParametersInput")).Return(nil)

		client := &record.Client{
			ID:               1,
			ClientIdentifier: "test-client",
			DefaultACRLevel:  record.ACRLevel1,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		authorizeValidator.On("ValidateRequest", mock.AnythingOfType("*protocolvalidation.ValidateRequestInput")).Return(nil)
		authorizeValidator.On("ValidateScopes", mock.Anything, "openid").Return(nil)
		authorizeValidator.On("ValidatePrompt", "none").Return("none", nil)

		validToken := &oauth.JWTToken{
			TokenBase64: "valid-jwt-token",
			Header:      idTokenHeader(),
			Claims: jwt.MapClaims{
				"iss": "https://test-issuer.com",
				"sub": userSubject,
			},
		}
		tokenParser.On("DecodeAndValidateTokenString", mock.Anything, "valid-jwt-token", false).Return(validToken, nil)

		userSession := &record.UserSession{
			ID:          1,
			UserID:      789,
			ACRLevel:    record.ACRLevel1,
			AuthMethods: "pwd",
			AuthTime:    time.Date(2026, 10, 14, 8, 0, 0, 0, time.UTC),
			// Session at 7, user at 9. The prompt=none path is a SEPARATE session-reuse
			// site from the interactive one, and it must inherit from the session too, or a
			// silent re-issue would launder an old ceremony forward (#106 decision 11(d)).
			AuthStateGeneration: 7,
			User: record.User{
				ID:                  789,
				Enabled:             true,
				Subject:             userSubject,
				AuthStateGeneration: 9,
			},
		}
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "session-789").Return(userSession, nil)
		database.On("UserSessionLoadUser", mock.Anything, mock.Anything, userSession).Return(nil)

		userSessionManager.On("HasValidUserSession", userSession, mock.AnythingOfType("int"), mock.AnythingOfType("int"), mock.AnythingOfType("*int64")).Return(true)

		permissionChecker.On("FilterOutScopesWhereUserIsNotAuthorized", mock.Anything, "openid", mock.MatchedBy(func(u *record.User) bool {
			return u.ID == 789
		})).Return("openid", nil)

		userSessionManager.On("BumpUserSession", mock.Anything, "session-789", int64(1), "", record.ACRLevel(""), "203.0.113.7").Return(userSession, nil)

		auditLogger.On("Log", mock.Anything, audit.EventBumpedUserSession, mock.MatchedBy(func(details map[string]interface{}) bool {
			return details["user_id"] == int64(789) && details["client_id"] == int64(1)
		})).Return()

		// The one save the silent path makes, just before code issuance. It carries the hint and
		// the prompt, and it inherits the session's generation rather than the user's.
		var savedCeremonyID string
		ceremonyStore.On("AddAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.AuthState == ceremony.AuthStateReadyToIssueCode &&
				ac.Request().IDTokenHintSub == userSubject && ac.Request().Prompt == "none" &&
				ac.UserID == 789 && ac.AuthStateGeneration == 7
		})).Run(func(args mock.Arguments) {
			savedCeremonyID = args.Get(2).(*ceremony.AuthContext).Request().CeremonyID
		}).Return(nil).Once()

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, savedCeremonyID, assertStepLocation(t, rr.Header().Get("Location"), "/auth/issue"),
			"the silent path's redirect names the ceremony it just saved")

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		authorizeValidator.AssertExpectations(t)
		tokenParser.AssertExpectations(t)
		userSessionManager.AssertExpectations(t)
		permissionChecker.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	// The silent path decides whether consent is owed from the effective scope. It used to ask
	// strings.Contains(effectiveScope, "offline_access"), so a resource scope that merely contains
	// the text sent a silent request to the consent lookup and on to consent_required, though no
	// offline access was asked for and this client requires no consent. offline_access is one
	// space-delimited value (RFC 6749 section 3.3), matched whole (#425).
	//
	// Keep this case: once the predicate is right nothing else reaches this input, so it is the
	// only thing that fails if the substring match comes back.
	t.Run("prompt=none with a resource scope containing offline_access text - issues without consent", func(t *testing.T) {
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
			authorizeValidator: authorizeValidator,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
			tokenParser:        tokenParser,
		})

		const requestedScope = "openid res:offline_access_read"
		userSubject := fake.UUID()
		req, err := http.NewRequest("GET", "/authorize?client_id=test-client&redirect_uri=https://example.com&response_type=code&scope=openid%20res:offline_access_read&prompt=none&id_token_hint=valid-jwt-token", nil)
		require.NoError(t, err)

		settings := &record.Settings{
			SignInMethodsLevel1: `["pwd"]`,
			SignInMethodsLevel2: `["otp"]`,
			PKCERequired:        true,
			Issuer:              "https://test-issuer.com",
		}
		ctx := req.Context()
		ctx = reqctx.WithSettings(ctx, settings)
		ctx = reqctx.WithSessionIdentifier(ctx, "session-789")
		req = req.WithContext(ctx)

		rr := httptest.NewRecorder()

		authorizeValidator.On("ValidateClientAndRedirectURI", mock.Anything, mock.AnythingOfType("*protocolvalidation.ValidateClientAndRedirectURIInput")).Return(nil)
		authorizeValidator.On("ValidateUnsupportedRequestParameters", mock.AnythingOfType("*protocolvalidation.ValidateUnsupportedRequestParametersInput")).Return(nil)

		client := &record.Client{
			ID:               1,
			ClientIdentifier: "test-client",
			DefaultACRLevel:  record.ACRLevel1,
			ConsentRequired:  false,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		authorizeValidator.On("ValidateRequest", mock.AnythingOfType("*protocolvalidation.ValidateRequestInput")).Return(nil)
		authorizeValidator.On("ValidateScopes", mock.Anything, requestedScope).Return(nil)
		authorizeValidator.On("ValidatePrompt", "none").Return("none", nil)

		validToken := &oauth.JWTToken{
			TokenBase64: "valid-jwt-token",
			Header:      idTokenHeader(),
			Claims: jwt.MapClaims{
				"iss": "https://test-issuer.com",
				"sub": userSubject,
			},
		}
		tokenParser.On("DecodeAndValidateTokenString", mock.Anything, "valid-jwt-token", false).Return(validToken, nil)

		userSession := &record.UserSession{
			ID:                  1,
			UserID:              789,
			ACRLevel:            record.ACRLevel1,
			AuthMethods:         "pwd",
			AuthTime:            time.Date(2026, 10, 14, 8, 0, 0, 0, time.UTC),
			AuthStateGeneration: 7,
			User: record.User{
				ID:                  789,
				Enabled:             true,
				Subject:             userSubject,
				AuthStateGeneration: 7,
			},
		}
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "session-789").Return(userSession, nil)
		database.On("UserSessionLoadUser", mock.Anything, mock.Anything, userSession).Return(nil)

		userSessionManager.On("HasValidUserSession", userSession, mock.AnythingOfType("int"), mock.AnythingOfType("int"), mock.AnythingOfType("*int64")).Return(true)

		permissionChecker.On("FilterOutScopesWhereUserIsNotAuthorized", mock.Anything, requestedScope, mock.MatchedBy(func(u *record.User) bool {
			return u.ID == 789
		})).Return(requestedScope, nil)

		userSessionManager.On("BumpUserSession", mock.Anything, "session-789", int64(1), "", record.ACRLevel(""), "").Return(userSession, nil)

		auditLogger.On("Log", mock.Anything, audit.EventBumpedUserSession, mock.MatchedBy(func(details map[string]interface{}) bool {
			return details["user_id"] == int64(789) && details["client_id"] == int64(1)
		})).Return()

		var savedCeremonyID string
		ceremonyStore.On("AddAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
			return ac.AuthState == ceremony.AuthStateReadyToIssueCode && ac.Scope == requestedScope &&
				ac.Request().IDTokenHintSub == userSubject && ac.Request().Prompt == "none"
		})).Run(func(args mock.Arguments) {
			savedCeremonyID = args.Get(2).(*ceremony.AuthContext).Request().CeremonyID
		}).Return(nil).Once()

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, savedCeremonyID, assertStepLocation(t, rr.Header().Get("Location"), "/auth/issue"),
			"the silent path's redirect names the ceremony it just saved")
		database.AssertNotCalled(t, "GetConsentByUserIDAndClientID", mock.Anything, mock.Anything, mock.Anything, mock.Anything)

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		authorizeValidator.AssertExpectations(t)
		tokenParser.AssertExpectations(t)
		userSessionManager.AssertExpectations(t)
		permissionChecker.AssertExpectations(t)
		auditLogger.AssertExpectations(t)
	})

	t.Run("prompt=none with valid id_token_hint different user - login_required", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "https://example.com")
		authorizeValidator := handlersmocks.NewAuthorizeValidator(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		permissionChecker := handlersmocks.NewPermissionChecker(t)
		tokenParser := handlersmocks.NewTokenParser(t)

		handler := buildAuthorizeGet(authorizeGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			authorizeValidator: authorizeValidator,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
			tokenParser:        tokenParser,
		})

		hintSubject := fake.UUID()
		sessionSubject := fake.UUID()

		req, err := http.NewRequest("GET", "/authorize?client_id=test-client&redirect_uri=https://example.com&response_type=code&scope=openid&prompt=none&id_token_hint=different-user-jwt", nil)
		require.NoError(t, err)

		settings := &record.Settings{
			SignInMethodsLevel1: `["pwd"]`,
			SignInMethodsLevel2: `["otp"]`,
			PKCERequired:        true,
			Issuer:              "https://test-issuer.com",
		}
		ctx := req.Context()
		ctx = reqctx.WithSettings(ctx, settings)
		ctx = reqctx.WithSessionIdentifier(ctx, "session-999")
		req = req.WithContext(ctx)

		rr := httptest.NewRecorder()

		authorizeValidator.On("ValidateClientAndRedirectURI", mock.Anything, mock.AnythingOfType("*protocolvalidation.ValidateClientAndRedirectURIInput")).Return(nil)
		authorizeValidator.On("ValidateUnsupportedRequestParameters", mock.AnythingOfType("*protocolvalidation.ValidateUnsupportedRequestParametersInput")).Return(nil)

		client := &record.Client{
			ID:               1,
			ClientIdentifier: "test-client",
			DefaultACRLevel:  record.ACRLevel1,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		authorizeValidator.On("ValidateRequest", mock.AnythingOfType("*protocolvalidation.ValidateRequestInput")).Return(nil)
		authorizeValidator.On("ValidateScopes", mock.Anything, "openid").Return(nil)
		authorizeValidator.On("ValidatePrompt", "none").Return("none", nil)

		differentUserToken := &oauth.JWTToken{
			TokenBase64: "different-user-jwt",
			Header:      idTokenHeader(),
			Claims: jwt.MapClaims{
				"iss": "https://test-issuer.com",
				"sub": hintSubject,
			},
		}
		tokenParser.On("DecodeAndValidateTokenString", mock.Anything, "different-user-jwt", false).Return(differentUserToken, nil)

		userSession := &record.UserSession{
			ID:          1,
			UserID:      999,
			ACRLevel:    record.ACRLevel1,
			AuthMethods: "pwd",
			User: record.User{
				ID:      999,
				Enabled: true,
				Subject: sessionSubject,
			},
		}
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "session-999").Return(userSession, nil)
		database.On("UserSessionLoadUser", mock.Anything, mock.Anything, userSession).Return(nil)

		userSessionManager.On("HasValidUserSession", userSession, mock.AnythingOfType("int"), mock.AnythingOfType("int"), mock.AnythingOfType("*int64")).Return(true)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		location := rr.Header().Get("Location")
		assert.Contains(t, location, "https://example.com?error=login_required")
		assert.Contains(t, location, "error_description=")
		assert.Empty(t, rr.Result().Header.Get("Set-Cookie"),
			"an error answered at once writes nothing to the browser (#246)")

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		authorizeValidator.AssertExpectations(t)
		tokenParser.AssertExpectations(t)
		userSessionManager.AssertExpectations(t)
	})

	t.Run("prompt=none with an unusable form_post template - 500 when the refusal itself cannot be sent", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "https://example.com")
		authorizeValidator := handlersmocks.NewAuthorizeValidator(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		permissionChecker := handlersmocks.NewPermissionChecker(t)
		tokenParser := handlersmocks.NewTokenParser(t)

		templateFS := fstest.MapFS{
			"form_post.html": {Data: []byte(`<form action="{{ .redirectURI`)},
		}
		handler := buildAuthorizeGet(authorizeGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			templateFS:         templateFS,
			authorizeValidator: authorizeValidator,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
			tokenParser:        tokenParser,
		})

		hintSubject := fake.UUID()
		sessionSubject := fake.UUID()

		req, err := http.NewRequest("GET", "/authorize?client_id=test-client&redirect_uri=https://example.com&response_type=code&response_mode=form_post&scope=openid&prompt=none&id_token_hint=different-user-jwt", nil)
		require.NoError(t, err)

		settings := &record.Settings{
			SignInMethodsLevel1: `["pwd"]`,
			SignInMethodsLevel2: `["otp"]`,
			PKCERequired:        true,
			Issuer:              "https://test-issuer.com",
		}
		ctx := req.Context()
		ctx = reqctx.WithSettings(ctx, settings)
		ctx = reqctx.WithSessionIdentifier(ctx, "session-999")
		req = req.WithContext(ctx)

		rr := httptest.NewRecorder()

		authorizeValidator.On("ValidateClientAndRedirectURI", mock.Anything, mock.AnythingOfType("*protocolvalidation.ValidateClientAndRedirectURIInput")).Return(nil)
		authorizeValidator.On("ValidateUnsupportedRequestParameters", mock.AnythingOfType("*protocolvalidation.ValidateUnsupportedRequestParametersInput")).Return(nil)

		client := &record.Client{
			ID:               1,
			ClientIdentifier: "test-client",
			DefaultACRLevel:  record.ACRLevel1,
		}
		database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil)

		authorizeValidator.On("ValidateRequest", mock.AnythingOfType("*protocolvalidation.ValidateRequestInput")).Return(nil)
		authorizeValidator.On("ValidateScopes", mock.Anything, "openid").Return(nil)
		authorizeValidator.On("ValidatePrompt", "none").Return("none", nil)

		differentUserToken := &oauth.JWTToken{
			TokenBase64: "different-user-jwt",
			Header:      idTokenHeader(),
			Claims: jwt.MapClaims{
				"iss": "https://test-issuer.com",
				"sub": hintSubject,
			},
		}
		tokenParser.On("DecodeAndValidateTokenString", mock.Anything, "different-user-jwt", false).Return(differentUserToken, nil)

		userSession := &record.UserSession{
			ID:          1,
			UserID:      999,
			ACRLevel:    record.ACRLevel1,
			AuthMethods: "pwd",
			User: record.User{
				ID:      999,
				Enabled: true,
				Subject: sessionSubject,
			},
		}
		database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "session-999").Return(userSession, nil)
		database.On("UserSessionLoadUser", mock.Anything, mock.Anything, userSession).Return(nil)

		userSessionManager.On("HasValidUserSession", userSession, mock.AnythingOfType("int"), mock.AnythingOfType("int"), mock.AnythingOfType("*int64")).Return(true)

		// The clear succeeds here, so it is the login_required refusal itself that cannot be
		// committed. Site 2's second and pre-existing 500, pinned separately from the nested one
		// above.

		pageRenderer.On("InternalServerError", rr, req, mock.MatchedBy(func(err error) bool {
			return strings.Contains(err.Error(), "unable to parse template")
		})).Once()

		handler.ServeHTTP(rr, req)

		assert.Empty(t, rr.Result().Header.Get("Location"))

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		database.AssertExpectations(t)
		authorizeValidator.AssertExpectations(t)
		tokenParser.AssertExpectations(t)
		userSessionManager.AssertExpectations(t)
	})

	t.Run("Rejects request parameter with request_not_supported", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "https://example.com")
		authorizeValidator := handlersmocks.NewAuthorizeValidator(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		permissionChecker := handlersmocks.NewPermissionChecker(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		handler := buildAuthorizeGet(authorizeGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			authorizeValidator: authorizeValidator,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
			tokenParser:        tokenParser,
		})
		stubAuthenticatedBrowser(database, userSessionManager)

		req, err := http.NewRequest("GET", "/authorize?client_id=test-client&redirect_uri=https://example.com&response_type=code&scope=openid&state=abc123&request=foo", nil)
		require.NoError(t, err)

		settings := &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`, PKCERequired: true}
		ctx := req.Context()
		ctx = reqctx.WithSettings(ctx, settings)
		req = req.WithContext(ctx)

		rr := httptest.NewRecorder()

		authorizeValidator.On("ValidateClientAndRedirectURI", mock.Anything, mock.AnythingOfType("*protocolvalidation.ValidateClientAndRedirectURIInput")).Return(nil)

		// The client load moved above the error-redirect closure, so it now runs before this
		// validator's error is dispatched (#108).
		stubClientProvenanceLookup(database)

		validationError := oauth.NewErrorDetailWithHTTPStatus("request_not_supported", "The request parameter is not supported.", http.StatusBadRequest)
		authorizeValidator.On("ValidateUnsupportedRequestParameters", mock.MatchedBy(func(input *protocolvalidation.ValidateUnsupportedRequestParametersInput) bool {
			return input.HasRequest == true && input.HasRequestURI == false
		})).Return(validationError)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		location := rr.Header().Get("Location")
		assert.Contains(t, location, "https://example.com?")
		assert.Contains(t, location, "error=request_not_supported")
		assert.Contains(t, location, "state=abc123")

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		authorizeValidator.AssertExpectations(t)
	})

	t.Run("Rejects request_uri parameter with request_uri_not_supported", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "https://example.com")
		authorizeValidator := handlersmocks.NewAuthorizeValidator(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		permissionChecker := handlersmocks.NewPermissionChecker(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		handler := buildAuthorizeGet(authorizeGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			authorizeValidator: authorizeValidator,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
			tokenParser:        tokenParser,
		})
		stubAuthenticatedBrowser(database, userSessionManager)

		req, err := http.NewRequest("GET", "/authorize?client_id=test-client&redirect_uri=https://example.com&response_type=code&scope=openid&state=xyz&request_uri=https://example.com/x", nil)
		require.NoError(t, err)

		settings := &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`, PKCERequired: true}
		ctx := req.Context()
		ctx = reqctx.WithSettings(ctx, settings)
		req = req.WithContext(ctx)

		rr := httptest.NewRecorder()

		authorizeValidator.On("ValidateClientAndRedirectURI", mock.Anything, mock.AnythingOfType("*protocolvalidation.ValidateClientAndRedirectURIInput")).Return(nil)

		// The client load moved above the error-redirect closure, so it now runs before this
		// validator's error is dispatched (#108).
		stubClientProvenanceLookup(database)

		validationError := oauth.NewErrorDetailWithHTTPStatus("request_uri_not_supported", "The request_uri parameter is not supported.", http.StatusBadRequest)
		authorizeValidator.On("ValidateUnsupportedRequestParameters", mock.MatchedBy(func(input *protocolvalidation.ValidateUnsupportedRequestParametersInput) bool {
			return input.HasRequest == false && input.HasRequestURI == true
		})).Return(validationError)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		location := rr.Header().Get("Location")
		assert.Contains(t, location, "error=request_uri_not_supported")
		assert.Contains(t, location, "state=xyz")

		pageRenderer.AssertExpectations(t)
		ceremonyStore.AssertExpectations(t)
		authorizeValidator.AssertExpectations(t)
	})

	t.Run("Rejects empty request parameter (key present, value empty)", func(t *testing.T) {
		pageRenderer := handlersmocks.NewPageRenderer(t)
		ceremonyStore := handlersmocks.NewCeremonyStore(t)
		userSessionManager := handlersmocks.NewUserSessionManager(t)
		database := datamocks.NewDatabase(t)
		stubRegisteredRedirectURI(database, "https://example.com")
		authorizeValidator := handlersmocks.NewAuthorizeValidator(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		permissionChecker := handlersmocks.NewPermissionChecker(t)
		tokenParser := handlersmocks.NewTokenParser(t)
		handler := buildAuthorizeGet(authorizeGetDeps{
			pageRenderer:       pageRenderer,
			ceremonyStore:      ceremonyStore,
			userSessionManager: userSessionManager,
			database:           database,
			authorizeValidator: authorizeValidator,
			auditLogger:        auditLogger,
			permissionChecker:  permissionChecker,
			tokenParser:        tokenParser,
		})
		stubAuthenticatedBrowser(database, userSessionManager)

		req, err := http.NewRequest("GET", "/authorize?client_id=test-client&redirect_uri=https://example.com&response_type=code&scope=openid&request=", nil)
		require.NoError(t, err)

		settings := &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`, PKCERequired: true}
		ctx := req.Context()
		ctx = reqctx.WithSettings(ctx, settings)
		req = req.WithContext(ctx)

		rr := httptest.NewRecorder()

		authorizeValidator.On("ValidateClientAndRedirectURI", mock.Anything, mock.AnythingOfType("*protocolvalidation.ValidateClientAndRedirectURIInput")).Return(nil)

		// The client load moved above the error-redirect closure, so it now runs before this
		// validator's error is dispatched (#108).
		stubClientProvenanceLookup(database)

		validationError := oauth.NewErrorDetailWithHTTPStatus("request_not_supported", "The request parameter is not supported.", http.StatusBadRequest)
		authorizeValidator.On("ValidateUnsupportedRequestParameters", mock.MatchedBy(func(input *protocolvalidation.ValidateUnsupportedRequestParametersInput) bool {
			return input.HasRequest == true
		})).Return(validationError)

		handler.ServeHTTP(rr, req)

		assert.Equal(t, http.StatusFound, rr.Code)
		assert.Contains(t, rr.Header().Get("Location"), "error=request_not_supported")

		authorizeValidator.AssertExpectations(t)
	})
}

// Seam 1, the routing table. For a request that fails one of the five validations that run before
// this handler knows who is at the browser, does it answer the client, send the visitor to log in
// first, or refuse with the interstitial?
//
// This is the whole of #213: RFC 9700 4.11.2 says "The authorization server MUST always
// authenticate the user first and, with the exception of the silent authentication use case,
// prompt the user for credentials when needed, before redirecting the user", and before this change
// a cookieless browser carrying one bad scope was answered with a 302 to a host the client chose.
//
// Every row is driven end to end through HandleAuthorizeGet and asserted on the recorder, so
// answerClientNow is never read directly: the three outcomes are all externally visible, and a test
// that reached inside would pass with the routing wired to nothing.
//
// The rows are #213's clause-coverage table for this routing decision, which is why some of them are
// here. Silence is pinned by a logged-out request against an administrator client, and prompt=login
// by a request that HAS a valid session: "none" with a session passes with the silence clause
// deleted (the session clause carries it), and "login" without one passes with the login clause
// deleted (the no-session default carries it). Those four rows are kept anyway, because they are
// the negative twins of the case-sensitivity rows and dropping them would leave "NONE" and "Login"
// asserting nothing in particular.
//
// One row of the table's nineteen is absent, deliberately: an unresolved client cannot reach the
// predicate through this handler, because the load directly above it answers 500 on a nil client.
// The nil-client case is the untrusted case and it is pinned at seam 4, in TestRedirectWillBeEmitted.
func TestHandleAuthorizeGet_AuthenticateBeforeRedirect_RoutingTable(t *testing.T) {

	const (
		answerClient = "answer the client with the error now"
		deferToLogin = "park the error and go to /auth/level1"
		blockedPage  = "render the refusal interstitial, no login"
	)

	const emittableURI = "https://legit.example/cb"
	const unemittableURI = "//evil.example/cb"

	for _, tc := range []struct {
		name        string
		rawPrompt   string
		hasSession  bool
		createdVia  bool // CreatedViaDCR
		redirectURI string
		want        string
		why         string
	}{
		{
			name: "no prompt, no session", rawPrompt: "", hasSession: false,
			redirectURI: emittableURI, want: deferToLogin,
			why: "the issue itself: a cookieless visitor is no longer redirected to a host the client chose",
		},
		{
			name: "no prompt, valid session", rawPrompt: "", hasSession: true,
			redirectURI: emittableURI, want: answerClient,
			why: "somebody is authenticated already, so RFC 9700's precondition is met and nothing changes",
		},
		{
			name: "prompt=none, no session", rawPrompt: "none", hasSession: false,
			redirectURI: emittableURI, want: answerClient,
			why: "the silence clause, pinned: OIDC Core 3.1.2.3 forbids interacting with the End-User, " +
				"and this is the row that fails if it is deleted",
		},
		{
			name: "prompt=none, valid session", rawPrompt: "none", hasSession: true,
			redirectURI: emittableURI, want: answerClient,
			why: "silence does not depend on the session. Carried by the session clause, so it does NOT " +
				"pin silence: it is here as the twin of the row above",
		},
		{
			name: "prompt=none login, no session", rawPrompt: "none login", hasSession: false,
			redirectURI: emittableURI, want: answerClient,
			why: "an invalid prompt that still CONTAINS none stays silent. This is why the clause reads the " +
				"raw parameter: ValidatePrompt rejects this value, so authContext.Prompt is never assigned",
		},
		{
			name: "prompt=none consent, no session", rawPrompt: "none consent", hasSession: false,
			redirectURI: emittableURI, want: answerClient,
			why: "the second conflicting combination, same reason",
		},
		{
			name: "prompt=NONE, no session", rawPrompt: "NONE", hasSession: false,
			redirectURI: emittableURI, want: deferToLogin,
			why: "OIDC prompt values are case-sensitive, so NONE carries no recognised token and is interactive",
		},
		{
			name: "prompt=login, valid session", rawPrompt: "login", hasSession: true,
			redirectURI: emittableURI, want: deferToLogin,
			why: "the login clause, pinned: the client asked not to be answered on the strength of an " +
				"existing session, and this is the row that fails if it is deleted (decision 4)",
		},
		{
			name: "prompt=login, no session", rawPrompt: "login", hasSession: false,
			redirectURI: emittableURI, want: deferToLogin,
			why: "same outcome by the other clause. Carried by the no-session default, so it does NOT pin login",
		},
		{
			name: "prompt=login consent, valid session", rawPrompt: "login consent", hasSession: true,
			redirectURI: emittableURI, want: deferToLogin,
			why: "login among several valid values still defers",
		},
		{
			name: "prompt=login foo, valid session", rawPrompt: "login foo", hasSession: true,
			redirectURI: emittableURI, want: deferToLogin,
			why: "an invalid prompt that asked for a login still gets one, for the same raw-parameter reason " +
				"as the none rows above",
		},
		{
			name: "prompt=Login, valid session", rawPrompt: "Login", hasSession: true,
			redirectURI: emittableURI, want: answerClient,
			why: "case sensitivity again, the negative twin of prompt=login with a session",
		},
		{
			name: "prompt=consent, no session", rawPrompt: "consent", hasSession: false,
			redirectURI: emittableURI, want: deferToLogin,
			why: "consent is neither silence nor a forced login, so the ordinary rule applies",
		},
		{
			name: "prompt=select_account, valid session", rawPrompt: "select_account", hasSession: true,
			redirectURI: emittableURI, want: answerClient,
			why: "an unimplemented value, and a session holder is answered now",
		},
		{
			name: "no prompt, no session, self-registered client", rawPrompt: "", hasSession: false,
			createdVia: true, redirectURI: emittableURI, want: blockedPage,
			why: "#108's provenance guard fires without a login: no redirect leaves the server, so there is " +
				"nothing to authenticate before (decision 8)",
		},
		{
			name: "no prompt, valid session, self-registered client", rawPrompt: "", hasSession: true,
			createdVia: true, redirectURI: emittableURI, want: blockedPage,
			why: "unchanged from before this change",
		},
		{
			name: "prompt=none, no session, self-registered client", rawPrompt: "none", hasSession: false,
			createdVia: true, redirectURI: emittableURI, want: blockedPage,
			why: "37bbff5d: a silent request is not exempt from the trust guard, and it still is not",
		},
		{
			name: "no prompt, no session, unemittable redirect URI", rawPrompt: "", hasSession: false,
			redirectURI: unemittableURI, want: blockedPage,
			why: "#122's guard, on an administrator-registered client. Same reasoning as the DCR rows: the " +
				"visitor reaches the identical terminal page with or without entering a password",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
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
				authorizeValidator: authorizeValidator,
				auditLogger:        auditLogger,
				permissionChecker:  permissionChecker,
				tokenParser:        tokenParser,
			})

			target := "/authorize?client_id=test-client&redirect_uri=" + url.QueryEscape(tc.redirectURI) +
				"&response_type=code&scope=" + url.QueryEscape("openid bogus")
			if tc.rawPrompt != "" {
				target += "&prompt=" + url.QueryEscape(tc.rawPrompt)
			}

			req := httptest.NewRequest("GET", target, nil)
			req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`}))
			rr := httptest.NewRecorder()

			authorizeValidator.On("ValidateClientAndRedirectURI", mock.Anything,
				mock.AnythingOfType("*protocolvalidation.ValidateClientAndRedirectURIInput")).Return(nil)
			database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(
				&record.Client{ID: 1, ClientIdentifier: "test-client", CreatedViaDCR: tc.createdVia}, nil)
			authorizeValidator.On("ValidateUnsupportedRequestParameters",
				mock.AnythingOfType("*protocolvalidation.ValidateUnsupportedRequestParametersInput")).Return(nil)
			authorizeValidator.On("ValidateRequest",
				mock.AnythingOfType("*protocolvalidation.ValidateRequestInput")).Return(nil)
			authorizeValidator.On("ValidateScopes", mock.Anything, "openid bogus").Return(
				oauth.NewErrorDetailWithHTTPStatus("invalid_scope",
					"Invalid scope format: 'bogus'.", http.StatusBadRequest))

			// Maybe, for the reason the session lookup below is Maybe: the registration read is
			// the third gate inside RedirectWillBeEmitted, so the DCR rows and the unemittable-URI
			// row are refused above it and never query. The rows that do reach it hold their own
			// destination registered, which is what keeps them about the routing they are named
			// for rather than about a deleted callback (#241 decision 11).
			database.On("GetRedirectURIsByClientID", mock.Anything, mock.Anything, mock.Anything).
				Return([]record.RedirectURI{{URI: tc.redirectURI}}, nil).Maybe()

			// Maybe, because whether the session is looked up at all is the point of half these
			// rows: the clauses that read nothing are evaluated first, so a request that is
			// silent, or whose redirect would be withheld anyway, never queries.
			database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, mock.Anything).
				Return(&record.UserSession{ID: 1, UserID: 1}, nil).Maybe()
			userSessionManager.On("HasValidUserSession", mock.Anything, mock.AnythingOfType("int"), mock.AnythingOfType("int"), mock.Anything).
				Return(tc.hasSession).Maybe()

			if tc.want == deferToLogin {
				ceremonyStore.On("AddAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
					return ac.AuthState == ceremony.AuthStateRequiresLevel1 && ac.Request().DeferredErrorCode == "invalid_scope"
				})).Return(nil).Once()
			}
			if tc.want == blockedPage {
				pageRenderer.On("RenderTemplate", rr, req, "/layouts/no_menu_layout.html",
					"/auth_redirect_blocked.html", mock.Anything).Return(nil)
			}

			handler.ServeHTTP(rr, req)

			location := rr.Header().Get("Location")

			switch tc.want {
			case answerClient:
				assert.Equal(t, http.StatusFound, rr.Code, tc.why)
				assert.True(t, strings.HasPrefix(location, tc.redirectURI),
					"the client must be answered at its own redirect URI, got %q: %s", location, tc.why)
				assert.Contains(t, location, "error=invalid_scope", tc.why)
			case deferToLogin:
				assert.Equal(t, http.StatusFound, rr.Code, tc.why)
				assertStepLocation(t, location, "/auth/level1", tc.why)
			case blockedPage:
				assert.Empty(t, location, "a withheld redirect must never become a Location: %s", tc.why)
			}

			pageRenderer.AssertExpectations(t)
			ceremonyStore.AssertExpectations(t)
			authorizeValidator.AssertExpectations(t)
		})
	}
}

// The session row is loaded lazily, so a fault reading it cannot preempt an outcome that never
// needed it, and it fails closed for the one outcome that does.
//
// §4 wrote hasValidUserSession as a plain local assigned above the predicate. That would query the
// session on every request reaching it, including a prompt=none request that queries again inside
// authflow.SilentAuthentication and a prompt=login request that never looked at one before this
// change, and it would let a database fault answer 500 where the server used to answer correctly
// without a session at all. The three rows below are the difference, and each fails if the assignment is made eager.
func TestHandleAuthorizeGet_SessionLookupIsLazyAndFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name      string
		rawPrompt string
		want      string // "client", "level1" or "500"
		why       string
	}{
		{
			name: "prompt=none", rawPrompt: "none", want: "client",
			why: "the silence clause decides on its own, so the broken lookup is never reached and the " +
				"client is answered exactly as it is today",
		},
		{
			name: "prompt=login", rawPrompt: "login", want: "level1",
			why: "the login clause decides on its own. The visitor goes to log in, which is where a " +
				"prompt=login request was going anyway, rather than to a 500",
		},
		{
			name: "no prompt", rawPrompt: "", want: "500",
			why: "the one outcome that genuinely needs the session. An unreadable session is not an absent " +
				"one: reading it as absent would send a signed-in user back through the login page on a " +
				"transient database fault, so it fails closed",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pageRenderer := handlersmocks.NewPageRenderer(t)
			ceremonyStore := handlersmocks.NewCeremonyStore(t)
			userSessionManager := handlersmocks.NewUserSessionManager(t)
			database := datamocks.NewDatabase(t)
			stubRegisteredRedirectURI(database, "https://legit.example/cb")
			authorizeValidator := handlersmocks.NewAuthorizeValidator(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			permissionChecker := handlersmocks.NewPermissionChecker(t)
			tokenParser := handlersmocks.NewTokenParser(t)

			handler := buildAuthorizeGet(authorizeGetDeps{
				pageRenderer:       pageRenderer,
				ceremonyStore:      ceremonyStore,
				userSessionManager: userSessionManager,
				database:           database,
				authorizeValidator: authorizeValidator,
				auditLogger:        auditLogger,
				permissionChecker:  permissionChecker,
				tokenParser:        tokenParser,
			})

			target := "/authorize?client_id=test-client&redirect_uri=https%3A%2F%2Flegit.example%2Fcb" +
				"&response_type=code&scope=" + url.QueryEscape("openid bogus")
			if tc.rawPrompt != "" {
				target += "&prompt=" + tc.rawPrompt
			}

			req := httptest.NewRequest("GET", target, nil)
			req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`}))
			rr := httptest.NewRecorder()

			authorizeValidator.On("ValidateClientAndRedirectURI", mock.Anything,
				mock.AnythingOfType("*protocolvalidation.ValidateClientAndRedirectURIInput")).Return(nil)
			database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(
				&record.Client{ID: 1, ClientIdentifier: "test-client"}, nil)
			// Maybe on all three, because the predicate is computed above the validations: the
			// row that answers 500 does so before any of them runs, which is the correct order
			// (there is no answer to give a client until the server knows who is at the browser)
			// and is why they are not asserted as reached.
			authorizeValidator.On("ValidateUnsupportedRequestParameters",
				mock.AnythingOfType("*protocolvalidation.ValidateUnsupportedRequestParametersInput")).Return(nil).Maybe()
			authorizeValidator.On("ValidateRequest",
				mock.AnythingOfType("*protocolvalidation.ValidateRequestInput")).Return(nil).Maybe()
			authorizeValidator.On("ValidateScopes", mock.Anything, "openid bogus").Return(
				oauth.NewErrorDetailWithHTTPStatus("invalid_scope",
					"Invalid scope format: 'bogus'.", http.StatusBadRequest)).Maybe()

			lookupErr := errors.New("the session store is unreachable")
			database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, mock.Anything).
				Return(nil, lookupErr).Maybe()

			switch tc.want {
			case "client":
				// Answered at once, which writes nothing to the browser session (#246).
			case "level1":
				ceremonyStore.On("AddAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
					return ac.AuthState == ceremony.AuthStateRequiresLevel1
				})).Return(nil).Once()
			case "500":
				pageRenderer.On("InternalServerError", rr, req, lookupErr).Return()
			}

			handler.ServeHTTP(rr, req)

			switch tc.want {
			case "client":
				assert.Equal(t, http.StatusFound, rr.Code, tc.why)
				assert.Contains(t, rr.Header().Get("Location"), "error=invalid_scope", tc.why)
			case "level1":
				assert.Equal(t, http.StatusFound, rr.Code, tc.why)
				assertStepLocation(t, rr.Header().Get("Location"), "/auth/level1", tc.why)
			case "500":
				assert.Empty(t, rr.Header().Get("Location"),
					"a failed session lookup must not answer anybody: %s", tc.why)
			}

			pageRenderer.AssertExpectations(t)
			ceremonyStore.AssertExpectations(t)
		})
	}
}

// Decision 10's third boundary, which #213 added. The description is conformed to RFC 6749
// Appendix A.8's character set on the way INTO the auth context, not only on the way out of the
// emitter, because a bound applied at emission does nothing for a string already parked in the
// session: descriptions interpolate request text, so an unbounded one would be carried by every
// request of the ceremony that parked it. The bound is ConformErrorDescription's own, which is
// where it always really came from; it used to be attributed to the 50-chunk cap of the cookie
// store, and that store no longer exists (#266).
//
// The filter is idempotent, which is what lets it run at both places and still leave the deferred
// and immediate paths byte-identical. That end-to-end equality belongs to seam 3; what is pinned
// here is only that the parked value went through the filter at all.
func TestHandleAuthorizeGet_ParkedDescriptionIsConformed(t *testing.T) {
	pageRenderer := handlersmocks.NewPageRenderer(t)
	ceremonyStore := handlersmocks.NewCeremonyStore(t)
	userSessionManager := handlersmocks.NewUserSessionManager(t)
	database := datamocks.NewDatabase(t)
	stubRegisteredRedirectURI(database, "https://legit.example/cb")
	authorizeValidator := handlersmocks.NewAuthorizeValidator(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	permissionChecker := handlersmocks.NewPermissionChecker(t)
	tokenParser := handlersmocks.NewTokenParser(t)

	handler := buildAuthorizeGet(authorizeGetDeps{
		pageRenderer:       pageRenderer,
		ceremonyStore:      ceremonyStore,
		userSessionManager: userSessionManager,
		database:           database,
		authorizeValidator: authorizeValidator,
		auditLogger:        auditLogger,
		permissionChecker:  permissionChecker,
		tokenParser:        tokenParser,
	})

	req := httptest.NewRequest("GET",
		"/authorize?client_id=test-client&redirect_uri=https%3A%2F%2Flegit.example%2Fcb"+
			"&response_type=code&scope="+url.QueryEscape("openid 💣"), nil)
	req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`}))
	rr := httptest.NewRecorder()

	// The one save is the deferral.
	var parked string
	ceremonyStore.On("AddAuthContext", rr, req, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
		return ac.Request().DeferredErrorCode == "invalid_scope"
	})).Run(func(args mock.Arguments) {
		parked = args.Get(2).(*ceremony.AuthContext).Request().DeferredErrorDescription
	}).Return(nil).Once()

	authorizeValidator.On("ValidateClientAndRedirectURI", mock.Anything,
		mock.AnythingOfType("*protocolvalidation.ValidateClientAndRedirectURIInput")).Return(nil)
	database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(
		&record.Client{ID: 1, ClientIdentifier: "test-client"}, nil)
	authorizeValidator.On("ValidateUnsupportedRequestParameters",
		mock.AnythingOfType("*protocolvalidation.ValidateUnsupportedRequestParametersInput")).Return(nil)
	authorizeValidator.On("ValidateRequest",
		mock.AnythingOfType("*protocolvalidation.ValidateRequestInput")).Return(nil)
	authorizeValidator.On("ValidateScopes", mock.Anything, "openid 💣").Return(
		oauth.NewErrorDetailWithHTTPStatus("invalid_scope",
			"Invalid scope format: '💣'.", http.StatusBadRequest))
	database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, mock.Anything).Return(nil, nil)
	userSessionManager.On("HasValidUserSession", mock.Anything, mock.AnythingOfType("int"), mock.AnythingOfType("int"), mock.Anything).Return(false)

	handler.ServeHTTP(rr, req)

	assertStepLocation(t, rr.Header().Get("Location"), "/auth/level1")
	assert.Equal(t, "Invalid scope format: '?'.", parked,
		"the emoji is one ? and not four, and the cookie never carries a byte RFC 6749 forbids")

	ceremonyStore.AssertExpectations(t)
}

// One authorization request asks RedirectWillBeEmitted twice: HandleAuthorizeGet asks it before
// routing, to decide whether a validation failure may be answered at once or has to be parked behind
// a login, and the emitter asks it again at the last moment. Since the predicate started reading the
// registration table (#241 decision 11) those two answers need not agree, and the disagreement has a
// safe direction and an unsafe one.
//
// The unsafe one is a real bypass, not a theoretical one. A refusal from the first read is what
// makes answerClientNow true, on the reasoning that no redirect leaves this server so RFC 9700
// 4.11.2 has nothing to govern. If the second read then says yes, that reasoning has been discarded
// while its conclusion is kept: a logged-out browser holding one crafted link is redirected to the
// client's host on a request this server refused, which is attack 1 of that section verbatim and
// exactly what #213's deferral machinery exists to prevent.
//
// Both rows drive the whole handler rather than the emitter alone, because the defect is in how the
// two readers compose and neither one is wrong by itself.
func TestHandleAuthorizeGet_RegistrationReadDisagreesWithItself(t *testing.T) {
	const redirectURI = "https://legit.example/cb"

	for _, tc := range []struct {
		name       string
		hasSession bool
		firstRead  func(*datamocks.Database)
		secondRead func(*datamocks.Database)
		wantReads  int
		why        string
	}{
		{
			name:       "a refusal is never widened into a redirect",
			hasSession: false,
			firstRead: func(database *datamocks.Database) {
				database.On("GetRedirectURIsByClientID", mock.Anything, mock.Anything, mock.Anything).
					Return(nil, errors.New("the database is unavailable")).Once()
			},
			secondRead: func(database *datamocks.Database) {
				database.On("GetRedirectURIsByClientID", mock.Anything, mock.Anything, mock.Anything).
					Return([]record.RedirectURI{{URI: redirectURI}}, nil).Maybe()
			},
			wantReads: 1,
			why: "the first read failed, which is what routed this logged-out browser to an immediate " +
				"answer instead of a login. The second read recovering must not turn that into a 302: " +
				"the refusal is a floor, carried on redirectAlreadyWithheld",
		},
		{
			name:       "a permission is still narrowed into a refusal",
			hasSession: true,
			firstRead: func(database *datamocks.Database) {
				database.On("GetRedirectURIsByClientID", mock.Anything, mock.Anything, mock.Anything).
					Return([]record.RedirectURI{{URI: redirectURI}}, nil).Once()
			},
			secondRead: func(database *datamocks.Database) {
				database.On("GetRedirectURIsByClientID", mock.Anything, mock.Anything, mock.Anything).
					Return([]record.RedirectURI{}, nil).Maybe()
			},
			wantReads: 2,
			why: "the other direction, and it must still work: an administrator deleting the callback " +
				"between the two reads is the whole point of the gate, so a yes may become a no. Without " +
				"this row the floor could be implemented as a cache and nothing would notice",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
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
				authorizeValidator: authorizeValidator,
				auditLogger:        auditLogger,
				permissionChecker:  permissionChecker,
				tokenParser:        tokenParser,
			})

			target := "/authorize?client_id=test-client&redirect_uri=" + url.QueryEscape(redirectURI) +
				"&response_type=code&scope=" + url.QueryEscape("openid bogus")
			req := httptest.NewRequest("GET", target, nil)
			req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`}))
			rr := httptest.NewRecorder()

			authorizeValidator.On("ValidateClientAndRedirectURI", mock.Anything,
				mock.AnythingOfType("*protocolvalidation.ValidateClientAndRedirectURIInput")).Return(nil)
			database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(
				&record.Client{ID: 1, ClientIdentifier: "test-client", CreatedViaDCR: false}, nil)
			authorizeValidator.On("ValidateUnsupportedRequestParameters",
				mock.AnythingOfType("*protocolvalidation.ValidateUnsupportedRequestParametersInput")).Return(nil)
			authorizeValidator.On("ValidateRequest",
				mock.AnythingOfType("*protocolvalidation.ValidateRequestInput")).Return(nil)
			authorizeValidator.On("ValidateScopes", mock.Anything, "openid bogus").Return(
				oauth.NewErrorDetailWithHTTPStatus("invalid_scope",
					"Invalid scope format: 'bogus'.", http.StatusBadRequest))

			// Strictly sequential, which is the whole fixture: the first read is consumed .Once()
			// and the second answer is left standing, rather than one stable stub answering both.
			// A stub that answers both reads identically cannot express a disagreement, which is
			// why the existing tables did not catch this.
			//
			// The second answer is the DANGEROUS one and it is deliberately left available: the
			// row does not prove the floor by withholding the temptation, it proves it by making
			// the wrong answer reachable and then asserting the code never went back for it.
			tc.firstRead(database)
			tc.secondRead(database)

			database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, mock.Anything).
				Return(&record.UserSession{ID: 1, UserID: 1}, nil).Maybe()
			userSessionManager.On("HasValidUserSession", mock.Anything, mock.AnythingOfType("int"), mock.AnythingOfType("int"), mock.Anything).
				Return(tc.hasSession).Maybe()

			pageRenderer.On("RenderTemplate", rr, req, "/layouts/no_menu_layout.html",
				"/auth_redirect_blocked.html", mock.Anything).Return(nil)

			handler.ServeHTTP(rr, req)

			assert.Empty(t, rr.Header().Get("Location"),
				"a withheld redirect must never become a Location: %s", tc.why)

			// The count is the assertion that separates the two rows. One read means the emitter
			// short-circuited on the floor instead of asking again; two means it asked and took
			// the newer, stricter answer. Caching the first answer would make both rows read once
			// and the second row would fail.
			database.AssertNumberOfCalls(t, "GetRedirectURIsByClientID", tc.wantReads)

			pageRenderer.AssertExpectations(t)
			ceremonyStore.AssertExpectations(t)
		})
	}
}

// A refusal whose reason the handler does not know names no message or status to answer with, so it
// is the 500 page rather than a refusal page with a guessed text.
func TestAnswerAuthorizePageRefusal_AnUnknownReasonIsA500(t *testing.T) {
	pageRenderer := handlersmocks.NewPageRenderer(t)
	req := httptest.NewRequest(http.MethodGet, "/auth/authorize", nil)
	rr := httptest.NewRecorder()
	pageRenderer.On("InternalServerError", rr, req, mock.MatchedBy(func(err error) bool {
		return err != nil && strings.Contains(err.Error(), "unknown reason")
	})).Return().Once()

	answerAuthorizePageRefusal(pageRenderer, rr, req, &authflow.AuthorizePageRefusal{})

	pageRenderer.AssertExpectations(t)
	pageRenderer.AssertNotCalled(t, "RenderTemplate", mock.Anything, mock.Anything, mock.Anything, mock.Anything,
		mock.Anything)
}

// response_mode=form_post to a redirect URI no form can post to is answered 400 on the page, never
// by redirect, since the answer would go to the same unreachable form (#121). The page names the
// modes the request may use: an implicit request may not use the query (#231), so its page names the
// fragment alone. The mocks are strict and nothing past the address check has an expectation, so a
// request let through to the client load fails the case.
func TestHandleAuthorizeGet_FormPostToAPrivateUseSchemeIsAnsweredOnThePage(t *testing.T) {
	for responseType, key := range map[string]string{
		"code":           "auth_error.form_post_unreachable.code.message",
		"token":          "auth_error.form_post_unreachable.implicit.message",
		"id_token token": "auth_error.form_post_unreachable.implicit.message",
	} {
		t.Run(responseType, func(t *testing.T) {
			pageRenderer := handlersmocks.NewPageRenderer(t)
			authorizeValidator := handlersmocks.NewAuthorizeValidator(t)
			handler := buildAuthorizeGet(authorizeGetDeps{
				pageRenderer:       pageRenderer,
				ceremonyStore:      handlersmocks.NewCeremonyStore(t),
				userSessionManager: handlersmocks.NewUserSessionManager(t),
				database:           datamocks.NewDatabase(t),
				authorizeValidator: authorizeValidator,
				auditLogger:        handlersmocks.NewAuditLogger(t),
				permissionChecker:  handlersmocks.NewPermissionChecker(t),
				tokenParser:        handlersmocks.NewTokenParser(t),
			})

			query := url.Values{
				"client_id": {"test-client"}, "redirect_uri": {"myapp://callback"}, "response_type": {responseType},
				"scope": {"openid"}, "nonce": {"n"}, "response_mode": {"form_post"},
			}
			req := httptest.NewRequest(http.MethodGet, "/authorize?"+query.Encode(), nil)
			req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`}))
			rr := httptest.NewRecorder()

			authorizeValidator.On("ValidateClientAndRedirectURI", mock.Anything, mock.Anything).Return(nil).Once()
			pageRenderer.On("RenderTemplate", rr, req, "/layouts/no_menu_layout.html", "/auth_error.html", mock.MatchedBy(func(data map[string]interface{}) bool {
				return data["error"] == i18n.T(req.Context(), key) && data["_httpStatus"] == http.StatusBadRequest
			})).Return(nil).Once()

			handler.ServeHTTP(rr, req)

			assert.Empty(t, rr.Result().Header.Get("Location"))
		})
	}
}

// A refusal page that cannot be rendered is the 500 page carrying the render's failure.
func TestRenderAuthorizeRefusal_ARenderFailureIsA500(t *testing.T) {
	pageRenderer := handlersmocks.NewPageRenderer(t)
	req := httptest.NewRequest(http.MethodGet, "/auth/authorize", nil)
	rr := httptest.NewRecorder()
	renderErr := errors.New("template exploded")
	pageRenderer.On("RenderTemplate", rr, req, "/layouts/no_menu_layout.html", "/auth_error.html", mock.Anything).
		Return(renderErr).Once()
	pageRenderer.On("InternalServerError", rr, req, renderErr).Return().Once()

	renderAuthorizeRefusal(pageRenderer, rr, req, "refused", http.StatusBadRequest)

	pageRenderer.AssertExpectations(t)
}

// TestHandleAuthorizeGet_RememberBrowserMaxDays pins decision 6 and decision 7 of #1168 at
// GET /auth/authorize: RememberBrowserMaxDays is frozen once after validation succeeds, before
// interactive or silent handling, from trusted server configuration (IsCookieSecure, never
// untrusted forwarding headers), and stays 0 for deferred errors and excluded requests.
func TestHandleAuthorizeGet_RememberBrowserMaxDays(t *testing.T) {
	testCases := []struct {
		name               string
		cookieSecure       bool
		forwardedProto     string
		query              string
		settings           *record.Settings
		client             *record.Client
		validationErr      error
		withValidSession   bool
		wantMaxDays        int
		wantTargetACR      string
		wantNextStep       string
		wantDeferredErrCod string
	}{
		{
			name:         "eligible HTTPS interactive login freezes configured lifetime",
			cookieSecure: true,
			query:        "client_id=test-client&redirect_uri=https://example.com&response_type=code&scope=openid",
			settings:     &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`, RememberBrowserEnabled: true, RememberBrowserLifetimeDays: 30},
			client: &record.Client{
				ID: 1, ClientIdentifier: "test-client", Enabled: true,
				AuthorizationCodeEnabled: true, DefaultACRLevel: record.ACRLevel2Optional,
				AllowRememberedBrowser: true,
			},
			wantMaxDays:   30,
			wantTargetACR: record.ACRLevel2Optional.String(),
			wantNextStep:  "/auth/level1",
		},
		{
			name:             "eligible HTTPS SSO request freezes configured lifetime",
			cookieSecure:     true,
			query:            "client_id=test-client&redirect_uri=https://example.com&response_type=code&scope=openid",
			settings:         &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`, RememberBrowserEnabled: true, RememberBrowserLifetimeDays: 45},
			withValidSession: true,
			client: &record.Client{
				ID: 1, ClientIdentifier: "test-client", Enabled: true,
				AuthorizationCodeEnabled: true, DefaultACRLevel: record.ACRLevel2Optional,
				AllowRememberedBrowser: true,
			},
			wantMaxDays:   45,
			wantTargetACR: record.ACRLevel2Optional.String(),
			wantNextStep:  "/auth/level1completed",
		},
		{
			name:             "eligible HTTPS prompt=none freezes configured lifetime before silent handling",
			cookieSecure:     true,
			query:            "client_id=test-client&redirect_uri=https://example.com&response_type=code&scope=openid&prompt=none",
			settings:         &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`, RememberBrowserEnabled: true, RememberBrowserLifetimeDays: 14},
			withValidSession: true,
			client: &record.Client{
				ID: 1, ClientIdentifier: "test-client", Enabled: true,
				AuthorizationCodeEnabled: true, DefaultACRLevel: record.ACRLevel2Optional,
				AllowRememberedBrowser: true,
			},
			wantMaxDays:   14,
			wantTargetACR: record.ACRLevel2Optional.String(),
			wantNextStep:  "/auth/issue",
		},
		{
			name:           "HTTP deployment ignores untrusted X-Forwarded-Proto: https and freezes 0",
			cookieSecure:   false,
			forwardedProto: "https",
			query:          "client_id=test-client&redirect_uri=https://example.com&response_type=code&scope=openid",
			settings:       &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`, RememberBrowserEnabled: true, RememberBrowserLifetimeDays: 30},
			client: &record.Client{
				ID: 1, ClientIdentifier: "test-client", Enabled: true,
				AuthorizationCodeEnabled: true, DefaultACRLevel: record.ACRLevel2Optional,
				AllowRememberedBrowser: true,
			},
			wantMaxDays:   0,
			wantTargetACR: record.ACRLevel2Optional.String(),
			wantNextStep:  "/auth/level1",
		},
		{
			name:          "deferred validation error parks error with RememberBrowserMaxDays 0",
			cookieSecure:  true,
			query:         "client_id=test-client&redirect_uri=https://example.com&response_type=code&scope=openid",
			settings:      &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`, RememberBrowserEnabled: true, RememberBrowserLifetimeDays: 30},
			validationErr: oauth.NewErrorDetailWithHTTPStatus("invalid_scope", "unknown scope", http.StatusBadRequest),
			client: &record.Client{
				ID: 1, ClientIdentifier: "test-client", Enabled: true,
				AuthorizationCodeEnabled: true, DefaultACRLevel: record.ACRLevel2Optional,
				AllowRememberedBrowser: true,
			},
			wantMaxDays:        0,
			wantTargetACR:      "",
			wantNextStep:       "/auth/level1",
			wantDeferredErrCod: "invalid_scope",
		},
		{
			name:         "explicit level2_optional after level1 vetoes ceiling to 0",
			cookieSecure: true,
			query:        "client_id=test-client&redirect_uri=https://example.com&response_type=code&scope=openid&acr_values=urn:goiabada:level1+urn:goiabada:level2_optional",
			settings:     &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`, RememberBrowserEnabled: true, RememberBrowserLifetimeDays: 30},
			client: &record.Client{
				ID: 1, ClientIdentifier: "test-client", Enabled: true,
				AuthorizationCodeEnabled: true, DefaultACRLevel: record.ACRLevel2Optional,
				AllowRememberedBrowser: true,
			},
			wantMaxDays:   0,
			wantTargetACR: record.ACRLevel2Optional.String(),
			wantNextStep:  "/auth/level1",
		},
		{
			name:         "prompt=login freezes 0",
			cookieSecure: true,
			query:        "client_id=test-client&redirect_uri=https://example.com&response_type=code&scope=openid&prompt=login",
			settings:     &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`, RememberBrowserEnabled: true, RememberBrowserLifetimeDays: 30},
			client: &record.Client{
				ID: 1, ClientIdentifier: "test-client", Enabled: true,
				AuthorizationCodeEnabled: true, DefaultACRLevel: record.ACRLevel2Optional,
				AllowRememberedBrowser: true,
			},
			wantMaxDays:   0,
			wantTargetACR: record.ACRLevel2Optional.String(),
			wantNextStep:  "/auth/level1",
		},
		{
			name:         "max_age=0 freezes 0",
			cookieSecure: true,
			query:        "client_id=test-client&redirect_uri=https://example.com&response_type=code&scope=openid&max_age=0",
			settings:     &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`, RememberBrowserEnabled: true, RememberBrowserLifetimeDays: 30},
			client: &record.Client{
				ID: 1, ClientIdentifier: "test-client", Enabled: true,
				AuthorizationCodeEnabled: true, DefaultACRLevel: record.ACRLevel2Optional,
				AllowRememberedBrowser: true,
			},
			wantMaxDays:   0,
			wantTargetACR: record.ACRLevel2Optional.String(),
			wantNextStep:  "/auth/level1",
		},
		{
			name:         "client with allowRememberedBrowser=false freezes 0",
			cookieSecure: true,
			query:        "client_id=test-client&redirect_uri=https://example.com&response_type=code&scope=openid",
			settings:     &record.Settings{SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`, RememberBrowserEnabled: true, RememberBrowserLifetimeDays: 30},
			client: &record.Client{
				ID: 1, ClientIdentifier: "test-client", Enabled: true,
				AuthorizationCodeEnabled: true, DefaultACRLevel: record.ACRLevel2Optional,
				AllowRememberedBrowser: false,
			},
			wantMaxDays:   0,
			wantTargetACR: record.ACRLevel2Optional.String(),
			wantNextStep:  "/auth/level1",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			pageRenderer := handlersmocks.NewPageRenderer(t)
			ceremonyStore := handlersmocks.NewCeremonyStore(t)
			userSessionManager := handlersmocks.NewUserSessionManager(t)
			database := datamocks.NewDatabase(t)
			if tc.wantNextStep != "/auth/issue" {
				stubRegisteredRedirectURI(database, "https://example.com")
			}
			authorizeValidator := handlersmocks.NewAuthorizeValidator(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			permissionChecker := handlersmocks.NewPermissionChecker(t)
			tokenParser := handlersmocks.NewTokenParser(t)

			handler := buildAuthorizeGet(authorizeGetDeps{
				pageRenderer:       pageRenderer,
				ceremonyStore:      ceremonyStore,
				userSessionManager: userSessionManager,
				database:           database,
				authorizeValidator: authorizeValidator,
				auditLogger:        auditLogger,
				permissionChecker:  permissionChecker,
				tokenParser:        tokenParser,
				cookieSecure:       tc.cookieSecure,
			})

			req := httptest.NewRequest(http.MethodGet, "/authorize?"+tc.query, nil)
			if tc.forwardedProto != "" {
				req.Header.Set("X-Forwarded-Proto", tc.forwardedProto)
			}
			ctx := reqctx.WithSettings(req.Context(), tc.settings)
			if tc.withValidSession {
				ctx = reqctx.WithSessionIdentifier(ctx, "sess-id-1")
			}
			req = req.WithContext(ctx)

			authorizeValidator.On("ValidateClientAndRedirectURI", mock.Anything, mock.Anything).Return(nil)
			database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(tc.client, nil)
			authorizeValidator.On("ValidateUnsupportedRequestParameters", mock.Anything).Return(nil)
			authorizeValidator.On("ValidateRequest", mock.Anything).Return(nil)
			if tc.validationErr != nil {
				authorizeValidator.On("ValidateScopes", mock.Anything, mock.Anything).Return(tc.validationErr)
			} else {
				authorizeValidator.On("ValidateScopes", mock.Anything, mock.Anything).Return(nil)
				parsedQuery, err := url.ParseQuery(tc.query)
				require.NoError(t, err)
				prompt := parsedQuery.Get("prompt")
				authorizeValidator.On("ValidatePrompt", prompt).Return(prompt, nil)
			}

			if tc.withValidSession {
				authTime := time.Date(2026, 12, 13, 11, 0, 0, 0, time.UTC)
				userSession := &record.UserSession{
					ID:                  1,
					SessionIdentifier:   "sess-id-1",
					UserID:              123,
					ACRLevel:            record.ACRLevel2Optional,
					AuthMethods:         "pwd otp",
					AuthTime:            authTime,
					AuthStateGeneration: 1,
					Level2Generation:    1,
					User: record.User{
						ID:                  123,
						Enabled:             true,
						AuthStateGeneration: 1,
						Level2Generation:    1,
						OTPEnabled:          true,
					},
				}
				database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "sess-id-1").Return(userSession, nil)
				database.On("UserSessionLoadUser", mock.Anything, mock.Anything, userSession).Return(nil)
				userSessionManager.On("HasValidUserSession", userSession, mock.AnythingOfType("int"), mock.AnythingOfType("int"), mock.Anything).Return(true)
				if tc.wantNextStep == "/auth/issue" {
					permissionChecker.On("FilterOutScopesWhereUserIsNotAuthorized", mock.Anything, "openid", &userSession.User).Return("openid", nil)
					userSessionManager.On("BumpUserSession", mock.Anything, "sess-id-1", tc.client.ID, "", record.ACRLevel(""), mock.Anything).Return(userSession, nil)
					auditLogger.On("Log", mock.Anything, audit.EventBumpedUserSession, mock.Anything).Return()
				}
			} else if !strings.Contains(tc.query, "prompt=login") {
				database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, mock.Anything).Return(nil, nil)
				database.On("UserSessionLoadUser", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
				userSessionManager.On("HasValidUserSession", mock.Anything, mock.AnythingOfType("int"), mock.AnythingOfType("int"), mock.Anything).Return(false)
			}

			var saved *ceremony.AuthContext
			ceremonyStore.On("AddAuthContext", mock.Anything, mock.Anything, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
				copyAC := *ac
				saved = &copyAC
				return true
			})).Return(nil).Once()

			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			assert.Equal(t, http.StatusFound, rr.Code)
			assertStepLocation(t, rr.Header().Get("Location"), tc.wantNextStep)
			require.NotNil(t, saved)
			assert.Equal(t, tc.wantMaxDays, saved.Request().RememberBrowserMaxDays)
			assert.Equal(t, tc.wantTargetACR, saved.Request().TargetACRLevel)
			assert.Equal(t, tc.wantDeferredErrCod, saved.Request().DeferredErrorCode)
		})
	}
}

// TestHandleAuthorizeGet_RememberBrowserTrustedPolicyInputs verifies that GET /auth/authorize
// reads method-acceptance and forced-step-up restrictions from its injected rememberbrowser
// SignInPolicy when freezing the authorization ceiling (#1172 decision 11).
func TestHandleAuthorizeGet_RememberBrowserTrustedPolicyInputs(t *testing.T) {
	noClientTOTP := rememberbrowser.DefaultTrustedInputs(true)
	noClientTOTP.Methods.ClientAcceptsTOTP = false

	forcedStepUp := rememberbrowser.DefaultTrustedInputs(true)
	forcedStepUp.ForcedStepUp = true

	testCases := []struct {
		name        string
		policy      rememberbrowser.SignInPolicy
		wantMaxDays int
	}{
		{
			name:        "HTTPS policy freezes authorization ceiling",
			policy:      rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(true)),
			wantMaxDays: 30,
		},
		{
			name:        "composed client TOTP veto freezes 0",
			policy:      rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(true)).WithRestrictions(noClientTOTP),
			wantMaxDays: 0,
		},
		{
			name:        "composed forced step-up veto freezes 0",
			policy:      rememberbrowser.NewSignInPolicy(rememberbrowser.DefaultTrustedInputs(true)).WithRestrictions(forcedStepUp),
			wantMaxDays: 0,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			pageRenderer := handlersmocks.NewPageRenderer(t)
			ceremonyStore := handlersmocks.NewCeremonyStore(t)
			userSessionManager := handlersmocks.NewUserSessionManager(t)
			database := datamocks.NewDatabase(t)
			authorizeValidator := handlersmocks.NewAuthorizeValidator(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			permissionChecker := handlersmocks.NewPermissionChecker(t)
			tokenParser := handlersmocks.NewTokenParser(t)

			policy := tc.policy
			handler := buildAuthorizeGet(authorizeGetDeps{
				pageRenderer:       pageRenderer,
				ceremonyStore:      ceremonyStore,
				userSessionManager: userSessionManager,
				database:           database,
				authorizeValidator: authorizeValidator,
				auditLogger:        auditLogger,
				permissionChecker:  permissionChecker,
				tokenParser:        tokenParser,
				rememberBrowser:    &policy,
			})

			settings := &record.Settings{
				SignInMethodsLevel1:         `["pwd"]`,
				SignInMethodsLevel2:         `["otp"]`,
				RememberBrowserEnabled:      true,
				RememberBrowserLifetimeDays: 30,
			}
			client := &record.Client{
				ID:                       1,
				ClientIdentifier:         "test-client",
				Enabled:                  true,
				AuthorizationCodeEnabled: true,
				DefaultACRLevel:          record.ACRLevel2Optional,
				AllowRememberedBrowser:   true,
			}

			req := httptest.NewRequest(http.MethodGet,
				"/auth/authorize?client_id=test-client&redirect_uri=https://example.com&response_type=code&scope=openid", nil)
			ctx := reqctx.WithSettings(req.Context(), settings)
			req = req.WithContext(ctx)

			authorizeValidator.On("ValidateClientAndRedirectURI", mock.Anything, mock.Anything).Return(nil).Once()
			stubRegisteredRedirectURI(database, "https://example.com")
			database.On("GetClientByClientIdentifier", mock.Anything, mock.Anything, "test-client").Return(client, nil).Once()
			database.On("GetUserSessionBySessionIdentifier", mock.Anything, mock.Anything, "").Return(nil, nil).Once()
			database.On("UserSessionLoadUser", mock.Anything, mock.Anything, mock.Anything).Return(nil).Maybe()
			userSessionManager.On("HasValidUserSession", (*record.UserSession)(nil), mock.Anything, mock.Anything, mock.Anything).Return(false).Once()
			authorizeValidator.On("ValidateUnsupportedRequestParameters", mock.Anything).Return(nil).Once()
			authorizeValidator.On("ValidateRequest", mock.Anything).Return(nil).Once()
			authorizeValidator.On("ValidateScopes", mock.Anything, "openid").Return(nil).Once()
			authorizeValidator.On("ValidatePrompt", "").Return("", nil).Once()

			var saved *ceremony.AuthContext
			ceremonyStore.On("AddAuthContext", mock.Anything, mock.Anything, mock.MatchedBy(func(ac *ceremony.AuthContext) bool {
				copyAC := *ac
				saved = &copyAC
				return true
			})).Return(nil).Once()

			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			assert.Equal(t, http.StatusFound, rr.Code)
			require.NotNil(t, saved)
			assert.Equal(t, tc.wantMaxDays, saved.Request().RememberBrowserMaxDays)
			assert.Equal(t, record.ACRLevel2Optional.String(), saved.Request().TargetACRLevel)
		})
	}
}
