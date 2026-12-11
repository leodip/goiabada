package server

import (
	"fmt"
	"net/http"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/handlers"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/accounthandlers"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminclienthandlers"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/admingrouphandlers"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminlegaldocumenthandlers"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminresourcehandlers"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminrolehandlers"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminsettingshandlers"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminuserhandlers"
	"github.com/leodip/goiabada/adminconsole/internal/middleware"
	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/inputvalidation"
	"github.com/leodip/goiabada/core/routing"
)

// initRoutes mounts the application's routes on root, and returns the not-found page as a
// signed-in user is shown it, behind SessionHandler and the page language, for the static branch to
// answer a directory with (serveStaticFiles).
func (s *Server) initRoutes(root *routing.Router) http.Handler {
	// The console's own base URL, which every redirect is built from, handed to each handler that
	// redirects as it is built (#441).
	baseURL := s.cfg.AdminConsole.BaseURL

	// Prefer internal base URL for in-cluster communication
	authBase := s.cfg.AuthServer.GetEffectiveBaseURL()

	// Initialize all the service dependencies
	apiClient := apiclient.NewAuthServerClient(authBase, s.rootCAs, s.upstream)

	// The HTTP client and the token client are main's, the same pair the session token source
	// was built on, so the sign-in's exchange, the refresh and the client-credentials grant are one
	// client with one token URL, and the JWKS fetch shares its HTTP client (#441).
	tokenParser := oauthclient.NewJWKSTokenParser(authBase, s.authServerHTTPClient, s.upstream, builtin.AdminConsoleClientIdentifier, middleware.SettingsReader{})
	tokenClient := s.tokenClient

	identifierValidator := inputvalidation.NewIdentifierValidator()

	httpHelper := render.New(s.templateFS, s.staticFS)
	if s.releaseChecker != nil {
		httpHelper = httpHelper.WithReleaseChecker(s.releaseChecker)
	}
	authHelper := oauthclient.NewAuthHelper(s.sessionStore, baseURL, s.cfg.AuthServer.BaseURL, reqctx.SafeModeFrom)

	// Initialize middleware
	middlewareJWT := middleware.NewJWT(
		s.sessionStore,
		s.sessionStore,
		builtin.AdminConsoleSessionName,
		tokenParser,
		tokenClient,
		authHelper,
		httpHelper,
		baseURL,
		builtin.AdminConsoleClientIdentifier,
	)
	jwtSessionHandler := middlewareJWT.SessionHandler()
	requiresAdminScope := middlewareJWT.RequiresScope([]string{fmt.Sprintf("%v:%v", builtin.AuthServerResourceIdentifier, builtin.ManagePermissionIdentifier)})
	accountScopes := []string{fmt.Sprintf("%v:%v", builtin.AuthServerResourceIdentifier, builtin.ManageAccountPermissionIdentifier)}
	requiresAccountScope := middlewareJWT.RequiresScope(accountScopes)
	// The user's page language sits inside each authenticated chain right after
	// SessionHandler, which says whether anyone is signed in. It reads the session's
	// copy of the choice, which the sign-in and the profile page write, and draws the
	// page in it over ?ui_locales and the browser; on Automatic the language the
	// locale middleware resolved stands (#631 decisions 2, 4 and 7).
	pageLanguage := middleware.PageLanguage(s.sessionStore, builtin.AdminConsoleSessionName)
	// Safe mode sits beside it, for the same reason, and before the scope check, whose sign-in asks
	// for safe mode when the request is in it (#816 decision 2).
	safeMode := middleware.SafeMode(s.sessionStore, builtin.AdminConsoleSessionName, httpHelper)

	// Define middleware combinations
	baseAuth := []func(http.Handler) http.Handler{
		jwtSessionHandler,
		pageLanguage,
		safeMode,
	}

	accountAuth := []func(http.Handler) http.Handler{
		jwtSessionHandler,
		pageLanguage,
		safeMode,
		requiresAccountScope,
	}

	adminAuth := []func(http.Handler) http.Handler{
		jwtSessionHandler,
		pageLanguage,
		safeMode,
		requiresAdminScope,
	}

	// Base routes
	//
	// The not-found page is drawn in a signed-in user's page language, over ?ui_locales, wherever it
	// answers (decisions 4 and 7). Each group under root answers it behind its own chain, which
	// holds the page language already, so root's own handler is the plain page they inherit; the
	// second call then puts baseAuth in front of it for a path under no group alone, replacing what
	// the first set there.
	notFound := handlers.HandleNotFoundGet(httpHelper)
	root.NotFound(notFound)
	root.With(baseAuth...).NotFound(notFound)
	root.With(baseAuth...).Get("/", handlers.HandleIndexGet(authHelper, httpHelper, s.sessionStore, s.cfg.AuthServer.BaseURL))
	// /unauthorized is reached by authenticated-but-forbidden users via the
	// redirect in middleware_jwt's RequiresScope path. Wrapping it through
	// baseAuth lets the page language apply so the page renders in the
	// user's chosen language. baseAuth tolerates missing-permission
	// cases — the whole point of this page is that the user is
	// authenticated but not authorized.
	root.With(baseAuth...).Get("/unauthorized", handlers.HandleUnauthorizedGet(httpHelper))

	// Auth routes
	root.With(baseAuth...).Route("/auth", func(r *routing.Router) {
		// The callback is registered for every method and dispatched here, so that the router never
		// writes its own 405 on this path, which would name GET in Allow beside POST once a GET route
		// existed. A browser that reaches the callback by GET -- a bookmark, the history, a pasted
		// address -- and a request by any other method but POST get the sign-in error page at 405
		// with Allow: POST, rather than the empty body the POST-only registration answered them
		// with (#632 item 3).
		callbackPost := handlers.HandleAuthCallbackPost(httpHelper, s.sessionStore, tokenParser, tokenClient, apiClient)
		callbackWrongMethod := handlers.HandleAuthCallbackWrongMethod(httpHelper)
		r.HandleFunc("/callback", func(w http.ResponseWriter, req *http.Request) {
			if req.Method == http.MethodPost {
				callbackPost(w, req)
				return
			}
			callbackWrongMethod(w, req)
		})
		// The confirmation page is the GET the menu's link arrives at; the issuer-change redirect
		// arrives with its tokens already cleared and is sent home. The POST answers the page,
		// and the sessions pages' script submits it directly, and it is the only one of the two
		// that can end a session, which is what brings it under the origin check (#411).
		r.Get("/logout", accounthandlers.HandleLogoutConfirmGet(httpHelper, baseURL))
		r.Post("/logout", accounthandlers.HandleLogoutPost(httpHelper, s.sessionStore, apiClient, baseURL))
		r.Get("/session-ended", handlers.HandleSessionEndedGet(httpHelper, s.sessionStore))
	})

	// The page a deletion of the user's own account lands on, once the console's session is gone. It
	// is the same page for anyone, so it sits outside the account pages' sign-in, which would send
	// a visitor with no session to sign in to an account that no longer exists (#783 decision 8).
	root.With(baseAuth...).Get("/account/deleted", accounthandlers.HandleAccountDeletedGet(httpHelper))

	// Account routes
	root.Route("/account", func(r *routing.Router) {
		r.Use(accountAuth...)

		r.Get("/", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, baseURL+"/account/profile", http.StatusFound)
		})
		r.Get("/profile", accounthandlers.HandleProfileGet(httpHelper, s.sessionStore, apiClient))
		r.Post("/profile", accounthandlers.HandleProfilePost(httpHelper, s.sessionStore, apiClient, baseURL))
		r.Get("/email", accounthandlers.HandleEmailGet(httpHelper, s.sessionStore, apiClient))
		r.Post("/email", accounthandlers.HandleEmailPost(httpHelper, apiClient, baseURL))
		r.Post("/email-cancel-pending", accounthandlers.HandleEmailPendingCancelPost(httpHelper, s.sessionStore, apiClient, baseURL))
		r.Get("/email-verification", accounthandlers.HandleEmailVerificationGet(httpHelper, s.sessionStore, apiClient))
		r.Post("/email-send-verification", accounthandlers.HandleEmailSendVerificationPost(httpHelper, apiClient))
		r.Post("/email-verification", accounthandlers.HandleEmailVerificationPost(httpHelper, s.sessionStore, apiClient, baseURL))
		r.Get("/address", accounthandlers.HandleAddressGet(httpHelper, s.sessionStore, apiClient))
		r.Post("/address", accounthandlers.HandleAddressPost(httpHelper, s.sessionStore, apiClient, baseURL))
		r.Get("/phone", accounthandlers.HandlePhoneGet(httpHelper, s.sessionStore, apiClient))
		r.Post("/phone", accounthandlers.HandlePhonePost(httpHelper, s.sessionStore, apiClient, baseURL))
		r.Get("/change-password", accounthandlers.HandleChangePasswordGet(httpHelper, s.sessionStore, apiClient))
		r.Post("/change-password", accounthandlers.HandleChangePasswordPost(httpHelper, s.sessionStore, apiClient, baseURL))
		r.Get("/otp", accounthandlers.HandleOTPGet(httpHelper, apiClient))
		r.Post("/otp", accounthandlers.HandleOTPPost(httpHelper, apiClient, baseURL))
		r.Get("/applications", accounthandlers.HandleApplicationsGet(httpHelper, apiClient))
		r.Post("/applications", accounthandlers.HandleApplicationsDisconnectPost(httpHelper, apiClient))
		r.Get("/legal-documents", accounthandlers.HandleLegalDocumentsGet(httpHelper, apiClient))
		r.Get("/sessions", accounthandlers.HandleSessionsGet(httpHelper, apiClient))
		r.Post("/sessions", accounthandlers.HandleSessionsEndSessionPost(httpHelper, apiClient))
		// Your data's download sends a sign-in too old or too weak for it through the account
		// pages' own sign-in again, asking for what that sign-in asks for (#782 decision 1).
		r.Get("/data", accounthandlers.HandleDataGet(httpHelper))
		r.Post("/data", accounthandlers.HandleDataPost(httpHelper, apiClient, authHelper,
			middlewareJWT.SignInScope(accountScopes), baseURL))
		r.Get("/delete", accounthandlers.HandleDeleteAccountGet(httpHelper, apiClient))
		r.Post("/delete", accounthandlers.HandleDeleteAccountPost(httpHelper, s.sessionStore, apiClient, baseURL))

		// Profile picture page and API routes
		r.Get("/picture", accounthandlers.HandlePictureGet(httpHelper, apiClient))
		r.Post("/picture", accounthandlers.HandleProfilePicturePost(httpHelper, apiClient))
		r.Delete("/picture", accounthandlers.HandleProfilePictureDelete(httpHelper, apiClient))
	})

	// Admin routes
	root.Route("/admin", func(r *routing.Router) {
		r.Use(adminAuth...)

		r.Get("/get-permissions", handlers.HandleAdminGetPermissionsGet(httpHelper, apiClient))

		// Client routes
		r.Get("/clients", adminclienthandlers.HandleListGet(httpHelper, apiClient))
		r.Get("/clients/{clientId}/settings", adminclienthandlers.HandleSettingsGet(httpHelper, s.sessionStore, apiClient))
		r.Post("/clients/{clientId}/settings", adminclienthandlers.HandleSettingsPost(httpHelper, s.sessionStore, apiClient, s.settingsCache, baseURL))
		r.Get("/clients/{clientId}/tokens", adminclienthandlers.HandleTokensGet(httpHelper, s.sessionStore, apiClient))
		r.Post("/clients/{clientId}/tokens", adminclienthandlers.HandleTokensPost(httpHelper, s.sessionStore, apiClient, baseURL))
		r.Get("/clients/{clientId}/authentication", adminclienthandlers.HandleAuthenticationGet(httpHelper, s.sessionStore, apiClient))
		r.Post("/clients/{clientId}/authentication", adminclienthandlers.HandleAuthenticationPost(httpHelper, s.sessionStore, apiClient, baseURL))
		r.Get("/clients/{clientId}/oauth2-flows", adminclienthandlers.HandleOAuth2FlowsGet(httpHelper, s.sessionStore, apiClient))
		r.Post("/clients/{clientId}/oauth2-flows", adminclienthandlers.HandleOAuth2FlowsPost(httpHelper, s.sessionStore, apiClient, baseURL))
		r.Get("/clients/{clientId}/redirect-uris", adminclienthandlers.HandleRedirectURIsGet(httpHelper, s.sessionStore, apiClient))
		r.Post("/clients/{clientId}/redirect-uris", adminclienthandlers.HandleRedirectURIsPost(httpHelper, s.sessionStore, apiClient))
		r.Get("/clients/{clientId}/sign-out-redirect-uris", adminclienthandlers.HandleSignOutRedirectURIsGet(httpHelper, s.sessionStore, apiClient))
		r.Post("/clients/{clientId}/sign-out-redirect-uris", adminclienthandlers.HandleSignOutRedirectURIsPost(httpHelper, s.sessionStore, apiClient))
		r.Get("/clients/{clientId}/backchannel-logout", adminclienthandlers.HandleBackchannelLogoutGet(httpHelper, s.sessionStore, apiClient))
		r.Post("/clients/{clientId}/backchannel-logout", adminclienthandlers.HandleBackchannelLogoutPost(httpHelper, s.sessionStore, apiClient, baseURL))
		r.Get("/clients/{clientId}/web-origins", adminclienthandlers.HandleWebOriginsGet(httpHelper, s.sessionStore, apiClient))
		r.Post("/clients/{clientId}/web-origins", adminclienthandlers.HandleWebOriginsPost(httpHelper, s.sessionStore, apiClient))
		r.Get("/clients/{clientId}/user-sessions", adminclienthandlers.HandleUserSessionsGet(httpHelper, apiClient))
		r.Post("/clients/{clientId}/user-sessions/delete", adminclienthandlers.HandleUserSessionsPost(httpHelper, apiClient))
		r.Get("/clients/{clientId}/permissions", adminclienthandlers.HandlePermissionsGet(httpHelper, s.sessionStore, apiClient))
		r.Post("/clients/{clientId}/permissions", adminclienthandlers.HandlePermissionsPost(httpHelper, s.sessionStore, apiClient))
		r.Get("/clients/{clientId}/roles", adminclienthandlers.HandleRolesGet(httpHelper, s.sessionStore, apiClient))
		r.Post("/clients/{clientId}/roles", adminclienthandlers.HandleRolesPost(httpHelper, s.sessionStore, apiClient))
		r.Get("/clients/{clientId}/introspection", adminclienthandlers.HandleIntrospectionGet(httpHelper, s.sessionStore, apiClient))
		r.Post("/clients/{clientId}/introspection", adminclienthandlers.HandleIntrospectionPost(httpHelper, s.sessionStore, apiClient))
		r.Get("/clients/{clientId}/legal-documents", adminclienthandlers.HandleLegalDocumentsGet(httpHelper, apiClient))
		r.Get("/clients/generate-new-secret", adminclienthandlers.HandleGenerateNewSecretGet(httpHelper))
		r.Get("/clients/{clientId}/delete", adminclienthandlers.HandleDeleteGet(httpHelper, apiClient))
		r.Post("/clients/{clientId}/delete", adminclienthandlers.HandleDeletePost(httpHelper, apiClient, baseURL))
		r.Get("/clients/{clientId}/logo", adminclienthandlers.HandleLogoGet(httpHelper, apiClient))
		r.Post("/clients/{clientId}/logo", adminclienthandlers.HandleLogoPost(httpHelper, apiClient))
		r.Delete("/clients/{clientId}/logo", adminclienthandlers.HandleLogoDelete(httpHelper, apiClient))
		r.Get("/clients/new", adminclienthandlers.HandleNewGet(httpHelper))
		r.Post("/clients/new", adminclienthandlers.HandleNewPost(httpHelper, apiClient, baseURL))

		// Resource routes
		r.Get("/resources", adminresourcehandlers.HandleListGet(httpHelper, apiClient))
		r.Get("/resources/{resourceId}/settings", adminresourcehandlers.HandleSettingsGet(httpHelper, s.sessionStore, apiClient))
		r.Post("/resources/{resourceId}/settings", adminresourcehandlers.HandleSettingsPost(httpHelper, s.sessionStore, apiClient, baseURL))
		r.Get("/resources/{resourceId}/permissions", adminresourcehandlers.HandlePermissionsGet(httpHelper, s.sessionStore, apiClient))
		r.Post("/resources/{resourceId}/permissions", adminresourcehandlers.HandlePermissionsPost(httpHelper, s.sessionStore, apiClient))
		r.Post("/resources/validate-permission", adminresourcehandlers.HandleValidatePermissionPost(httpHelper, identifierValidator))
		r.Get("/resources/{resourceId}/users-with-permission", adminresourcehandlers.HandleUsersWithPermissionGet(httpHelper, apiClient))
		r.Post("/resources/{resourceId}/users-with-permission/remove/{userId}/{permissionId}", adminresourcehandlers.HandleUsersWithPermissionRemovePermissionPost(httpHelper, apiClient))
		r.Get("/resources/{resourceId}/users-with-permission/add/{permissionId}", adminresourcehandlers.HandleUsersWithPermissionAddGet(httpHelper, apiClient))
		r.Post("/resources/{resourceId}/users-with-permission/add/{userId}/{permissionId}", adminresourcehandlers.HandleUsersWithPermissionAddPermissionPost(httpHelper, apiClient))
		r.Get("/resources/{resourceId}/users-with-permission/search/{permissionId}", adminresourcehandlers.HandleUsersWithPermissionSearchGet(httpHelper, apiClient))
		r.Get("/resources/{resourceId}/groups-with-permission", adminresourcehandlers.HandleGroupsWithPermissionGet(httpHelper, apiClient))
		r.Post("/resources/{resourceId}/groups-with-permission/add/{groupId}/{permissionId}", adminresourcehandlers.HandleGroupsWithPermissionAddPermissionPost(httpHelper, apiClient))
		r.Post("/resources/{resourceId}/groups-with-permission/remove/{groupId}/{permissionId}", adminresourcehandlers.HandleGroupsWithPermissionRemovePermissionPost(httpHelper, apiClient))
		r.Get("/resources/{resourceId}/roles-with-permission", adminresourcehandlers.HandleRolesWithPermissionGet(httpHelper, apiClient))
		r.Get("/resources/{resourceId}/delete", adminresourcehandlers.HandleDeleteGet(httpHelper, apiClient))
		r.Post("/resources/{resourceId}/delete", adminresourcehandlers.HandleDeletePost(httpHelper, apiClient, baseURL))
		r.Get("/resources/new", adminresourcehandlers.HandleNewGet(httpHelper))
		r.Post("/resources/new", adminresourcehandlers.HandleNewPost(httpHelper, apiClient, baseURL))

		// Group routes
		r.Get("/groups", admingrouphandlers.HandleListGet(httpHelper, apiClient))
		r.Get("/groups/{groupId}/settings", admingrouphandlers.HandleSettingsGet(httpHelper, s.sessionStore, apiClient))
		r.Get("/groups/{groupId}/attributes", admingrouphandlers.HandleAttributesGet(httpHelper, apiClient))
		r.Get("/groups/{groupId}/attributes/add", admingrouphandlers.HandleAttributesAddGet(httpHelper, apiClient))
		r.Post("/groups/{groupId}/attributes/add", admingrouphandlers.HandleAttributesAddPost(httpHelper, apiClient))
		r.Get("/groups/{groupId}/attributes/edit/{attributeId}", admingrouphandlers.HandleAttributesEditGet(httpHelper, apiClient))
		r.Post("/groups/{groupId}/attributes/edit/{attributeId}", admingrouphandlers.HandleAttributesEditPost(httpHelper, apiClient))
		r.Post("/groups/{groupId}/attributes/remove/{attributeId}", admingrouphandlers.HandleAttributesRemovePost(httpHelper, apiClient))
		r.Post("/groups/{groupId}/settings", admingrouphandlers.HandleSettingsPost(httpHelper, s.sessionStore, apiClient, baseURL))
		r.Get("/groups/{groupId}/members", admingrouphandlers.HandleMembersGet(httpHelper, apiClient))
		r.Get("/groups/{groupId}/members/add", admingrouphandlers.HandleMembersAddGet(httpHelper, apiClient))
		r.Post("/groups/{groupId}/members/add", admingrouphandlers.HandleMembersAddPost(httpHelper, apiClient))
		r.Post("/groups/{groupId}/members/remove/{userId}", admingrouphandlers.HandleMembersRemoveUserPost(httpHelper, apiClient))
		r.Get("/groups/{groupId}/members/search", admingrouphandlers.HandleMembersSearchGet(httpHelper, apiClient))
		r.Get("/groups/{groupId}/permissions", admingrouphandlers.HandlePermissionsGet(httpHelper, s.sessionStore, apiClient))
		r.Post("/groups/{groupId}/permissions", admingrouphandlers.HandlePermissionsPost(httpHelper, s.sessionStore, apiClient))
		r.Get("/groups/{groupId}/roles", admingrouphandlers.HandleRolesGet(httpHelper, s.sessionStore, apiClient))
		r.Post("/groups/{groupId}/roles", admingrouphandlers.HandleRolesPost(httpHelper, s.sessionStore, apiClient))
		r.Get("/groups/{groupId}/delete", admingrouphandlers.HandleDeleteGet(httpHelper, apiClient))
		r.Post("/groups/{groupId}/delete", admingrouphandlers.HandleDeletePost(httpHelper, apiClient, baseURL))
		r.Get("/groups/new", admingrouphandlers.HandleNewGet(httpHelper))
		r.Post("/groups/new", admingrouphandlers.HandleNewPost(httpHelper, apiClient, baseURL))

		// Role routes
		r.Get("/roles", adminrolehandlers.HandleListGet(httpHelper, apiClient))
		r.Get("/roles/new", adminrolehandlers.HandleNewGet(httpHelper))
		r.Post("/roles/new", adminrolehandlers.HandleNewPost(httpHelper, s.sessionStore, apiClient, baseURL))
		r.Get("/roles/{roleId}/details", adminrolehandlers.HandleDetailsGet(httpHelper, s.sessionStore, apiClient))
		r.Post("/roles/{roleId}/details", adminrolehandlers.HandleDetailsPost(httpHelper, s.sessionStore, apiClient, baseURL))
		r.Get("/roles/{roleId}/permissions", adminrolehandlers.HandlePermissionsGet(httpHelper, s.sessionStore, apiClient))
		r.Post("/roles/{roleId}/permissions", adminrolehandlers.HandlePermissionsPost(httpHelper, s.sessionStore))
		r.Get("/roles/{roleId}/permissions/confirm", adminrolehandlers.HandlePermissionsConfirmGet(httpHelper, s.sessionStore, apiClient, baseURL))
		r.Post("/roles/{roleId}/permissions/confirm", adminrolehandlers.HandlePermissionsConfirmPost(httpHelper, s.sessionStore, apiClient, baseURL))
		r.Get("/roles/{roleId}/users", adminrolehandlers.HandleUsersGet(httpHelper, apiClient))
		r.Get("/roles/{roleId}/users/add", adminrolehandlers.HandleUsersAddGet(httpHelper, apiClient))
		r.Post("/roles/{roleId}/users/add", adminrolehandlers.HandleUsersAddPost(httpHelper, apiClient))
		r.Post("/roles/{roleId}/users/remove/{userId}", adminrolehandlers.HandleUsersRemovePost(httpHelper, apiClient))
		r.Get("/roles/{roleId}/users/search", adminrolehandlers.HandleUsersSearchGet(httpHelper, apiClient))
		r.Get("/roles/{roleId}/groups", adminrolehandlers.HandleGroupsGet(httpHelper, apiClient))
		r.Get("/roles/{roleId}/groups/add", adminrolehandlers.HandleGroupsAddGet(httpHelper, apiClient))
		r.Post("/roles/{roleId}/groups/add", adminrolehandlers.HandleGroupsAddPost(httpHelper, apiClient))
		r.Post("/roles/{roleId}/groups/remove/{groupId}", adminrolehandlers.HandleGroupsRemovePost(httpHelper, apiClient))
		r.Get("/roles/{roleId}/groups/search", adminrolehandlers.HandleGroupsSearchGet(httpHelper, apiClient))
		r.Get("/roles/{roleId}/clients", adminrolehandlers.HandleClientsGet(httpHelper, apiClient))
		r.Get("/roles/{roleId}/clients/add", adminrolehandlers.HandleClientsAddGet(httpHelper, apiClient))
		r.Post("/roles/{roleId}/clients/add", adminrolehandlers.HandleClientsAddPost(httpHelper, apiClient))
		r.Post("/roles/{roleId}/clients/remove/{clientId}", adminrolehandlers.HandleClientsRemovePost(httpHelper, apiClient))
		r.Get("/roles/{roleId}/clients/search", adminrolehandlers.HandleClientsSearchGet(httpHelper, apiClient))
		r.Get("/roles/{roleId}/delete", adminrolehandlers.HandleDeleteGet(httpHelper, apiClient))
		r.Post("/roles/{roleId}/delete", adminrolehandlers.HandleDeletePost(httpHelper, apiClient, baseURL))

		// Legal document routes (#622): a document is drafted beside the auth server's preview,
		// published as numbered versions, and retired, restored, or deleted when never published.
		r.Get("/legal-documents", adminlegaldocumenthandlers.HandleListGet(httpHelper, apiClient))
		r.Get("/legal-documents/new", adminlegaldocumenthandlers.HandleNewGet(httpHelper))
		r.Post("/legal-documents/new", adminlegaldocumenthandlers.HandleNewPost(httpHelper, apiClient, baseURL))
		r.Post("/legal-documents/preview", adminlegaldocumenthandlers.HandlePreviewPost(httpHelper, apiClient))
		r.Get("/legal-documents/{legalDocumentId}/draft", adminlegaldocumenthandlers.HandleDraftGet(httpHelper, s.sessionStore, apiClient))
		r.Post("/legal-documents/{legalDocumentId}/draft", adminlegaldocumenthandlers.HandleDraftPost(httpHelper, s.sessionStore, apiClient, baseURL))
		r.Get("/legal-documents/{legalDocumentId}/apps", adminlegaldocumenthandlers.HandleAppsGet(httpHelper, s.sessionStore, apiClient))
		r.Post("/legal-documents/{legalDocumentId}/apps", adminlegaldocumenthandlers.HandleAppsPost(httpHelper, s.sessionStore, apiClient, baseURL))
		r.Post("/legal-documents/{legalDocumentId}/publish", adminlegaldocumenthandlers.HandlePublishPost(httpHelper, s.sessionStore, apiClient, baseURL))
		r.Get("/legal-documents/{legalDocumentId}/versions", adminlegaldocumenthandlers.HandleVersionsGet(httpHelper, s.sessionStore, apiClient))
		r.Get("/legal-documents/{legalDocumentId}/versions/{version}", adminlegaldocumenthandlers.HandleVersionGet(httpHelper, apiClient))
		r.Post("/legal-documents/{legalDocumentId}/retire", adminlegaldocumenthandlers.HandleRetirePost(httpHelper, s.sessionStore, apiClient, baseURL))
		r.Post("/legal-documents/{legalDocumentId}/restore", adminlegaldocumenthandlers.HandleRestorePost(httpHelper, s.sessionStore, apiClient, baseURL))
		r.Get("/legal-documents/{legalDocumentId}/delete", adminlegaldocumenthandlers.HandleDeleteGet(httpHelper, apiClient))
		r.Post("/legal-documents/{legalDocumentId}/delete", adminlegaldocumenthandlers.HandleDeletePost(httpHelper, apiClient, baseURL))

		// User routes
		r.Get("/users", adminuserhandlers.HandleListGet(httpHelper, apiClient))
		r.Get("/users/{userId}/details", adminuserhandlers.HandleDetailsGet(httpHelper, s.sessionStore, apiClient))
		r.Post("/users/{userId}/details", adminuserhandlers.HandleDetailsPost(httpHelper, s.sessionStore, apiClient, baseURL))
		r.Get("/users/{userId}/profile", adminuserhandlers.HandleProfileGet(httpHelper, s.sessionStore, apiClient))
		r.Post("/users/{userId}/profile", adminuserhandlers.HandleProfilePost(httpHelper, s.sessionStore, apiClient, baseURL))
		r.Get("/users/{userId}/email", adminuserhandlers.HandleEmailGet(httpHelper, s.sessionStore, apiClient))
		r.Post("/users/{userId}/email", adminuserhandlers.HandleEmailPost(httpHelper, s.sessionStore, apiClient, baseURL))
		r.Get("/users/{userId}/phone", adminuserhandlers.HandlePhoneGet(httpHelper, s.sessionStore, apiClient))
		r.Post("/users/{userId}/phone", adminuserhandlers.HandlePhonePost(httpHelper, s.sessionStore, apiClient, baseURL))
		r.Get("/users/{userId}/address", adminuserhandlers.HandleAddressGet(httpHelper, s.sessionStore, apiClient))
		r.Post("/users/{userId}/address", adminuserhandlers.HandleAddressPost(httpHelper, s.sessionStore, apiClient, baseURL))
		r.Get("/users/{userId}/authentication", adminuserhandlers.HandleAuthenticationGet(httpHelper, s.sessionStore, apiClient))
		r.Post("/users/{userId}/authentication", adminuserhandlers.HandleAuthenticationPost(httpHelper, s.sessionStore, apiClient, baseURL))
		r.Get("/users/{userId}/connected-clients", adminuserhandlers.HandleConnectedClientsGet(httpHelper, apiClient))
		r.Post("/users/{userId}/connected-clients", adminuserhandlers.HandleConnectedClientsDisconnectPost(httpHelper, apiClient))
		r.Get("/users/{userId}/legal-documents", adminuserhandlers.HandleLegalDocumentsGet(httpHelper, apiClient))
		r.Post("/users/{userId}/export", adminuserhandlers.HandleExportPost(httpHelper, apiClient))
		r.Get("/users/{userId}/sessions", adminuserhandlers.HandleSessionsGet(httpHelper, apiClient))
		r.Post("/users/{userId}/sessions", adminuserhandlers.HandleSessionsPost(httpHelper, apiClient))
		r.Get("/users/{userId}/attributes", adminuserhandlers.HandleAttributesGet(httpHelper, apiClient))
		r.Get("/users/{userId}/attributes/add", adminuserhandlers.HandleAttributesAddGet(httpHelper, apiClient))
		r.Post("/users/{userId}/attributes/add", adminuserhandlers.HandleAttributesAddPost(httpHelper, apiClient, baseURL))
		r.Get("/users/{userId}/attributes/edit/{attributeId}", adminuserhandlers.HandleAttributesEditGet(httpHelper, apiClient))
		r.Post("/users/{userId}/attributes/edit/{attributeId}", adminuserhandlers.HandleAttributesEditPost(httpHelper, apiClient, baseURL))
		r.Post("/users/{userId}/attributes/remove/{attributeId}", adminuserhandlers.HandleAttributesRemovePost(httpHelper, apiClient))
		r.Get("/users/{userId}/permissions", adminuserhandlers.HandlePermissionsGet(httpHelper, s.sessionStore, apiClient))
		r.Post("/users/{userId}/permissions", adminuserhandlers.HandlePermissionsPost(httpHelper, s.sessionStore, apiClient))
		r.Get("/users/{userId}/roles", adminuserhandlers.HandleRolesGet(httpHelper, s.sessionStore, apiClient))
		r.Post("/users/{userId}/roles", adminuserhandlers.HandleRolesPost(httpHelper, s.sessionStore, apiClient))
		r.Get("/users/{userId}/groups", adminuserhandlers.HandleGroupsGet(httpHelper, s.sessionStore, apiClient))
		r.Post("/users/{userId}/groups", adminuserhandlers.HandleGroupsPost(httpHelper, s.sessionStore, apiClient))
		r.Get("/users/{userId}/delete", adminuserhandlers.HandleDeleteGet(httpHelper, apiClient))
		r.Post("/users/{userId}/delete", adminuserhandlers.HandleDeletePost(httpHelper, apiClient, baseURL))
		r.Get("/users/new", adminuserhandlers.HandleNewGet(httpHelper))
		r.Post("/users/new", adminuserhandlers.HandleNewPost(httpHelper, s.sessionStore, apiClient, baseURL))
		// User profile picture page and API routes
		r.Get("/users/{userId}/picture", adminuserhandlers.HandlePictureGet(httpHelper, apiClient))
		r.Post("/users/{userId}/picture", adminuserhandlers.HandleProfilePicturePost(httpHelper, apiClient))
		r.Delete("/users/{userId}/picture", adminuserhandlers.HandleProfilePictureDelete(httpHelper, apiClient))

		// Settings routes
		r.Get("/settings/general", adminsettingshandlers.HandleGeneralGet(httpHelper, s.sessionStore, apiClient))
		r.Post("/settings/general", adminsettingshandlers.HandleGeneralPost(httpHelper, s.sessionStore, apiClient, s.settingsCache, baseURL))
		r.Get("/settings/branding", adminsettingshandlers.HandleBrandingGet(httpHelper, apiClient))
		r.Get("/settings/branding/new", adminsettingshandlers.HandleBrandNewGet(httpHelper, apiClient))
		r.Post("/settings/branding/new", adminsettingshandlers.HandleBrandNewPost(httpHelper, apiClient, s.settingsCache, baseURL))
		r.Post("/settings/branding/assets/logo", adminsettingshandlers.HandleBrandAssetPost(httpHelper, apiClient, "logo"))
		r.Post("/settings/branding/assets/favicon", adminsettingshandlers.HandleBrandAssetPost(httpHelper, apiClient, "favicon"))
		r.Post("/settings/branding/assets/background", adminsettingshandlers.HandleBrandAssetPost(httpHelper, apiClient, "background"))
		r.Post("/settings/branding/assets/font", adminsettingshandlers.HandleBrandAssetPost(httpHelper, apiClient, "font"))
		r.Post("/settings/branding/palette-check", adminsettingshandlers.HandleBrandPaletteCheckPost(httpHelper))
		r.Get("/settings/branding/{brandId}/edit", adminsettingshandlers.HandleBrandGet(httpHelper, s.sessionStore, apiClient))
		r.Post("/settings/branding/{brandId}/edit", adminsettingshandlers.HandleBrandPost(httpHelper, s.sessionStore, apiClient, s.settingsCache, baseURL))
		r.Post("/settings/branding/{brandId}/make-default", adminsettingshandlers.HandleBrandMakeDefaultPost(httpHelper, s.sessionStore, apiClient, s.settingsCache, baseURL))
		r.Get("/settings/branding/{brandId}/delete", adminsettingshandlers.HandleBrandDeleteGet(httpHelper, apiClient))
		r.Post("/settings/branding/{brandId}/delete", adminsettingshandlers.HandleBrandDeletePost(httpHelper, apiClient, s.settingsCache, baseURL))
		r.Get("/settings/sessions", adminsettingshandlers.HandleSessionsGet(httpHelper, s.sessionStore, apiClient))
		r.Post("/settings/sessions", adminsettingshandlers.HandleSessionsPost(httpHelper, s.sessionStore, apiClient, baseURL))
		r.Get("/settings/tokens", adminsettingshandlers.HandleTokensGet(httpHelper, s.sessionStore, apiClient))
		r.Post("/settings/tokens", adminsettingshandlers.HandleTokensPost(httpHelper, s.sessionStore, apiClient, baseURL))
		r.Get("/settings/keys", adminsettingshandlers.HandleKeysGet(httpHelper, s.sessionStore, apiClient))
		r.Post("/settings/keys/rotate", adminsettingshandlers.HandleKeysRotatePost(httpHelper, s.sessionStore, apiClient, baseURL))
		r.Post("/settings/keys/revoke", adminsettingshandlers.HandleKeysRevokePost(httpHelper, apiClient))
		r.Get("/settings/email", adminsettingshandlers.HandleEmailGet(httpHelper, s.sessionStore, apiClient))
		r.Post("/settings/email", adminsettingshandlers.HandleEmailPost(httpHelper, s.sessionStore, apiClient, s.settingsCache, baseURL))
		r.Get("/settings/email/send-test-email", adminsettingshandlers.HandleEmailSendTestGet(httpHelper, s.sessionStore, apiClient))
		r.Post("/settings/email/send-test-email", adminsettingshandlers.HandleEmailSendTestPost(httpHelper, s.sessionStore, apiClient, baseURL))
		// Email templates (#818 decision 14): the list, and one email's editor in one language, which
		// saves and resets that language.
		r.Get("/settings/email/templates", adminsettingshandlers.HandleEmailTemplatesGet(httpHelper, apiClient))
		r.Get("/settings/email/templates/{email}", adminsettingshandlers.HandleEmailTemplateOpenGet(httpHelper, apiClient, baseURL))
		r.Get("/settings/email/templates/{email}/{language}", adminsettingshandlers.HandleEmailTemplateGet(httpHelper, s.sessionStore, apiClient))
		r.Post("/settings/email/templates/{email}/{language}", adminsettingshandlers.HandleEmailTemplatePost(httpHelper, s.sessionStore, apiClient, baseURL))
		r.Post("/settings/email/templates/{email}/{language}/reset", adminsettingshandlers.HandleEmailTemplateResetPost(httpHelper, s.sessionStore, apiClient, baseURL))
		// The editor's live preview, its subject and plain-text part, then the email itself, which the
		// one framed route answers under a policy of its own, and Send test email with the text in the
		// form (#818 decisions 11 and 12).
		r.Post("/settings/email/templates/{email}/{language}/preview", adminsettingshandlers.HandleEmailTemplatePreviewPost(httpHelper, apiClient))
		r.Post("/settings/email/templates/{email}/{language}/preview-frame", adminsettingshandlers.HandleEmailTemplatePreviewFramePost(httpHelper, apiClient, s.assetOrigins()))
		r.Post("/settings/email/templates/{email}/{language}/send-test", adminsettingshandlers.HandleEmailTemplateSendTestPost(httpHelper, apiClient))
		r.Get("/settings/turnstile", adminsettingshandlers.HandleTurnstileGet(httpHelper, s.sessionStore, apiClient, s.cfg.AuthServer.BaseURL))
		r.Post("/settings/turnstile", adminsettingshandlers.HandleTurnstilePost(httpHelper, s.sessionStore, apiClient, baseURL, s.cfg.AuthServer.BaseURL))
		r.Get("/settings/audit-logs", adminsettingshandlers.HandleAuditLogsGet(httpHelper, s.sessionStore, apiClient))
		r.Post("/settings/audit-logs", adminsettingshandlers.HandleAuditLogsPost(httpHelper, s.sessionStore, apiClient, baseURL))
		r.Get("/settings/audit-log-viewer", adminsettingshandlers.HandleAuditLogViewerGet(httpHelper, apiClient))
	})

	signedInNotFound := http.Handler(notFound)
	for i := len(baseAuth) - 1; i >= 0; i-- {
		signedInNotFound = baseAuth[i](signedInNotFound)
	}
	return signedInNotFound
}
