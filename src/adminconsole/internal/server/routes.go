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
	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/httpmw"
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

	pageAccess := render.NewPageAccess(nil)
	httpHelper := render.New(s.templateFS, s.staticFS).WithPageAccess(pageAccess)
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

	// CookieReset preloads the session, which counts as activity even before SessionHandler
	// checks whether a refresh is due. Keep both off the callback and expiry notice (#1208).
	cookieReset := httpmw.CookieReset(s.sessionStore, builtin.AdminConsoleSessionName)
	baseAuth := []func(http.Handler) http.Handler{
		cookieReset,
		jwtSessionHandler,
		pageLanguage,
		safeMode,
	}

	accountAuth := []func(http.Handler) http.Handler{
		cookieReset,
		jwtSessionHandler,
		pageLanguage,
		safeMode,
		requiresAccountScope,
	}

	// Every Admin API scope satisfies reference.read, while account-only and anonymous requests do
	// not. Mounting it on the /admin group ensures anonymous probes (including unknown paths under
	// /admin) start sign-in without allocating a browser session row, and non-administrators never
	// probe /admin routes. Each route adds its own declared ability check below.
	adminGroupAuth := []func(http.Handler) http.Handler{
		cookieReset,
		jwtSessionHandler,
		pageLanguage,
		safeMode,
		middlewareJWT.RequiresAbilities(abilities.ReferenceRead),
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
	// Opening a POST-only console address by GET draws the localized 405 card after any group's
	// checks pass; every other method mismatch skips fallback-only middleware and keeps the
	// router's bare 405 (#1153 decisions 2 and 4). Registered in the same two-step shape as
	// NotFound so groups inherit the bare handler behind their own chain while root-level POST-only
	// actions run behind applicationChain + baseAuth.
	methodNotAllowed := handlers.HandleMethodNotAllowed(httpHelper)
	root.MethodNotAllowed(selectPostOnlyGet, methodNotAllowed)
	root.With(baseAuth...).MethodNotAllowed(selectPostOnlyGet, methodNotAllowed)
	root.With(baseAuth...).Get("/", handlers.HandleIndexGet(authHelper, httpHelper, s.sessionStore, s.cfg.AuthServer.BaseURL))
	// /unauthorized is reached by authenticated-but-forbidden users via the
	// redirect in middleware_jwt's RequiresScope path. Wrapping it through
	// baseAuth lets the page language apply so the page renders in the
	// user's chosen language. baseAuth tolerates missing-permission
	// cases — the whole point of this page is that the user is
	// authenticated but not authorized.
	root.With(baseAuth...).Get("/unauthorized", handlers.HandleUnauthorizedGet(httpHelper))

	// Reading an active session here must not extend its idle deadline or refresh it.
	root.Get("/auth/session-ended", handlers.HandleSessionEndedGet(httpHelper, s.sessionStore))
	// The callback is registered for every method and dispatched here, so that the router never
	// writes its own 405 on this path, which would name GET in Allow beside POST once a GET route
	// existed. A browser that reaches the callback by GET -- a bookmark, the history, a pasted
	// address -- and a request by any other method but POST get the sign-in error page at 405
	// with Allow: POST, rather than the empty body the POST-only registration answered them
	// with (#632 item 3).
	callbackPost := handlers.HandleAuthCallbackPost(httpHelper, s.sessionStore, tokenParser, tokenClient, apiClient, pageAccess, baseURL)
	callbackWrongMethod := handlers.HandleAuthCallbackWrongMethod(httpHelper)
	root.HandleFunc("/auth/callback", func(w http.ResponseWriter, req *http.Request) {
		if req.Method == http.MethodPost {
			callbackPost(w, req)
			return
		}
		callbackWrongMethod(w, req)
	})

	// Auth routes
	root.With(baseAuth...).Route("/auth", func(r *routing.Router) {
		// The confirmation page is the GET the menu's link arrives at; the issuer-change redirect
		// arrives with its tokens already cleared and is sent home. The POST answers the page,
		// and the sessions pages' script submits it directly, and it is the only one of the two
		// that can end a session, which is what brings it under the origin check (#411).
		r.Get("/logout", accounthandlers.HandleLogoutConfirmGet(httpHelper, baseURL))
		r.Post("/logout", accounthandlers.HandleLogoutPost(httpHelper, s.sessionStore, apiClient, baseURL))
		r.Post("/verify", render.HandleVerifyPost(httpHelper, authHelper, baseURL))
		// Sign in again from the unauthorized page (#1127 decision 19): POST under the origin
		// check, dropping the console session and re-authorizing with the carried console path.
		r.Post("/sign-in-again", handlers.HandleSignInAgainPost(httpHelper, authHelper, s.sessionStore, baseURL))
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
		r.Post("/email", accounthandlers.HandleEmailPost(httpHelper, apiClient, authHelper, baseURL))
		r.Post("/username", accounthandlers.HandleUsernamePost(httpHelper, s.sessionStore, apiClient, authHelper, baseURL))
		r.Post("/email-remove", accounthandlers.HandleEmailRemovePost(httpHelper, s.sessionStore, apiClient, authHelper, baseURL))
		r.Post("/email-cancel-pending", accounthandlers.HandleEmailPendingCancelPost(httpHelper, s.sessionStore, apiClient, authHelper, baseURL))
		r.Get("/email-verification", accounthandlers.HandleEmailVerificationGet(httpHelper, s.sessionStore, apiClient))
		r.Post("/email-send-verification", accounthandlers.HandleEmailSendVerificationPost(httpHelper, apiClient, authHelper, baseURL))
		r.Post("/email-verification", accounthandlers.HandleEmailVerificationPost(httpHelper, s.sessionStore, apiClient, authHelper, baseURL))
		r.Get("/address", accounthandlers.HandleAddressGet(httpHelper, s.sessionStore, apiClient))
		r.Post("/address", accounthandlers.HandleAddressPost(httpHelper, s.sessionStore, apiClient, baseURL))
		r.Get("/phone", accounthandlers.HandlePhoneGet(httpHelper, s.sessionStore, apiClient))
		r.Post("/phone", accounthandlers.HandlePhonePost(httpHelper, s.sessionStore, apiClient, baseURL))
		r.Get("/change-password", accounthandlers.HandleChangePasswordGet(httpHelper, s.sessionStore, apiClient))
		r.Post("/change-password", accounthandlers.HandleChangePasswordPost(httpHelper, s.sessionStore, apiClient, authHelper, baseURL))
		r.Get("/recovery-codes", accounthandlers.HandleRecoveryCodesGet(httpHelper, apiClient))
		r.Post("/recovery-codes", accounthandlers.HandleRecoveryCodesPost(httpHelper, apiClient, authHelper, baseURL))
		r.Get("/otp", accounthandlers.HandleOTPGet(httpHelper, apiClient, authHelper, baseURL))
		r.Post("/otp", accounthandlers.HandleOTPPost(httpHelper, apiClient, authHelper, baseURL))
		r.Get("/applications", accounthandlers.HandleApplicationsGet(httpHelper, apiClient))
		r.Post("/applications", accounthandlers.HandleApplicationsDisconnectPost(httpHelper, apiClient))
		r.Get("/legal-documents", accounthandlers.HandleLegalDocumentsGet(httpHelper, apiClient))
		r.Get("/sessions", accounthandlers.HandleSessionsGet(httpHelper, apiClient))
		r.Post("/sessions", accounthandlers.HandleSessionsEndSessionPost(httpHelper, apiClient))
		r.Post("/sessions/remembered-browsers/forget", accounthandlers.HandleSessionsForgetRememberedBrowserPost(httpHelper, apiClient))
		r.Post("/sessions/remembered-browsers/forget-all", accounthandlers.HandleSessionsForgetAllRememberedBrowsersPost(httpHelper, apiClient))
		// Your data's download sends a sign-in too old or too weak for it through the console's
		// sign-in again, computing scopes from the request's public settings (#782 decision 1).
		r.Get("/data", accounthandlers.HandleDataGet(httpHelper))
		r.Post("/data", accounthandlers.HandleDataPost(httpHelper, apiClient, authHelper, baseURL))
		r.Get("/delete", accounthandlers.HandleDeleteAccountGet(httpHelper, apiClient))
		r.Post("/delete", accounthandlers.HandleDeleteAccountPost(httpHelper, s.sessionStore, apiClient, authHelper, baseURL))

		// Profile picture page and API routes
		r.Get("/picture", accounthandlers.HandlePictureGet(httpHelper, apiClient))
		r.Post("/picture", accounthandlers.HandleProfilePicturePost(httpHelper, apiClient))
		r.Delete("/picture", accounthandlers.HandleProfilePictureDelete(httpHelper, apiClient))
	})

	// Admin routes
	root.Route("/admin", func(r *routing.Router) {
		r.Use(adminGroupAuth...)

		admin := &adminRoutes{
			router:        r,
			checkEntry:    render.CheckConsoleEntry(httpHelper, authHelper, baseURL),
			middlewareJWT: middlewareJWT,
			pageAccess:    pageAccess,
		}

		admin.landing(baseURL)
		admin.require(needs(abilities.LookupPermissions)).Get("/get-permissions", handlers.HandleAdminGetPermissionsGet(httpHelper, apiClient))

		// Client routes
		admin.require(needs(abilities.ClientsRead)).Get("/clients", adminclienthandlers.HandleListGet(httpHelper, apiClient))
		admin.require(needs(abilities.ClientsRead, abilities.LookupBrands)).Get("/clients/{clientId}/settings", adminclienthandlers.HandleSettingsGet(httpHelper, s.sessionStore, apiClient))
		admin.require(needs(abilities.ClientsRead, abilities.LookupBrands, abilities.ClientsWrite).uses(abilities.FullAdministrator)).Post("/clients/{clientId}/settings", adminclienthandlers.HandleSettingsPost(httpHelper, s.sessionStore, apiClient, s.settingsCache, authHelper, baseURL))
		admin.require(needs(abilities.ClientsRead)).Get("/clients/{clientId}/tokens", adminclienthandlers.HandleTokensGet(httpHelper, s.sessionStore, apiClient))
		admin.require(needs(abilities.ClientsRead, abilities.ClientsWrite)).Post("/clients/{clientId}/tokens", adminclienthandlers.HandleTokensPost(httpHelper, s.sessionStore, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.ClientsRead)).Get("/clients/{clientId}/authentication", adminclienthandlers.HandleAuthenticationGet(httpHelper, s.sessionStore, apiClient))
		admin.require(needs(abilities.ClientsRead, abilities.ClientsSecret)).Post("/clients/{clientId}/authentication/secret", adminclienthandlers.HandleSecretPost(httpHelper, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.ClientsRead, abilities.ClientsWrite).uses(abilities.ClientsSecret)).Post("/clients/{clientId}/authentication", adminclienthandlers.HandleAuthenticationPost(httpHelper, s.sessionStore, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.ClientsRead)).Get("/clients/{clientId}/oauth2-flows", adminclienthandlers.HandleOAuth2FlowsGet(httpHelper, s.sessionStore, apiClient))
		admin.require(needs(abilities.ClientsRead, abilities.ClientsWrite)).Post("/clients/{clientId}/oauth2-flows", adminclienthandlers.HandleOAuth2FlowsPost(httpHelper, s.sessionStore, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.ClientsRead)).Get("/clients/{clientId}/redirect-uris", adminclienthandlers.HandleRedirectURIsGet(httpHelper, s.sessionStore, apiClient))
		admin.require(needs(abilities.ClientsWrite)).Post("/clients/{clientId}/redirect-uris", adminclienthandlers.HandleRedirectURIsPost(httpHelper, s.sessionStore, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.ClientsRead)).Get("/clients/{clientId}/sign-out-redirect-uris", adminclienthandlers.HandleSignOutRedirectURIsGet(httpHelper, s.sessionStore, apiClient))
		admin.require(needs(abilities.ClientsWrite)).Post("/clients/{clientId}/sign-out-redirect-uris", adminclienthandlers.HandleSignOutRedirectURIsPost(httpHelper, s.sessionStore, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.ClientsRead)).Get("/clients/{clientId}/account-return-uris", adminclienthandlers.HandleAccountReturnURIsGet(httpHelper, s.sessionStore, apiClient))
		admin.require(needs(abilities.ClientsWrite)).Post("/clients/{clientId}/account-return-uris", adminclienthandlers.HandleAccountReturnURIsPost(httpHelper, s.sessionStore, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.ClientsRead)).Get("/clients/{clientId}/backchannel-logout", adminclienthandlers.HandleBackchannelLogoutGet(httpHelper, s.sessionStore, apiClient))
		admin.require(needs(abilities.ClientsRead, abilities.ClientsWrite)).Post("/clients/{clientId}/backchannel-logout", adminclienthandlers.HandleBackchannelLogoutPost(httpHelper, s.sessionStore, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.ClientsRead)).Get("/clients/{clientId}/web-origins", adminclienthandlers.HandleWebOriginsGet(httpHelper, s.sessionStore, apiClient))
		admin.require(needs(abilities.ClientsWrite)).Post("/clients/{clientId}/web-origins", adminclienthandlers.HandleWebOriginsPost(httpHelper, s.sessionStore, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.ClientsRead).uses(abilities.UsersFind)).Get("/clients/{clientId}/user-sessions", adminclienthandlers.HandleUserSessionsGet(httpHelper, apiClient))
		admin.require(needs(abilities.ClientsRead, abilities.UsersSupport)).Post("/clients/{clientId}/user-sessions/delete", adminclienthandlers.HandleUserSessionsPost(httpHelper, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.ClientsRead).uses(abilities.LookupPermissions)).Get("/clients/{clientId}/permissions", adminclienthandlers.HandlePermissionsGet(httpHelper, s.sessionStore, apiClient))
		admin.require(needs(abilities.ClientsRead, abilities.ClientsWrite).uses(abilities.LookupPermissions)).Post("/clients/{clientId}/permissions", adminclienthandlers.HandlePermissionsPost(httpHelper, s.sessionStore, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.ClientsRead).uses(abilities.RolesRead)).Get("/clients/{clientId}/roles", adminclienthandlers.HandleRolesGet(httpHelper, s.sessionStore, apiClient))
		admin.require(needs(abilities.ClientsRead, abilities.ClientsWrite).uses(abilities.RolesRead)).Post("/clients/{clientId}/roles", adminclienthandlers.HandleRolesPost(httpHelper, s.sessionStore, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.ClientsRead, abilities.GroupsHoldingsRead).uses(abilities.LookupGroups)).Get("/clients/{clientId}/groups", adminclienthandlers.HandleGroupsGet(httpHelper, s.sessionStore, apiClient))
		admin.require(needs(abilities.ClientsRead, abilities.GroupsHoldingsRead)).Get("/clients/{clientId}/groups/{groupId}/holdings", adminclienthandlers.HandleGroupHoldingsGet(httpHelper, apiClient))
		admin.require(needs(abilities.ClientsWrite)).Post("/clients/{clientId}/groups", adminclienthandlers.HandleGroupsPost(httpHelper, s.sessionStore, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.ClientsRead).uses(abilities.LookupPermissions)).Get("/clients/{clientId}/introspection", adminclienthandlers.HandleIntrospectionGet(httpHelper, s.sessionStore, apiClient))
		admin.require(needs(abilities.ClientsWrite)).Post("/clients/{clientId}/introspection", adminclienthandlers.HandleIntrospectionPost(httpHelper, s.sessionStore, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.ClientsRead)).Get("/clients/{clientId}/legal-documents", adminclienthandlers.HandleLegalDocumentsGet(httpHelper, apiClient))
		admin.require(needs(abilities.ClientsWrite)).Get("/clients/generate-new-secret", adminclienthandlers.HandleGenerateNewSecretGet(httpHelper))
		admin.require(needs(abilities.ClientsRead, abilities.ClientsWrite)).Get("/clients/{clientId}/delete", adminclienthandlers.HandleDeleteGet(httpHelper, apiClient))
		admin.require(needs(abilities.ClientsRead, abilities.ClientsWrite)).Post("/clients/{clientId}/delete", adminclienthandlers.HandleDeletePost(httpHelper, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.ClientsRead)).Get("/clients/{clientId}/logo", adminclienthandlers.HandleLogoGet(httpHelper, apiClient))
		admin.require(needs(abilities.ClientsWrite)).Post("/clients/{clientId}/logo", adminclienthandlers.HandleLogoPost(httpHelper, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.ClientsWrite)).Delete("/clients/{clientId}/logo", adminclienthandlers.HandleLogoDelete(httpHelper, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.ClientsWrite)).Get("/clients/new", adminclienthandlers.HandleNewGet(httpHelper))
		admin.require(needs(abilities.ClientsWrite)).Post("/clients/new", adminclienthandlers.HandleNewPost(httpHelper, apiClient, authHelper, baseURL))

		// Resource routes
		admin.require(needs(abilities.ResourcesRead)).Get("/resources", adminresourcehandlers.HandleListGet(httpHelper, apiClient))
		admin.require(needs(abilities.ResourcesRead)).Get("/resources/{resourceId}/settings", adminresourcehandlers.HandleSettingsGet(httpHelper, s.sessionStore, apiClient))
		admin.require(needs(abilities.ResourcesRead, abilities.ResourcesWrite)).Post("/resources/{resourceId}/settings", adminresourcehandlers.HandleSettingsPost(httpHelper, s.sessionStore, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.ResourcesRead)).Get("/resources/{resourceId}/permissions", adminresourcehandlers.HandlePermissionsGet(httpHelper, s.sessionStore, apiClient))
		admin.require(needs(abilities.ResourcesRead, abilities.ResourcesWrite)).Post("/resources/{resourceId}/permissions", adminresourcehandlers.HandlePermissionsPost(httpHelper, s.sessionStore, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.ResourcesWrite)).Post("/resources/validate-permission", adminresourcehandlers.HandleValidatePermissionPost(httpHelper, identifierValidator))
		admin.require(needs(abilities.ResourcesRead, abilities.UsersAccessRead).uses(abilities.UsersFind)).Get("/resources/{resourceId}/users-with-permission", adminresourcehandlers.HandleUsersWithPermissionGet(httpHelper, apiClient))
		admin.require(needs(abilities.ResourcesRead, abilities.UsersAccessRead, abilities.UsersAccessWrite)).Post("/resources/{resourceId}/users-with-permission/remove/{userId}/{permissionId}", adminresourcehandlers.HandleUsersWithPermissionRemovePermissionPost(httpHelper, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.ResourcesRead, abilities.UsersAccessRead, abilities.UsersAccessWrite)).Get("/resources/{resourceId}/users-with-permission/add/{permissionId}", adminresourcehandlers.HandleUsersWithPermissionAddGet(httpHelper, apiClient))
		admin.require(needs(abilities.ResourcesRead, abilities.UsersAccessRead, abilities.UsersAccessWrite)).Post("/resources/{resourceId}/users-with-permission/add/{userId}/{permissionId}", adminresourcehandlers.HandleUsersWithPermissionAddPermissionPost(httpHelper, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.ResourcesRead, abilities.UsersAccessRead, abilities.UsersAccessWrite, abilities.UsersFind)).Get("/resources/{resourceId}/users-with-permission/search/{permissionId}", adminresourcehandlers.HandleUsersWithPermissionSearchGet(httpHelper, apiClient))
		admin.require(needs(abilities.ResourcesRead, abilities.GroupsRead)).Get("/resources/{resourceId}/groups-with-permission", adminresourcehandlers.HandleGroupsWithPermissionGet(httpHelper, apiClient))
		admin.require(needs(abilities.ResourcesRead, abilities.GroupsRead, abilities.GroupsAccessWrite)).Post("/resources/{resourceId}/groups-with-permission/add/{groupId}/{permissionId}", adminresourcehandlers.HandleGroupsWithPermissionAddPermissionPost(httpHelper, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.ResourcesRead, abilities.GroupsRead, abilities.GroupsAccessWrite)).Post("/resources/{resourceId}/groups-with-permission/remove/{groupId}/{permissionId}", adminresourcehandlers.HandleGroupsWithPermissionRemovePermissionPost(httpHelper, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.ResourcesRead, abilities.RolesRead)).Get("/resources/{resourceId}/roles-with-permission", adminresourcehandlers.HandleRolesWithPermissionGet(httpHelper, apiClient))
		admin.require(needs(abilities.ResourcesRead, abilities.PermissionsHoldersRead).uses(abilities.UsersAccessRead, abilities.ClientsRead)).Get("/resources/{resourceId}/everyone-with-permission", adminresourcehandlers.HandleEveryoneWithPermissionGet(httpHelper, apiClient))
		admin.require(needs(abilities.ResourcesRead, abilities.ResourcesWrite)).Get("/resources/{resourceId}/delete", adminresourcehandlers.HandleDeleteGet(httpHelper, apiClient))
		admin.require(needs(abilities.ResourcesRead, abilities.ResourcesWrite)).Post("/resources/{resourceId}/delete", adminresourcehandlers.HandleDeletePost(httpHelper, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.ResourcesWrite)).Get("/resources/new", adminresourcehandlers.HandleNewGet(httpHelper))
		admin.require(needs(abilities.ResourcesWrite)).Post("/resources/new", adminresourcehandlers.HandleNewPost(httpHelper, apiClient, authHelper, baseURL))

		// Group routes
		admin.require(needs(abilities.GroupsRead)).Get("/groups", admingrouphandlers.HandleListGet(httpHelper, apiClient))
		admin.require(needs(abilities.GroupsRead)).Get("/groups/{groupId}/settings", admingrouphandlers.HandleSettingsGet(httpHelper, s.sessionStore, apiClient))
		admin.require(needs(abilities.GroupsRead, abilities.GroupsAttributesRead)).Get("/groups/{groupId}/attributes", admingrouphandlers.HandleAttributesGet(httpHelper, apiClient))
		admin.require(needs(abilities.GroupsRead, abilities.GroupsAttributesRead, abilities.GroupsWrite)).Get("/groups/{groupId}/attributes/add", admingrouphandlers.HandleAttributesAddGet(httpHelper, apiClient))
		admin.require(needs(abilities.GroupsRead, abilities.GroupsAttributesRead, abilities.GroupsWrite)).Post("/groups/{groupId}/attributes/add", admingrouphandlers.HandleAttributesAddPost(httpHelper, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.GroupsRead, abilities.GroupsAttributesRead, abilities.GroupsWrite)).Get("/groups/{groupId}/attributes/edit/{attributeId}", admingrouphandlers.HandleAttributesEditGet(httpHelper, apiClient))
		admin.require(needs(abilities.GroupsRead, abilities.GroupsAttributesRead, abilities.GroupsWrite)).Post("/groups/{groupId}/attributes/edit/{attributeId}", admingrouphandlers.HandleAttributesEditPost(httpHelper, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.GroupsRead, abilities.GroupsAttributesRead, abilities.GroupsWrite)).Post("/groups/{groupId}/attributes/remove/{attributeId}", admingrouphandlers.HandleAttributesRemovePost(httpHelper, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.GroupsRead, abilities.GroupsWrite)).Post("/groups/{groupId}/settings", admingrouphandlers.HandleSettingsPost(httpHelper, s.sessionStore, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.GroupsRead).uses(abilities.UsersFind, abilities.ClientsRead)).Get("/groups/{groupId}/members", admingrouphandlers.HandleMembersGet(httpHelper, apiClient))
		admin.require(needs(abilities.GroupsRead, abilities.GroupsAccessWrite, abilities.UsersAccessRead)).Get("/groups/{groupId}/members/add", admingrouphandlers.HandleMembersAddGet(httpHelper, apiClient))
		admin.require(needs(abilities.GroupsRead, abilities.GroupsAccessWrite, abilities.UsersAccessRead)).Post("/groups/{groupId}/members/add", admingrouphandlers.HandleMembersAddPost(httpHelper, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.GroupsRead, abilities.GroupsAccessWrite)).Post("/groups/{groupId}/members/remove/{userId}", admingrouphandlers.HandleMembersRemoveUserPost(httpHelper, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.GroupsRead, abilities.GroupsAccessWrite, abilities.UsersFind, abilities.UsersAccessRead)).Get("/groups/{groupId}/members/search", admingrouphandlers.HandleMembersSearchGet(httpHelper, apiClient))
		admin.require(needs(abilities.GroupsRead, abilities.ClientsRead, abilities.ClientsWrite)).Get("/groups/{groupId}/members/clients/add", admingrouphandlers.HandleClientMembersAddGet(httpHelper, apiClient))
		admin.require(needs(abilities.GroupsRead, abilities.ClientsRead, abilities.ClientsWrite)).Post("/groups/{groupId}/members/clients/add", admingrouphandlers.HandleClientMembersAddPost(httpHelper, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.GroupsRead, abilities.ClientsRead, abilities.ClientsWrite)).Post("/groups/{groupId}/members/clients/remove/{clientId}", admingrouphandlers.HandleClientMembersRemovePost(httpHelper, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.GroupsRead, abilities.ClientsRead, abilities.ClientsWrite)).Get("/groups/{groupId}/members/clients/search", admingrouphandlers.HandleClientMembersSearchGet(httpHelper, apiClient))
		admin.require(needs(abilities.GroupsRead).uses(abilities.LookupPermissions)).Get("/groups/{groupId}/permissions", admingrouphandlers.HandlePermissionsGet(httpHelper, s.sessionStore, apiClient))
		admin.require(needs(abilities.GroupsRead, abilities.GroupsAccessWrite)).Post("/groups/{groupId}/permissions", admingrouphandlers.HandlePermissionsPost(httpHelper, s.sessionStore, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.GroupsRead).uses(abilities.RolesRead)).Get("/groups/{groupId}/roles", admingrouphandlers.HandleRolesGet(httpHelper, s.sessionStore, apiClient))
		admin.require(needs(abilities.GroupsRead, abilities.GroupsAccessWrite).uses(abilities.RolesRead)).Post("/groups/{groupId}/roles", admingrouphandlers.HandleRolesPost(httpHelper, s.sessionStore, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.GroupsRead, abilities.GroupsWrite)).Get("/groups/{groupId}/delete", admingrouphandlers.HandleDeleteGet(httpHelper, apiClient))
		admin.require(needs(abilities.GroupsRead, abilities.GroupsWrite)).Post("/groups/{groupId}/delete", admingrouphandlers.HandleDeletePost(httpHelper, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.GroupsWrite)).Get("/groups/new", admingrouphandlers.HandleNewGet(httpHelper))
		admin.require(needs(abilities.GroupsWrite)).Post("/groups/new", admingrouphandlers.HandleNewPost(httpHelper, apiClient, authHelper, baseURL))

		// Role routes
		admin.require(needs(abilities.RolesRead)).Get("/roles", adminrolehandlers.HandleListGet(httpHelper, apiClient))
		admin.require(needs(abilities.RolesWrite).uses(abilities.LookupPermissions)).Get("/roles/new", adminrolehandlers.HandleNewGet(httpHelper))
		admin.require(needs(abilities.RolesWrite).uses(abilities.LookupPermissions)).Post("/roles/new", adminrolehandlers.HandleNewPost(httpHelper, s.sessionStore, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.RolesRead).uses(abilities.LookupClients)).Get("/roles/{roleId}/details", adminrolehandlers.HandleDetailsGet(httpHelper, s.sessionStore, apiClient))
		admin.require(needs(abilities.RolesRead, abilities.RolesWrite).uses(abilities.LookupClients)).Post("/roles/{roleId}/details", adminrolehandlers.HandleDetailsPost(httpHelper, s.sessionStore, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.RolesRead).uses(abilities.LookupPermissions)).Get("/roles/{roleId}/permissions", adminrolehandlers.HandlePermissionsGet(httpHelper, s.sessionStore, apiClient))
		admin.require(needs(abilities.RolesRead, abilities.RolesWrite).uses(abilities.LookupPermissions, abilities.RolesReachRead)).Post("/roles/{roleId}/permissions", adminrolehandlers.HandlePermissionsPost(httpHelper, s.sessionStore))
		admin.require(needs(abilities.RolesRead, abilities.RolesWrite).uses(abilities.LookupPermissions, abilities.RolesReachRead)).Get("/roles/{roleId}/permissions/confirm", adminrolehandlers.HandlePermissionsConfirmGet(httpHelper, s.sessionStore, apiClient, baseURL))
		admin.require(needs(abilities.RolesRead, abilities.RolesWrite).uses(abilities.LookupPermissions, abilities.RolesReachRead)).Post("/roles/{roleId}/permissions/confirm", adminrolehandlers.HandlePermissionsConfirmPost(httpHelper, s.sessionStore, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.RolesRead, abilities.UsersAccessRead).uses(abilities.UsersFind)).Get("/roles/{roleId}/users", adminrolehandlers.HandleUsersGet(httpHelper, apiClient))
		admin.require(needs(abilities.RolesRead, abilities.UsersAccessRead, abilities.UsersAccessWrite)).Get("/roles/{roleId}/users/add", adminrolehandlers.HandleUsersAddGet(httpHelper, apiClient))
		admin.require(needs(abilities.RolesRead, abilities.UsersAccessRead, abilities.UsersAccessWrite)).Post("/roles/{roleId}/users/add", adminrolehandlers.HandleUsersAddPost(httpHelper, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.RolesRead, abilities.UsersAccessRead, abilities.UsersAccessWrite)).Post("/roles/{roleId}/users/remove/{userId}", adminrolehandlers.HandleUsersRemovePost(httpHelper, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.RolesRead, abilities.UsersAccessRead, abilities.UsersAccessWrite, abilities.UsersFind)).Get("/roles/{roleId}/users/search", adminrolehandlers.HandleUsersSearchGet(httpHelper, apiClient))
		admin.require(needs(abilities.RolesRead, abilities.GroupsRead)).Get("/roles/{roleId}/groups", adminrolehandlers.HandleGroupsGet(httpHelper, apiClient))
		admin.require(needs(abilities.RolesRead, abilities.GroupsRead, abilities.GroupsAccessWrite)).Get("/roles/{roleId}/groups/add", adminrolehandlers.HandleGroupsAddGet(httpHelper, apiClient))
		admin.require(needs(abilities.RolesRead, abilities.GroupsRead, abilities.GroupsAccessWrite)).Post("/roles/{roleId}/groups/add", adminrolehandlers.HandleGroupsAddPost(httpHelper, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.RolesRead, abilities.GroupsRead, abilities.GroupsAccessWrite)).Post("/roles/{roleId}/groups/remove/{groupId}", adminrolehandlers.HandleGroupsRemovePost(httpHelper, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.RolesRead, abilities.GroupsRead, abilities.GroupsAccessWrite)).Get("/roles/{roleId}/groups/search", adminrolehandlers.HandleGroupsSearchGet(httpHelper, apiClient))
		admin.require(needs(abilities.RolesRead, abilities.ClientsRead)).Get("/roles/{roleId}/clients", adminrolehandlers.HandleClientsGet(httpHelper, apiClient))
		admin.require(needs(abilities.RolesRead, abilities.ClientsRead, abilities.ClientsWrite)).Get("/roles/{roleId}/clients/add", adminrolehandlers.HandleClientsAddGet(httpHelper, apiClient))
		admin.require(needs(abilities.RolesRead, abilities.ClientsRead, abilities.ClientsWrite)).Post("/roles/{roleId}/clients/add", adminrolehandlers.HandleClientsAddPost(httpHelper, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.RolesRead, abilities.ClientsRead, abilities.ClientsWrite)).Post("/roles/{roleId}/clients/remove/{clientId}", adminrolehandlers.HandleClientsRemovePost(httpHelper, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.RolesRead, abilities.ClientsRead, abilities.ClientsWrite)).Get("/roles/{roleId}/clients/search", adminrolehandlers.HandleClientsSearchGet(httpHelper, apiClient))
		admin.require(needs(abilities.RolesRead, abilities.RolesHoldersRead).uses(abilities.UsersAccessRead, abilities.ClientsRead)).Get("/roles/{roleId}/holders", adminrolehandlers.HandleHoldersGet(httpHelper, apiClient))
		admin.require(needs(abilities.RolesRead, abilities.RolesWrite)).Get("/roles/{roleId}/delete", adminrolehandlers.HandleDeleteGet(httpHelper, apiClient))
		admin.require(needs(abilities.RolesRead, abilities.RolesWrite)).Post("/roles/{roleId}/delete", adminrolehandlers.HandleDeletePost(httpHelper, apiClient, authHelper, baseURL))

		// Legal document routes (#622): a document is drafted beside the auth server's preview,
		// published as numbered versions, and retired, restored, or deleted when never published.
		admin.require(needs(abilities.LegalDocumentsRead)).Get("/legal-documents", adminlegaldocumenthandlers.HandleListGet(httpHelper, apiClient))
		admin.require(needs(abilities.LegalDocumentsWrite)).Get("/legal-documents/new", adminlegaldocumenthandlers.HandleNewGet(httpHelper))
		admin.require(needs(abilities.LegalDocumentsWrite)).Post("/legal-documents/new", adminlegaldocumenthandlers.HandleNewPost(httpHelper, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.LegalDocumentsWrite)).Post("/legal-documents/preview", adminlegaldocumenthandlers.HandlePreviewPost(httpHelper, apiClient))
		admin.require(needs(abilities.LegalDocumentsRead)).Get("/legal-documents/{legalDocumentId}/draft", adminlegaldocumenthandlers.HandleDraftGet(httpHelper, s.sessionStore, apiClient))
		admin.require(needs(abilities.LegalDocumentsRead, abilities.LegalDocumentsWrite)).Post("/legal-documents/{legalDocumentId}/draft", adminlegaldocumenthandlers.HandleDraftPost(httpHelper, s.sessionStore, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.LegalDocumentsRead, abilities.LookupClients)).Get("/legal-documents/{legalDocumentId}/apps", adminlegaldocumenthandlers.HandleAppsGet(httpHelper, s.sessionStore, apiClient))
		admin.require(needs(abilities.LegalDocumentsRead, abilities.LookupClients, abilities.LegalDocumentsWrite)).Post("/legal-documents/{legalDocumentId}/apps", adminlegaldocumenthandlers.HandleAppsPost(httpHelper, s.sessionStore, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.LegalDocumentsRead, abilities.LegalDocumentsWrite)).Post("/legal-documents/{legalDocumentId}/publish", adminlegaldocumenthandlers.HandlePublishPost(httpHelper, s.sessionStore, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.LegalDocumentsRead)).Get("/legal-documents/{legalDocumentId}/versions", adminlegaldocumenthandlers.HandleVersionsGet(httpHelper, s.sessionStore, apiClient))
		admin.require(needs(abilities.LegalDocumentsRead)).Get("/legal-documents/{legalDocumentId}/versions/{version}", adminlegaldocumenthandlers.HandleVersionGet(httpHelper, apiClient))
		admin.require(needs(abilities.LegalDocumentsRead, abilities.LegalDocumentsWrite)).Post("/legal-documents/{legalDocumentId}/retire", adminlegaldocumenthandlers.HandleRetirePost(httpHelper, s.sessionStore, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.LegalDocumentsRead, abilities.LegalDocumentsWrite)).Post("/legal-documents/{legalDocumentId}/restore", adminlegaldocumenthandlers.HandleRestorePost(httpHelper, s.sessionStore, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.LegalDocumentsRead, abilities.LegalDocumentsWrite)).Get("/legal-documents/{legalDocumentId}/delete", adminlegaldocumenthandlers.HandleDeleteGet(httpHelper, apiClient))
		admin.require(needs(abilities.LegalDocumentsRead, abilities.LegalDocumentsWrite)).Post("/legal-documents/{legalDocumentId}/delete", adminlegaldocumenthandlers.HandleDeletePost(httpHelper, apiClient, authHelper, baseURL))

		// User routes
		admin.require(needs(abilities.UsersFind)).Get("/users", adminuserhandlers.HandleListGet(httpHelper, apiClient))
		admin.require(needs(abilities.UsersFind)).Get("/users/{userId}/details", adminuserhandlers.HandleDetailsGet(httpHelper, s.sessionStore, apiClient))
		admin.require(needs(abilities.UsersFind, abilities.UsersSupport)).Post("/users/{userId}/details", adminuserhandlers.HandleDetailsPost(httpHelper, s.sessionStore, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.UsersFind)).Get("/users/{userId}/profile", adminuserhandlers.HandleProfileGet(httpHelper, s.sessionStore, apiClient))
		admin.require(needs(abilities.UsersFind, abilities.UsersWrite)).Post("/users/{userId}/profile", adminuserhandlers.HandleProfilePost(httpHelper, s.sessionStore, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.UsersFind)).Get("/users/{userId}/email", adminuserhandlers.HandleEmailGet(httpHelper, s.sessionStore, apiClient))
		admin.require(needs(abilities.UsersFind, abilities.UsersWrite)).Post("/users/{userId}/email", adminuserhandlers.HandleEmailPost(httpHelper, s.sessionStore, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.UsersFind)).Get("/users/{userId}/phone", adminuserhandlers.HandlePhoneGet(httpHelper, s.sessionStore, apiClient))
		admin.require(needs(abilities.UsersFind, abilities.UsersWrite)).Post("/users/{userId}/phone", adminuserhandlers.HandlePhonePost(httpHelper, s.sessionStore, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.UsersFind)).Get("/users/{userId}/address", adminuserhandlers.HandleAddressGet(httpHelper, s.sessionStore, apiClient))
		admin.require(needs(abilities.UsersFind, abilities.UsersWrite)).Post("/users/{userId}/address", adminuserhandlers.HandleAddressPost(httpHelper, s.sessionStore, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.UsersFind)).Get("/users/{userId}/authentication", adminuserhandlers.HandleAuthenticationGet(httpHelper, s.sessionStore, apiClient))
		admin.require(needs(abilities.UsersFind, abilities.UsersSupport)).Post("/users/{userId}/authentication", adminuserhandlers.HandleAuthenticationPost(httpHelper, s.sessionStore, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.UsersFind, abilities.UsersSupport)).Post("/users/{userId}/authentication/remove-recovery-codes", adminuserhandlers.HandleRemoveRecoveryCodesPost(httpHelper, s.sessionStore, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.UsersFind, abilities.UsersRecordsRead)).Get("/users/{userId}/connected-clients", adminuserhandlers.HandleConnectedClientsGet(httpHelper, apiClient))
		admin.require(needs(abilities.UsersFind, abilities.UsersRecordsRead, abilities.UsersWrite)).Post("/users/{userId}/connected-clients", adminuserhandlers.HandleConnectedClientsDisconnectPost(httpHelper, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.UsersFind, abilities.UsersRecordsRead)).Get("/users/{userId}/legal-documents", adminuserhandlers.HandleLegalDocumentsGet(httpHelper, apiClient))
		admin.require(needs(abilities.UsersExport)).Post("/users/{userId}/export", adminuserhandlers.HandleExportPost(httpHelper, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.UsersFind, abilities.UsersSessionsRead)).Get("/users/{userId}/sessions", adminuserhandlers.HandleSessionsGet(httpHelper, apiClient))
		admin.require(needs(abilities.UsersFind, abilities.UsersSessionsRead, abilities.UsersSupport)).Post("/users/{userId}/sessions", adminuserhandlers.HandleSessionsPost(httpHelper, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.UsersFind, abilities.UsersSessionsRead, abilities.UsersSupport)).Post("/users/{userId}/sessions/remembered-browsers/forget", adminuserhandlers.HandleSessionsForgetRememberedBrowserPost(httpHelper, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.UsersFind, abilities.UsersSessionsRead, abilities.UsersSupport)).Post("/users/{userId}/sessions/remembered-browsers/forget-all", adminuserhandlers.HandleSessionsForgetAllRememberedBrowsersPost(httpHelper, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.UsersFind, abilities.UsersRecordsRead)).Get("/users/{userId}/attributes", adminuserhandlers.HandleAttributesGet(httpHelper, apiClient))
		admin.require(needs(abilities.UsersFind, abilities.UsersRecordsRead, abilities.UsersWrite)).Get("/users/{userId}/attributes/add", adminuserhandlers.HandleAttributesAddGet(httpHelper, apiClient))
		admin.require(needs(abilities.UsersFind, abilities.UsersRecordsRead, abilities.UsersWrite)).Post("/users/{userId}/attributes/add", adminuserhandlers.HandleAttributesAddPost(httpHelper, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.UsersFind, abilities.UsersRecordsRead, abilities.UsersWrite)).Get("/users/{userId}/attributes/edit/{attributeId}", adminuserhandlers.HandleAttributesEditGet(httpHelper, apiClient))
		admin.require(needs(abilities.UsersFind, abilities.UsersRecordsRead, abilities.UsersWrite)).Post("/users/{userId}/attributes/edit/{attributeId}", adminuserhandlers.HandleAttributesEditPost(httpHelper, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.UsersFind, abilities.UsersRecordsRead, abilities.UsersWrite)).Post("/users/{userId}/attributes/remove/{attributeId}", adminuserhandlers.HandleAttributesRemovePost(httpHelper, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.UsersFind, abilities.UsersAccessRead).uses(abilities.LookupPermissions)).Get("/users/{userId}/permissions", adminuserhandlers.HandlePermissionsGet(httpHelper, s.sessionStore, apiClient))
		admin.require(needs(abilities.UsersFind, abilities.UsersAccessRead, abilities.UsersAccessWrite)).Post("/users/{userId}/permissions", adminuserhandlers.HandlePermissionsPost(httpHelper, s.sessionStore, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.UsersFind, abilities.UsersAccessRead).uses(abilities.RolesRead)).Get("/users/{userId}/roles", adminuserhandlers.HandleRolesGet(httpHelper, s.sessionStore, apiClient))
		admin.require(needs(abilities.UsersFind, abilities.UsersAccessRead, abilities.UsersAccessWrite).uses(abilities.RolesRead)).Post("/users/{userId}/roles", adminuserhandlers.HandleRolesPost(httpHelper, s.sessionStore, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.UsersFind, abilities.UsersAccessRead, abilities.GroupsRead)).Get("/users/{userId}/groups", adminuserhandlers.HandleGroupsGet(httpHelper, s.sessionStore, apiClient))
		admin.require(needs(abilities.UsersFind, abilities.UsersAccessRead, abilities.GroupsRead, abilities.UsersAccessWrite)).Post("/users/{userId}/groups", adminuserhandlers.HandleGroupsPost(httpHelper, s.sessionStore, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.UsersFind, abilities.UsersAccessRead, abilities.UsersWrite)).Get("/users/{userId}/delete", adminuserhandlers.HandleDeleteGet(httpHelper, apiClient))
		admin.require(needs(abilities.UsersFind, abilities.UsersAccessRead, abilities.UsersWrite)).Post("/users/{userId}/delete", adminuserhandlers.HandleDeletePost(httpHelper, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.UsersWrite)).Get("/users/new", adminuserhandlers.HandleNewGet(httpHelper))
		admin.require(needs(abilities.UsersWrite)).Post("/users/new", adminuserhandlers.HandleNewPost(httpHelper, s.sessionStore, apiClient, authHelper, baseURL))
		// User profile picture page and API routes
		admin.require(needs(abilities.UsersFind)).Get("/users/{userId}/picture", adminuserhandlers.HandlePictureGet(httpHelper, apiClient))
		admin.require(needs(abilities.UsersFind, abilities.UsersWrite)).Post("/users/{userId}/picture", adminuserhandlers.HandleProfilePicturePost(httpHelper, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.UsersFind, abilities.UsersWrite)).Delete("/users/{userId}/picture", adminuserhandlers.HandleProfilePictureDelete(httpHelper, apiClient, authHelper, baseURL))

		// Settings routes
		admin.require(needs(abilities.SettingsRead).uses(abilities.RolesRead, abilities.GroupsRead)).Get("/settings/general", adminsettingshandlers.HandleGeneralGet(httpHelper, s.sessionStore, apiClient))
		admin.require(needs(abilities.SettingsRead, abilities.SettingsWrite).uses(abilities.RolesRead, abilities.GroupsRead)).Post("/settings/general", adminsettingshandlers.HandleGeneralPost(httpHelper, s.sessionStore, apiClient, s.settingsCache, authHelper, baseURL))
		admin.require(needs(abilities.SettingsRead, abilities.NewUserDefaultsWrite).uses(abilities.RolesRead, abilities.GroupsRead)).Post("/settings/new-user-defaults", adminsettingshandlers.HandleNewUserDefaultsPost(httpHelper, s.sessionStore, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.SettingsRead)).Get("/settings/sign-in-methods", adminsettingshandlers.HandleSignInMethodsGet(httpHelper, s.sessionStore, apiClient))
		admin.require(needs(abilities.SettingsRead, abilities.SettingsWrite)).Post("/settings/sign-in-identifier", adminsettingshandlers.HandleSignInIdentifierPost(httpHelper, s.sessionStore, apiClient, s.settingsCache, authHelper, baseURL))
		admin.require(needs(abilities.SettingsRead, abilities.SettingsWrite)).Post("/settings/sign-in-methods", adminsettingshandlers.HandleSignInMethodsPost(httpHelper, s.sessionStore, apiClient, s.settingsCache, authHelper, baseURL))
		admin.require(needs(abilities.SettingsRead, abilities.SettingsWrite)).Post("/settings/sign-in-methods/confirm", adminsettingshandlers.HandleSignInMethodsConfirmPost(httpHelper, s.sessionStore, apiClient, s.settingsCache, authHelper, baseURL))
		admin.require(needs(abilities.SettingsRead)).Get("/settings/remember-browser", adminsettingshandlers.HandleRememberBrowserGet(httpHelper, s.sessionStore, apiClient))
		admin.require(needs(abilities.SettingsRead, abilities.SettingsWrite)).Post("/settings/remember-browser", adminsettingshandlers.HandleRememberBrowserPost(httpHelper, s.sessionStore, apiClient, s.settingsCache, authHelper, baseURL))
		admin.require(needs(abilities.SettingsRead, abilities.SettingsWrite)).Post("/settings/remember-browser/confirm", adminsettingshandlers.HandleRememberBrowserConfirmPost(httpHelper, s.sessionStore, apiClient, s.settingsCache, authHelper, baseURL))
		admin.require(needs(abilities.BrandsRead)).Get("/settings/branding", adminsettingshandlers.HandleBrandingGet(httpHelper, apiClient))
		admin.require(needs(abilities.BrandsRead, abilities.BrandsWrite)).Get("/settings/branding/new", adminsettingshandlers.HandleBrandNewGet(httpHelper, apiClient))
		admin.require(needs(abilities.BrandsRead, abilities.BrandsWrite)).Post("/settings/branding/new", adminsettingshandlers.HandleBrandNewPost(httpHelper, apiClient, s.settingsCache, authHelper, baseURL))
		admin.require(needs(abilities.BrandsRead, abilities.BrandsWrite)).Post("/settings/branding/assets/logo", adminsettingshandlers.HandleBrandAssetPost(httpHelper, apiClient, "logo", authHelper, baseURL))
		admin.require(needs(abilities.BrandsRead, abilities.BrandsWrite)).Post("/settings/branding/assets/favicon", adminsettingshandlers.HandleBrandAssetPost(httpHelper, apiClient, "favicon", authHelper, baseURL))
		admin.require(needs(abilities.BrandsRead, abilities.BrandsWrite)).Post("/settings/branding/assets/background", adminsettingshandlers.HandleBrandAssetPost(httpHelper, apiClient, "background", authHelper, baseURL))
		admin.require(needs(abilities.BrandsRead, abilities.BrandsWrite)).Post("/settings/branding/assets/font", adminsettingshandlers.HandleBrandAssetPost(httpHelper, apiClient, "font", authHelper, baseURL))
		admin.require(needs(abilities.BrandsRead, abilities.BrandsWrite)).Post("/settings/branding/palette-check", adminsettingshandlers.HandleBrandPaletteCheckPost(httpHelper))
		admin.require(needs(abilities.BrandsRead)).Get("/settings/branding/{brandId}/edit", adminsettingshandlers.HandleBrandGet(httpHelper, s.sessionStore, apiClient))
		admin.require(needs(abilities.BrandsRead, abilities.BrandsWrite)).Post("/settings/branding/{brandId}/edit", adminsettingshandlers.HandleBrandPost(httpHelper, s.sessionStore, apiClient, s.settingsCache, authHelper, baseURL))
		admin.require(needs(abilities.BrandsRead, abilities.BrandsWrite)).Post("/settings/branding/{brandId}/make-default", adminsettingshandlers.HandleBrandMakeDefaultPost(httpHelper, s.sessionStore, apiClient, s.settingsCache, authHelper, baseURL))
		admin.require(needs(abilities.BrandsRead, abilities.BrandsWrite)).Get("/settings/branding/{brandId}/delete", adminsettingshandlers.HandleBrandDeleteGet(httpHelper, apiClient))
		admin.require(needs(abilities.BrandsRead, abilities.BrandsWrite)).Post("/settings/branding/{brandId}/delete", adminsettingshandlers.HandleBrandDeletePost(httpHelper, apiClient, s.settingsCache, authHelper, baseURL))
		admin.require(needs(abilities.SettingsRead)).Get("/settings/sessions", adminsettingshandlers.HandleSessionsGet(httpHelper, s.sessionStore, apiClient))
		admin.require(needs(abilities.SettingsRead, abilities.SettingsWrite)).Post("/settings/sessions", adminsettingshandlers.HandleSessionsPost(httpHelper, s.sessionStore, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.SettingsRead)).Get("/settings/tokens", adminsettingshandlers.HandleTokensGet(httpHelper, s.sessionStore, apiClient))
		admin.require(needs(abilities.SettingsRead, abilities.SettingsWrite)).Post("/settings/tokens", adminsettingshandlers.HandleTokensPost(httpHelper, s.sessionStore, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.KeysRead)).Get("/settings/keys", adminsettingshandlers.HandleKeysGet(httpHelper, s.sessionStore, apiClient))
		admin.require(needs(abilities.KeysRead, abilities.KeysWrite)).Post("/settings/keys/rotate", adminsettingshandlers.HandleKeysRotatePost(httpHelper, s.sessionStore, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.KeysRead, abilities.KeysWrite)).Post("/settings/keys/revoke", adminsettingshandlers.HandleKeysRevokePost(httpHelper, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.SettingsRead)).Get("/settings/email", adminsettingshandlers.HandleEmailGet(httpHelper, s.sessionStore, apiClient))
		admin.require(needs(abilities.SettingsRead, abilities.FullAdministrator)).Post("/settings/email", adminsettingshandlers.HandleEmailPost(httpHelper, s.sessionStore, apiClient, s.settingsCache, authHelper, baseURL))
		admin.require(needs(abilities.SettingsRead, abilities.SettingsWrite)).Get("/settings/email/send-test-email", adminsettingshandlers.HandleEmailSendTestGet(httpHelper, s.sessionStore, apiClient))
		admin.require(needs(abilities.SettingsRead, abilities.SettingsWrite)).Post("/settings/email/send-test-email", adminsettingshandlers.HandleEmailSendTestPost(httpHelper, s.sessionStore, apiClient, authHelper, baseURL))
		// Email templates (#818 decision 14): the list, and one email's editor in one language, which
		// saves and resets that language.
		admin.require(needs(abilities.SettingsRead)).Get("/settings/email/templates", adminsettingshandlers.HandleEmailTemplatesGet(httpHelper, apiClient))
		admin.require(needs(abilities.SettingsRead)).Get("/settings/email/templates/{email}", adminsettingshandlers.HandleEmailTemplateOpenGet(httpHelper, apiClient, baseURL))
		admin.require(needs(abilities.SettingsRead, abilities.BrandsRead)).Get("/settings/email/templates/{email}/{language}", adminsettingshandlers.HandleEmailTemplateGet(httpHelper, s.sessionStore, apiClient))
		admin.require(needs(abilities.SettingsRead, abilities.BrandsRead, abilities.FullAdministrator)).Post("/settings/email/templates/{email}/{language}", adminsettingshandlers.HandleEmailTemplatePost(httpHelper, s.sessionStore, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.SettingsRead, abilities.BrandsRead, abilities.FullAdministrator)).Post("/settings/email/templates/{email}/{language}/reset", adminsettingshandlers.HandleEmailTemplateResetPost(httpHelper, s.sessionStore, apiClient, authHelper, baseURL))
		// The editor's live preview, its subject and plain-text part, then the email itself, which the
		// one framed route answers under a policy of its own, and Send test email with the text in the
		// form (#818 decisions 11 and 12).
		admin.require(needs(abilities.SettingsRead, abilities.BrandsRead)).Post("/settings/email/templates/{email}/{language}/preview", adminsettingshandlers.HandleEmailTemplatePreviewPost(httpHelper, apiClient))
		admin.require(needs(abilities.SettingsRead, abilities.BrandsRead)).Post("/settings/email/templates/{email}/{language}/preview-frame", adminsettingshandlers.HandleEmailTemplatePreviewFramePost(httpHelper, apiClient, s.assetOrigins()))
		admin.require(needs(abilities.SettingsRead, abilities.BrandsRead, abilities.FullAdministrator)).Post("/settings/email/templates/{email}/{language}/send-test", adminsettingshandlers.HandleEmailTemplateSendTestPost(httpHelper, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.SettingsRead)).Get("/settings/turnstile", adminsettingshandlers.HandleTurnstileGet(httpHelper, s.sessionStore, apiClient, s.cfg.AuthServer.BaseURL))
		admin.require(needs(abilities.SettingsRead, abilities.SettingsWrite)).Post("/settings/turnstile", adminsettingshandlers.HandleTurnstilePost(httpHelper, s.sessionStore, apiClient, authHelper, baseURL, s.cfg.AuthServer.BaseURL))
		admin.require(needs(abilities.AuditLogSettingsRead)).Get("/settings/audit-logs", adminsettingshandlers.HandleAuditLogsGet(httpHelper, s.sessionStore, apiClient))
		admin.require(needs(abilities.AuditLogSettingsRead, abilities.FullAdministrator)).Post("/settings/audit-logs", adminsettingshandlers.HandleAuditLogsPost(httpHelper, s.sessionStore, apiClient, authHelper, baseURL))
		admin.require(needs(abilities.AuditLogRead, abilities.AuditLogSettingsRead)).Get("/settings/audit-log-viewer", adminsettingshandlers.HandleAuditLogViewerGet(httpHelper, apiClient))
	})

	signedInNotFound := http.Handler(notFound)
	for i := len(baseAuth) - 1; i >= 0; i-- {
		signedInNotFound = baseAuth[i](signedInNotFound)
	}
	return signedInNotFound
}

// selectPostOnlyGet selects the console's localized 405 page only when a GET reaches a route whose
// sole registered method is POST (#1153 decision 2).
func selectPostOnlyGet(method string, allowed []string) bool {
	return method == http.MethodGet && len(allowed) == 1 && allowed[0] == http.MethodPost
}
