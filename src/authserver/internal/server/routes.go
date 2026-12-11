package server

import (
	"net/http"
	"time"

	"github.com/leodip/goiabada/authserver/internal/accountnotice"
	"github.com/leodip/goiabada/authserver/internal/accountvalidation"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/authflow"
	"github.com/leodip/goiabada/authserver/internal/backchannel"
	"github.com/leodip/goiabada/authserver/internal/brandasset"
	"github.com/leodip/goiabada/authserver/internal/brandthemes"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/emaildelivery"
	"github.com/leodip/goiabada/authserver/internal/emaillinks"
	"github.com/leodip/goiabada/authserver/internal/handlers"
	"github.com/leodip/goiabada/authserver/internal/handlers/accounthandlers"
	"github.com/leodip/goiabada/authserver/internal/handlers/apihandlers"
	"github.com/leodip/goiabada/authserver/internal/issuance"
	"github.com/leodip/goiabada/authserver/internal/legaldocuments"
	"github.com/leodip/goiabada/authserver/internal/middleware"
	"github.com/leodip/goiabada/authserver/internal/otp"
	"github.com/leodip/goiabada/authserver/internal/permissions"
	"github.com/leodip/goiabada/authserver/internal/protocolvalidation"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/render"
	"github.com/leodip/goiabada/authserver/internal/sessionkeys"
	"github.com/leodip/goiabada/authserver/internal/signingkeys"
	"github.com/leodip/goiabada/authserver/internal/urlmatch"
	"github.com/leodip/goiabada/authserver/internal/usercreation"
	"github.com/leodip/goiabada/authserver/internal/usersession"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/inputvalidation"
	"github.com/leodip/goiabada/core/routing"
)

// accountExportMaxAge is how old a sign-in may be for the account's own data download: five
// minutes, fixed rather than a setting (#782 decision 1).
const accountExportMaxAge = 300 * time.Second

// adminCeiling names one administrative-policy ceiling a handler applies, spelled as the policy's
// refusal records it (#402 decisions 1, 5 and 7, #784 decision 15, #946 decision 3).
type adminCeiling string

const (
	ceilingGrant                adminCeiling = "grant"
	ceilingTarget               adminCeiling = "target"
	ceilingSettings             adminCeiling = "settings"
	ceilingBackchannelLogoutURI adminCeiling = "backchannel_logout_uri"
	ceilingBrandContent         adminCeiling = "brand_content"
)

// adminRouteCeilings declares how an admin route participates in the administrative policy (#402):
// either the ceilings its handler applies (withCeilings), or, for a write route applying none, why
// it needs none (noCeiling).
type adminRouteCeilings struct {
	ceilings []adminCeiling
	outside  string
}

// withCeilings declares the ceilings an admin route's handler applies.
func withCeilings(ceilings ...adminCeiling) adminRouteCeilings {
	return adminRouteCeilings{ceilings: ceilings}
}

// noCeiling declares that an admin write route's handler applies no ceiling, saying why it needs
// none.
func noCeiling(why string) adminRouteCeilings {
	return adminRouteCeilings{outside: why}
}

// classifiedAdminHandler wraps an admin route's handler with its declared administrative-policy
// classification so walking the router can read the declaration without changing any route's
// middleware chain or behavior.
type classifiedAdminHandler struct {
	http.Handler
	class adminRouteCeilings
}

// registerAdminRoute registers an admin API route on r with its administrative-policy
// classification declared beside it: either the ceilings its handler applies (withCeilings) or the
// reason it applies none (noCeiling). Every admin write route, and any admin read whose handler
// applies a ceiling (such as reading a client secret), registers through this helper.
//
// Only an authserver:manage token creates an administrator, changes one, or changes what reaches
// one, and each handler applies that by calling a ceiling (#402). A write route whose handler
// calls no ceiling lets every granular scope reaching it write to administrators; declaring each
// write route's ceilings or its reason here keeps that decision visible at registration, and
// TestAdminRoutes_EveryWriteRouteDeclaresItsCeiling walks the router to fail on any admin write
// route registered without one.
func registerAdminRoute(r *routing.Router, method, pattern string, class adminRouteCeilings, handler http.HandlerFunc) {
	var h http.Handler
	if handler != nil {
		h = classifiedAdminHandler{Handler: handler, class: class}
	}
	r.Method(method, pattern, h)
}

// initRoutes registers the application's routes on the branches initMiddleware returns
// rather than on s.router itself: the settings read and the locale resolution belong to these
// routes and not to the static file server registered beside them (#266), and the browser
// session's load to the page routes alone (#825). Each route goes on the branch of the format
// its handler answers a fault in, so the protocol endpoints and the APIs answer a settings
// failure, or a panic, as JSON (see appBranches, #435).
func (s *Server) initRoutes(branches appBranches) {
	pages, files, protocol, api, token, revoke, introspect, public := branches.pages, branches.files, branches.protocol,
		branches.api, branches.token, branches.revoke, branches.introspect, branches.public

	auditLogger := audit.NewLogger(s.database, middleware.NewAuditSwitches(s.database), middleware.ActingUser{})
	authorizeValidator := protocolvalidation.NewAuthorizeValidator(s.database)
	tokenParser := signingkeys.NewTokenParser(s.database)
	permissionChecker := permissions.NewChecker(s.database)
	tokenValidator := protocolvalidation.NewTokenValidator(s.database, tokenParser, permissionChecker, s.dataCipher)
	emailValidator := accountvalidation.NewEmailValidator(s.database)
	passwordValidator := accountvalidation.NewPasswordValidator()
	profileValidator := accountvalidation.NewProfileValidator(s.database)
	addressValidator := accountvalidation.NewAddressValidator()
	phoneValidator := accountvalidation.NewPhoneValidator()
	identifierValidator := inputvalidation.NewIdentifierValidator()

	codeIssuer := issuance.NewCodeIssuer(s.database)
	userSessionManager := usersession.NewManager(s.database)
	otpSecretGenerator := otp.NewKeyGenerator()
	tokenIssuer := issuance.NewTokenIssuer(s.database, s.cfg.AuthServer.BaseURL, s.cfg.AdminConsole.BaseURL, s.dataCipher, userSessionManager)
	// The tokens the token endpoint and /auth/issue answer with, and the token requests refused,
	// counted on the metrics listener (#400 decision 5).
	tokenMetrics := s.tokenMetrics
	userCreator := usercreation.New(s.database)
	emailSender := emaildelivery.NewSender(s.dataCipher, s.cfg.AuthServer.SMTPEHLOName)

	// One renderer, handed to each handler as the one role it answers in: handlers.PageRenderer
	// or handlers.JSONWriter (#435). Every email is rendered through it, links its brand's logo
	// under the public base URL (#817), and is sent with its administrator's edit in the
	// recipient's language (#818).
	httpHelper := render.New(s.templateFS, s.staticFS, s.database).
		WithBaseURL(s.cfg.AuthServer.BaseURL).
		WithEmailTemplates(s.database)
	// The one notifier every account notice goes through, after its response (#724).
	notifier := accountnotice.New(httpHelper, emailSender, s.jobs)
	// The one sender every logout token goes through, after the end of the session it tells of has
	// committed, each delivery an after-response job (#784).
	logoutTokens := backchannel.NewSender(s.database, s.dataCipher, s.jobs, auditLogger, s.backchannelMetrics)
	ceremonyStore := ceremony.NewStore(s.sessionStore, sessionkeys.AuthServerSessionName)
	legalDocuments := legaldocuments.NewReader(s.database)

	// Two bearer guard sets, one per surface, because the two surfaces promise different refusal
	// bodies: the admin and account APIs their {error_code, error_description} envelope, /userinfo
	// the RFC 6749 {error, error_description} shape its handler answers in. The routes choose the
	// set; nothing reads the request path to decide (#435).
	//
	// Both check a DPoP proof beside a token presented with the DPoP scheme as the token endpoint
	// does, with the same checker and the same replay store, and judge its iat by this server's
	// clock, since the resources take no nonce (#42 decisions 7 to 10).
	resourceProofs := middleware.ResourceProofs{Checker: s.tokenProofs.Checker, Replays: s.database, Now: s.tokenProofs.Now}
	apiBearer := middleware.NewBearerTokenForAPI(tokenParser, resourceProofs)
	userinfoBearer := middleware.NewBearerTokenForUserInfo(tokenParser, httpHelper, resourceProofs)

	authServerConfig := &s.cfg.AuthServer
	baseURL := authServerConfig.BaseURL
	adminConsoleBaseURL := s.cfg.AdminConsole.BaseURL
	maxUploadBytes := authServerConfig.ProfilePictureMaxSizeBytes
	rateLimiter := middleware.NewRateLimiter(
		ceremonyStore,
		httpHelper,
		// The token endpoint's error writer, through which LimitROPC answers a body that does not
		// parse and a credential count it could not read: a token request refused before the
		// handler, and counted as one.
		tokenMetrics.Refusals(httpHelper),
		auditLogger,
		authServerConfig.RateLimiterEnabled,
		sharedCredentialCounts(s.cfg.Database.Type, s.database),
		s.metrics,
	)
	emitRateLimiterConfigWarnings(
		authServerConfig.RateLimiterEnabled,
		authServerConfig.TrustProxyHeaders,
		authServerConfig.TrustedProxies,
	)

	pages.NotFound(handlers.HandleNotFoundGet(httpHelper))
	pages.Get("/", handlers.HandleIndexGet(adminConsoleBaseURL))
	// The pages a sign-in links to, forgot password, registration, activation, password reset and
	// the legal documents, are drawn in the brand of the client of the sign-in their URL names, while
	// the browser holds it, from ahead of every guard and limiter on them, so a refusal those write is
	// drawn in it too (#812 decisions 4 and 9).
	linkedSignInPageClient := middleware.LinkedSignInPageClient(ceremonyStore)
	// A legal document's public pages, which need no sign-in: its current version, and each
	// version by number (#622 decision 5).
	legalDocumentPage := handlers.HandleLegalDocumentGet(httpHelper, s.database)
	pages.With(linkedSignInPageClient).Get("/legal/{shortName}", legalDocumentPage)
	pages.With(linkedSignInPageClient).Get("/legal/{shortName}/versions/{version}", legalDocumentPage)
	// The email check runs ahead of the limiter, so a request refused for email being off spends
	// no budget and is never answered 429 (#542).
	pages.With(linkedSignInPageClient, accounthandlers.ForgotPasswordRequiresEmail(httpHelper)).Get(emaillinks.ForgotPasswordPath, accounthandlers.HandleForgotPasswordGet(httpHelper, adminConsoleBaseURL))
	// The Turnstile challenge after the email check and ahead of the limiter, while it is on: a
	// submission without a verified token is refused before any tier counts it (#642 decision 5).
	pages.With(linkedSignInPageClient, accounthandlers.ForgotPasswordRequiresEmail(httpHelper), accounthandlers.RequireForgotPasswordChallenge(httpHelper, s.challengeVerifier, adminConsoleBaseURL), rateLimiter.LimitForgotPwd).Post(emaillinks.ForgotPasswordPath, accounthandlers.HandleForgotPasswordPost(httpHelper, s.database, emailSender, auditLogger, s.jobs, s.dataCipher, baseURL, adminConsoleBaseURL))
	// The two endpoints an emailed link points at register from the constants the links are
	// built from, so a link and the endpoint it names cannot drift apart (#112, #434).
	pages.With(linkedSignInPageClient, rateLimiter.LimitResetPwd).Get(emaillinks.ResetPasswordPath, accounthandlers.HandleResetPasswordGet(httpHelper, s.sessionStore, s.database, auditLogger, s.dataCipher))
	pages.With(linkedSignInPageClient, rateLimiter.LimitResetPwd).Post(emaillinks.ResetPasswordPath, accounthandlers.HandleResetPasswordPost(httpHelper, s.sessionStore, ceremonyStore, s.database, passwordValidator, auditLogger, baseURL, adminConsoleBaseURL, notifier, logoutTokens))
	// One discovery document at both well-known addresses, OIDC Discovery 1.0's and RFC 8414's, so
	// the two cannot disagree: RFC 8414 section 3 allows more than one address and section 3.2 fields
	// beyond its own. Neither path-derived address for an issuer with a path
	// (/.well-known/oauth-authorization-server/<path> under RFC 8414 section 3.1, and
	// /<path>/.well-known/openid-configuration under OIDC Discovery 1.0 section 4.1) has a route
	// here; a reverse proxy maps both to these two root addresses while GOIABADA_AUTHSERVER_BASEURL
	// and every endpoint stay at the root of the host (#576, #713 decision 1).
	discovery := handlers.HandleWellKnownOIDCConfigGet(httpHelper, baseURL)
	getAndHead(protocol, "/.well-known/openid-configuration", discovery)
	getAndHead(protocol, "/.well-known/oauth-authorization-server", discovery)
	getAndHead(protocol, "/certs", handlers.HandleCertsGet(httpHelper, s.database))
	// /userinfo takes a user's access token whose scope carries openid, which is what OIDC Core 1.0
	// section 5.3 says the endpoint exists for (#449). The scope check comes first, as on every
	// user-token route (#104): a client credentials token can never carry openid, since that grant
	// refuses every OpenID Connect scope, so it stops there with 403 insufficient_scope, and
	// RequireUserBoundToken behind it is what would stop a client's token that ever carried it.
	// Refresh and ID tokens never get this far: the parse guard admits only an access token
	// for authserver (#401). GET and POST are separate registrations: a guard added to only one of
	// them leaves the other reachable. middleware.NoStore heads both chains, ahead of the guards, so
	// the claims and every refusal, the bare 401 included, are stored by no cache (#714).
	protocol.With(middleware.NoStore(), userinfoBearer.JWTAuthorizationHeaderToContext(), userinfoBearer.RequireBearerTokenScope("openid"), userinfoBearer.RequireUserBoundToken(), userinfoBearer.RequireValidSession(s.database)).Get("/userinfo", handlers.HandleUserInfoGetPost(httpHelper, s.database, auditLogger, baseURL, adminConsoleBaseURL))
	protocol.With(middleware.NoStore(), userinfoBearer.JWTAuthorizationHeaderToContext(), userinfoBearer.RequireBearerTokenScope("openid"), userinfoBearer.RequireUserBoundToken(), userinfoBearer.RequireValidSession(s.database)).Post("/userinfo", handlers.HandleUserInfoGetPost(httpHelper, s.database, auditLogger, baseURL, adminConsoleBaseURL))
	// The OpenAPI document is a read-only file, so it answers HEAD as GET, as every other one does
	// (#825 decision 4).
	getAndHead(files, "/openapi.yaml", handlers.HandleOpenAPIGet())
	getAndHead(files, "/userinfo/picture/{subject}", handlers.HandleProfilePictureGet(httpHelper, s.database))
	getAndHead(files, "/client/logo/{clientIdentifier}", handlers.HandleClientLogoGet(httpHelper, s.database))
	// A brand's four stylesheets, its own two and the two safe mode links (#816 decision 3), are
	// answered only by their current fingerprint (#946 decision 4) and with no session, on the
	// branch without the settings read and the session load, so no cookie rides on their public
	// year (#813 decision 11).
	getAndHead(public, brandthemes.StylesheetRoute, handlers.HandleBrandStylesheetGet(httpHelper, s.database))
	getAndHead(public, brandthemes.ColorsStylesheetRoute, handlers.HandleBrandColorsStylesheetGet(httpHelper, s.database))
	getAndHead(public, brandthemes.SafeStylesheetRoute, handlers.HandleBrandSafeStylesheetGet(httpHelper, s.database))
	getAndHead(public, brandthemes.SafeColorsStylesheetRoute, handlers.HandleBrandSafeColorsStylesheetGet(httpHelper, s.database))
	// A brand asset is answered the same way, a font with the grant that lets the admin console's
	// pages draw it: the console's origin, as a browser sends it in Origin (#813 decision 8).
	consoleOrigin, _ := urlmatch.CanonicalOrigin(adminConsoleBaseURL)
	getAndHead(public, brandasset.Route, handlers.HandleBrandAssetGet(httpHelper, s.database, consoleOrigin))

	// Dynamic Client Registration endpoint (RFC 7591)
	// Note: Already CSRF-exempt via middleware (server-to-server API)
	protocol.With(rateLimiter.LimitDCR).Post("/connect/register",
		handlers.HandleDynamicClientRegistrationPost(s.database, auditLogger, s.dataCipher))

	// Public API endpoints (no authentication required)
	api.Get("/api/public/settings", handlers.HandlePublicSettingsGet(s.database, baseURL))

	// One route boundary and one client-error responder, shared by every ceremony route: the
	// ceremony load, its id check, the state gate, the step redirects and the error responses to a
	// client are each written once.
	ceremonyBoundary := handlers.NewCeremonyBoundary(httpHelper, ceremonyStore, auditLogger, baseURL, adminConsoleBaseURL)
	clientErrorResponder := handlers.NewClientErrorResponder(s.database, httpHelper)

	pages.Route("/auth", func(r *routing.Router) {
		// The admission tier ahead of both methods, one budget for the two: the GET writes a
		// browser-session row and the POST a parked-request row, on every request that passes its
		// first validation (#504).
		// A POST is parked and answered with a 303 to a GET, which runs the ceremony from it: the
		// POST arrives cross-site without the Lax session cookie and must not touch the browser's
		// own session (#246).
		r.With(rateLimiter.LimitAuthorize).Get("/authorize", handlers.HandleAuthorizeGet(ceremonyBoundary, clientErrorResponder, httpHelper, ceremonyStore, authflow.NewAuthorization(s.database, userSessionManager, authorizeValidator, tokenParser, clientErrorResponder, auditLogger, authflow.NewSilentAuthentication(s.database, userSessionManager, permissionChecker, auditLogger, legalDocuments))))
		r.With(rateLimiter.LimitAuthorize).Post("/authorize", handlers.HandleAuthorizePost(httpHelper, authflow.NewAuthorizationParking(authorizeValidator, s.database), baseURL))
		// The sign-in's steps are drawn in the brand of the client of the sign-in a request names,
		// which the browser holds, from ahead of every guard and limiter on them, so a refusal those
		// write is drawn in it too (#812).
		steps := r.With(middleware.SignInPageClient(ceremonyStore))
		steps.Get("/level1", handlers.HandleAuthLevel1Get(ceremonyBoundary, ceremonyStore))
		steps.Get("/level1completed", handlers.HandleAuthLevel1CompletedGet(ceremonyBoundary, clientErrorResponder, httpHelper, ceremonyStore, authflow.NewLevel1Completion(s.database, userSessionManager, auditLogger)))
		steps.Get("/level2", handlers.HandleAuthLevel2Get(ceremonyBoundary, clientErrorResponder, httpHelper, ceremonyStore, authflow.NewLevel2Selection(s.database, userSessionManager, auditLogger)))
		steps.Get("/completed", handlers.HandleAuthCompletedGet(ceremonyBoundary, clientErrorResponder, httpHelper, ceremonyStore, handlers.NewDeviceCookie(s.cfg.AuthServer.IsCookieSecure()), authflow.NewCompletion(s.database, userSessionManager, auditLogger, permissionChecker, legalDocuments, logoutTokens)))
		steps.Get("/issue", handlers.HandleIssueGet(ceremonyBoundary, clientErrorResponder, httpHelper, ceremonyStore, authflow.NewIssuance(s.database, codeIssuer, tokenIssuer, userSessionManager, permissionChecker, auditLogger, tokenMetrics)))
		passwordPrompt := authflow.NewPasswordPrompt(s.database)
		steps.Get("/pwd", handlers.HandleAuthPwdGet(ceremonyBoundary, httpHelper, passwordPrompt))
		// The Turnstile challenge ahead of the limiter, while it is on: a submission without a
		// verified token is refused before any tier counts it and before any password is compared
		// (#642 decision 5).
		steps.With(handlers.RequirePasswordChallenge(ceremonyBoundary, httpHelper, passwordPrompt, s.challengeVerifier), rateLimiter.LimitPwd).Post("/pwd", handlers.HandleAuthPwdPost(ceremonyBoundary, httpHelper, ceremonyStore, rateLimiter, passwordPrompt, authflow.NewPasswordSubmission(s.database, auditLogger)))
		steps.Get("/otp", handlers.HandleAuthOTPGet(ceremonyBoundary, clientErrorResponder, httpHelper, ceremonyStore, authflow.NewOTPPrompt(s.database, userSessionManager, auditLogger, otpSecretGenerator)))
		steps.With(rateLimiter.LimitOTP).Post("/otp", handlers.HandleAuthOTPPost(ceremonyBoundary, clientErrorResponder, httpHelper, ceremonyStore, rateLimiter, authflow.NewOTPSubmission(s.database, userSessionManager, auditLogger, s.dataCipher), notifier))
		// The set of recovery codes an authenticator set up during this sign-in came with, shown once
		// after the accepted setup code, and the Continue that goes on to /auth/completed (#257
		// decision 14). It checks no credential, so neither method is behind a limiter.
		steps.Get("/recovery-codes", handlers.HandleAuthRecoveryCodesGet(ceremonyBoundary, clientErrorResponder, httpHelper, ceremonyStore, authflow.NewRecoveryCodesPrompt(s.database, userSessionManager, auditLogger)))
		steps.Post("/recovery-codes", handlers.HandleAuthRecoveryCodesPost(ceremonyBoundary, clientErrorResponder, httpHelper, ceremonyStore, authflow.NewRecoveryCodesContinuation(s.database, userSessionManager, auditLogger)))
		legalAcceptance := authflow.NewLegalAcceptance(s.database, userSessionManager, permissionChecker, auditLogger, legalDocuments)
		steps.Get("/legal-acceptance", handlers.HandleLegalAcceptanceGet(ceremonyBoundary, clientErrorResponder, httpHelper, ceremonyStore, legalAcceptance))
		steps.Post("/legal-acceptance", handlers.HandleLegalAcceptancePost(ceremonyBoundary, clientErrorResponder, httpHelper, ceremonyStore, legalAcceptance))
		steps.Get("/consent", handlers.HandleConsentGet(ceremonyBoundary, clientErrorResponder, httpHelper, ceremonyStore, authflow.NewConsentPrompt(s.database, userSessionManager, auditLogger)))
		steps.Post("/consent", handlers.HandleConsentPost(ceremonyBoundary, clientErrorResponder, httpHelper, ceremonyStore, authflow.NewConsentSubmission(s.database, userSessionManager, permissionChecker, auditLogger)))
		r.Get("/logout", handlers.HandleLogoutGet(httpHelper, s.sessionStore, s.database, tokenParser, auditLogger, s.dataCipher, logoutTokens))
		r.Get("/logout/declined", handlers.HandleLogoutDeclinedGet(httpHelper))
		// POST /auth/logout parks a request row for every valid id_token_hint, so it carries its
		// own per-IP admission tier while the rate limiter switch is on (#948 decision 5). The
		// CSRF origin check on the root chain runs ahead of the route, so a cross-site POST
		// without a hint is still refused 403 without spending this budget; GET is not limited.
		r.With(rateLimiter.LimitLogout).Post("/logout", handlers.HandleLogoutPost(httpHelper, s.sessionStore, s.database, tokenParser, auditLogger, s.dataCipher, logoutTokens, baseURL))
	})
	// Token endpoint with ROPC rate limiting (RFC 6749 §4.3.2 MUST protect against brute force).
	// Outside the /auth group, which is mounted on the page branch whole, because it answers on the
	// token branch, the protocol branch counting its faults as refusals. The router answers POST
	// /auth/token from this route, behind the token branch alone; any other method falls to the
	// group its path is under, whose chain runs before the 405, as it did when the route was its
	// own (#435). TokenDPoPNonce heads the route, so an answer the limiter writes to a DPoP request
	// carries its nonce too (#42 decision 7).
	token.With(handlers.TokenDPoPNonce(s.tokenProofs), rateLimiter.LimitROPC).Post("/auth/token", handlers.HandleTokenPost(httpHelper, s.database, tokenIssuer, tokenValidator, auditLogger, rateLimiter, tokenMetrics, s.tokenProofs))
	// Token revocation (RFC 7009, #676), outside the /auth group for the reason the token endpoint
	// is, on a branch of its own that answers a fault 503. No rate limit: the client authenticates
	// before anything else, as at the token endpoint's grants that have none (decision 10).
	revoke.Post("/auth/revoke", handlers.HandleRevokePost(httpHelper, s.database, tokenParser, s.dataCipher, auditLogger, s.revocationMetrics))
	// Token introspection (RFC 7662, #676), outside the /auth group for the same reason, on a branch
	// of its own that counts the faults it answers. POST alone: every other method is a 405 the
	// endpoint answers itself rather than the /auth group's, so no token reaches a URL and the
	// refusal is not stored either (decision 13). No rate limit, as for revocation (decision 10).
	introspect.Post("/auth/introspect", handlers.HandleIntrospectPost(httpHelper, s.database, tokenParser, s.dataCipher, s.introspectionMetrics))
	introspect.Handle("/auth/introspect", handlers.HandleIntrospectOtherMethods())

	pages.Route("/account", func(r *routing.Router) {
		// While registration is unavailable both routes are a 404 ahead of the limiter, so a refused
		// submission spends no budget (#526 decision 2). The POST alone is limited: the GET renders
		// a static form, while the POST probes whether an address already has an account, sends
		// mail to it and writes a row.
		r.With(linkedSignInPageClient, accounthandlers.RefuseUnavailableRegistration(httpHelper)).Get("/register", accounthandlers.HandleRegisterGet(httpHelper, ceremonyStore, legalDocuments, adminConsoleBaseURL))
		// The Turnstile challenge sits between the two, while it is on, as on forgot-password (#642).
		r.With(linkedSignInPageClient, accounthandlers.RefuseUnavailableRegistration(httpHelper), accounthandlers.RequireRegistrationChallenge(httpHelper, ceremonyStore, legalDocuments, s.challengeVerifier, adminConsoleBaseURL), rateLimiter.LimitRegister).Post("/register", accounthandlers.HandleRegisterPost(httpHelper, ceremonyStore, legalDocuments, s.database, userCreator, emailValidator, passwordValidator, emailSender, auditLogger, s.jobs, s.dataCipher, baseURL, adminConsoleBaseURL))
	})
	// From emaillinks.AccountActivatePath, as the reset endpoints above are.
	pages.With(linkedSignInPageClient, rateLimiter.LimitActivate).Get(emaillinks.AccountActivatePath, accounthandlers.HandleActivateGet(httpHelper, s.sessionStore, s.database, auditLogger, s.dataCipher))
	pages.With(linkedSignInPageClient, rateLimiter.LimitActivate).Post(emaillinks.AccountActivatePath, accounthandlers.HandleActivatePost(httpHelper, s.sessionStore, ceremonyStore, s.database, userCreator, passwordValidator, auditLogger, baseURL, adminConsoleBaseURL))

	// Admin API routes
	api.Route("/api/v1/admin", func(r *routing.Router) {
		r.Use(middleware.APIDebug(authServerConfig.DebugAPIRequests))
		r.Use(apiBearer.JWTAuthorizationHeaderToContext())
		r.Use(apiBearer.RequireValidSession(s.database))

		// Scope helper function
		scope := func(perm string) string {
			return builtin.AuthServerResourceIdentifier + ":" + perm
		}

		// Scope sets for granular authorization
		// Users domain: manage-users OR manage
		scopesUsers := []string{
			scope(builtin.ManageUsersPermissionIdentifier),
			scope(builtin.ManagePermissionIdentifier),
		}
		// Users read: admin-read OR manage-users OR manage
		scopesUsersRead := []string{
			scope(builtin.AdminReadPermissionIdentifier),
			scope(builtin.ManageUsersPermissionIdentifier),
			scope(builtin.ManagePermissionIdentifier),
		}
		// Clients domain: manage-clients OR manage
		scopesClients := []string{
			scope(builtin.ManageClientsPermissionIdentifier),
			scope(builtin.ManagePermissionIdentifier),
		}
		// Clients read: admin-read OR manage-clients OR manage
		scopesClientsRead := []string{
			scope(builtin.AdminReadPermissionIdentifier),
			scope(builtin.ManageClientsPermissionIdentifier),
			scope(builtin.ManagePermissionIdentifier),
		}
		// Settings domain: manage-settings OR manage
		scopesSettings := []string{
			scope(builtin.ManageSettingsPermissionIdentifier),
			scope(builtin.ManagePermissionIdentifier),
		}
		// Settings read: admin-read OR manage-settings OR manage
		scopesSettingsRead := []string{
			scope(builtin.AdminReadPermissionIdentifier),
			scope(builtin.ManageSettingsPermissionIdentifier),
			scope(builtin.ManagePermissionIdentifier),
		}
		// Any administrative scope: admin-read, any of the three domains, or manage
		scopesAnyAdmin := []string{
			scope(builtin.AdminReadPermissionIdentifier),
			scope(builtin.ManageUsersPermissionIdentifier),
			scope(builtin.ManageClientsPermissionIdentifier),
			scope(builtin.ManageSettingsPermissionIdentifier),
			scope(builtin.ManagePermissionIdentifier),
		}

		// The user export reads the user and the user's audit events, so its token must reach both
		// the users and the settings domain: admin-read or manage alone, or manage-users together
		// with manage-settings. manage-users alone does not read the audit log, which holds an
		// administrator's settings and client actions (#781 decision 1).
		scopesUserExport := [][]string{
			{scope(builtin.AdminReadPermissionIdentifier)},
			{scope(builtin.ManagePermissionIdentifier)},
			{scope(builtin.ManageUsersPermissionIdentifier), scope(builtin.ManageSettingsPermissionIdentifier)},
		}
		// Roles read: any scope that reads users or clients (admin-read, manage-users,
		// manage-clients, or manage), so either kind of giver can find the role they give (#1116
		// decision 13).
		scopesRolesRead := []string{
			scope(builtin.AdminReadPermissionIdentifier),
			scope(builtin.ManageUsersPermissionIdentifier),
			scope(builtin.ManageClientsPermissionIdentifier),
			scope(builtin.ManagePermissionIdentifier),
		}
		// Roles write: manage, or manage-users together with manage-clients (#1116 decision 13).
		scopesRolesWrite := [][]string{
			{scope(builtin.ManagePermissionIdentifier)},
			{scope(builtin.ManageUsersPermissionIdentifier), scope(builtin.ManageClientsPermissionIdentifier)},
		}

		// User management routes
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsersRead)).Get("/users/search", apihandlers.HandleUsersSearchGet(s.database))
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsersRead)).Get("/users/{id}", apihandlers.HandleUserGet(s.database))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsers)), http.MethodPut, "/users/{id}/enabled", withCeilings(ceilingTarget), apihandlers.HandleUserEnabledPut(s.database, auditLogger, logoutTokens))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsers)), http.MethodPut, "/users/{id}/profile", withCeilings(ceilingTarget), apihandlers.HandleUserProfilePut(s.database, profileValidator, auditLogger))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsers)), http.MethodPut, "/users/{id}/address", withCeilings(ceilingTarget), apihandlers.HandleUserAddressPut(s.database, addressValidator, auditLogger))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsers)), http.MethodPut, "/users/{id}/email", withCeilings(ceilingTarget), apihandlers.HandleUserEmailPut(s.database, emailValidator, auditLogger))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsers)), http.MethodPost, "/users/{id}/email/verification-code", withCeilings(ceilingTarget), apihandlers.HandleUserEmailVerificationCodePost(s.database, auditLogger, s.dataCipher))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsers)), http.MethodPut, "/users/{id}/phone", withCeilings(ceilingTarget), apihandlers.HandleUserPhonePut(s.database, phoneValidator, auditLogger))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsers)), http.MethodPut, "/users/{id}/password", withCeilings(ceilingTarget), apihandlers.HandleUserPasswordPut(s.database, passwordValidator, auditLogger, notifier, logoutTokens))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsers)), http.MethodPut, "/users/{id}/otp", withCeilings(ceilingTarget), apihandlers.HandleUserOTPPut(s.database, auditLogger, notifier))
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsersRead)).Get("/users/{id}/profile-picture", apihandlers.HandleUserProfilePictureGet(s.database, baseURL))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsers)), http.MethodPost, "/users/{id}/profile-picture", withCeilings(ceilingTarget), apihandlers.HandleUserProfilePicturePost(s.database, auditLogger, baseURL, maxUploadBytes))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsers)), http.MethodDelete, "/users/{id}/profile-picture", withCeilings(ceilingTarget), apihandlers.HandleUserProfilePictureDelete(s.database, auditLogger))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsers)), http.MethodPost, "/users/create",
			noCeiling("creates a user, granted only manage-account, which is not administrative: a new user is never an administrator"),
			apihandlers.HandleUserCreatePost(httpHelper, s.database, userCreator, emailValidator, profileValidator, passwordValidator, auditLogger, emailSender, s.dataCipher, baseURL))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsers)), http.MethodDelete, "/users/{id}", withCeilings(ceilingTarget), apihandlers.HandleUserDelete(s.database, auditLogger, notifier, logoutTokens))
		r.With(apiBearer.RequireBearerTokenScopeSetAnyOf(scopesUserExport)).Get("/users/{id}/export", apihandlers.HandleUserExportGet(s.database, auditLogger, baseURL))

		// User attributes routes
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsersRead)).Get("/users/{id}/attributes", apihandlers.HandleUserAttributesGet(s.database))
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsersRead)).Get("/user-attributes/{id}", apihandlers.HandleUserAttributeGet(s.database))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsers)), http.MethodPost, "/user-attributes", withCeilings(ceilingTarget), apihandlers.HandleUserAttributeCreatePost(s.database, identifierValidator, auditLogger))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsers)), http.MethodPut, "/user-attributes/{id}", withCeilings(ceilingTarget), apihandlers.HandleUserAttributeUpdatePut(s.database, identifierValidator, auditLogger))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsers)), http.MethodDelete, "/user-attributes/{id}", withCeilings(ceilingTarget), apihandlers.HandleUserAttributeDelete(s.database, auditLogger))

		// User session routes
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsersRead)).Get("/users/{id}/sessions", apihandlers.HandleUserSessionsGet(s.database))
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsersRead)).Get("/user-sessions/{id}", apihandlers.HandleUserSessionGet(s.database))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsers)), http.MethodDelete, "/user-sessions/{id}", withCeilings(ceilingTarget), apihandlers.HandleUserSessionDelete(s.database, auditLogger, logoutTokens))

		// User consent routes
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsersRead)).Get("/users/{id}/consents", apihandlers.HandleUserConsentsGet(s.database))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsers)), http.MethodDelete, "/user-consents/{id}", withCeilings(ceilingTarget), apihandlers.HandleUserConsentDelete(s.database, auditLogger, logoutTokens))

		// A user's connected clients: consents and live grants, and their disconnect (#135 decision 2).
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsersRead)).Get("/users/{id}/connected-clients", apihandlers.HandleUserConnectedClientsGet(s.database))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsers)), http.MethodDelete, "/users/{id}/connected-clients/{clientId}", withCeilings(ceilingTarget), apihandlers.HandleUserConnectedClientDelete(s.database, auditLogger, logoutTokens))

		// The legal document versions the user accepted, read as part of the user (#622 decision 6).
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsersRead)).Get("/users/{id}/legal-document-acceptances", apihandlers.HandleUserLegalDocumentAcceptancesGet(s.database, baseURL))

		// Group management routes
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsersRead)).Get("/groups", apihandlers.HandleGroupsGet(s.database))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsers)), http.MethodPost, "/groups",
			noCeiling("creates a group, which holds no permission: a new group is never an administrator"),
			apihandlers.HandleGroupCreatePost(s.database, identifierValidator, auditLogger))
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsersRead)).Get("/groups/{id}", apihandlers.HandleGroupGet(s.database))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsers)), http.MethodPut, "/groups/{id}", withCeilings(ceilingTarget), apihandlers.HandleGroupUpdatePut(s.database, identifierValidator, auditLogger))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsers)), http.MethodDelete, "/groups/{id}", withCeilings(ceilingGrant), apihandlers.HandleGroupDelete(s.database, auditLogger))
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsersRead)).Get("/groups/{id}/members", apihandlers.HandleGroupMembersGet(s.database))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsers)), http.MethodPost, "/groups/{id}/members", withCeilings(ceilingGrant, ceilingTarget), apihandlers.HandleGroupMemberAddPost(s.database, auditLogger))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsers)), http.MethodDelete, "/groups/{id}/members/{userId}", withCeilings(ceilingGrant, ceilingTarget), apihandlers.HandleGroupMemberDelete(s.database, auditLogger))
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsersRead)).Get("/users/{id}/groups", apihandlers.HandleUserGroupsGet(s.database))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsers)), http.MethodPut, "/users/{id}/groups", withCeilings(ceilingGrant, ceilingTarget), apihandlers.HandleUserGroupsPut(s.database, auditLogger))

		// Group search
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsersRead)).Get("/groups/search", apihandlers.HandleGroupsSearchGet(s.database))

		// Group attributes routes
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsersRead)).Get("/groups/{id}/attributes", apihandlers.HandleGroupAttributesGet(s.database))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsers)), http.MethodPost, "/group-attributes", withCeilings(ceilingTarget), apihandlers.HandleGroupAttributeCreatePost(s.database, identifierValidator, auditLogger))
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsersRead)).Get("/group-attributes/{id}", apihandlers.HandleGroupAttributeGet(s.database))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsers)), http.MethodPut, "/group-attributes/{id}", withCeilings(ceilingTarget), apihandlers.HandleGroupAttributeUpdatePut(s.database, identifierValidator, auditLogger))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsers)), http.MethodDelete, "/group-attributes/{id}", withCeilings(ceilingTarget), apihandlers.HandleGroupAttributeDelete(s.database, auditLogger))

		// User permissions routes
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsersRead)).Get("/users/{id}/permissions", apihandlers.HandleUserPermissionsGet(s.database))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsers)), http.MethodPut, "/users/{id}/permissions", withCeilings(ceilingGrant, ceilingTarget), apihandlers.HandleUserPermissionsPut(s.database, auditLogger))

		// Group permissions routes
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsersRead)).Get("/groups/{id}/permissions", apihandlers.HandleGroupPermissionsGet(s.database))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsers)), http.MethodPut, "/groups/{id}/permissions", withCeilings(ceilingGrant, ceilingTarget), apihandlers.HandleGroupPermissionsPut(s.database, auditLogger))

		// Users and roles with a permission
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsersRead)).Get("/permissions/{permissionId}/users", apihandlers.HandlePermissionUsersGet(s.database))
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesRolesRead)).Get("/permissions/{id}/roles", apihandlers.HandlePermissionRolesGet(s.database))

		// Role management routes (#1116 decisions 13, 18, 20 and 21)
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesRolesRead)).Get("/roles", apihandlers.HandleRolesGet(s.database))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeSetAnyOf(scopesRolesWrite)), http.MethodPost, "/roles", withCeilings(ceilingGrant), apihandlers.HandleRoleCreatePost(s.database, identifierValidator, auditLogger))
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesRolesRead)).Get("/roles/{id}", apihandlers.HandleRoleGet(s.database))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeSetAnyOf(scopesRolesWrite)), http.MethodPut, "/roles/{id}", withCeilings(ceilingTarget), apihandlers.HandleRoleUpdatePut(s.database, identifierValidator, auditLogger))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeSetAnyOf(scopesRolesWrite)), http.MethodDelete, "/roles/{id}", withCeilings(ceilingGrant), apihandlers.HandleRoleDelete(s.database, auditLogger))
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesRolesRead)).Get("/roles/{id}/permissions", apihandlers.HandleRolePermissionsGet(s.database))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeSetAnyOf(scopesRolesWrite)), http.MethodPut, "/roles/{id}/permissions", withCeilings(ceilingGrant, ceilingTarget), apihandlers.HandleRolePermissionsPut(s.database, auditLogger))
		r.With(apiBearer.RequireBearerTokenScope(scope(builtin.ManagePermissionIdentifier))).Get("/roles/{id}/reach", apihandlers.HandleRoleReachGet(s.database))

		// Role assignments: holder list saves and role direct holders (#1116 decisions 13, 16, 20 and 21)
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsersRead)).Get("/users/{id}/roles", apihandlers.HandleUserRolesGet(s.database))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsers)), http.MethodPut, "/users/{id}/roles", withCeilings(ceilingGrant, ceilingTarget), apihandlers.HandleUserRolesPut(s.database, auditLogger))
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsersRead)).Get("/groups/{id}/roles", apihandlers.HandleGroupRolesGet(s.database))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsers)), http.MethodPut, "/groups/{id}/roles", withCeilings(ceilingGrant, ceilingTarget), apihandlers.HandleGroupRolesPut(s.database, auditLogger))
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesClientsRead)).Get("/clients/{id}/roles", apihandlers.HandleClientRolesGet(s.database))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesClients)), http.MethodPut, "/clients/{id}/roles", withCeilings(ceilingGrant, ceilingTarget), apihandlers.HandleClientRolesPut(s.database, auditLogger))

		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsersRead)).Get("/roles/{id}/users", apihandlers.HandleRoleUsersGet(s.database))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsers)), http.MethodPost, "/roles/{id}/users", withCeilings(ceilingGrant, ceilingTarget), apihandlers.HandleRoleUserAddPost(s.database, auditLogger))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsers)), http.MethodDelete, "/roles/{id}/users/{userId}", withCeilings(ceilingGrant, ceilingTarget), apihandlers.HandleRoleUserDelete(s.database, auditLogger))
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsersRead)).Get("/roles/{id}/groups", apihandlers.HandleRoleGroupsGet(s.database))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsers)), http.MethodPost, "/roles/{id}/groups", withCeilings(ceilingGrant, ceilingTarget), apihandlers.HandleRoleGroupAddPost(s.database, auditLogger))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesUsers)), http.MethodDelete, "/roles/{id}/groups/{groupId}", withCeilings(ceilingGrant, ceilingTarget), apihandlers.HandleRoleGroupDelete(s.database, auditLogger))
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesClientsRead)).Get("/roles/{id}/clients", apihandlers.HandleRoleClientsGet(s.database))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesClients)), http.MethodPost, "/roles/{id}/clients", withCeilings(ceilingGrant, ceilingTarget), apihandlers.HandleRoleClientAddPost(s.database, auditLogger))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesClients)), http.MethodDelete, "/roles/{id}/clients/{clientId}", withCeilings(ceilingGrant, ceilingTarget), apihandlers.HandleRoleClientDelete(s.database, auditLogger))

		// Resources routes (part of settings domain - defines permissions structure)
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettingsRead)).Get("/resources", apihandlers.HandleResourcesGet(s.database))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettings)), http.MethodPost, "/resources",
			noCeiling("creates a resource, whose permissions confer no power in this server"),
			apihandlers.HandleResourceCreatePost(s.database, identifierValidator, auditLogger))
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettingsRead)).Get("/resources/{id}", apihandlers.HandleResourceGet(s.database))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettings)), http.MethodPut, "/resources/{id}",
			noCeiling("the authserver resource's identifier cannot be changed, and no other resource's permissions confer power in this server"),
			apihandlers.HandleResourceUpdatePut(s.database, identifierValidator, auditLogger))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettings)), http.MethodDelete, "/resources/{id}",
			noCeiling("the authserver resource cannot be deleted, and no other resource's permissions confer power in this server"),
			apihandlers.HandleResourceDelete(s.database, auditLogger))
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettingsRead)).Get("/resources/{resourceId}/permissions", apihandlers.HandlePermissionsByResourceGet(s.database))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettings)), http.MethodPut, "/resources/{resourceId}/permissions", withCeilings(ceilingTarget), apihandlers.HandleResourcePermissionsPut(s.database, identifierValidator, auditLogger))

		// Legal documents (settings domain: a document sets rules for the whole instance, #622
		// decision 6). Reading also accepts admin-read; every change, the preview included, needs
		// manage-settings or manage.
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettingsRead)).Get("/legal-documents", apihandlers.HandleLegalDocumentsGet(s.database))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettings)), http.MethodPost, "/legal-documents",
			noCeiling("creates a legal document's draft, which applies to no one until it is published, and gives the caller no authority it lacks"),
			apihandlers.HandleLegalDocumentCreatePost(s.database, auditLogger))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettings)), http.MethodPost, "/legal-documents/preview",
			noCeiling("renders Markdown and changes nothing"),
			apihandlers.HandleLegalDocumentPreviewPost())
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettingsRead)).Get("/legal-documents/{id}", apihandlers.HandleLegalDocumentGet(s.database))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettings)), http.MethodDelete, "/legal-documents/{id}",
			noCeiling("deletes a document that was never published and gives the caller no authority it lacks"),
			apihandlers.HandleLegalDocumentDelete(s.database, auditLogger))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettings)), http.MethodPut, "/legal-documents/{id}/draft",
			noCeiling("saves a draft, which applies to no one, and gives the caller no authority it lacks"),
			apihandlers.HandleLegalDocumentDraftPut(s.database, auditLogger))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettings)), http.MethodPost, "/legal-documents/{id}/publish",
			noCeiling("changes what users read and accept and gives the caller no authority it lacks"),
			apihandlers.HandleLegalDocumentPublishPost(s.database, auditLogger))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettings)), http.MethodPost, "/legal-documents/{id}/retire",
			noCeiling("changes what users read and accept and gives the caller no authority it lacks"),
			apihandlers.HandleLegalDocumentRetirePost(s.database, auditLogger))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettings)), http.MethodPost, "/legal-documents/{id}/restore",
			noCeiling("changes what users read and accept and gives the caller no authority it lacks"),
			apihandlers.HandleLegalDocumentRestorePost(s.database, auditLogger))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettings)), http.MethodPut, "/legal-documents/{id}/apps",
			noCeiling("changes which apps a document applies to, never the admin console's own client, and gives the caller no authority it lacks"),
			apihandlers.HandleLegalDocumentAppsPut(s.database, auditLogger))
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettingsRead)).Get("/legal-documents/{id}/versions/{version}", apihandlers.HandleLegalDocumentVersionGet(s.database))

		// Client management routes
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesClientsRead)).Get("/clients", apihandlers.HandleClientsGet(s.database))
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesClientsRead)).Get("/clients/{id}", apihandlers.HandleClientGet(s.database))
		// The secret is a credential, so admin-read does not reach it (#403), and reading it is
		// the one read a ceiling guards (#402 decision 8).
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesClients)), http.MethodGet, "/clients/{id}/secret", withCeilings(ceilingTarget), apihandlers.HandleClientSecretGet(s.database, auditLogger, s.dataCipher))
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesClientsRead)).Get("/clients/{id}/sessions", apihandlers.HandleClientSessionsGet(s.database))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesClients)), http.MethodPost, "/clients",
			noCeiling("creates a client, which holds no permission: a new client is never an administrator"),
			apihandlers.HandleClientCreatePost(s.database, identifierValidator, auditLogger, s.dataCipher))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesClients)), http.MethodPut, "/clients/{id}", withCeilings(ceilingTarget), apihandlers.HandleClientUpdatePut(s.database, identifierValidator, auditLogger))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesClients)), http.MethodPut, "/clients/{id}/authentication", withCeilings(ceilingTarget), apihandlers.HandleClientAuthenticationPut(s.database, auditLogger, s.dataCipher))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesClients)), http.MethodPut, "/clients/{id}/oauth2-flows", withCeilings(ceilingTarget), apihandlers.HandleClientOAuth2FlowsPut(s.database, auditLogger))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesClients)), http.MethodPut, "/clients/{id}/redirect-uris", withCeilings(ceilingTarget), apihandlers.HandleClientRedirectURIsPut(s.database, auditLogger))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesClients)), http.MethodPut, "/clients/{id}/post-logout-redirect-uris", withCeilings(ceilingTarget), apihandlers.HandleClientPostLogoutRedirectURIsPut(s.database, auditLogger))
		// Setting or changing the URI is reserved to authserver:manage by the handler (#784 decision 15).
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesClients)), http.MethodPut, "/clients/{id}/backchannel-logout", withCeilings(ceilingTarget, ceilingBackchannelLogoutURI), apihandlers.HandleClientBackchannelLogoutPut(s.database, auditLogger))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesClients)), http.MethodPut, "/clients/{id}/dpop", withCeilings(ceilingTarget), apihandlers.HandleClientDPoPPut(s.database, auditLogger))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesClients)), http.MethodPut, "/clients/{id}/brand", withCeilings(ceilingTarget), apihandlers.HandleClientBrandPut(s.database, auditLogger))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesClients)), http.MethodPut, "/clients/{id}/web-origins", withCeilings(ceilingTarget), apihandlers.HandleClientWebOriginsPut(s.database, auditLogger))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesClients)), http.MethodPut, "/clients/{id}/tokens", withCeilings(ceilingTarget), apihandlers.HandleClientTokensPut(s.database, auditLogger))
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesClientsRead)).Get("/clients/{id}/permissions", apihandlers.HandleClientPermissionsGet(s.database))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesClients)), http.MethodPut, "/clients/{id}/permissions", withCeilings(ceilingGrant, ceilingTarget), apihandlers.HandleClientPermissionsPut(s.database, auditLogger))
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesClientsRead)).Get("/clients/{id}/introspection-resources", apihandlers.HandleClientIntrospectionResourcesGet(s.database))
		// Listing the authserver resource for introspection is held where granting an administrative
		// permission is, and the list is a write on its client like any other (#676 decision 14).
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesClients)), http.MethodPut, "/clients/{id}/introspection-resources", withCeilings(ceilingGrant, ceilingTarget), apihandlers.HandleClientIntrospectionResourcesPut(s.database, auditLogger))
		// The legal documents that apply to the client, read as part of the client (#622 decision 6).
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesClientsRead)).Get("/clients/{id}/legal-documents", apihandlers.HandleClientLegalDocumentsGet(s.database))
		// Switching a client's allowance to request the administrative scopes makes an administrator
		// client or changes one, so every caller below authserver:manage is refused it (#499 decision 4).
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesClients)), http.MethodPut, "/clients/{id}/administrative-scopes", withCeilings(ceilingTarget), apihandlers.HandleClientAdministrativeScopesPut(s.database, auditLogger))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesClients)), http.MethodDelete, "/clients/{id}", withCeilings(ceilingTarget), apihandlers.HandleClientDelete(s.database, auditLogger))
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesClientsRead)).Get("/clients/{id}/logo", apihandlers.HandleClientLogoGet(s.database, baseURL))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesClients)), http.MethodPost, "/clients/{id}/logo", withCeilings(ceilingTarget), apihandlers.HandleClientLogoPost(s.database, auditLogger, baseURL, maxUploadBytes))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesClients)), http.MethodDelete, "/clients/{id}/logo", withCeilings(ceilingTarget), apihandlers.HandleClientLogoDelete(s.database, auditLogger))

		// Settings - General
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettingsRead)).Get("/settings/general", apihandlers.HandleSettingsGeneralGet())
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettings)), http.MethodPut, "/settings/general",
			noCeiling("changes posture and gives the caller no authority it lacks (#402 decision 7)"),
			apihandlers.HandleSettingsGeneralPut(s.database, auditLogger, s.cfg.AuthServer.BaseURL))

		// Settings - Email
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettingsRead)).Get("/settings/email", apihandlers.HandleSettingsEmailGet())
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettings)), http.MethodPut, "/settings/email", withCeilings(ceilingSettings), apihandlers.HandleSettingsEmailPut(s.database, emailValidator, auditLogger, s.dataCipher))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettings)), http.MethodPost, "/settings/email/send-test",
			noCeiling("sends one message through the stored SMTP settings and changes none of them"),
			apihandlers.HandleSettingsEmailSendTestPost(emailValidator, emailSender, httpHelper, auditLogger))

		// Email templates (#818 decisions 9 and 10): reading takes any scope that reads settings;
		// saving and resetting change what users' mail says, which the handlers reserve to
		// authserver:manage under the settings ceiling.
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettingsRead)).Get("/email-templates", apihandlers.HandleEmailTemplatesGet(s.database))
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettingsRead)).Get("/email-templates/{email}", apihandlers.HandleEmailTemplateGet(s.database))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettings)), http.MethodPut, "/email-templates/{email}/{language}", withCeilings(ceilingSettings), apihandlers.HandleEmailTemplatePut(s.database, auditLogger))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettings)), http.MethodDelete, "/email-templates/{email}/{language}", withCeilings(ceilingSettings), apihandlers.HandleEmailTemplateDelete(s.database, auditLogger))
		// The preview stores and sends nothing, so it reads as the read does; the test send sends
		// text nobody has saved, which its handler reserves to authserver:manage (#818 decisions 11
		// and 12).
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettingsRead)), http.MethodPost, "/email-templates/{email}/{language}/preview",
			noCeiling("draws an email with sample values and stores and sends nothing"),
			apihandlers.HandleEmailTemplatePreviewPost(s.database, httpHelper))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettings)), http.MethodPost, "/email-templates/{email}/{language}/send-test", withCeilings(ceilingSettings), apihandlers.HandleEmailTemplateSendTestPost(s.database, emailValidator, emailSender, httpHelper, auditLogger))

		// Settings - Turnstile
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettingsRead)).Get("/settings/turnstile", apihandlers.HandleSettingsTurnstileGet())
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettings)), http.MethodPut, "/settings/turnstile",
			noCeiling("changes posture, which a wrong site key can turn into denied sign-ins, and gives the caller no authority it lacks (#402 decision 7)"),
			apihandlers.HandleSettingsTurnstilePut(s.database, auditLogger, s.dataCipher, s.secretKeyChecker))

		// Settings - Sessions
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettingsRead)).Get("/settings/sessions", apihandlers.HandleSettingsSessionsGet())
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettings)), http.MethodPut, "/settings/sessions",
			noCeiling("changes posture and gives the caller no authority it lacks (#402 decision 7)"),
			apihandlers.HandleSettingsSessionsPut(s.database, auditLogger))

		// Brands (#810, settings domain): the looks the pages are drawn in, the default among them.
		// Reading also accepts admin-read; every change needs manage-settings or manage.
		// What a brand says — its footer links, support contact and custom CSS — is reserved to
		// authserver:manage (#946 decision 1).
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettingsRead)).Get("/brands", apihandlers.HandleBrandsGet(s.database, baseURL))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettings)), http.MethodPost, "/brands", withCeilings(ceilingBrandContent), apihandlers.HandleBrandCreatePost(s.database, auditLogger, baseURL))
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettingsRead)).Get("/brands/{id}", apihandlers.HandleBrandGet(s.database, baseURL))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettings)), http.MethodPut, "/brands/{id}", withCeilings(ceilingBrandContent), apihandlers.HandleBrandUpdatePut(s.database, auditLogger, baseURL))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettings)), http.MethodDelete, "/brands/{id}",
			noCeiling("deletes a brand that is not the default, which changes how no page looks and gives the caller no authority it lacks (#402 decision 7)"),
			apihandlers.HandleBrandDelete(s.database, auditLogger))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettings)), http.MethodPost, "/brands/{id}/make-default",
			noCeiling("changes how pages look and gives the caller no authority it lacks (#402 decision 7)"),
			apihandlers.HandleBrandMakeDefaultPost(s.database, auditLogger, baseURL))
		// The built-in themes a brand can take, reference data behind the same read scopes.
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettingsRead)).Get("/brand-themes", apihandlers.HandleBrandThemesGet())
		// Brand assets (#813 decision 1): a file uploaded as an asset of a kind, one route per kind so
		// each has its own row in the request-body table, and an asset read by its id.
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettings)), http.MethodPost, "/brand-assets/logo",
			noCeiling("stores a file no page draws until a brand names it, and gives the caller no authority it lacks (#402 decision 7)"),
			apihandlers.HandleBrandAssetPost(s.database, auditLogger, baseURL, record.BrandAssetKindLogo))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettings)), http.MethodPost, "/brand-assets/favicon",
			noCeiling("stores a file no page draws until a brand names it, and gives the caller no authority it lacks (#402 decision 7)"),
			apihandlers.HandleBrandAssetPost(s.database, auditLogger, baseURL, record.BrandAssetKindFavicon))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettings)), http.MethodPost, "/brand-assets/background",
			noCeiling("stores a file no page draws until a brand names it, and gives the caller no authority it lacks (#402 decision 7)"),
			apihandlers.HandleBrandAssetPost(s.database, auditLogger, baseURL, record.BrandAssetKindBackground))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettings)), http.MethodPost, "/brand-assets/font",
			noCeiling("stores a file no page draws until a brand names it, and gives the caller no authority it lacks (#402 decision 7)"),
			apihandlers.HandleBrandAssetPost(s.database, auditLogger, baseURL, record.BrandAssetKindFont))
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettingsRead)).Get("/brand-assets/{id}", apihandlers.HandleBrandAssetGet(s.database, baseURL))

		// Settings - Tokens
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettingsRead)).Get("/settings/tokens", apihandlers.HandleSettingsTokensGet())
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettings)), http.MethodPut, "/settings/tokens",
			noCeiling("changes posture and gives the caller no authority it lacks (#402 decision 7)"),
			apihandlers.HandleSettingsTokensPut(s.database, auditLogger))

		// Settings - Keys
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettingsRead)).Get("/settings/keys", apihandlers.HandleSettingsKeysGet(s.database))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettings)), http.MethodPost, "/settings/keys/rotate",
			noCeiling("rotates the signing keys, which can deny service and gives the caller no authority it lacks (#402 decision 7)"),
			apihandlers.HandleSettingsKeysRotatePost(s.database, auditLogger, s.dataCipher))
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettings)), http.MethodDelete, "/settings/keys/{id}",
			noCeiling("deletes a previous signing key, which can deny service and gives the caller no authority it lacks (#402 decision 7)"),
			apihandlers.HandleSettingsKeyDelete(s.database, auditLogger))

		// Settings - Audit Logs
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettingsRead)).Get("/settings/audit-logs", apihandlers.HandleSettingsAuditLogsGet())
		registerAdminRoute(r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettings)), http.MethodPut, "/settings/audit-logs", withCeilings(ceilingSettings), apihandlers.HandleSettingsAuditLogsPut(s.database, auditLogger))

		// Audit Logs Viewer
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettingsRead)).Get("/audit-logs", apihandlers.HandleAuditLogsGet(s.database))
		// The catalog the auditEvent filter above accepts. Same read scope, because it describes
		// that endpoint and tells a caller nothing the endpoint itself does not (#351).
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesSettingsRead)).Get("/audit-logs/event-types", apihandlers.HandleAuditEventTypesGet())

		// Reference data routes (read-only, accessible by any admin scope). Static, so it reveals
		// nothing about any user, and a manage-users caller needs its ids to set a phone (#563).
		r.With(apiBearer.RequireBearerTokenScopeAnyOf(scopesAnyAdmin)).Get("/phone-countries", apihandlers.HandlePhoneCountriesGet())
	})

	// Account API routes (self-service)
	api.Route("/api/v1/account", func(r *routing.Router) {
		r.Use(middleware.APIDebug(authServerConfig.DebugAPIRequests))
		r.Use(apiBearer.JWTAuthorizationHeaderToContext())
		r.Use(apiBearer.RequireBearerTokenScope(builtin.AuthServerResourceIdentifier + ":" + builtin.ManageAccountPermissionIdentifier))
		// After the scope check, so an insufficient-scope caller still receives the 403 it
		// receives today. These handlers resolve the acting user from `sub`, which is the
		// client identifier on a client_credentials token, so the token type must be gated.
		r.Use(apiBearer.RequireUserBoundToken())
		r.Use(apiBearer.RequireValidSession(s.database))
		// An email sent from here is drawn in the brand of the client the token names (#817).
		r.Use(middleware.TokenPageClient())

		r.Get("/profile", apihandlers.HandleAccountProfileGet(s.database))
		r.Put("/profile", apihandlers.HandleAccountProfilePut(s.database, profileValidator, auditLogger))
		// The email change verifies the account password too, so it spends the same bucket as
		// the password and OTP changes below (#404). Past the password it mails a verification code
		// to whatever address the user asks for at once, whatever the resend cooldown, so every
		// change counts on the account first, and a request that tier refuses never reaches the
		// password check (#683, #947 decision 7).
		r.With(rateLimiter.LimitAccountEmailChange, rateLimiter.LimitAccountPassword).Put("/email",
			apihandlers.HandleAccountEmailPut(httpHelper, s.database, emailValidator, emailSender, auditLogger, rateLimiter, s.dataCipher, adminConsoleBaseURL))
		// Cancelling a pending email change asks for no password, mails nothing and works even
		// while email is off (#947 decisions 5 and 16).
		r.Delete("/email/pending", apihandlers.HandleAccountEmailPendingDelete(s.database, auditLogger))
		// The send counts every request on the account, beside its own five minute resend cooldown:
		// the account chooses the address it mails, so each send is a mail to any address (#404).
		r.With(rateLimiter.LimitEmailVerificationSend).Post("/email/verification/send",
			apihandlers.HandleAccountEmailVerificationSendPost(httpHelper, s.database, emailSender, auditLogger, s.dataCipher, adminConsoleBaseURL))
		// The verification check counts failures only, in a bucket of its own.
		r.With(rateLimiter.LimitEmailVerification).Post("/email/verification",
			apihandlers.HandleAccountEmailVerificationPost(s.database, auditLogger, rateLimiter, s.dataCipher, notifier))
		r.Put("/phone", apihandlers.HandleAccountPhonePut(s.database, phoneValidator, auditLogger))
		r.Put("/address", apihandlers.HandleAccountAddressPut(s.database, addressValidator, auditLogger))
		// One limiter over these PUTs and the email change above, which is what makes the
		// failure budget shared: they verify the same password, so separate buckets would hand
		// an attacker more guesses by alternating. The enrollment GET between them checks no
		// credential. Ahead of it, one more over these PUTs and the new set of recovery codes
		// below counts every change, since each sends the user a notice: a request it refuses
		// never reaches the password check, and one that check refuses is counted (#724).
		r.With(rateLimiter.LimitAccountCredentialChange, rateLimiter.LimitAccountPassword).Put("/password",
			apihandlers.HandleAccountPasswordPut(s.database, passwordValidator, auditLogger, rateLimiter, notifier, logoutTokens))
		// The setup key is the secret the user's authenticator will run on, so only the admin
		// console's own client is handed it, as deletion and the download below (#943 decision 1).
		// The guard comes before the handler, so another client's token reads and issues nothing.
		r.With(apiBearer.RequireAdminConsoleClient()).Get("/otp/enrollment",
			apihandlers.HandleAccountOTPEnrollmentGet(s.database, otpSecretGenerator, s.dataCipher))
		// The handler runs the console-client guard over an enable alone: turning two-factor
		// authentication on is the console's, as the setup key is, and the disable stays open to any
		// client that sends the password (#943 decision 2). The change limit counts a refused enable too.
		r.With(rateLimiter.LimitAccountCredentialChange, rateLimiter.LimitAccountPassword).Put("/otp",
			apihandlers.HandleAccountOTPPut(s.database, auditLogger, rateLimiter, s.dataCipher, notifier,
				apiBearer.RequireAdminConsoleClient()))
		// The count of unused recovery codes checks no credential; a new set takes the password,
		// so it spends the same bucket as the changes above (#257 decision 8).
		r.Get("/otp/recovery-codes", apihandlers.HandleAccountRecoveryCodesGet(s.database))
		r.With(rateLimiter.LimitAccountCredentialChange, rateLimiter.LimitAccountPassword).Post("/otp/recovery-codes",
			apihandlers.HandleAccountRecoveryCodesPost(s.database, auditLogger, rateLimiter, notifier))
		// Deleting the account answers only the admin console's own client, so an application the
		// user granted manage-account cannot delete it (#783 decision 3). The client guard comes
		// first, so another client's token spends nothing. The deletion checks the password and a
		// code, so it spends the bucket the changes above share; it sends one notice, and only when
		// it succeeds, so it takes no account_credential_change (decision 4).
		r.With(apiBearer.RequireAdminConsoleClient(), rateLimiter.LimitAccountPassword).Post("/deletion",
			apihandlers.HandleAccountDeletionPost(s.database, auditLogger, rateLimiter, s.dataCipher, notifier, logoutTokens))
		// The download of the account's own data answers only the admin console's own client, then
		// only a sign-in within the last five minutes at urn:goiabada:level2_optional or above, with
		// RFC 9470's step-up challenge (#782 decisions 1 and 3). The client guard comes first, so
		// another app is told what is true for it and never asked to sign the user in again; the
		// account_export tier comes last, so a request either guard refuses spends nothing
		// (decision 5).
		r.With(apiBearer.RequireAdminConsoleClient(),
			apiBearer.RequireRecentAuthentication(accountExportMaxAge, record.ACRLevel2Optional, time.Now),
			rateLimiter.LimitAccountExport).Get("/export",
			apihandlers.HandleAccountExportGet(s.database, auditLogger, baseURL))
		r.Get("/consents", apihandlers.HandleAccountConsentsGet(s.database))
		r.Delete("/consents/{id}", apihandlers.HandleAccountConsentDelete(s.database, auditLogger, logoutTokens))
		// The clients the caller is connected to, with or without a consent, and the disconnect of
		// one, the operation a consent withdrawal runs (#135 decisions 2 and 4).
		r.Get("/connected-clients", apihandlers.HandleAccountConnectedClientsGet(s.database))
		r.Delete("/connected-clients/{clientId}", apihandlers.HandleAccountConnectedClientDelete(s.database, auditLogger, logoutTokens))
		// The legal document versions the caller accepted (#622 decision 10).
		r.Get("/legal-document-acceptances", apihandlers.HandleAccountLegalDocumentAcceptancesGet(s.database, baseURL))

		// Sessions (self-service)
		r.Get("/sessions", apihandlers.HandleAccountSessionsGet(s.database))
		r.Delete("/sessions/{id}", apihandlers.HandleAccountSessionDelete(s.database, auditLogger, logoutTokens))

		// Logout request (self-service)
		r.Post("/logout-request", apihandlers.HandleAccountLogoutRequestPost(s.database, s.dataCipher, baseURL))

		// Profile picture (self-service)
		r.Get("/profile-picture", apihandlers.HandleAccountProfilePictureGet(s.database, baseURL))
		r.Post("/profile-picture", apihandlers.HandleAccountProfilePicturePost(s.database, auditLogger, baseURL, maxUploadBytes))
		r.Delete("/profile-picture", apihandlers.HandleAccountProfilePictureDelete(s.database, auditLogger))
	})

	// Browser session store, for the admin console (#266).
	//
	// The admin console keeps no database connection, so its browser sessions live in a
	// row here and it reaches them through these five operations. What it sends is
	// ciphertext encrypted with its own session keys, so nothing crossing this boundary
	// is readable on this side.
	//
	// POST throughout, with the session identifier in the body and never in the request
	// line: a handle in a path lands in this server's access log and in every proxy in
	// front of it.
	api.Route("/api/v1/sessions", func(r *routing.Router) {
		// No middleware.APIDebug here, and it is the only /api/v1 group without it. That
		// middleware logs whole request and response bodies, redacting by field name, and
		// this group's fields are called "id" and "data": neither matches its key set nor
		// its password/secret/otp/token substring net, so turning the debug flag on would
		// write every live admin console session handle into this server's log in the
		// clear, beside the session ciphertext. The identifier is in the body rather than
		// the request line precisely so that it never reaches a log, and a debug switch an
		// operator is offered must not be the thing that undoes it. Widening the redaction
		// set is not the alternative: "id" is a field name the rest of the admin and
		// account API uses everywhere, and redacting it would blind the surface this
		// middleware exists to make debuggable. What is lost is recoverable from the SQL
		// log, which records the digest rather than the handle (#266).
		r.Use(apiBearer.JWTAuthorizationHeaderToContext())
		// The same token lifecycle as the admin API: a token with the pre-#676 header, from
		// another issuer, of a disabled or deleted client, revoked by its jti at /auth/revoke,
		// whose client credentials flow is off (#968), or whose client lost browser-sessions
		// (#944) is refused here too, rather than holding the console's sessions until it expires.
		// The console fetches a fresh token on a 401, so only a client that can no longer get one
		// stays out.
		r.Use(apiBearer.RequireValidSession(s.database))
		// One narrow permission of its own, deliberately not one of the manage-* admin
		// API scopes: holding the admin console's client secret must not be a way to
		// drive the whole admin API with no user present.
		r.Use(apiBearer.RequireBearerTokenScope(builtin.AuthServerResourceIdentifier + ":" + builtin.BrowserSessionsPermissionIdentifier))

		// No RequireUserBoundToken here, and the absence is deliberate. This endpoint is
		// reached only by a client_credentials token, which has no user behind it, so
		// RequireUserBoundToken would refuse every call.
		//
		// The handlers take a database and name the owner themselves. There is no owner
		// parameter anywhere in this group's contract, which is what makes reaching an
		// auth server session impossible to ask for rather than merely refused.
		r.Post("/load", apihandlers.HandleSessionLoadPost(s.database))
		r.Post("/create", apihandlers.HandleSessionCreatePost(s.database))
		r.Post("/update", apihandlers.HandleSessionUpdatePost(s.database))
		r.Post("/touch", apihandlers.HandleSessionTouchPost(s.database))
		r.Post("/delete", apihandlers.HandleSessionDeletePost(s.database))
	})
}
