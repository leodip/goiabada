package server

import (
	"net/http"
	"slices"
	"time"

	"github.com/leodip/goiabada/authserver/internal/accountlaunch"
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
	"github.com/leodip/goiabada/authserver/internal/handlers/accountcardhandlers"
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
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/authserver/internal/urlmatch"
	"github.com/leodip/goiabada/authserver/internal/usercreation"
	"github.com/leodip/goiabada/authserver/internal/usersession"
	"github.com/leodip/goiabada/core/abilities"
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
// it needs none (noCeiling). All routes apply the administrator verification policy after the ability
// check. The two pure previews are exempt from the additional write checks.
type adminRouteCeilings struct {
	ceilings     []adminCeiling
	outside      string
	stepUpExempt string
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

// withoutStepUp marks an admin route exempt from the write-specific authentication
// guard, recording why the operation has no side effects (only the two pure preview endpoints,
// #1171 decision 4).
func (c adminRouteCeilings) withoutStepUp(why string) adminRouteCeilings {
	c.stepUpExempt = why
	return c
}

// adminRouteHandler wraps an Admin API route's handler with its declared ability and, when
// declared (every write route and any read route whose handler applies a ceiling), its
// administrative-policy ceiling classification. Walking the router reads both without changing
// any route's middleware chain or runtime behavior.
type adminRouteHandler struct {
	http.Handler
	ability     abilities.Ability
	hasCeilings bool
	class       adminRouteCeilings
}

// adminRoutes registers Admin API routes on router, mounting each route's scope gate from its
// ability in core/abilities and recording that ability (and any ceiling classification) on the
// wrapped handler so router-walk guards can verify every route.
//
// Only an authserver:manage token creates an administrator, changes one, or changes what reaches
// one, and each handler applies that by calling a ceiling (#402). A write route whose handler
// calls no ceiling lets every scope reaching its ability write to administrators; declaring each
// write route's ceilings or its reason here keeps that decision visible at registration, and
// TestAdminRoutes_EveryWriteRouteDeclaresItsCeiling walks the router to fail on any admin write
// route registered without one. TestAdminRoutes_EveryRouteDeclaresItsAbility walks the router to
// fail on any admin route, read or write, registered without a declared ability (#1131).
type adminRoutes struct {
	router *routing.Router
	bearer *middleware.BearerToken
}

func (a adminRoutes) read(pattern string, ability abilities.Ability, handler http.HandlerFunc) {
	a.register(http.MethodGet, pattern, ability, false, adminRouteCeilings{}, handler)
}

func (a adminRoutes) readWith(pattern string, ability abilities.Ability, extra func(http.Handler) http.Handler, handler http.HandlerFunc) {
	a.register(http.MethodGet, pattern, ability, false, adminRouteCeilings{}, handler, extra)
}

func (a adminRoutes) route(method, pattern string, ability abilities.Ability, class adminRouteCeilings, handler http.HandlerFunc) {
	a.register(method, pattern, ability, true, class, handler)
}

// Classify the registered API operation, never a caller-controlled request path.
// Sign-in username, email, password, OTP and recovery code changes also check the target under the administrators' lock.
func selectiveOperation(method, pattern string, class adminRouteCeilings) bool {
	if slices.Contains(class.ceilings, ceilingGrant) {
		return true
	}
	switch pattern {
	case "/clients/{id}":
		// PUT compares policy fields with the locked settings baseline.
		return method == http.MethodDelete
	case "/clients/{id}/secret", "/clients/{id}/authentication", "/clients/{id}/redirect-uris",
		"/clients/{id}/post-logout-redirect-uris", "/clients/{id}/account-return-uris", "/clients/{id}/backchannel-logout",
		"/clients/{id}/oauth2-flows", "/clients/{id}/web-origins", "/clients/{id}/dpop",
		"/clients/{id}/tokens", "/clients/{id}/administrative-scopes", "/clients",
		"/users/{id}/export", "/users/{id}/enabled", "/users/{id}",
		"/settings/general", "/settings/sign-in-identifier", "/settings/sign-in-methods", "/settings/sessions", "/settings/tokens", "/settings/remember-browser",
		"/settings/turnstile", "/settings/email", "/settings/keys/rotate", "/settings/keys/{id}",
		"/settings/audit-logs", "/settings/new-user-defaults":
		return true
	}
	return false
}

func (a adminRoutes) register(method, pattern string, ability abilities.Ability, hasCeilings bool, class adminRouteCeilings, handler http.HandlerFunc, extra ...func(http.Handler) http.Handler) {
	var h http.Handler
	if handler != nil {
		h = adminRouteHandler{
			Handler:     handler,
			ability:     ability,
			hasCeilings: hasCeilings,
			class:       class,
		}
	}
	middlewares := make([]func(http.Handler) http.Handler, 0, 2+len(extra))
	middlewares = append(middlewares, a.bearer.RequireAbility(ability))
	middlewares = append(middlewares, extra...)
	guarded := (hasCeilings && class.stepUpExempt == "") || ability == abilities.UsersExport
	middlewares = append(middlewares, a.bearer.RequireAdminVerification(guarded, guarded && selectiveOperation(method, pattern, class), time.Now))
	a.router.With(middlewares...).Method(method, pattern, h)
}

// userSearchRequestsMarks reports whether a GET /api/v1/admin/users/search request asks to mark
// group membership or permission holdings. A parameter counts as present when non-empty, matching
// HandleUsersSearchGet (#1131 decision 8).
func userSearchRequestsMarks(r *http.Request) bool {
	q := r.URL.Query()
	return q.Get("annotateGroupMembership") != "" || q.Get("annotatePermissionId") != ""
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
	tokenValidator := protocolvalidation.NewTokenValidator(s.database, tokenParser, permissionChecker, s.dataCipher).WithSubjectLimit(middleware.ReserveCredentialSubject)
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
	accountLaunchStore := accountlaunch.NewStore(s.sessionStore, sessionkeys.AuthServerSessionName)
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

	// Authenticated self-service single-card account screens, client launch/return handlers,
	// optional Account Hub (GET /account), and static /account/deleted confirmation (#1276).
	accountcardhandlers.Register(pages, middleware.AccountCardPageClient(accountLaunchStore), &accountcardhandlers.Deps{
		Database:                   s.database,
		Renderer:                   httpHelper,
		SessionStore:               s.sessionStore,
		CeremonyStore:              ceremonyStore,
		LaunchStore:                accountLaunchStore,
		AccountCeremony:            authflow.NewAccountCeremony(s.database, userSessionManager),
		SessionValidator:           userSessionManager,
		RateLimiters:               rateLimiter,
		TokenParser:                tokenParser,
		DataCipher:                 s.dataCipher,
		AuditLogger:                auditLogger,
		AccountNotifier:            notifier,
		EmailRenderer:              httpHelper,
		EmailSender:                emailSender,
		LogoutTokens:               logoutTokens,
		OTPSecretGenerator:         otpSecretGenerator,
		PasswordValidator:          passwordValidator,
		EmailValidator:             emailValidator,
		ProfileValidator:           profileValidator,
		PhoneValidator:             phoneValidator,
		AddressValidator:           addressValidator,
		BaseURL:                    baseURL,
		AdminConsoleBaseURL:        adminConsoleBaseURL,
		ProfilePictureMaxSizeBytes: maxUploadBytes,
	})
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
		rememberBrowserPolicy := s.rememberBrowserPolicy()
		rememberedBrowserCookie := handlers.NewRememberedBrowserCookie(s.cfg.AuthServer.IsCookieSecure())
		r.With(rateLimiter.LimitAuthorize).Get("/authorize", handlers.HandleAuthorizeGet(ceremonyBoundary, clientErrorResponder, httpHelper, ceremonyStore, rememberedBrowserCookie, authflow.NewAuthorization(s.database, userSessionManager, authorizeValidator, tokenParser, clientErrorResponder, auditLogger, authflow.NewSilentAuthentication(s.database, userSessionManager, permissionChecker, auditLogger, legalDocuments, rememberBrowserPolicy), rememberBrowserPolicy)))
		r.With(rateLimiter.LimitAuthorize).Post("/authorize", handlers.HandleAuthorizePost(httpHelper, authflow.NewAuthorizationParking(authorizeValidator, s.database), baseURL))
		// The sign-in's steps are drawn in the brand of the client of the sign-in a request names,
		// which the browser holds, from ahead of every guard and limiter on them, so a refusal those
		// write is drawn in it too (#812).
		steps := r.With(middleware.SignInPageClient(ceremonyStore))
		steps.Get("/level1", handlers.HandleAuthLevel1Get(ceremonyBoundary, httpHelper, ceremonyStore, authflow.NewLevel1Selection(s.database, signinmethods.Default())))
		steps.Get("/level1completed", handlers.HandleAuthLevel1CompletedGet(ceremonyBoundary, clientErrorResponder, httpHelper, ceremonyStore, rememberedBrowserCookie, authflow.NewLevel1Completion(s.database, userSessionManager, auditLogger, rememberBrowserPolicy)))
		level2 := handlers.HandleAuthLevel2(ceremonyBoundary, clientErrorResponder, httpHelper, ceremonyStore, rememberedBrowserCookie, authflow.NewLevel2Selection(s.database, userSessionManager, auditLogger, rememberBrowserPolicy))
		steps.Get("/level2", level2)
		steps.Post("/level2", level2)
		steps.Get("/completed", handlers.HandleAuthCompletedGet(ceremonyBoundary, clientErrorResponder, httpHelper, ceremonyStore, handlers.NewDeviceCookie(s.cfg.AuthServer.IsCookieSecure()), rememberedBrowserCookie, s.database, authflow.NewCompletion(s.database, userSessionManager, auditLogger, permissionChecker, legalDocuments, logoutTokens, rememberBrowserPolicy), accountLaunchStore))
		steps.Get("/issue", handlers.HandleIssueGet(ceremonyBoundary, clientErrorResponder, httpHelper, ceremonyStore, rememberedBrowserCookie, authflow.NewIssuance(s.database, codeIssuer, tokenIssuer, userSessionManager, permissionChecker, auditLogger, tokenMetrics, rememberBrowserPolicy)))
		passwordPrompt := authflow.NewPasswordPrompt(s.database)
		steps.Get("/pwd", handlers.HandleAuthPwdGet(ceremonyBoundary, httpHelper, passwordPrompt))
		// The Turnstile challenge ahead of the limiter, while it is on: a submission without a
		// verified token is refused before any tier counts it and before any password is compared
		// (#642 decision 5).
		steps.With(handlers.RequirePasswordChallenge(ceremonyBoundary, httpHelper, passwordPrompt, s.challengeVerifier), rateLimiter.LimitPwd).Post("/pwd", handlers.HandleAuthPwdPost(ceremonyBoundary, httpHelper, ceremonyStore, rateLimiter, passwordPrompt, authflow.NewPasswordSubmission(s.database, s.database, auditLogger).WithSubjectLimit(middleware.ReserveCredentialSubject)))
		steps.Get("/otp", handlers.HandleAuthOTPGet(ceremonyBoundary, clientErrorResponder, httpHelper, ceremonyStore, authflow.NewOTPPrompt(s.database, userSessionManager, auditLogger, otpSecretGenerator, rememberBrowserPolicy)))
		steps.With(rateLimiter.LimitOTP).Post("/otp", handlers.HandleAuthOTPPost(ceremonyBoundary, clientErrorResponder, httpHelper, ceremonyStore, rateLimiter, authflow.NewOTPSubmission(s.database, s.database, userSessionManager, auditLogger, s.dataCipher, rememberBrowserPolicy), notifier))
		recoveryPrompt := authflow.NewRecoveryCodePrompt(s.database, userSessionManager, auditLogger)
		steps.Get("/recovery-code", handlers.HandleAuthRecoveryCodeGet(ceremonyBoundary, clientErrorResponder, httpHelper, ceremonyStore, recoveryPrompt))
		steps.With(rateLimiter.LimitMethod(signinmethods.IDRecoveryCode)).Post("/recovery-code", handlers.HandleAuthRecoveryCodePost(ceremonyBoundary, clientErrorResponder, httpHelper, ceremonyStore, rateLimiter, authflow.NewRecoveryCodeSubmission(s.database, recoveryPrompt), notifier))
		// The set of recovery codes an authenticator set up during this sign-in came with, shown once
		// after the accepted setup code, and the Continue that goes on to /auth/completed (#257
		// decision 14). It checks no credential, so neither method is behind a limiter.
		steps.Get("/recovery-codes", handlers.HandleAuthRecoveryCodesGet(ceremonyBoundary, clientErrorResponder, httpHelper, ceremonyStore, authflow.NewRecoveryCodesPrompt(s.database, userSessionManager, auditLogger)))
		steps.Post("/recovery-codes", handlers.HandleAuthRecoveryCodesPost(ceremonyBoundary, clientErrorResponder, httpHelper, ceremonyStore, authflow.NewRecoveryCodesContinuation(s.database, userSessionManager, auditLogger)))
		// The post-authentication "Stay signed in on this browser?" question (#1167): asked once
		// before session binding under Let each user choose for non-administrators who proved or
		// chose a password in this ceremony. Checks no credential, so neither method is behind a limiter.
		steps.Get("/keep-signed-in", handlers.HandleAuthKeepSignedInGet(ceremonyBoundary, clientErrorResponder, httpHelper, ceremonyStore, authflow.NewKeepSignedInPrompt(s.database, userSessionManager, auditLogger)))
		steps.Post("/keep-signed-in", handlers.HandleAuthKeepSignedInPost(ceremonyBoundary, clientErrorResponder, httpHelper, ceremonyStore, authflow.NewKeepSignedInSubmission(s.database, userSessionManager, auditLogger)))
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

	// Admin API routes: every route registers under an ability from core/abilities, and its scope
	// gate comes from that ability (#1131).
	api.Route("/api/v1/admin", func(r *routing.Router) {
		r.Use(middleware.APIDebug(authServerConfig.DebugAPIRequests))
		r.Use(apiBearer.JWTAuthorizationHeaderToContext())
		r.Use(apiBearer.RequireValidSession(s.database))

		admin := adminRoutes{router: r, bearer: apiBearer}

		// User management routes
		// Searching users is under users.find; asking to mark group membership or permission
		// holdings also requires users.access.read, enforced before the handler validates or reads
		// anything (#1131 decision 8).
		admin.readWith("/users/search", abilities.UsersFind,
			apiBearer.RequireAbilityWhen(abilities.UsersAccessRead, userSearchRequestsMarks),
			apihandlers.HandleUsersSearchGet(s.database))
		admin.read("/users/{id}", abilities.UsersFind, apihandlers.HandleUserGet(s.database))
		admin.route(http.MethodPut, "/users/{id}/enabled", abilities.UsersSupport, withCeilings(ceilingTarget), apihandlers.HandleUserEnabledPut(s.database, auditLogger, logoutTokens))
		admin.route(http.MethodPut, "/users/{id}/profile", abilities.UsersWrite, withCeilings(ceilingTarget), apihandlers.HandleUserProfilePut(s.database, profileValidator, auditLogger, notifier))
		admin.route(http.MethodPut, "/users/{id}/address", abilities.UsersWrite, withCeilings(ceilingTarget), apihandlers.HandleUserAddressPut(s.database, addressValidator, auditLogger))
		admin.route(http.MethodPut, "/users/{id}/email", abilities.UsersWrite, withCeilings(ceilingTarget), apihandlers.HandleUserEmailPut(s.database, emailValidator, auditLogger, notifier))
		admin.route(http.MethodPost, "/users/{id}/email/verification-code", abilities.UsersWrite, withCeilings(ceilingTarget), apihandlers.HandleUserEmailVerificationCodePost(s.database, auditLogger, s.dataCipher))
		admin.route(http.MethodPut, "/users/{id}/phone", abilities.UsersWrite, withCeilings(ceilingTarget), apihandlers.HandleUserPhonePut(s.database, phoneValidator, auditLogger))
		admin.route(http.MethodPut, "/users/{id}/password", abilities.UsersSupport, withCeilings(ceilingTarget), apihandlers.HandleUserPasswordPut(s.database, passwordValidator, auditLogger, notifier, logoutTokens))
		admin.route(http.MethodPut, "/users/{id}/otp", abilities.UsersSupport, withCeilings(ceilingTarget), apihandlers.HandleUserOTPPut(s.database, auditLogger, notifier))
		admin.read("/users/{id}/recovery-codes", abilities.UsersFind, apihandlers.HandleUserRecoveryCodesGet(s.database))
		admin.route(http.MethodDelete, "/users/{id}/recovery-codes", abilities.UsersSupport, withCeilings(ceilingTarget), apihandlers.HandleUserRecoveryCodesDelete(s.database, auditLogger, notifier))
		admin.read("/users/{id}/profile-picture", abilities.UsersFind, apihandlers.HandleUserProfilePictureGet(s.database, baseURL))
		admin.route(http.MethodPost, "/users/{id}/profile-picture", abilities.UsersWrite, withCeilings(ceilingTarget), apihandlers.HandleUserProfilePicturePost(s.database, auditLogger, baseURL, maxUploadBytes))
		admin.route(http.MethodDelete, "/users/{id}/profile-picture", abilities.UsersWrite, withCeilings(ceilingTarget), apihandlers.HandleUserProfilePictureDelete(s.database, auditLogger))
		admin.route(http.MethodPost, "/users/create", abilities.UsersWrite,
			noCeiling("creates a user granted manage-account and the configured new-user default roles and groups, none of which can be administrative: a new user is never an administrator"),
			apihandlers.HandleUserCreatePost(httpHelper, s.database, userCreator, emailValidator, profileValidator, passwordValidator, auditLogger, emailSender, s.dataCipher, baseURL))
		admin.route(http.MethodDelete, "/users/{id}", abilities.UsersWrite, withCeilings(ceilingTarget), apihandlers.HandleUserDelete(s.database, auditLogger, notifier, logoutTokens))
		// Exporting a user's full account data is protected by administrator verification after the
		// ability check, matching GET /clients/{id}/secret (#1171 decision 4, #1229).
		admin.read("/users/{id}/export", abilities.UsersExport,
			apihandlers.HandleUserExportGet(s.database, auditLogger, baseURL))

		// User attributes routes
		admin.read("/users/{id}/attributes", abilities.UsersRecordsRead, apihandlers.HandleUserAttributesGet(s.database))
		admin.read("/user-attributes/{id}", abilities.UsersRecordsRead, apihandlers.HandleUserAttributeGet(s.database))
		admin.route(http.MethodPost, "/user-attributes", abilities.UsersWrite, withCeilings(ceilingTarget), apihandlers.HandleUserAttributeCreatePost(s.database, identifierValidator, auditLogger))
		admin.route(http.MethodPut, "/user-attributes/{id}", abilities.UsersWrite, withCeilings(ceilingTarget), apihandlers.HandleUserAttributeUpdatePut(s.database, identifierValidator, auditLogger))
		admin.route(http.MethodDelete, "/user-attributes/{id}", abilities.UsersWrite, withCeilings(ceilingTarget), apihandlers.HandleUserAttributeDelete(s.database, auditLogger))

		// User session routes
		admin.read("/users/{id}/sessions", abilities.UsersSessionsRead, apihandlers.HandleUserSessionsGet(s.database))
		admin.read("/user-sessions/{id}", abilities.UsersSessionsRead, apihandlers.HandleUserSessionGet(s.database))
		admin.route(http.MethodDelete, "/user-sessions/{id}", abilities.UsersSupport, withCeilings(ceilingTarget), apihandlers.HandleUserSessionDelete(s.database, auditLogger, logoutTokens))

		// User remembered-browser routes (#1170 decisions 2 and 3)
		admin.read("/users/{id}/remembered-browsers", abilities.UsersSessionsRead, apihandlers.HandleUserRememberedBrowsersGet(s.database))
		admin.route(http.MethodDelete, "/users/{id}/remembered-browsers/{managementId}", abilities.UsersSupport, withCeilings(ceilingTarget), apihandlers.HandleUserRememberedBrowserDelete(s.database, auditLogger))
		admin.route(http.MethodPost, "/users/{id}/remembered-browsers/forget-all", abilities.UsersSupport, withCeilings(ceilingTarget), apihandlers.HandleUserRememberedBrowsersForgetAllPost(s.database, auditLogger))

		// User consent routes
		admin.read("/users/{id}/consents", abilities.UsersRecordsRead, apihandlers.HandleUserConsentsGet(s.database))
		admin.route(http.MethodDelete, "/user-consents/{id}", abilities.UsersWrite, withCeilings(ceilingTarget), apihandlers.HandleUserConsentDelete(s.database, auditLogger, logoutTokens))

		// A user's connected clients: consents and live grants, and their disconnect (#135 decision 2).
		admin.read("/users/{id}/connected-clients", abilities.UsersRecordsRead, apihandlers.HandleUserConnectedClientsGet(s.database))
		admin.route(http.MethodDelete, "/users/{id}/connected-clients/{clientId}", abilities.UsersWrite, withCeilings(ceilingTarget), apihandlers.HandleUserConnectedClientDelete(s.database, auditLogger, logoutTokens))

		// The legal document versions the user accepted, read as part of the user (#622 decision 6).
		admin.read("/users/{id}/legal-document-acceptances", abilities.UsersRecordsRead, apihandlers.HandleUserLegalDocumentAcceptancesGet(s.database, baseURL))

		// Group management routes
		admin.read("/groups", abilities.GroupsRead, apihandlers.HandleGroupsGet(s.database))
		admin.route(http.MethodPost, "/groups", abilities.GroupsWrite,
			noCeiling("creates a group, which holds no permission: a new group is never an administrator"),
			apihandlers.HandleGroupCreatePost(s.database, identifierValidator, auditLogger))
		admin.read("/groups/{id}", abilities.GroupsRead, apihandlers.HandleGroupGet(s.database))
		admin.read("/groups/{id}/holdings", abilities.GroupsHoldingsRead, apihandlers.HandleGroupHoldingsGet(s.database))
		admin.route(http.MethodPut, "/groups/{id}", abilities.GroupsWrite, withCeilings(ceilingTarget), apihandlers.HandleGroupUpdatePut(s.database, identifierValidator, auditLogger))
		admin.route(http.MethodDelete, "/groups/{id}", abilities.GroupsWrite, withCeilings(ceilingGrant), apihandlers.HandleGroupDelete(s.database, auditLogger))
		admin.read("/groups/{id}/members", abilities.GroupsRead, apihandlers.HandleGroupMembersGet(s.database))
		admin.route(http.MethodPost, "/groups/{id}/members", abilities.GroupsAccessWrite, withCeilings(ceilingGrant, ceilingTarget), apihandlers.HandleGroupMemberAddPost(s.database, auditLogger))
		admin.route(http.MethodDelete, "/groups/{id}/members/{userId}", abilities.GroupsAccessWrite, withCeilings(ceilingGrant, ceilingTarget), apihandlers.HandleGroupMemberDelete(s.database, auditLogger))
		admin.read("/groups/{id}/client-members", abilities.ClientsRead, apihandlers.HandleGroupClientMembersGet(s.database))
		admin.route(http.MethodPost, "/groups/{id}/client-members", abilities.ClientsWrite, withCeilings(ceilingGrant, ceilingTarget), apihandlers.HandleGroupClientMemberAddPost(s.database, auditLogger))
		admin.route(http.MethodDelete, "/groups/{id}/client-members/{clientId}", abilities.ClientsWrite, withCeilings(ceilingGrant, ceilingTarget), apihandlers.HandleGroupClientMemberDelete(s.database, auditLogger))
		admin.read("/users/{id}/groups", abilities.UsersAccessRead, apihandlers.HandleUserGroupsGet(s.database))
		admin.route(http.MethodPut, "/users/{id}/groups", abilities.UsersAccessWrite, withCeilings(ceilingGrant, ceilingTarget), apihandlers.HandleUserGroupsPut(s.database, auditLogger))
		admin.read("/clients/{id}/groups", abilities.ClientsRead, apihandlers.HandleClientGroupsGet(s.database))
		admin.route(http.MethodPut, "/clients/{id}/groups", abilities.ClientsWrite, withCeilings(ceilingGrant, ceilingTarget), apihandlers.HandleClientGroupsPut(s.database, auditLogger))

		// Group search
		admin.read("/groups/search", abilities.GroupsRead, apihandlers.HandleGroupsSearchGet(s.database))

		// Group attributes routes
		admin.read("/groups/{id}/attributes", abilities.GroupsAttributesRead, apihandlers.HandleGroupAttributesGet(s.database))
		admin.route(http.MethodPost, "/group-attributes", abilities.GroupsWrite, withCeilings(ceilingTarget), apihandlers.HandleGroupAttributeCreatePost(s.database, identifierValidator, auditLogger))
		admin.read("/group-attributes/{id}", abilities.GroupsAttributesRead, apihandlers.HandleGroupAttributeGet(s.database))
		admin.route(http.MethodPut, "/group-attributes/{id}", abilities.GroupsWrite, withCeilings(ceilingTarget), apihandlers.HandleGroupAttributeUpdatePut(s.database, identifierValidator, auditLogger))
		admin.route(http.MethodDelete, "/group-attributes/{id}", abilities.GroupsWrite, withCeilings(ceilingTarget), apihandlers.HandleGroupAttributeDelete(s.database, auditLogger))

		// User permissions routes
		admin.read("/users/{id}/permissions", abilities.UsersAccessRead, apihandlers.HandleUserPermissionsGet(s.database))
		admin.read("/users/{id}/effective-permissions", abilities.UsersAccessRead, apihandlers.HandleUserEffectivePermissionsGet(s.database))
		admin.route(http.MethodPut, "/users/{id}/permissions", abilities.UsersAccessWrite, withCeilings(ceilingGrant, ceilingTarget), apihandlers.HandleUserPermissionsPut(s.database, auditLogger))

		// Group permissions routes
		admin.read("/groups/{id}/permissions", abilities.GroupsRead, apihandlers.HandleGroupPermissionsGet(s.database))
		admin.route(http.MethodPut, "/groups/{id}/permissions", abilities.GroupsAccessWrite, withCeilings(ceilingGrant, ceilingTarget), apihandlers.HandleGroupPermissionsPut(s.database, auditLogger))

		// Users, roles and all holders with a permission
		admin.read("/permissions/{permissionId}/users", abilities.UsersAccessRead, apihandlers.HandlePermissionUsersGet(s.database))
		admin.read("/permissions/{id}/roles", abilities.RolesRead, apihandlers.HandlePermissionRolesGet(s.database))
		admin.read("/permissions/{id}/holders", abilities.PermissionsHoldersRead, apihandlers.HandlePermissionHoldersGet(s.database))

		// Role management routes (#1116 decisions 13, 18, 20 and 21)
		admin.read("/roles", abilities.RolesRead, apihandlers.HandleRolesGet(s.database))
		admin.route(http.MethodPost, "/roles", abilities.RolesWrite, withCeilings(ceilingGrant), apihandlers.HandleRoleCreatePost(s.database, identifierValidator, auditLogger))
		admin.read("/roles/{id}", abilities.RolesRead, apihandlers.HandleRoleGet(s.database))
		admin.route(http.MethodPut, "/roles/{id}", abilities.RolesWrite, withCeilings(ceilingTarget), apihandlers.HandleRoleUpdatePut(s.database, identifierValidator, auditLogger))
		admin.route(http.MethodDelete, "/roles/{id}", abilities.RolesWrite, withCeilings(ceilingGrant), apihandlers.HandleRoleDelete(s.database, auditLogger))
		admin.read("/roles/{id}/permissions", abilities.RolesRead, apihandlers.HandleRolePermissionsGet(s.database))
		admin.route(http.MethodPut, "/roles/{id}/permissions", abilities.RolesWrite, withCeilings(ceilingGrant, ceilingTarget), apihandlers.HandleRolePermissionsPut(s.database, auditLogger))
		admin.read("/roles/{id}/reach", abilities.RolesReachRead, apihandlers.HandleRoleReachGet(s.database))
		admin.read("/roles/{id}/holders", abilities.RolesHoldersRead, apihandlers.HandleRoleHoldersGet(s.database))

		// Role assignments: holder list saves and role direct holders (#1116 decisions 13, 16, 20 and 21)
		admin.read("/users/{id}/roles", abilities.UsersAccessRead, apihandlers.HandleUserRolesGet(s.database))
		admin.route(http.MethodPut, "/users/{id}/roles", abilities.UsersAccessWrite, withCeilings(ceilingGrant, ceilingTarget), apihandlers.HandleUserRolesPut(s.database, auditLogger))
		admin.read("/groups/{id}/roles", abilities.GroupsRead, apihandlers.HandleGroupRolesGet(s.database))
		admin.route(http.MethodPut, "/groups/{id}/roles", abilities.GroupsAccessWrite, withCeilings(ceilingGrant, ceilingTarget), apihandlers.HandleGroupRolesPut(s.database, auditLogger))
		admin.read("/clients/{id}/roles", abilities.ClientsRead, apihandlers.HandleClientRolesGet(s.database))
		admin.route(http.MethodPut, "/clients/{id}/roles", abilities.ClientsWrite, withCeilings(ceilingGrant, ceilingTarget), apihandlers.HandleClientRolesPut(s.database, auditLogger))

		admin.read("/roles/{id}/users", abilities.UsersAccessRead, apihandlers.HandleRoleUsersGet(s.database))
		admin.route(http.MethodPost, "/roles/{id}/users", abilities.UsersAccessWrite, withCeilings(ceilingGrant, ceilingTarget), apihandlers.HandleRoleUserAddPost(s.database, auditLogger))
		admin.route(http.MethodDelete, "/roles/{id}/users/{userId}", abilities.UsersAccessWrite, withCeilings(ceilingGrant, ceilingTarget), apihandlers.HandleRoleUserDelete(s.database, auditLogger))
		admin.read("/roles/{id}/groups", abilities.GroupsRead, apihandlers.HandleRoleGroupsGet(s.database))
		admin.route(http.MethodPost, "/roles/{id}/groups", abilities.GroupsAccessWrite, withCeilings(ceilingGrant, ceilingTarget), apihandlers.HandleRoleGroupAddPost(s.database, auditLogger))
		admin.route(http.MethodDelete, "/roles/{id}/groups/{groupId}", abilities.GroupsAccessWrite, withCeilings(ceilingGrant, ceilingTarget), apihandlers.HandleRoleGroupDelete(s.database, auditLogger))
		admin.read("/roles/{id}/clients", abilities.ClientsRead, apihandlers.HandleRoleClientsGet(s.database))
		admin.route(http.MethodPost, "/roles/{id}/clients", abilities.ClientsWrite, withCeilings(ceilingGrant, ceilingTarget), apihandlers.HandleRoleClientAddPost(s.database, auditLogger))
		admin.route(http.MethodDelete, "/roles/{id}/clients/{clientId}", abilities.ClientsWrite, withCeilings(ceilingGrant, ceilingTarget), apihandlers.HandleRoleClientDelete(s.database, auditLogger))

		// Resources routes (defines permissions structure)
		admin.read("/resources", abilities.ResourcesRead, apihandlers.HandleResourcesGet(s.database))
		admin.route(http.MethodPost, "/resources", abilities.ResourcesWrite,
			noCeiling("creates a resource, whose permissions confer no power in this server"),
			apihandlers.HandleResourceCreatePost(s.database, identifierValidator, auditLogger))
		admin.read("/resources/{id}", abilities.ResourcesRead, apihandlers.HandleResourceGet(s.database))
		admin.route(http.MethodPut, "/resources/{id}", abilities.ResourcesWrite,
			noCeiling("the authserver resource's identifier cannot be changed, and no other resource's permissions confer power in this server"),
			apihandlers.HandleResourceUpdatePut(s.database, identifierValidator, auditLogger))
		admin.route(http.MethodDelete, "/resources/{id}", abilities.ResourcesWrite,
			noCeiling("the authserver resource cannot be deleted, and no other resource's permissions confer power in this server"),
			apihandlers.HandleResourceDelete(s.database, auditLogger))
		admin.read("/resources/{resourceId}/permissions", abilities.ResourcesRead, apihandlers.HandlePermissionsByResourceGet(s.database))
		admin.route(http.MethodPut, "/resources/{resourceId}/permissions", abilities.ResourcesWrite, withCeilings(ceilingTarget), apihandlers.HandleResourcePermissionsPut(s.database, identifierValidator, auditLogger))

		// Legal documents (#622 decision 6)
		admin.read("/legal-documents", abilities.LegalDocumentsRead, apihandlers.HandleLegalDocumentsGet(s.database))
		admin.route(http.MethodPost, "/legal-documents", abilities.LegalDocumentsWrite,
			noCeiling("creates a legal document's draft, which applies to no one until it is published, and gives the caller no authority it lacks"),
			apihandlers.HandleLegalDocumentCreatePost(s.database, auditLogger))
		admin.route(http.MethodPost, "/legal-documents/preview", abilities.LegalDocumentsWrite,
			noCeiling("renders Markdown and changes nothing").withoutStepUp("pure preview: renders Markdown and changes nothing"),
			apihandlers.HandleLegalDocumentPreviewPost())
		admin.read("/legal-documents/{id}", abilities.LegalDocumentsRead, apihandlers.HandleLegalDocumentGet(s.database))
		admin.route(http.MethodDelete, "/legal-documents/{id}", abilities.LegalDocumentsWrite,
			noCeiling("deletes a document that was never published and gives the caller no authority it lacks"),
			apihandlers.HandleLegalDocumentDelete(s.database, auditLogger))
		admin.route(http.MethodPut, "/legal-documents/{id}/draft", abilities.LegalDocumentsWrite,
			noCeiling("saves a draft, which applies to no one, and gives the caller no authority it lacks"),
			apihandlers.HandleLegalDocumentDraftPut(s.database, auditLogger))
		admin.route(http.MethodPost, "/legal-documents/{id}/publish", abilities.LegalDocumentsWrite,
			noCeiling("changes what users read and accept and gives the caller no authority it lacks"),
			apihandlers.HandleLegalDocumentPublishPost(s.database, auditLogger))
		admin.route(http.MethodPost, "/legal-documents/{id}/retire", abilities.LegalDocumentsWrite,
			noCeiling("changes what users read and accept and gives the caller no authority it lacks"),
			apihandlers.HandleLegalDocumentRetirePost(s.database, auditLogger))
		admin.route(http.MethodPost, "/legal-documents/{id}/restore", abilities.LegalDocumentsWrite,
			noCeiling("changes what users read and accept and gives the caller no authority it lacks"),
			apihandlers.HandleLegalDocumentRestorePost(s.database, auditLogger))
		admin.route(http.MethodPut, "/legal-documents/{id}/apps", abilities.LegalDocumentsWrite,
			noCeiling("changes which apps a document applies to, never the admin console's own client, and gives the caller no authority it lacks"),
			apihandlers.HandleLegalDocumentAppsPut(s.database, auditLogger))
		admin.read("/legal-documents/{id}/versions/{version}", abilities.LegalDocumentsRead, apihandlers.HandleLegalDocumentVersionGet(s.database))

		// Client management routes
		admin.read("/clients", abilities.ClientsRead, apihandlers.HandleClientsGet(s.database))
		admin.read("/clients/{id}", abilities.ClientsRead, apihandlers.HandleClientGet(s.database))
		// The secret is a credential, so admin-read does not reach it (#403), reading it is the
		// one read a ceiling guards (#402 decision 8), and selective verification protects each explicit read.
		admin.route(http.MethodGet, "/clients/{id}/secret", abilities.ClientsSecret, withCeilings(ceilingTarget), apihandlers.HandleClientSecretGet(s.database, auditLogger, s.dataCipher))
		admin.read("/clients/{id}/sessions", abilities.ClientsRead, apihandlers.HandleClientSessionsGet(s.database))
		admin.route(http.MethodPost, "/clients", abilities.ClientsWrite,
			noCeiling("creates a client, which holds no permission: a new client is never an administrator"),
			apihandlers.HandleClientCreatePost(s.database, identifierValidator, auditLogger, s.dataCipher))
		admin.route(http.MethodPut, "/clients/{id}", abilities.ClientsWrite, withCeilings(ceilingTarget), apihandlers.HandleClientUpdatePut(s.database, identifierValidator, auditLogger))
		admin.route(http.MethodPut, "/clients/{id}/authentication", abilities.ClientsWrite, withCeilings(ceilingTarget), apihandlers.HandleClientAuthenticationPut(s.database, auditLogger, s.dataCipher))
		admin.route(http.MethodPut, "/clients/{id}/oauth2-flows", abilities.ClientsWrite, withCeilings(ceilingTarget), apihandlers.HandleClientOAuth2FlowsPut(s.database, auditLogger))
		admin.route(http.MethodPut, "/clients/{id}/redirect-uris", abilities.ClientsWrite, withCeilings(ceilingTarget), apihandlers.HandleClientRedirectURIsPut(s.database, auditLogger))
		admin.route(http.MethodPut, "/clients/{id}/post-logout-redirect-uris", abilities.ClientsWrite, withCeilings(ceilingTarget), apihandlers.HandleClientPostLogoutRedirectURIsPut(s.database, auditLogger))
		admin.route(http.MethodPut, "/clients/{id}/account-return-uris", abilities.ClientsWrite, withCeilings(ceilingTarget), apihandlers.HandleClientAccountReturnURIsPut(s.database, auditLogger))
		// Setting or changing the URI is reserved to authserver:manage by the handler (#784 decision 15).
		admin.route(http.MethodPut, "/clients/{id}/backchannel-logout", abilities.ClientsWrite, withCeilings(ceilingTarget, ceilingBackchannelLogoutURI), apihandlers.HandleClientBackchannelLogoutPut(s.database, auditLogger))
		admin.route(http.MethodPut, "/clients/{id}/dpop", abilities.ClientsWrite, withCeilings(ceilingTarget), apihandlers.HandleClientDPoPPut(s.database, auditLogger))
		admin.route(http.MethodPut, "/clients/{id}/brand", abilities.ClientsWrite, withCeilings(ceilingTarget), apihandlers.HandleClientBrandPut(s.database, auditLogger))
		admin.route(http.MethodPut, "/clients/{id}/web-origins", abilities.ClientsWrite, withCeilings(ceilingTarget), apihandlers.HandleClientWebOriginsPut(s.database, auditLogger))
		admin.route(http.MethodPut, "/clients/{id}/tokens", abilities.ClientsWrite, withCeilings(ceilingTarget), apihandlers.HandleClientTokensPut(s.database, auditLogger))
		admin.read("/clients/{id}/permissions", abilities.ClientsRead, apihandlers.HandleClientPermissionsGet(s.database))
		admin.read("/clients/{id}/effective-permissions", abilities.ClientsRead, apihandlers.HandleClientEffectivePermissionsGet(s.database))
		admin.route(http.MethodPut, "/clients/{id}/permissions", abilities.ClientsWrite, withCeilings(ceilingGrant, ceilingTarget), apihandlers.HandleClientPermissionsPut(s.database, auditLogger))
		admin.read("/clients/{id}/introspection-resources", abilities.ClientsRead, apihandlers.HandleClientIntrospectionResourcesGet(s.database))
		// Listing the authserver resource for introspection is held where granting an administrative
		// permission is, and the list is a write on its client like any other (#676 decision 14).
		admin.route(http.MethodPut, "/clients/{id}/introspection-resources", abilities.ClientsWrite, withCeilings(ceilingGrant, ceilingTarget), apihandlers.HandleClientIntrospectionResourcesPut(s.database, auditLogger))
		// The legal documents that apply to the client, read as part of the client (#622 decision 6).
		admin.read("/clients/{id}/legal-documents", abilities.ClientsRead, apihandlers.HandleClientLegalDocumentsGet(s.database))
		// Switching a client's allowance to request the administrative scopes makes an administrator
		// client or changes one, so every caller below authserver:manage is refused it (#499 decision 4).
		admin.route(http.MethodPut, "/clients/{id}/administrative-scopes", abilities.ClientsWrite, withCeilings(ceilingTarget), apihandlers.HandleClientAdministrativeScopesPut(s.database, auditLogger))
		admin.route(http.MethodDelete, "/clients/{id}", abilities.ClientsWrite, withCeilings(ceilingTarget), apihandlers.HandleClientDelete(s.database, auditLogger))
		admin.read("/clients/{id}/logo", abilities.ClientsRead, apihandlers.HandleClientLogoGet(s.database, baseURL))
		admin.route(http.MethodPost, "/clients/{id}/logo", abilities.ClientsWrite, withCeilings(ceilingTarget), apihandlers.HandleClientLogoPost(s.database, auditLogger, baseURL, maxUploadBytes))
		admin.route(http.MethodDelete, "/clients/{id}/logo", abilities.ClientsWrite, withCeilings(ceilingTarget), apihandlers.HandleClientLogoDelete(s.database, auditLogger))

		// Settings - General
		admin.read("/settings/general", abilities.SettingsRead, apihandlers.HandleSettingsGeneralGet())
		admin.route(http.MethodPut, "/settings/general", abilities.SettingsWrite,
			noCeiling("changes posture and gives the caller no authority it lacks (#402 decision 7)"),
			apihandlers.HandleSettingsGeneralPut(s.database, auditLogger, s.cfg.AuthServer.BaseURL))
		admin.read("/settings/new-user-defaults", abilities.SettingsRead, apihandlers.HandleSettingsNewUserDefaultsGet(s.database))
		admin.route(http.MethodPut, "/settings/new-user-defaults", abilities.NewUserDefaultsWrite,
			noCeiling("refuses administrative roles and groups for every caller including authserver:manage under the administrators' lock (#1122 decisions 9 and 11)"),
			apihandlers.HandleSettingsNewUserDefaultsPut(s.database, auditLogger))

		// Settings - Email
		admin.read("/settings/email", abilities.SettingsRead, apihandlers.HandleSettingsEmailGet())
		admin.route(http.MethodPut, "/settings/email", abilities.SettingsWrite, withCeilings(ceilingSettings), apihandlers.HandleSettingsEmailPut(s.database, emailValidator, auditLogger, s.dataCipher))
		admin.route(http.MethodPost, "/settings/email/send-test", abilities.SettingsWrite,
			noCeiling("sends one message through the stored SMTP settings and changes none of them"),
			apihandlers.HandleSettingsEmailSendTestPost(emailValidator, emailSender, httpHelper, auditLogger))

		// Email templates (#818 decisions 9 and 10): reading takes any scope that reads settings;
		// saving and resetting change what users' mail says, which the handlers reserve to
		// authserver:manage under the settings ceiling.
		admin.read("/email-templates", abilities.SettingsRead, apihandlers.HandleEmailTemplatesGet(s.database))
		admin.read("/email-templates/{email}", abilities.SettingsRead, apihandlers.HandleEmailTemplateGet(s.database))
		admin.route(http.MethodPut, "/email-templates/{email}/{language}", abilities.SettingsWrite, withCeilings(ceilingSettings), apihandlers.HandleEmailTemplatePut(s.database, auditLogger))
		admin.route(http.MethodDelete, "/email-templates/{email}/{language}", abilities.SettingsWrite, withCeilings(ceilingSettings), apihandlers.HandleEmailTemplateDelete(s.database, auditLogger))
		// The preview stores and sends nothing, so it reads as the read does; the test send sends
		// text nobody has saved, which its handler reserves to authserver:manage (#818 decisions 11
		// and 12).
		admin.route(http.MethodPost, "/email-templates/{email}/{language}/preview", abilities.SettingsRead,
			noCeiling("draws an email with sample values and stores and sends nothing").withoutStepUp("pure preview: draws an email with sample values and stores and sends nothing"),
			apihandlers.HandleEmailTemplatePreviewPost(s.database, httpHelper))
		admin.route(http.MethodPost, "/email-templates/{email}/{language}/send-test", abilities.SettingsWrite, withCeilings(ceilingSettings), apihandlers.HandleEmailTemplateSendTestPost(s.database, emailValidator, emailSender, httpHelper, auditLogger))

		// Settings - Turnstile
		admin.read("/settings/turnstile", abilities.SettingsRead, apihandlers.HandleSettingsTurnstileGet())
		admin.route(http.MethodPut, "/settings/turnstile", abilities.SettingsWrite,
			noCeiling("changes posture, which a wrong site key can turn into denied sign-ins, and gives the caller no authority it lacks (#402 decision 7)"),
			apihandlers.HandleSettingsTurnstilePut(s.database, auditLogger, s.dataCipher, s.secretKeyChecker))

		// Settings - Sessions
		admin.read("/settings/sessions", abilities.SettingsRead, apihandlers.HandleSettingsSessionsGet())
		admin.route(http.MethodPut, "/settings/sessions", abilities.SettingsWrite,
			noCeiling("changes posture and gives the caller no authority it lacks (#402 decision 7)"),
			apihandlers.HandleSettingsSessionsPut(s.database, auditLogger))

		// Settings - Remember browser
		admin.read("/settings/remember-browser", abilities.SettingsRead, apihandlers.HandleSettingsRememberBrowserGet())
		admin.route(http.MethodPut, "/settings/remember-browser", abilities.SettingsWrite,
			noCeiling("changes posture and gives the caller no authority it lacks (#402 decision 7)"),
			apihandlers.HandleSettingsRememberBrowserPut(s.database, auditLogger))

		// Settings - Sign-in identifier
		admin.read("/settings/sign-in-identifier", abilities.SettingsRead, apihandlers.HandleSettingsSignInIdentifierGet())
		admin.route(http.MethodPut, "/settings/sign-in-identifier", abilities.SettingsWrite,
			noCeiling("changes posture and gives the caller no authority it lacks (#402 decision 7)"),
			apihandlers.HandleSettingsSignInIdentifierPut(s.database, auditLogger))

		// Settings - Sign-in methods
		admin.read("/settings/sign-in-methods", abilities.SettingsRead, apihandlers.HandleSettingsSignInMethodsGet())
		admin.route(http.MethodPut, "/settings/sign-in-methods", abilities.SettingsWrite,
			noCeiling("changes posture and gives the caller no authority it lacks (#402 decision 7)"),
			apihandlers.HandleSettingsSignInMethodsPut(s.database, auditLogger))

		// Brands (#810): the looks the pages are drawn in, the default among them.
		// What a brand says — its footer links, support contact and custom CSS — is reserved to
		// authserver:manage (#946 decision 1).
		admin.read("/brands", abilities.BrandsRead, apihandlers.HandleBrandsGet(s.database, baseURL))
		admin.route(http.MethodPost, "/brands", abilities.BrandsWrite, withCeilings(ceilingBrandContent), apihandlers.HandleBrandCreatePost(s.database, auditLogger, baseURL))
		admin.read("/brands/{id}", abilities.BrandsRead, apihandlers.HandleBrandGet(s.database, baseURL))
		admin.route(http.MethodPut, "/brands/{id}", abilities.BrandsWrite, withCeilings(ceilingBrandContent), apihandlers.HandleBrandUpdatePut(s.database, auditLogger, baseURL))
		admin.route(http.MethodDelete, "/brands/{id}", abilities.BrandsWrite,
			noCeiling("deletes a brand that is not the default, which changes how no page looks and gives the caller no authority it lacks (#402 decision 7)"),
			apihandlers.HandleBrandDelete(s.database, auditLogger))
		admin.route(http.MethodPost, "/brands/{id}/make-default", abilities.BrandsWrite,
			noCeiling("changes how pages look and gives the caller no authority it lacks (#402 decision 7)"),
			apihandlers.HandleBrandMakeDefaultPost(s.database, auditLogger, baseURL))
		// The built-in themes a brand can take, reference data behind the same read ability.
		admin.read("/brand-themes", abilities.BrandsRead, apihandlers.HandleBrandThemesGet())
		// Brand assets (#813 decision 1): a file uploaded as an asset of a kind, one route per kind so
		// each has its own row in the request-body table, and an asset read by its id.
		admin.route(http.MethodPost, "/brand-assets/logo", abilities.BrandsWrite,
			noCeiling("stores a file no page draws until a brand names it, and gives the caller no authority it lacks (#402 decision 7)"),
			apihandlers.HandleBrandAssetPost(s.database, auditLogger, baseURL, record.BrandAssetKindLogo))
		admin.route(http.MethodPost, "/brand-assets/favicon", abilities.BrandsWrite,
			noCeiling("stores a file no page draws until a brand names it, and gives the caller no authority it lacks (#402 decision 7)"),
			apihandlers.HandleBrandAssetPost(s.database, auditLogger, baseURL, record.BrandAssetKindFavicon))
		admin.route(http.MethodPost, "/brand-assets/background", abilities.BrandsWrite,
			noCeiling("stores a file no page draws until a brand names it, and gives the caller no authority it lacks (#402 decision 7)"),
			apihandlers.HandleBrandAssetPost(s.database, auditLogger, baseURL, record.BrandAssetKindBackground))
		admin.route(http.MethodPost, "/brand-assets/font", abilities.BrandsWrite,
			noCeiling("stores a file no page draws until a brand names it, and gives the caller no authority it lacks (#402 decision 7)"),
			apihandlers.HandleBrandAssetPost(s.database, auditLogger, baseURL, record.BrandAssetKindFont))
		admin.read("/brand-assets/{id}", abilities.BrandsRead, apihandlers.HandleBrandAssetGet(s.database, baseURL))

		// Settings - Tokens
		admin.read("/settings/tokens", abilities.SettingsRead, apihandlers.HandleSettingsTokensGet())
		admin.route(http.MethodPut, "/settings/tokens", abilities.SettingsWrite,
			noCeiling("changes posture and gives the caller no authority it lacks (#402 decision 7)"),
			apihandlers.HandleSettingsTokensPut(s.database, auditLogger))

		// Settings - Keys
		admin.read("/settings/keys", abilities.KeysRead, apihandlers.HandleSettingsKeysGet(s.database))
		admin.route(http.MethodPost, "/settings/keys/rotate", abilities.KeysWrite,
			noCeiling("rotates the signing keys, which can deny service and gives the caller no authority it lacks (#402 decision 7)"),
			apihandlers.HandleSettingsKeysRotatePost(s.database, auditLogger, s.dataCipher))
		admin.route(http.MethodDelete, "/settings/keys/{id}", abilities.KeysWrite,
			noCeiling("deletes a previous signing key, which can deny service and gives the caller no authority it lacks (#402 decision 7)"),
			apihandlers.HandleSettingsKeyDelete(s.database, auditLogger))

		// Settings - Audit Logs
		admin.read("/settings/audit-logs", abilities.AuditLogSettingsRead, apihandlers.HandleSettingsAuditLogsGet())
		admin.route(http.MethodPut, "/settings/audit-logs", abilities.SettingsWrite, withCeilings(ceilingSettings), apihandlers.HandleSettingsAuditLogsPut(s.database, auditLogger))

		// Audit Logs Viewer
		admin.read("/audit-logs", abilities.AuditLogRead, apihandlers.HandleAuditLogsGet(s.database))
		// The catalog the auditEvent filter above accepts. Same read ability, because it describes
		// that endpoint and tells a caller nothing the endpoint itself does not (#351).
		admin.read("/audit-logs/event-types", abilities.AuditLogRead, apihandlers.HandleAuditEventTypesGet())

		// Reference data routes (read-only). Static, so it reveals nothing about any user, and
		// every Admin API scope opens it (#563, #1131 decision 4).
		admin.read("/phone-countries", abilities.ReferenceRead, apihandlers.HandlePhoneCountriesGet())

		// Names-only lookups (#1131 decision 6): short lists for cross-area choices, answering
		// only the fields needed to pick an entry rather than opening another area's full read.
		admin.read("/lookups/resources", abilities.LookupPermissions, apihandlers.HandleLookupResourcesGet(s.database))
		admin.read("/lookups/resources/{id}/permissions", abilities.LookupPermissions, apihandlers.HandleLookupResourcePermissionsGet(s.database))
		admin.read("/lookups/clients", abilities.LookupClients, apihandlers.HandleLookupClientsGet(s.database))
		admin.read("/lookups/brands", abilities.LookupBrands, apihandlers.HandleLookupBrandsGet(s.database))
		admin.read("/lookups/groups", abilities.LookupGroups, apihandlers.HandleLookupGroupsGet(s.database))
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
		// password check (#683, #947 decision 7). RequireNoRememberedBrowser sits behind the
		// limiters so 429 precedence stays intact while a marked grant is challenged before
		// password checks, failure charges, pending changes or outgoing mail (#1171 decision 3).
		r.With(rateLimiter.LimitAccountEmailChange, rateLimiter.LimitAccountPassword,
			apiBearer.RequireNoRememberedBrowser()).Put("/email",
			apihandlers.HandleAccountEmailPut(httpHelper, s.database, emailValidator, emailSender, auditLogger, rateLimiter, s.dataCipher, adminConsoleBaseURL))
		r.With(rateLimiter.LimitAccountCredentialChange, rateLimiter.LimitAccountPassword,
			apiBearer.RequireNoRememberedBrowser()).Delete("/email",
			apihandlers.HandleAccountIdentifierChange(s.database, auditLogger, rateLimiter, notifier))
		r.With(rateLimiter.LimitAccountCredentialChange, rateLimiter.LimitAccountPassword,
			apiBearer.RequireNoRememberedBrowser()).Put("/username",
			apihandlers.HandleAccountIdentifierChange(s.database, auditLogger, rateLimiter, notifier))
		// Cancelling a pending email change asks for no password, mails nothing and works even
		// while email is off (#947 decisions 5 and 16), but still requires an unmarked grant
		// (#1171 decision 3).
		r.With(apiBearer.RequireNoRememberedBrowser()).Delete("/email/pending",
			apihandlers.HandleAccountEmailPendingDelete(s.database, auditLogger))
		// The send counts every request on the account, beside its own five minute resend cooldown:
		// the account chooses the address it mails, so each send is a mail to any address (#404).
		// RequireNoRememberedBrowser sits behind the limiter so 429 precedence stays intact (#1171
		// decision 3).
		r.With(rateLimiter.LimitEmailVerificationSend, apiBearer.RequireNoRememberedBrowser()).Post("/email/verification/send",
			apihandlers.HandleAccountEmailVerificationSendPost(httpHelper, s.database, emailSender, auditLogger, s.dataCipher, adminConsoleBaseURL))
		// The verification check counts failures only, in a bucket of its own; step-up runs
		// behind the limiter before checking codes, charging failures or moving the address (#1171
		// decision 3).
		r.With(rateLimiter.LimitEmailVerification, apiBearer.RequireNoRememberedBrowser()).Post("/email/verification",
			apihandlers.HandleAccountEmailVerificationPost(s.database, auditLogger, rateLimiter, s.dataCipher, notifier))
		r.Put("/phone", apihandlers.HandleAccountPhonePut(s.database, phoneValidator, auditLogger))
		r.Put("/address", apihandlers.HandleAccountAddressPut(s.database, addressValidator, auditLogger))
		// One limiter over these PUTs and the email change above, which is what makes the
		// failure budget shared: they verify the same password, so separate buckets would hand
		// an attacker more guesses by alternating. The enrollment GET between them checks no
		// credential. Ahead of it, one more over these PUTs and the new set of recovery codes
		// below counts every change, since each sends the user a notice: a request it refuses
		// never reaches the password check, and one that check refuses is counted (#724).
		// RequireNoRememberedBrowser sits behind the limiters (and behind the console-client
		// checks) so 429 and client-not-allowed precedence stay intact while any remembered-browser
		// or malformed-amr grant is challenged before reading or verifying credentials (#1171
		// decision 3).
		r.With(rateLimiter.LimitAccountCredentialChange, rateLimiter.LimitAccountPassword,
			apiBearer.RequireNoRememberedBrowser()).Put("/password",
			apihandlers.HandleAccountPasswordPut(s.database, passwordValidator, auditLogger, rateLimiter, notifier, logoutTokens))
		// The setup key is the secret the user's authenticator will run on, so only the admin
		// console's own client is handed it, as deletion and the download below (#943 decision 1).
		// The client guard comes first, then RequireNoRememberedBrowser, so another client's token
		// and a marked grant both stop before reading the user or minting a pending seed (#1171
		// decision 3).
		r.With(apiBearer.RequireAdminConsoleClient(), apiBearer.RequireNoRememberedBrowser()).Get("/otp/enrollment",
			apihandlers.HandleAccountOTPEnrollmentGet(s.database, otpSecretGenerator, s.dataCipher))
		// The handler runs the console-client guard over an enable alone once the body parses, then
		// RequireNoRememberedBrowser over both enable and disable ahead of secretKey, user lookup
		// and password verification (#943 decision 2, #1171 decision 3). The change limit counts a
		// refused request too.
		r.With(rateLimiter.LimitAccountCredentialChange, rateLimiter.LimitAccountPassword).Put("/otp",
			apihandlers.HandleAccountOTPPut(s.database, auditLogger, rateLimiter, s.dataCipher, notifier,
				apiBearer.RequireAdminConsoleClient(), apiBearer.RequireNoRememberedBrowser()))
		// Status is readable even on remembered grants. Only the console may receive plaintext
		// codes (#1262), so refuse other clients before either limiter, as on account deletion.
		r.Get("/recovery-codes", apihandlers.HandleAccountRecoveryCodesGet(s.database))
		r.With(apiBearer.RequireAdminConsoleClient(), rateLimiter.LimitAccountCredentialChange,
			rateLimiter.LimitAccountPassword, apiBearer.RequireNoRememberedBrowser()).Post("/recovery-codes",
			apihandlers.HandleAccountRecoveryCodesPost(s.database, auditLogger, rateLimiter, notifier))
		r.With(rateLimiter.LimitAccountCredentialChange, rateLimiter.LimitAccountPassword,
			apiBearer.RequireNoRememberedBrowser()).Delete("/recovery-codes",
			apihandlers.HandleAccountRecoveryCodesDelete(s.database, auditLogger, rateLimiter, notifier))
		// Deleting the account answers only the admin console's own client, so an application the
		// user granted manage-account cannot delete it (#783 decision 3). The client guard comes
		// first, so another client's token spends nothing. The deletion checks the password and a
		// code, so it spends the bucket the changes above share; it sends one notice, and only when
		// it succeeds, so it takes no account_credential_change (decision 4).
		// RequireNoRememberedBrowser sits behind the client guard and failure-bucket check so
		// CLIENT_NOT_ALLOWED and 429 precedence stay intact while a marked grant is challenged
		// before reading credentials, claiming recovery codes or deleting the account (#1171
		// decision 3).
		r.With(apiBearer.RequireAdminConsoleClient(), rateLimiter.LimitAccountPassword,
			apiBearer.RequireNoRememberedBrowser()).Post("/deletion",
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

		// Remembered browsers (self-service, #1170 decisions 2 and 3)
		r.Get("/remembered-browsers", apihandlers.HandleAccountRememberedBrowsersGet(s.database))
		r.Delete("/remembered-browsers/{managementId}", apihandlers.HandleAccountRememberedBrowserDelete(s.database, auditLogger))
		r.Post("/remembered-browsers/forget-all", apihandlers.HandleAccountRememberedBrowsersForgetAllPost(s.database, auditLogger))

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
		// Only the console needs the sign-in policy for its entry check and notices.
		// A browser-session grant issued to another client does not authorize this read.
		r.With(apiBearer.RequireAdminConsoleClient()).Post("/verification-policy", apihandlers.HandleConsoleVerificationPost)
		r.Post("/load", apihandlers.HandleSessionLoadPost(s.database))
		r.Post("/create", apihandlers.HandleSessionCreatePost(s.database))
		r.Post("/update", apihandlers.HandleSessionUpdatePost(s.database))
		r.Post("/touch", apihandlers.HandleSessionTouchPost(s.database))
		r.Post("/delete", apihandlers.HandleSessionDeletePost(s.database))
	})
}
