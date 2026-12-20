package accountcardhandlers

import (
	"net/http"

	"github.com/leodip/goiabada/core/routing"
)

// CardSlug constants are the 13 canonical account-card URL slugs (#1276).
// None may equal "launch", "register", "activate", or "deleted".
const (
	CardPassword       = "password"
	CardEmail          = "email"
	CardOTP            = "otp"
	CardRecoveryCodes  = "recovery-codes"
	CardData           = "data"
	CardDelete         = "delete"
	CardSessions       = "sessions"
	CardApplications   = "applications"
	CardProfile        = "profile"
	CardPicture        = "picture"
	CardPhone          = "phone"
	CardAddress        = "address"
	CardLegalDocuments = "legal-documents"
)

var canonicalCards = []string{
	CardPassword,
	CardEmail,
	CardOTP,
	CardRecoveryCodes,
	CardData,
	CardDelete,
	CardSessions,
	CardApplications,
	CardProfile,
	CardPicture,
	CardPhone,
	CardAddress,
	CardLegalDocuments,
}

var canonicalCardSet = func() map[string]bool {
	m := make(map[string]bool, len(canonicalCards))
	for _, c := range canonicalCards {
		m[c] = true
	}
	return m
}()

// Cards returns a copy of the 13 canonical account-card slugs in registry order.
func Cards() []string {
	return append([]string(nil), canonicalCards...)
}

// IsValidCard reports whether slug is one of the 13 canonical account cards.
func IsValidCard(slug string) bool {
	return canonicalCardSet[slug]
}

// LaunchExactPaths returns the 13 exact CSRF-exempt launch paths (/account/launch/{card})
// derived from the single canonical card list (no prefix exemptions, no conditional entries).
func LaunchExactPaths() []string {
	paths := make([]string, len(canonicalCards))
	for i, c := range canonicalCards {
		paths[i] = "/account/launch/" + c
	}
	return paths
}

// AccessLevel declares the authentication and freshness requirement of an account-card route.
type AccessLevel string

const (
	AccessPublic              AccessLevel = "public"
	AccessLiveSession         AccessLevel = "live_session"
	AccessNoRememberedBrowser AccessLevel = "no_remembered_browser"
	AccessFresh               AccessLevel = "fresh"
	AccessFreshStrict         AccessLevel = "fresh_strict"
	AccessDeleteFlow          AccessLevel = "delete_flow"
	AccessReturnFlow          AccessLevel = "return_flow"
)

// RateLimitKind declares which browser-surface account-card rate limiter guards a route.
type RateLimitKind string

const (
	RateLimitNone                  RateLimitKind = ""
	RateLimitCredentialChange      RateLimitKind = "account_credential_change"
	RateLimitEmailChange           RateLimitKind = "account_email_change"
	RateLimitEmailVerificationSend RateLimitKind = "email_verification_send"
	RateLimitEmailVerification     RateLimitKind = "email_verification"
	RateLimitExport                RateLimitKind = "account_export"
)

// RouteMeta records the declared access level and rate limiter on every mounted account-card
// handler so router-walk tests verify complete coverage.
type RouteMeta struct {
	Method      string
	Pattern     string
	Card        string
	AccessLevel AccessLevel
	RateLimit   RateLimitKind
}

// InspectedHandler wraps a mounted account-card route handler so router-walk tests can inspect
// its declared RouteMeta without changing runtime behavior.
type InspectedHandler struct {
	http.Handler
	Meta RouteMeta
}

type cardHandlerFunc func(w http.ResponseWriter, r *http.Request, cc *cardContext)

type routeRegistration struct {
	meta    RouteMeta
	handler func(d *Deps) cardHandlerFunc
}

func cardRouteTable() []routeRegistration {
	return []routeRegistration{
		// Account Hub & static deleted landing
		{RouteMeta{http.MethodGet, "/account", "", AccessLiveSession, RateLimitNone}, (*Deps).handleHubGet},
		{RouteMeta{http.MethodGet, "/account/deleted", "", AccessPublic, RateLimitNone}, (*Deps).handleDeletedGet},

		// Client return actions
		{RouteMeta{http.MethodPost, "/account/cancel", "", AccessReturnFlow, RateLimitNone}, (*Deps).handleCancelPost},
		{RouteMeta{http.MethodPost, "/account/done", "", AccessReturnFlow, RateLimitNone}, (*Deps).handleDonePost},

		// 1. Change password (fresh)
		{RouteMeta{http.MethodGet, "/account/password", CardPassword, AccessFresh, RateLimitNone}, (*Deps).handlePasswordGet},
		{RouteMeta{http.MethodPost, "/account/password", CardPassword, AccessFresh, RateLimitCredentialChange}, (*Deps).handlePasswordPost},

		// 2. Email & sign-in username (fresh for mutations/card; no_remembered_browser for verification/cancel)
		{RouteMeta{http.MethodGet, "/account/email", CardEmail, AccessFresh, RateLimitNone}, (*Deps).handleEmailGet},
		{RouteMeta{http.MethodPost, "/account/email", CardEmail, AccessFresh, RateLimitEmailChange}, (*Deps).handleEmailPost},
		{RouteMeta{http.MethodPost, "/account/email/username", CardEmail, AccessFresh, RateLimitCredentialChange}, (*Deps).handleEmailUsernamePost},
		{RouteMeta{http.MethodPost, "/account/email/remove", CardEmail, AccessFresh, RateLimitCredentialChange}, (*Deps).handleEmailRemovePost},
		{RouteMeta{http.MethodPost, "/account/email/pending/cancel", CardEmail, AccessNoRememberedBrowser, RateLimitNone}, (*Deps).handleEmailPendingCancelPost},
		{RouteMeta{http.MethodGet, "/account/email/verify", CardEmail, AccessNoRememberedBrowser, RateLimitNone}, (*Deps).handleEmailVerifyGet},
		{RouteMeta{http.MethodPost, "/account/email/verify", CardEmail, AccessNoRememberedBrowser, RateLimitEmailVerification}, (*Deps).handleEmailVerifyPost},
		{RouteMeta{http.MethodPost, "/account/email/verify/send", CardEmail, AccessNoRememberedBrowser, RateLimitEmailVerificationSend}, (*Deps).handleEmailVerifySendPost},

		// 3. Two-factor authentication / OTP (fresh; PRG one-time codes survive on live session)
		{RouteMeta{http.MethodGet, "/account/otp", CardOTP, AccessFresh, RateLimitNone}, (*Deps).handleOTPGet},
		{RouteMeta{http.MethodPost, "/account/otp", CardOTP, AccessFresh, RateLimitCredentialChange}, (*Deps).handleOTPPost},

		// 4. Recovery codes (status readable on live session; generate/delete keep strict 5m fresh window)
		{RouteMeta{http.MethodGet, "/account/recovery-codes", CardRecoveryCodes, AccessLiveSession, RateLimitNone}, (*Deps).handleRecoveryCodesGet},
		{RouteMeta{http.MethodPost, "/account/recovery-codes", CardRecoveryCodes, AccessFreshStrict, RateLimitCredentialChange}, (*Deps).handleRecoveryCodesPost},

		// 5. Download my data (fresh)
		{RouteMeta{http.MethodGet, "/account/data", CardData, AccessFresh, RateLimitNone}, (*Deps).handleDataGet},
		{RouteMeta{http.MethodPost, "/account/data", CardData, AccessFresh, RateLimitExport}, (*Deps).handleDataPost},

		// 6. Delete account (flow-scoped post-launch fresh auth proof)
		{RouteMeta{http.MethodGet, "/account/delete", CardDelete, AccessDeleteFlow, RateLimitNone}, (*Deps).handleDeleteGet},
		{RouteMeta{http.MethodPost, "/account/delete", CardDelete, AccessDeleteFlow, RateLimitNone}, (*Deps).handleDeletePost},

		// 7. Active sessions & remembered browsers (live session; IDs in POST body only)
		{RouteMeta{http.MethodGet, "/account/sessions", CardSessions, AccessLiveSession, RateLimitNone}, (*Deps).handleSessionsGet},
		{RouteMeta{http.MethodPost, "/account/sessions/end", CardSessions, AccessLiveSession, RateLimitNone}, (*Deps).handleSessionsEndPost},
		{RouteMeta{http.MethodPost, "/account/sessions/remembered-browsers/forget", CardSessions, AccessLiveSession, RateLimitNone}, (*Deps).handleRememberedBrowserForgetPost},
		{RouteMeta{http.MethodPost, "/account/sessions/remembered-browsers/forget-all", CardSessions, AccessLiveSession, RateLimitNone}, (*Deps).handleRememberedBrowserForgetAllPost},

		// 8. Connected applications (live session)
		{RouteMeta{http.MethodGet, "/account/applications", CardApplications, AccessLiveSession, RateLimitNone}, (*Deps).handleApplicationsGet},
		{RouteMeta{http.MethodPost, "/account/applications/disconnect", CardApplications, AccessLiveSession, RateLimitNone}, (*Deps).handleApplicationsDisconnectPost},

		// 9. Profile (live session)
		{RouteMeta{http.MethodGet, "/account/profile", CardProfile, AccessLiveSession, RateLimitNone}, (*Deps).handleProfileGet},
		{RouteMeta{http.MethodPost, "/account/profile", CardProfile, AccessLiveSession, RateLimitNone}, (*Deps).handleProfilePost},

		// 10. Profile picture (live session)
		{RouteMeta{http.MethodGet, "/account/picture", CardPicture, AccessLiveSession, RateLimitNone}, (*Deps).handlePictureGet},
		{RouteMeta{http.MethodPost, "/account/picture", CardPicture, AccessLiveSession, RateLimitNone}, (*Deps).handlePicturePost},
		{RouteMeta{http.MethodPost, "/account/picture/delete", CardPicture, AccessLiveSession, RateLimitNone}, (*Deps).handlePictureDeletePost},

		// 11. Phone (live session)
		{RouteMeta{http.MethodGet, "/account/phone", CardPhone, AccessLiveSession, RateLimitNone}, (*Deps).handlePhoneGet},
		{RouteMeta{http.MethodPost, "/account/phone", CardPhone, AccessLiveSession, RateLimitNone}, (*Deps).handlePhonePost},

		// 12. Address (live session)
		{RouteMeta{http.MethodGet, "/account/address", CardAddress, AccessLiveSession, RateLimitNone}, (*Deps).handleAddressGet},
		{RouteMeta{http.MethodPost, "/account/address", CardAddress, AccessLiveSession, RateLimitNone}, (*Deps).handleAddressPost},

		// 13. Accepted legal documents (live session, read-only)
		{RouteMeta{http.MethodGet, "/account/legal-documents", CardLegalDocuments, AccessLiveSession, RateLimitNone}, (*Deps).handleLegalDocumentsGet},
	}
}

// Register mounts the 13 exact launch routes (POST and GET /account/launch/{card}) and all
// account-card, Hub, return, and /account/deleted routes onto pagesRouter, wrapping card routes
// with pageClientMW (AccountCardPageClient), the access guard, and declared rate limiters.
func Register(pagesRouter *routing.Router, pageClientMW func(http.Handler) http.Handler, deps *Deps) {
	// Launch routes: mounted explicitly for each of the 13 canonical cards under LimitAccountLaunch.
	// Unknown /account/launch/{other} naturally answers 404.
	launchMW := func(next http.Handler) http.Handler {
		if deps.RateLimiters != nil {
			return deps.RateLimiters.LimitAccountLaunch(next)
		}
		return next
	}
	for _, card := range canonicalCards {
		cardSlug := card
		path := "/account/launch/" + cardSlug
		pagesRouter.With(launchMW).Post(path, deps.handleLaunchPost(cardSlug))
		pagesRouter.With(launchMW).Get(path, deps.handleLaunchGet(cardSlug))
	}

	// Card, Hub, return, and deleted routes: wrapped with AccountCardPageClient ahead of guards.
	cardGroup := pagesRouter
	if pageClientMW != nil {
		cardGroup = pagesRouter.With(pageClientMW)
	}
	for _, entry := range cardRouteTable() {
		meta := entry.meta
		limiterMW := deps.limiterMiddleware(meta.RateLimit)
		h := deps.wrapCardRoute(meta, limiterMW, entry.handler(deps))
		wrapped := InspectedHandler{Handler: h, Meta: meta}
		switch meta.Method {
		case http.MethodGet, http.MethodPost:
			cardGroup.Method(meta.Method, meta.Pattern, wrapped)
		default:
			panic("unsupported account card route method: " + meta.Method)
		}
	}
}

func (d *Deps) limiterMiddleware(kind RateLimitKind) func(http.Handler) http.Handler {
	if d.RateLimiters == nil {
		return nil
	}
	switch kind {
	case RateLimitNone:
		return nil
	case RateLimitCredentialChange:
		return d.RateLimiters.LimitAccountCardCredentialChange
	case RateLimitEmailChange:
		return d.RateLimiters.LimitAccountCardEmailChange
	case RateLimitEmailVerificationSend:
		return d.RateLimiters.LimitAccountCardEmailVerificationSend
	case RateLimitEmailVerification:
		return d.RateLimiters.LimitAccountCardEmailVerification
	case RateLimitExport:
		return d.RateLimiters.LimitAccountCardExport
	default:
		panic("unknown account card rate limiter kind: " + string(kind))
	}
}
