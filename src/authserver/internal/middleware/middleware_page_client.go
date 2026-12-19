package middleware

import (
	"net/http"

	"github.com/leodip/goiabada/authserver/internal/accountlaunch"
	"github.com/leodip/goiabada/authserver/internal/ceremony"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
)

// PageClient puts an empty reqctx.PageClient on every page request, which the code that learns the
// client a page is drawn for names it on, and the renderer reads the page's brand from (#812). A page
// whose client nobody names is drawn in the default brand.
//
// It is mounted on the page branch alone: the other branches draw no page, and a page rendered for a
// fault there is drawn in the default.
func PageClient() func(next http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(reqctx.WithPageClient(r.Context(), &reqctx.PageClient{})))
		})
	}
}

// signInCeremonies is what SignInPageClient reads: the sign-in a step's request names.
type signInCeremonies interface {
	GetAuthContext(r *http.Request) (*ceremony.AuthContext, error)
}

// SignInPageClient names the client of the sign-in a step's request names, when the browser holds
// it, as the client the request's pages are drawn for: the step's own page, its refusals, its 500
// page, a rate limiter's refusal ahead of it, and the form_post page that delivers its answer (#812).
// It reads the sign-in as the step boundary loads it (ceremony.Store.GetAuthContext), so a page is
// drawn in the brand of the sign-in it acts on, and no other.
//
// A request naming no sign-in the browser holds, or none, names no client, and every page it is
// answered with is drawn in the default brand: the page saying a sign-in is no longer active above
// all. A sign-in that cannot be read is left to the step to answer. It writes nothing and refuses
// nothing.
//
// A sign-in that asked for safe mode draws those pages in safe mode (#816 decision 3).
//
// It is mounted on the sign-in's step routes, ahead of every guard and limiter there, beneath
// PageClient.
func SignInPageClient(ceremonies signInCeremonies) func(next http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if authContext, err := ceremonies.GetAuthContext(r); err == nil && authContext != nil {
				namePageSignIn(r, authContext)
			}
			next.ServeHTTP(w, r)
		})
	}
}

// linkedSignInCeremonies is what LinkedSignInPageClient reads: the sign-in a page's URL names,
// whatever the request's method.
type linkedSignInCeremonies interface {
	HeldAuthContext(r *http.Request, ceremonyID string) (*ceremony.AuthContext, error)
}

// LinkedSignInPageClient names the client of the sign-in a page's URL names, when the id is well
// formed and the browser holds that sign-in, as the client the request's pages are drawn for: the
// page itself, a refusal beside its form, the pages answering it, and a guard's or a rate limiter's
// refusal ahead of it (#812 decision 4). It is for the pages a sign-in links to, registration, forgot
// password, activation, password reset and the legal documents its acceptance step and registration
// page link, which carry the sign-in's id in their URL on a GET and on the POST of their form alike,
// so it reads the URL's parameter whatever the method, and never a form body.
//
// A URL naming a sign-in the browser does not hold (another browser, or a sign-in that ended), a
// malformed id, or none names no client, and the page is drawn in the default brand: on these pages
// that is never an error. It writes nothing and refuses nothing.
//
// A sign-in that asked for safe mode draws those pages in safe mode too (#816 decision 3).
//
// It is mounted on those routes ahead of every guard and limiter there, beneath PageClient.
func LinkedSignInPageClient(ceremonies linkedSignInCeremonies) func(next http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ceremonyID := r.URL.Query().Get(ceremony.QueryParameter)
			if ceremony.IsWellFormedID(ceremonyID) {
				if authContext, err := ceremonies.HeldAuthContext(r, ceremonyID); err == nil && authContext != nil {
					namePageSignIn(r, authContext)
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

// namePageSignIn draws the request's pages as authContext's sign-in draws them: for its client, and
// in safe mode when it asked for it.
func namePageSignIn(r *http.Request, authContext *ceremony.AuthContext) {
	req := authContext.Request()
	reqctx.NamePageClient(r.Context(), req.ClientID)
	if req.SafeMode {
		reqctx.KeepPageSafeMode(r.Context())
	}
}

// accountLaunchReader is what AccountCardPageClient reads: the active account-card launch
// context the request's flow query parameter names.
type accountLaunchReader interface {
	GetLaunch(r *http.Request, flowID string) (*accountlaunch.StoredLaunch, error)
}

// AccountCardPageClient names the referring client of an active client-launched authserver
// account card as the client the request's pages are drawn for, and propagates safe mode when the
// launch asked for it (#1275). A direct Hub request or an unknown/expired flow names no client so
// the page renders in the default brand. It writes nothing and refuses nothing.
func AccountCardPageClient(launches accountLaunchReader) func(next http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			flowID := r.URL.Query().Get(accountlaunch.FlowQueryParameter)
			if accountlaunch.IsWellFormedFlowID(flowID) && launches != nil {
				if launch, err := launches.GetLaunch(r, flowID); err == nil && launch != nil {
					if launch.ClientID != "" {
						reqctx.NamePageClient(r.Context(), launch.ClientID)
					}
					if launch.SafeMode {
						reqctx.KeepPageSafeMode(r.Context())
					}
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

// TokenPageClient puts a reqctx.PageClient on an account API request naming the client the caller's
// access token was issued to, its client_id claim (RFC 9068 section 2.2), so an email the request
// sends is drawn in that client's brand, its own or the default (#817 decision 1). For the admin
// console's token that is the brand its Account pages are drawn in. It names no sign-in, so the email
// follows the operator's safe mode switch alone (decision 6).
//
// It is mounted on the account API after RequireValidSession, which has resolved the claim to a live,
// enabled client. A request carrying no token names no client, and its emails are drawn in the
// default brand. It writes nothing and refuses nothing.
func TokenPageClient() func(next http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			pageClient := &reqctx.PageClient{}
			if token, ok := reqctx.BearerTokenFrom(r.Context()); ok {
				pageClient.Name(token.StringClaim("client_id"))
			}
			next.ServeHTTP(w, r.WithContext(reqctx.WithPageClient(r.Context(), pageClient)))
		})
	}
}
