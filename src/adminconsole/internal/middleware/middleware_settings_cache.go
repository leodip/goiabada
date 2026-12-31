package middleware

import (
	"context"
	"log/slog"
	"net/http"

	"github.com/leodip/goiabada/adminconsole/internal/publicsettings"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/errs"
)

// settingsGetter is what the middleware needs of the public settings cache: the settings, from the
// cache or from the one fetch every request arriving during it shares (#441).
type settingsGetter interface {
	Get(ctx context.Context) (*publicsettings.Settings, error)
}

// settingsUnavailableWriter answers a request the console holds no settings for, with the page
// titleKey and messageKey name.
type settingsUnavailableWriter interface {
	SettingsUnavailable(w http.ResponseWriter, r *http.Request, titleKey, messageKey string)
}

// SettingsCache adds settings to the request context by fetching from the cache, and answers a
// request it cannot through unavailable.
func SettingsCache(settingsCache settingsGetter, unavailable settingsUnavailableWriter) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Fetch settings from cache (auto-refreshes if expired)
			settings, err := settingsCache.Get(r.Context())
			if err != nil {
				// The detail goes to the log rather than to the browser. It names the auth
				// server's address and whatever the transport failed with, which the operator
				// needs and the person looking at the page cannot act on, and until now it went
				// only to the browser and was never logged at all.
				//
				// The error value, not err.Error(): core/logging's handler formats it with %+v
				// (and errorWithStack in JSON), so the core/errs stack it carries reaches the
				// record. This site logged the
				// text instead, to keep the volume down when the auth server is down and the
				// cache, which does not cache a failure, produces one of these per request. That
				// traded the one thing a 500 is logged for -- where in the cache's paths it
				// failed -- against a line length, and left the console the only surface in the
				// tree whose 500 record had no frames (#279 decisions 9 and 17).
				//
				// ErrorContext with no request_id attribute: the installed handler reads
				// the request id off the context and appends it, so the correlation is
				// the same and no call site can spell the key differently (#320 decision 2).
				slog.ErrorContext(r.Context(), "unable to fetch settings from the auth server", "error", err)
				unavailable.SettingsUnavailable(w, r, "adminconsole.error.settings_unavailable_title", "adminconsole.error.settings_unavailable")
				return
			}

			// The issuer has one writer, the auth server that stamps it into the iss
			// claim, so refuse to serve a request rather than guess it. The JWKS token parser
			// in oauthclient compares an ID token's iss with this value exactly and refuses an
			// empty one outright, so an expected issuer of "" would refuse every sign-in and
			// sign every administrator out, locking them out of the console with nothing but
			// a log line to say why, which is the thing this check exists to end (#285,
			// #427). The only live route here is an auth server too old to serve the
			// field: an absent settings
			// row already answers 500 on its side, and the settings API refuses to store
			// an issuer shorter than three characters.
			//
			// Both refusals answer with a page of their own rather than the error page every
			// other 500 in this module renders: that page reads settings off the context for
			// its layout, and settings are the thing that is missing here.
			//
			// They are localized, which they could not be until i18n.Locale was
			// moved ahead of this middleware on the application branch. Server.initMiddleware
			// records why that reorder is safe.
			if settings.Issuer == "" {
				// Decision 9's shape needs an error value to carry a stack, and this arm refuses
				// a successful response rather than handling a failure, so it raises its own.
				// Without it this is the one 500 in the tree logged with nothing to locate it by.
				slog.ErrorContext(r.Context(), "unable to read the auth server's issuer",
					"error", errs.New("the auth server did not report an issuer; it may be running an older version"))
				unavailable.SettingsUnavailable(w, r, "adminconsole.error.issuer_missing_title", "adminconsole.error.issuer_missing")
				return
			}

			// The decoded response goes on the context as it stands. It used to be copied into a
			// record.Settings first, a persistence model with 32 fields of which four were ever
			// filled and the other 28 sat at their zero values, so a reader that reached for one
			// got a plausible answer that had never come from anywhere (#350).
			ctx := reqctx.WithSettings(r.Context(), settings.PublicSettingsResponse)
			next.ServeHTTP(w, r.WithContext(reqctx.WithAdminVerification(ctx, settings.AdminVerification)))
		})
	}
}
