package i18n

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/leodip/goiabada/core/oauth"
	"golang.org/x/text/language"
)

// UILocalesReader supplies locale preferences from an in-flight authorize
// transaction. Adminconsole passes nil because it has no such transaction
// state; its own page-language middleware applies the signed-in user's choice
// over what Locale resolved, with WithPageLanguage.
type UILocalesReader interface {
	UILocales(r *http.Request) []string
}

const (
	maxUILocaleTags  = 10
	maxUILocaleBytes = 256
)

// isWellFormedBCP47Tag reports whether tag is a non-empty ASCII [A-Za-z0-9-]+
// entry up to maxUILocaleBytes that golang.org/x/text/language.Parse accepts
// without a syntax error.
//
// The length guard runs before scanning or parsing because no single entry
// longer than maxUILocaleBytes can fit in SanitizeUILocales's 256-byte budget,
// and language.Parse has O(N^2) cost on long hyphen-filled inputs.
//
// The ASCII check runs before language.Parse because golang.org/x/text/language
// treats underscores as hyphen separators (accepting e.g. "en_US"). Entries
// that produce a language.ValueError (unknown subtags such as "zz", as well as
// some misplaced subtags such as "zh-TW-Hant" that x/text classifies as
// ValueError rather than a syntax error, matching what the previous regex
// passed through) are kept; syntax errors (such as a dangling singleton like
// "de-x") are rejected.
func isWellFormedBCP47Tag(tag string) bool {
	if len(tag) == 0 || len(tag) > maxUILocaleBytes {
		return false
	}
	for i := 0; i < len(tag); i++ {
		c := tag[i]
		isAlpha := ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z')
		isDigit := '0' <= c && c <= '9'
		if !isAlpha && !isDigit && c != '-' {
			return false
		}
	}
	_, err := language.Parse(tag)
	if err == nil {
		return true
	}
	var valErr language.ValueError
	return errors.As(err, &valErr)
}

// SanitizeUILocales filters and bounds an OIDC ui_locales value: reads it
// as every other space-delimited parameter is read (oauth.IsWellFormedSpaceDelimited
// and oauth.SplitSpaceDelimited, so only a single space separates two tags, #244),
// keeps only ASCII [A-Za-z0-9-]+ entries up to maxUILocaleBytes that
// golang.org/x/text/language.Parse accepts without a syntax error, and caps
// the result at 10 tags and 256 total bytes (preserving order and original tag
// spelling, dropping the tail when caps trip). Any single entry longer than
// maxUILocaleBytes is skipped rather than ending the loop, because it can never
// fit in the 256-byte budget and skipping it leaves shorter following tags
// eligible under both caps. Bounds prevent attacker-controlled input from
// bloating the session cookie.
//
// A value that is not well formed, a run of spaces or one at either end, is
// read as no ui_locales rather than refused: OIDC Core 1.0 section 3.1.2.1 says
// "an error SHOULD NOT result if some or all of the requested locales are not
// supported", and the parameter is a preference the server may ignore. A tab or
// a no-break space between two tags joins them into one entry the BCP 47 filter
// drops.
//
// Parsing with golang.org/x/text/language keeps tags that parse cleanly or
// return language.ValueError (unknown subtags such as zz, and some misplaced
// subtags such as zh-TW-Hant that x/text reports as ValueError rather than a
// syntax error, passing through as they did under the previous regex) and
// admits valid RFC 5646 extension and private-use sequences such as
// de-u-co-phonebk and de-x-acme, while dropping syntax errors such as a
// dangling singleton (de-x). Underscore separators (en_US) are dropped earlier
// by the ASCII [A-Za-z0-9-]+ pre-check because x/text treats underscores as
// hyphen separators (#717).
//
// Returning nil means "no usable ui_locales was supplied" — callers should
// treat that as if the parameter was absent.
func SanitizeUILocales(raw string) []string {
	if raw == "" || !oauth.IsWellFormedSpaceDelimited(raw) {
		return nil
	}
	var out []string
	bytesUsed := 0
	for _, tag := range oauth.SplitSpaceDelimited(raw) {
		if !isWellFormedBCP47Tag(tag) {
			continue
		}
		if bytesUsed+len(tag) > maxUILocaleBytes {
			break
		}
		out = append(out, tag)
		bytesUsed += len(tag)
		if len(out) >= maxUILocaleTags {
			break
		}
	}
	return out
}

// Locale returns the global locale-resolution middleware. It
// runs early in the request chain (before identity is established) and
// attaches a tentative localizer to the request context. uiLocalesReader may
// be nil (adminconsole), in which case the in-flight UI-locales step is skipped.
//
// Resolution order:
//
//  1. ?ui_locales= query parameter on the current request (no form parsing).
//  2. UI locales from an authserver flow in progress.
//  3. Accept-Language header.
//  4. English fallback.
//
// When the source is (1) or (2) the localizer is marked as carrying
// "explicit intent", which a non-explicit WithLocale call honors by leaving it
// alone. This prevents user-locale refinement from clobbering an explicit
// per-request preference.
func Locale(uiLocalesReader UILocalesReader) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := resolveLocale(r.Context(), r, uiLocalesReader)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// ResolveRequestLocale attaches a tentative localizer to ctx from the request
// alone: ?ui_locales, then Accept-Language, then English. It is exactly what
// Locale does when authHelper is nil.
//
// It exists for a middleware that answers a request before Locale has
// run and so has no localizer to reach for. httpmw.CSRF is the case: it is
// mounted on the root router, above the branch that carries the locale
// middleware, so that a route registered outside that branch cannot escape the
// origin check. Moving it down to gain a localizer would trade a fail-safe
// default for a translated 403.
//
// This is not a substitute for the middleware. The context it returns reaches
// the one response the caller is about to write, never the handlers below, so a
// caller that has a localizer already must use that one.
func ResolveRequestLocale(ctx context.Context, r *http.Request) context.Context {
	return resolveLocale(ctx, r, nil)
}

func resolveLocale(ctx context.Context, r *http.Request, uiLocalesReader UILocalesReader) context.Context {
	b := builtIn()

	// (1) Query parameter. Do NOT call r.ParseForm / r.FormValue — that
	// would consume the body and interfere with handlers that do their
	// own form parsing on POST.
	if raw := r.URL.Query().Get("ui_locales"); raw != "" {
		if tags := SanitizeUILocales(raw); len(tags) > 0 {
			return attachLocale(ctx, b.localizerFor(tags), tags[0], true, false)
		}
	}

	// (2) UI locales from an authserver flow in progress.
	// sessionstore.Get caches the loaded session on the request, so this is
	// effectively a map lookup, not a fresh load.
	if uiLocalesReader != nil {
		if tags := uiLocalesReader.UILocales(r); len(tags) > 0 {
			return attachLocale(ctx, b.localizerFor(tags), tags[0], true, false)
		}
	}

	// (3) Accept-Language, parsed per RFC 9110 section 12.5.4 and matched
	// against the built-in catalogs (see bundle.localizerFor).
	if al := r.Header.Get("Accept-Language"); al != "" {
		return attachLocale(ctx, b.localizerFor([]string{al}), al, false, false)
	}

	// (4) English fallback.
	return attachLocale(ctx, b.english, "en", false, false)
}

// WithLocale attaches the translator for the locale the caller is asking for. It
// sets the locale a request asks for; a user's page language (WithPageLanguage)
// and an email's recipient language (WithRecipientLanguage) have setters of their
// own. Every policy about which locale a process wants, and where it reads it
// from, belongs to that process.
//
// The tags are preferences, best first, and all the usable ones — non-empty
// after trimming — are matched together, the way an Accept-Language list is. An
// empty tag is skipped rather than ending the search, so a caller can write a
// preference ahead of a fallback and get the fallback only when the preference
// is absent: WithLocale(ctx, true, user.Locale, "en"). Matching is
// bundle.localizerFor's, which means a tag no catalog matches still resolves,
// to English, while the tag itself is recorded as asked for. When no tag is
// usable, ctx is returned unchanged.
//
// explicit marks the locale as a stated per-request preference: an RP's
// ui_locales, or an email to an address with no account rendered in the
// language of the page it was asked for from (an email to a user takes
// WithRecipientLanguage instead). A call with explicit false leaves
// an explicit locale already on ctx untouched, which is what stops user-locale
// refinement clobbering what the request asked for; a call with explicit true
// always wins over a request's own preferences.
//
// Neither kind of call moves a user's page language (WithPageLanguage) already on ctx: the
// user's own choice wins over an RP's ui_locales and over any refinement (#631 decision 4). The
// call still changes the language the request asks for beneath it, by the same rules, which is the
// language a later user's Automatic gives back (decision 5).
//
// Go contexts are immutable, so the returned context is the whole of the
// effect. On a request that means
//
//	r = r.WithContext(i18n.WithLocale(r.Context(), false, user.Locale))
//	// every downstream call (rendering, redirects, error helpers) MUST use
//	// the returned r.
//
// Dropping the return value silently leaves the localizer unchanged.
func WithLocale(ctx context.Context, explicit bool, tags ...string) context.Context {
	if ctx == nil {
		ctx = context.Background() //nolint:forbidigo // fallback when called with a nil context to attach a locale to
	}
	if hasPageLanguage(ctx) {
		// The request's own language, beneath the page language, moves as it would on its own.
		beneath := withLocale(restoreRequestLanguage(ctx), explicit, tags)
		return context.WithValue(ctx, ctxKeyRequestLanguage, requestLanguageOf(beneath))
	}
	return withLocale(ctx, explicit, tags)
}

// withLocale is WithLocale on a context with no page language.
func withLocale(ctx context.Context, explicit bool, tags []string) context.Context {
	if !explicit && hasExplicitIntent(ctx) {
		return ctx
	}

	usable := make([]string, 0, len(tags))
	for _, tag := range tags {
		if tag = strings.TrimSpace(tag); tag != "" {
			usable = append(usable, tag)
		}
	}
	if len(usable) == 0 {
		return ctx
	}
	// The whole list reaches the matcher, not just usable[0]: ui_locales
	// arrives as "fr pt-BR" and today resolves pt-BR, because fr has no
	// catalog and the matcher reads the list as one preference order.
	// Matching only the first tag would answer English there, silently
	// discarding the RP's second choice (#385).
	return attachLocale(ctx, builtIn().localizerFor(usable), usable[0], explicit, false)
}

// attachLocale stores the localizer plus the primary resolved language tag
// (the first preference used to build the localizer; "en" for the bundle's
// English fallback). The tag is what LocaleTag answers, which an email's body
// copy is chosen from. pageLanguage marks the localizer as a user's page
// language, which WithLocale leaves alone; every attach writes the mark, so a
// localizer from any other source never inherits it.
func attachLocale(ctx context.Context, loc *translator, tag string, explicit, pageLanguage bool) context.Context {
	ctx = context.WithValue(ctx, ctxKeyLocalizer, loc)
	ctx = context.WithValue(ctx, ctxKeyLocaleTag, primaryTag(tag))
	ctx = context.WithValue(ctx, ctxKeyExplicitIntent, explicit)
	ctx = context.WithValue(ctx, ctxKeyPageLanguage, pageLanguage)
	return ctx
}

// primaryTag extracts the first language tag from a possibly multi-tag
// string ("en-US,en;q=0.9,fr;q=0.8" → "en-US"; "pt-BR" → "pt-BR";
// "en" → "en"). The display helpers need a single tag, not the full
// preference list.
func primaryTag(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "en"
	}
	if i := strings.IndexAny(s, ",;"); i >= 0 {
		s = strings.TrimSpace(s[:i])
	}
	if s == "" {
		return "en"
	}
	return s
}

func hasExplicitIntent(ctx context.Context) bool {
	if v := ctx.Value(ctxKeyExplicitIntent); v != nil {
		if b, ok := v.(bool); ok {
			return b
		}
	}
	return false
}

func hasPageLanguage(ctx context.Context) bool {
	if v := ctx.Value(ctxKeyPageLanguage); v != nil {
		if b, ok := v.(bool); ok {
			return b
		}
	}
	return false
}
