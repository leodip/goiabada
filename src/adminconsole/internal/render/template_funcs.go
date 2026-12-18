package render

import (
	"context"
	"fmt"
	"html/template"
	"log/slog"
	"maps"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/leodip/goiabada/adminconsole/internal/duration"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/buildinfo"
	"github.com/leodip/goiabada/core/durationbounds"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/identity"
	"github.com/leodip/goiabada/core/personname"
)

// This file is one of two. The auth server's copy declares the seven entries its templates call --
// T, Lang, Dir, Isolate, SentenceSeparator, args and versionComment -- and the map below includes those seven. The one map
// both binaries parsed with lived in core until #385, so every page this server renders parsed
// eighteen functions it could not reach, five of them predicates over this console's own URL
// paths (#385).

// jsBootstrapKeys is the catalog-key list emitted by the JSBootstrap helper.
// Keep in sync with the admin console's scripts, utils.js, image-upload.js and
// pages/account-email-verification.js, which are the only consumers: every key
// consumed by t() or tFormat() in those files
// must appear here, and every key listed here must have a corresponding entry
// in active.en.toml. The auth server serves neither file and no longer calls
// JSBootstrap from its layouts, its one client-side helper being
// showModalDialog, which takes strings the server has already localized (#360).
var jsBootstrapKeys = []string{
	"js.error.session_expired_title",
	"js.error.session_expired_body",
	"js.error.server_error_title",
	"js.error.error_title",
	"js.error.unexpected",
	"js.error.unexpected_text",
	"js.image_upload.invalid_format",
	"js.image_upload.file_too_large",
	"js.image_upload.uploading",
	"js.image_upload.upload_failed",
	"js.image_upload.delete_failed",
	"js.image_upload.unreadable",
	"js.combobox.no_matches",
	"js.duration.zero_global",
	"js.duration.invalid",
	"js.duration.min_exact",
	"js.duration.min_indivisible",
	"js.duration.max_exact",
	"js.duration.max_indivisible",
	"js.duration.no_unit_fit",
	"js.duration.no_unit_fit_range",
	"js.duration.no_unit_fit_inherit",
	"js.duration.cannot_convert",
	"js.duration.converted",
	"js.email_verification.wait",
	"js.row_description.show_more",
	"js.row_description.show_less",
}

// jsBootstrapCountedKeys are the counted phrases JSBootstrap emits, each a family of forms that
// utils.js's tCount() chooses among by the page's plural rules. The block carries only the forms the
// page's own catalog has, with its other form, which i18n.RawCounted answers, so the script falls
// back to the catalog's other form for a category it has no key for rather than taking English's
// (#665 decision 1).
var jsBootstrapCountedKeys = []string{
	"js.combobox.results",
}

// addURLParam is the template function that appends one query parameter to a URL. It is one of two
// closures of templateFuncMap lifted to a name, because html/template calls a function with no
// context and its record therefore carries no request_id (#320).
//
// convertToString below is the other, and it is why the pair is here rather than in core. It was
// core/stringutil.ConvertToString, exported for this one caller, before #385 moved it in with its
// caller.
func addURLParam(u string, k string, v interface{}) string {
	parsedURL, err := url.Parse(u)
	if err != nil {
		slog.Warn("unable to parse url", "url", u)
		return u
	}
	query := parsedURL.Query()

	query.Add(k, convertToString(v))
	parsedURL.RawQuery = query.Encode()
	return parsedURL.String()
}

// convertToString renders a template's bind value as the string a query parameter carries. Only
// addURLParam calls it, which is why it is unexported and why it lives beside it: it was
// core/stringutil.ConvertToString, and core published it for this one caller (#385).
func convertToString(v interface{}) string {
	switch val := v.(type) {
	case int:
		return strconv.Itoa(val)
	case bool:
		return strconv.FormatBool(val)
	case string:
		return val
	case float64:
		return strconv.FormatFloat(val, 'f', -1, 64)
	default:
		// The type rather than val, which is what this record has always claimed to carry and
		// never did: "type" held the value itself, so an unconvertible value of an unknown
		// type was written into the log under a key naming what it is not (#320 decision 3).
		slog.Warn("unable to convert a value to a string, the type is not supported",
			"type", fmt.Sprintf("%T", v))
		return ""
	}
}

// instantOf normalizes whatever a template binds into the pointer the
// formatters in timefmt.go take. The console's responses carry both shapes on purpose — a
// nullable column reaches the wire as *time.Time and a NOT NULL one, like an
// audit entry's createdAt, as time.Time — and a template cannot take the
// address of a value, so the adapter belongs at this boundary rather than in
// the formatter's signature. Anything else answers nil and therefore renders
// blank, which is what deref below does for a *bool (#373).
func instantOf(v any) *time.Time {
	switch t := v.(type) {
	case *time.Time:
		return t
	case time.Time:
		return &t
	default:
		return nil
	}
}

var templateFuncMap = template.FuncMap{
	"IdentifierPolicy": IdentifierPolicy,
	"UserLabel": func(ctx context.Context, email, username, subject string) string {
		return IdentifierPolicy(ctx).Label(email, username, subject)
	},
	"OtherIdentifier": func(ctx context.Context, email, username string) string {
		if email == "" || username == "" {
			return ""
		}
		if IdentifierPolicy(ctx).Mode == identity.Email {
			return username
		}
		return email
	},
	// Can reports whether the signed-in session on ctx holds the named core/abilities ability.
	// An unknown ability name returns an error so a template typo fails rendering instead of
	// silently hiding a control.
	"Can": func(ctx context.Context, abilityName string) (bool, error) {
		ability := abilities.Ability(abilityName)
		if !abilities.IsValid(ability) {
			return false, errs.Errorf("unknown ability %q", abilityName)
		}
		jwtInfo, ok := reqctx.JWTInfoFrom(ctx)
		if !ok {
			return false, nil
		}
		return jwtInfo.HasAbility(ability), nil
	},

	// T translates key against the localizer carried on ctx. ctx is the
	// request context, injected into bind maps by renderToBuffer
	// (see http_helper.go), so templates write {{ T $.ctx "auth.pwd.title" }}.
	//
	// Variadic kv pairs build a map[string]any for parameterized messages:
	//   {{ T $.ctx "validator.address.locality_too_long" "max" 60 }}
	// Each odd-indexed value is a key (must be a string); the next value is
	// the substitution. Pairs are dropped silently if mistyped.
	"T": func(ctx context.Context, key string, kv ...any) string {
		if len(kv) == 0 {
			return i18n.T(ctx, key)
		}
		args := map[string]any{}
		for i := 0; i+1 < len(kv); i += 2 {
			k, ok := kv[i].(string)
			if !ok {
				continue
			}
			args[k] = kv[i+1]
		}
		return i18n.T(ctx, key, args)
	},
	// TCount translates a counted phrase, the form of key its count's CLDR plural category takes in
	// the page's language, the count filling {{.count}}; kv pairs fill its other values, as T's do:
	//   {{ TCount $.ctx "adminconsole.admin_branding.delete.clients" .count "defaultBrand" .name }}
	// A sentence for nothing is the template's own choice, a T call on the family's none key (#665).
	"TCount": func(ctx context.Context, key string, count int, kv ...any) string {
		args := map[string]any{}
		for i := 0; i+1 < len(kv); i += 2 {
			k, ok := kv[i].(string)
			if !ok {
				continue
			}
			args[k] = kv[i+1]
		}
		return i18n.TCount(ctx, key, count, args)
	},
	// TSplit splits a single-slot catalog entry around its {{.param}} placeholder (accepting the
	// same optional ASCII whitespace around .param as the catalog checker) into plain-text Before
	// and After fragments so the template writes and escapes its own markup at the slot. When the
	// entry has no matching slot, Before carries the translated text (with a trailing space when
	// non-empty and not already ending in whitespace) and After is empty so the template never
	// drops the styled value (#1005).
	"TSplit": splitTranslatedSlot,
	// Lang is the tag of the catalog the page rendered from, for the <html lang="..."> attribute,
	// so the document advertises the language it is written in (screen readers, hyphenation,
	// translation tools): a browser asking for sv-SE, with no Swedish catalog, reads an English page
	// marked en, not sv-SE (WCAG 2.2 SC 3.1.1, #645 decision 8). The layouts also publish it as
	// data-catalog-lang, and every request a page script sends names it back as ui_locales, so a
	// refusal in that page's dialog is in the page's language whatever the browser or the profile
	// says (#559 decisions 3 and 7).
	"Lang": i18n.CatalogTag,
	// Dir is the direction the language Lang names is read in, rtl or ltr, for the <html dir="...">
	// attribute beside lang, so a page drawn in a right-to-left language lays out right to left
	// (#936).
	"Dir": func(ctx context.Context) string {
		return i18n.Direction(i18n.CatalogTag(ctx))
	},
	// DirectionOf is the direction the language tag names is read in, rtl or ltr, for text the page
	// shows in a named language other than its own, beside that language's lang: the email template
	// editor's fields and previews, written in the language being edited whatever the console's,
	// and the brand editor's footer link label of each language (#936 decision 6).
	"DirectionOf": i18n.Direction,
	// Isolate writes a value where markup such as <bdi> cannot go, a page's <title> or an
	// attribute, by T's rule for an interpolated value: isolated in a right-to-left page, as it is in
	// a left-to-right one (#936 decisions 2 and 3):
	//   <title>{{ Isolate $.ctx .client.ClientIdentifier }}</title>
	"Isolate": i18n.Isolate,
	// SentenceSeparator writes what the page's language puts after a sentence, or after a label
	// that ends in its colon, before text or a link that follows on the same line: nothing in
	// Japanese and Simplified Chinese, and a space in every other built-in language (#931).
	"SentenceSeparator": func(ctx context.Context) string {
		return i18n.T(ctx, "common.sentence_separator")
	},

	// DateTime renders an instant as an absolute date and time in the active
	// locale's numeric layout, which lives in the catalog because Go's
	// time.Format has no locale of its own. Takes a *time.Time or a time.Time
	// through instantOf and renders "" for a nil or absent one, so a template
	// can bind a nullable column straight into a cell (#373).
	"DateTime": func(ctx context.Context, v any) string {
		return formatDateTime(ctx, instantOf(v))
	},
	// LongDate renders an instant's date in the active locale's long date form
	// (such as "10 December 2026"), reading the pattern and localized month names
	// from the catalogs (#1126).
	"LongDate": func(ctx context.Context, v any) string {
		return formatLongDate(ctx, instantOf(v))
	},
	// Since renders how long ago an instant was, as one translated phrase
	// rather than a Go duration with a translated suffix after it. It supplies
	// the clock, so a template reads {{ Since $.ctx .Started }} (#373).
	"Since": func(ctx context.Context, v any) string {
		return formatSince(ctx, instantOf(v), time.Now().UTC())
	},
	// FullName writes a full name from its given, middle and family names by core/personname's
	// rule, the one the name claim, the emails and every other name the console shows follow, so
	// a list writes {{ FullName .GivenName .MiddleName .FamilyName }} and joins nothing itself
	// (#662 decision 2).
	"FullName": personname.FullName,

	// RefCountry / RefPhoneCountry / RefTimezone resolve a country code,
	// phone country, or IANA zone to its localized label. Country names come
	// from CLDR (golang.org/x/text/language/display) for the active locale. The
	// trailing fallback (the existing English struct field or pre-assembled
	// label) is rendered when the code or locale tag is unparseable or CLDR
	// has no name.
	"RefCountry": refCountry,
	// RefPhoneCountry rebuilds the "<emoji> - <country> (<code>)" label with
	// the country name localized; emoji and calling code pass through.
	"RefPhoneCountry": refPhoneCountry,
	// LocaleLabel renders a locale-picker option as "<native> (<english>)"
	// (e.g. "português (Brasil) (Portuguese (Brazil))"), so users recognize
	// their language regardless of the UI's current language. The label is
	// viewer-independent, so it takes no context.
	"LocaleLabel": localeLabel,
	// LocaleOwnName is the native name of a locale's label, "Deutsch" for "Deutsch (German)", or ""
	// when the label is its English name alone, "English": the partial language_label marks it as
	// its own language where markup can go (#939).
	"LocaleOwnName": localeOwnName,
	// RefTimezone takes the zone identifier plus the country code and
	// English country name from the timezones table. The country portion
	// of the assembled label gets localized via CLDR; the IANA zone ID
	// and comments stay in English.
	"RefTimezone": refTimezone,

	// JSBootstrap returns the strings client-side JS needs (session-expired modal,
	// image-upload status messages, etc.), keyed by catalog key, for the
	// window.i18n script element. The admin console's two layouts write that
	// element themselves, once, after loading utils.js, whose t() / tFormat()
	// helpers read window.i18n at runtime; they are the only callers, and a
	// layout that emits the block without serving a reader ships a table nothing
	// consumes (#360).
	//
	// It returns the map as a plain value rather than the encoded element, so the
	// template engine escapes it for the script it lands in: as JSON with every
	// <, > and & escaped, so no catalog value can close the script. It returned the whole element typed as already safe
	// until #120, which the engine copied out unescaped wherever it was called.
	//
	// The set of bootstrap keys is fixed and small. Adding a new client-side
	// string means: (1) add a "js.*" key to active.en.toml, (2) extend the
	// jsBootstrapKeys list below, (3) consume via t()/tFormat() in JS. A counted
	// phrase goes in jsBootstrapCountedKeys by its family's name instead, and
	// the script writes it with tCount().
	//
	// Uses i18n.Raw (not T): several keys carry {{param}} placeholders that
	// tFormat() substitutes client-side. T() would try to execute them as
	// text/templates, fail on the unknown "param", and leak the key. Raw
	// returns the un-templated string so the placeholders reach the browser.
	"JSBootstrap": func(ctx context.Context) map[string]string {
		m := make(map[string]string, len(jsBootstrapKeys))
		for _, k := range jsBootstrapKeys {
			m[k] = i18n.Raw(ctx, k)
		}
		for _, k := range jsBootstrapCountedKeys {
			maps.Copy(m, i18n.RawCounted(ctx, k))
		}
		return m
	},

	// ScopeList words each scope of a consent as the consent screen does (scopeList).
	"ScopeList": scopeList,

	// BuiltInPermissionHelp returns the localized explanation for an exact built-in authserver
	// permission pair, or "" for any other resource or permission (#1192 decision 1).
	"BuiltInPermissionHelp": BuiltInPermissionHelp,
	// BuiltInPermissionHelpData returns the local presentation data (exact resource identifier,
	// localized label, and exact built-in permission explanations) embedded in the four editable
	// permission picker pages so permission-list.js shares the same exact-pair rule (#1192).
	"BuiltInPermissionHelpData": BuiltInPermissionHelpData,

	// SplitRowDescription bounds a row description to three logical lines with a shared
	// whole-text direction for native in-place expansion (#1202 decision 8).
	"SplitRowDescription": SplitRowDescription,

	// DurationBounds returns the shared inclusive per-field duration bounds in seconds from
	// core/durationbounds so the console's preview reads the same limits as auth server validation
	// (#1204 decision 2).
	"DurationBounds": durationbounds.All,
	// DurationUnitLabel returns the localized visible label for one canonical duration unit
	// (seconds, minutes, hours, days, weeks, months) for fixed-unit fallback rendering (#1204
	// decisions 4 and 6).
	"DurationUnitLabel": func(ctx context.Context, unit any) string {
		var u duration.Unit
		switch v := unit.(type) {
		case duration.Unit:
			u = v
		case string:
			u = duration.Unit(v)
		}
		if key := u.LabelKey(); key != "" {
			return i18n.T(ctx, key)
		}
		return i18n.T(ctx, duration.UnitSeconds.LabelKey())
	},
	// DurationExact formats seconds in its largest exact whole unit through days using the active
	// locale's cardinal plural rules (#1204 decisions 4, 5 and 9).
	"DurationExact": duration.FormatExactSeconds,
	// DurationIsZero reports whether amount in unit parses as exact zero (including +0, -0 and
	// leading zeros) so client override fields can server-render the inherited global readout
	// without scripts (#1204 decisions 5 and 7).
	"DurationIsZero": func(amount string, unit any) bool {
		var u duration.Unit
		switch v := unit.(type) {
		case duration.Unit:
			u = v
		case string:
			u = duration.Unit(v)
		}
		if u == "" {
			u = duration.UnitSeconds
		}
		res := duration.ParseAmount(amount, u, durationbounds.Bounds{MinSeconds: 0, MaxSeconds: durationbounds.All().ClientTokens.TokenExpirationInSeconds.MaxSeconds})
		return res.Status == duration.ParseOK && res.Seconds == 0
	},

	// SessionDevice formats a session's stored device fields with localized categories and
	// unknown fallbacks for the Account, Users and Clients sessions pages (#1048, #1170).
	"SessionDevice": SessionDevice,
	// RememberedBrowserName, RememberedBrowserOS and RememberedBrowserLabel format a remembered
	// browser's approximate browser and OS labels with localized unknown fallbacks (#1170).
	"RememberedBrowserName":  RememberedBrowserName,
	"RememberedBrowserOS":    RememberedBrowserOS,
	"RememberedBrowserLabel": RememberedBrowserLabel,

	// https://dev.to/moniquelive/passing-multiple-arguments-to-golang-templates-16h8
	"args": func(els ...any) []any {
		return els
	},
	// deref dereferences a pointer to a bool. Returns false if nil.
	"deref": func(b *bool) bool {
		if b == nil {
			return false
		}
		return *b
	},
	"isLast": func(index int, length int) bool {
		return index == length-1
	},
	"add": func(a int, b int) int {
		return a + b
	},
	"concat": func(parts ...string) string {
		return strings.Join(parts, "")
	},
	"addURLParam": addURLParam,
	"versionComment": func() template.HTML {
		//nolint:gosec // G203: build-time constants stamped by the linker, never request input
		return template.HTML("<!-- version: " + buildinfo.Version + "; build date: " + buildinfo.BuildDate + "; git commit: " + buildinfo.GitCommit + "-->")
	},
	"isAdminClientPage": func(urlPath string) bool {
		return inSection(urlPath, "/admin/clients")
	},
	"isAdminResourcePage": func(urlPath string) bool {
		return inSection(urlPath, "/admin/resources")
	},
	"isAdminGroupPage": func(urlPath string) bool {
		return inSection(urlPath, "/admin/groups")
	},
	"isAdminRolePage": func(urlPath string) bool {
		return inSection(urlPath, "/admin/roles")
	},
	"isAdminUserPage": func(urlPath string) bool {
		return inSection(urlPath, "/admin/users")
	},
	"isAdminLegalDocumentPage": func(urlPath string) bool {
		return inSection(urlPath, "/admin/legal-documents")
	},
	"isAdminBrandingPage": func(urlPath string) bool {
		return inSection(urlPath, "/admin/settings/branding")
	},
	"isAdminSettingsSignInMethodsPage": func(urlPath string) bool {
		return inSection(urlPath, "/admin/settings/sign-in-methods")
	},
	"isAdminSettingsRememberBrowserPage": func(urlPath string) bool {
		return inSection(urlPath, "/admin/settings/remember-browser")
	},
	// The Email entry is current on its three tabs and on an email template's editor (#818 decision
	// 14).
	"isAdminSettingsEmailPage": func(urlPath string) bool {
		return urlPath == "/admin/settings" || inSection(urlPath, "/admin/settings/email")
	},
}

// inSection reports whether urlPath is the list at base or any page under it, so the sidebar marks
// its section current on every page of one record, a tab added later included.
func inSection(urlPath, base string) bool {
	return urlPath == base || strings.HasPrefix(urlPath, base+"/")
}

// TranslatedSlot holds the plain-text fragments of a single-slot catalog entry split around one
// {{.param}} placeholder so a template can place its own escaped markup at that slot (#1005).
type TranslatedSlot struct {
	Before string
	After  string
}

func splitTranslatedSlot(ctx context.Context, key, param string) TranslatedSlot {
	return splitSlot(i18n.Raw(ctx, key), param)
}

func splitSlot(raw, param string) TranslatedSlot {
	if param != "" {
		want := "." + param
		search := raw
		offset := 0
		for {
			start := strings.Index(search, "{{")
			if start < 0 {
				break
			}
			rest := search[start+2:]
			end := strings.Index(rest, "}}")
			if end < 0 {
				break
			}
			if strings.Trim(rest[:end], " \t\n\r\f") == want {
				slotStart := offset + start
				slotEnd := slotStart + 2 + end + 2
				return TranslatedSlot{
					Before: raw[:slotStart],
					After:  raw[slotEnd:],
				}
			}
			advance := start + 2
			offset += advance
			search = search[advance:]
		}
	}
	if raw == "" {
		return TranslatedSlot{}
	}
	if last, _ := utf8.DecodeLastRuneInString(raw); unicode.IsSpace(last) {
		return TranslatedSlot{Before: raw}
	}
	return TranslatedSlot{Before: raw + " "}
}

// IdentifierPolicy also covers older auth servers without the public fields.
func IdentifierPolicy(ctx context.Context) identity.Policy {
	if settings, ok := reqctx.SettingsFrom(ctx); ok {
		return identity.Resolve(settings.SignInIdentifier, settings.EmailCollection)
	}
	return identity.Resolve("", "")
}
