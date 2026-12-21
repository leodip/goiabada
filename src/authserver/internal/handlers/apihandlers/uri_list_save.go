package apihandlers

import (
	"net/url"
	"strings"

	"github.com/leodip/goiabada/authserver/internal/errcode"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/urlmatch"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/loopback"
)

// A client holds three lists of URIs a browser is sent to: its redirect URIs, where an authorization
// response goes, its sign-out redirect URIs, where a sign-out may return, and its Account return
// URIs, where an auth server account card may return. The admin API saves all three under one rule
// set — apart from reserved query parameter names, which apply to redirect URIs
// only — and each list refuses with its own messages, so a refusal says which list it is about
// (#147 decision 4, #712 decision 2). The rules live here, and each save passes its list and its
// list's catalog keys.

// uriListRefusals is the catalog keys one list's save refuses with, one per rule.
type uriListRefusals struct {
	tooMany                     string // Args: {"max": int, "count": int}
	empty                       string
	tooLong                     string // Args: {"length": int, "max": int, "prefix": string}
	tooLongNoURI                string // Args: {"length": int, "max": int}; omits prefix when raw text contains "@" (#1034)
	invalid                     string // Args: {"uri": string}
	invalidNoURI                string // Sentence without URI when raw text contains "@" (#1034)
	notAbsolute                 string // Args: {"uri": string}
	notAbsoluteNoURI            string // Sentence without URI when raw text contains "@" (#712 decision 19, #1034)
	userinfo                    string
	insecureHTTP                string // Args: {"uri": string}
	insecureHTTPNoURI           string // Sentence without URI when raw text contains "@" (#712 decision 19, #1034)
	invalidSyntax               string // Args: {"uri": string}
	invalidSyntaxNoURI          string // Sentence without URI when raw text contains "@" (#1034)
	reservedQueryParameter      string // Args: {"uri": string, "parameter": string}
	reservedQueryParameterNoURI string // Args: {"parameter": string}; omits URI when raw text contains "@" (#1034)
	duplicate                   string
}

// redirectURIRefusals is the redirect URI save's.
var redirectURIRefusals = uriListRefusals{
	tooMany:                     i18n.ErrCodeClientRedirectURIsTooMany,
	empty:                       i18n.ErrCodeClientRedirectURIEmpty,
	tooLong:                     i18n.ErrCodeClientRedirectURITooLong,
	tooLongNoURI:                errcode.ClientRedirectURITooLongNoURI,
	invalid:                     i18n.ErrCodeClientRedirectURIInvalid,
	invalidNoURI:                errcode.ClientRedirectURIInvalidNoURI,
	notAbsolute:                 i18n.ErrCodeClientRedirectURINotAbsolute,
	notAbsoluteNoURI:            errcode.ClientRedirectURINotAbsoluteNoURI,
	userinfo:                    i18n.ErrCodeClientRedirectURIUserinfo,
	insecureHTTP:                i18n.ErrCodeClientRedirectURIInsecureHTTP,
	insecureHTTPNoURI:           errcode.ClientRedirectURIInsecureHTTPNoURI,
	invalidSyntax:               i18n.ErrCodeClientRedirectURIInvalidSyntax,
	invalidSyntaxNoURI:          errcode.ClientRedirectURIInvalidSyntaxNoURI,
	reservedQueryParameter:      i18n.ErrCodeClientRedirectURIReservedQueryParameter,
	reservedQueryParameterNoURI: errcode.ClientRedirectURIReservedQueryParameterNoURI,
	duplicate:                   i18n.ErrCodeClientRedirectURIsDuplicate,
}

// postLogoutRedirectURIRefusals is the sign-out redirect URI save's (#147 decision 5).
var postLogoutRedirectURIRefusals = uriListRefusals{
	tooMany:            i18n.ErrCodeClientPostLogoutRedirectURIsTooMany,
	empty:              i18n.ErrCodeClientPostLogoutRedirectURIEmpty,
	tooLong:            i18n.ErrCodeClientPostLogoutRedirectURITooLong,
	tooLongNoURI:       errcode.ClientPostLogoutRedirectURITooLongNoURI,
	invalid:            i18n.ErrCodeClientPostLogoutRedirectURIInvalid,
	invalidNoURI:       errcode.ClientPostLogoutRedirectURIInvalidNoURI,
	notAbsolute:        i18n.ErrCodeClientPostLogoutRedirectURINotAbsolute,
	notAbsoluteNoURI:   errcode.ClientPostLogoutRedirectURINotAbsoluteNoURI,
	userinfo:           i18n.ErrCodeClientPostLogoutRedirectURIUserinfo,
	insecureHTTP:       i18n.ErrCodeClientPostLogoutRedirectURIInsecureHTTP,
	insecureHTTPNoURI:  errcode.ClientPostLogoutRedirectURIInsecureHTTPNoURI,
	invalidSyntax:      i18n.ErrCodeClientPostLogoutRedirectURIInvalidSyntax,
	invalidSyntaxNoURI: errcode.ClientPostLogoutRedirectURIInvalidSyntaxNoURI,
	duplicate:          i18n.ErrCodeClientPostLogoutRedirectURIsDuplicate,
}

// accountReturnURIRefusals is the Account return URI save's (#1275).
var accountReturnURIRefusals = uriListRefusals{
	tooMany:            i18n.ErrCodeClientAccountReturnURIsTooMany,
	empty:              i18n.ErrCodeClientAccountReturnURIEmpty,
	tooLong:            i18n.ErrCodeClientAccountReturnURITooLong,
	tooLongNoURI:       errcode.ClientAccountReturnURITooLongNoURI,
	invalid:            i18n.ErrCodeClientAccountReturnURIInvalid,
	invalidNoURI:       errcode.ClientAccountReturnURIInvalidNoURI,
	notAbsolute:        i18n.ErrCodeClientAccountReturnURINotAbsolute,
	notAbsoluteNoURI:   errcode.ClientAccountReturnURINotAbsoluteNoURI,
	userinfo:           i18n.ErrCodeClientAccountReturnURIUserinfo,
	insecureHTTP:       i18n.ErrCodeClientAccountReturnURIInsecureHTTP,
	insecureHTTPNoURI:  errcode.ClientAccountReturnURIInsecureHTTPNoURI,
	invalidSyntax:      i18n.ErrCodeClientAccountReturnURIInvalidSyntax,
	invalidSyntaxNoURI: errcode.ClientAccountReturnURIInvalidSyntaxNoURI,
	duplicate:          i18n.ErrCodeClientAccountReturnURIsDuplicate,
}

// expectedURIList reads a save's expected list for the transaction's conflict comparison: each
// value trimmed, in order (#428, #712 decision 20).
func expectedURIList(raw []string) []string {
	expected := make([]string, 0, len(raw))
	for _, value := range raw {
		expected = append(expected, strings.TrimSpace(value))
	}
	return expected
}

// allStoredExact reports whether every URI in entries exists by exact text in stored. A save calls
// it inside its transaction for any entry that relied on the save-back pass (a carried-back URI
// that broke a new rule or kept a leading/trailing space character), so naming a trailing-space
// variant in expected cannot smuggle a new rule-breaking row past the trimmed conflict check
// (#712 decisions 16 and 20).
func allStoredExact[R any](stored []R, exactKey func(R) string, entries []string) bool {
	if len(entries) == 0 {
		return true
	}
	storedExact := make(map[string]struct{}, len(stored))
	for _, row := range stored {
		storedExact[exactKey(row)] = struct{}{}
	}
	for _, entry := range entries {
		if _, ok := storedExact[entry]; !ok {
			return false
		}
	}
	return true
}

// normalizeURIList checks a whole list a save is about to store and answers the entries to store,
// in order, the entries that relied on being carried back from expectedRaw (for the transaction to
// confirm against the exact stored rows), or the first refusal, in the list's own words. Nothing
// is read or written: every refusal is decided before the save opens its transaction.
func normalizeURIList(wanted, expectedRaw []string, list urlmatch.RedirectURIList, refusals uriListRefusals) ([]string, []string, error) {
	// The bounds are the model's, the same at dynamic client registration: at most
	// RedirectURIsMaxPerClient per list, each at most RedirectURIMaxBytes, which the columns hold
	// on every engine. A save replaces the whole set, so a client already over either bound cannot
	// be saved until the administrator trims it in the same save, which is #122's precedent for a
	// legacy row below (#428).
	if len(wanted) > record.RedirectURIsMaxPerClient {
		return nil, nil, i18n.NewLocalizedError(refusals.tooMany, map[string]any{"max": record.RedirectURIsMaxPerClient, "count": len(wanted)})
	}

	// Exact-text lookup for expectedRaw (#712 decision 20): a URI sent verbatim as listed in
	// expectedRaw is recognized as that stored row before trimming, kept byte for byte, and given
	// the save-back pass over the new rules (#712 decision 16). Any other entry is trimmed as
	// usual, so removing a stray trailing space character (such as U+00A0) fixes a stored row in
	// one save.
	expectedExact := make(map[string]struct{}, len(expectedRaw))
	for _, value := range expectedRaw {
		expectedExact[value] = struct{}{}
	}

	seen := make(map[string]struct{})
	normalized := make([]string, 0, len(wanted))
	var carriedBackPass []string
	for _, raw := range wanted {
		_, carriedBack := expectedExact[raw]
		uri := raw
		if !carriedBack {
			uri = strings.TrimSpace(raw)
		}

		// Check order (#712 decision 8): empty, too long, cannot be parsed, not an absolute URI,
		// userinfo, plain http off loopback, invalid_syntax, reserved_query_parameter, duplicate.
		if strings.TrimSpace(uri) == "" {
			return nil, nil, i18n.NewLocalizedError(refusals.empty, nil)
		}
		// Before the parse, so an overlong value is never parsed. The message names the value by
		// its beginning rather than echoing up to the whole body back, and omits the prefix when
		// the raw address contains "@" anywhere so credentials are never echoed (#1034).
		if len(uri) > record.RedirectURIMaxBytes {
			if urlmatch.OmitURIInRefusal(uri) {
				return nil, nil, &codedRefusal{
					code:    refusals.tooLong,
					message: i18n.NewLocalizedError(refusals.tooLongNoURI, map[string]any{"length": len(uri), "max": record.RedirectURIMaxBytes}),
				}
			}
			return nil, nil, i18n.NewLocalizedError(refusals.tooLong, map[string]any{"length": len(uri), "max": record.RedirectURIMaxBytes, "prefix": strings.ToValidUTF8(uri[:80], "")})
		}
		if _, parseErr := url.ParseRequestURI(uri); parseErr != nil {
			// A password holding a space or a character such as ^ is what fails the parse, so the
			// refusal names the credentials rather than repeating them (#712 decision 19). Any
			// other text containing "@" leaves the URI out under the same invalid code (#1034).
			if urlmatch.HasHTTPUserinfo(uri) {
				return nil, nil, &codedRefusal{
					code:    refusals.invalid,
					message: i18n.NewLocalizedError(refusals.userinfo, nil),
				}
			}
			if urlmatch.OmitURIInRefusal(uri) {
				return nil, nil, &codedRefusal{
					code:    refusals.invalid,
					message: i18n.NewLocalizedError(refusals.invalidNoURI, nil),
				}
			}
			return nil, nil, i18n.NewLocalizedError(refusals.invalid, map[string]any{"uri": uri})
		}
		// url.ParseRequestURI above accepts "//evil.example/cb", "/relative/cb",
		// "http://host/cb#frag" and "https:///evil.example/cb", every one of which is later
		// emitted verbatim into a Location header. RFC 6749 section 3.1.2 is what refuses them,
		// through the same predicate dynamic registration and the authorization endpoint use.
		//
		// The absolute-URI rule, RFC 3986 grammar check, userinfo prohibition, plain-http rule and
		// (for redirect URIs) reserved query parameter check are protocol requirements that bind an
		// administrator just as they bind dynamic registration (#122, #712). Only dynamic
		// registration's scheme denylist stays there, because that caller is anonymous while an
		// administrator has legitimate reasons to register a custom scheme, for a sign-out as for a
		// sign-in, which RP-Initiated Logout 1.0 section 2 permits (#147).
		//
		// Accepted cost: a save replaces the whole set, so a deployment still holding a legacy
		// non-absolute row cannot save the list until the administrator removes that URI from it.
		// The message names the offending value (omitting it when its text contains "@" so
		// credentials are never echoed), and taking that remediation also deletes the row (#1034).
		if !urlmatch.IsAbsoluteRedirectURI(uri) {
			if urlmatch.OmitURIInRefusal(uri) {
				return nil, nil, &codedRefusal{
					code:    refusals.notAbsolute,
					message: i18n.NewLocalizedError(refusals.notAbsoluteNoURI, nil),
				}
			}
			return nil, nil, i18n.NewLocalizedError(refusals.notAbsolute, map[string]any{"uri": uri})
		}

		problems := urlmatch.CheckRedirectURIRules(uri, list)
		hasUserinfo := len(problems) > 0 && problems[0].Rule == urlmatch.RedirectURIRuleUserinfo

		// RFC 9110 section 4.2.4 forbids generating userinfo in http or https URIs. Ordered before
		// plain-http so a URI carrying a password is never repeated in the plain-http refusal, and
		// skipped for a stored row carried back (#712 decisions 6, 8 and 16).
		if hasUserinfo && !carriedBack {
			return nil, nil, i18n.NewLocalizedError(refusals.userinfo, nil)
		}

		// RFC 9700 section 2.6: an authorization response MUST NOT travel over an unencrypted
		// connection, so a redirect URI may use http only on the loopback interface (RFC 8252
		// section 7.3). A sign-out redirect URI is held to the same rule (#147, #702).
		//
		// Sign-in and sign-out refuse a stored one too, so such a row receives nothing (#590). A
		// save carrying one back is therefore refused like an addition until the administrator
		// removes it in the same save. When the URI contains "@" anywhere (whether carried-back
		// userinfo or in its path or query), the refusal keeps its insecure_http code and leaves
		// the URI out so credentials are never repeated (#712 decision 19, #1034).
		if loopback.IsPlainHTTPOff(uri) {
			if urlmatch.OmitURIInRefusal(uri) {
				return nil, nil, &codedRefusal{
					code:    refusals.insecureHTTP,
					message: i18n.NewLocalizedError(refusals.insecureHTTPNoURI, nil),
				}
			}
			return nil, nil, i18n.NewLocalizedError(refusals.insecureHTTP, map[string]any{"uri": uri})
		}

		// RFC 3986 section 4.3 absolute-URI grammar and (for redirect URIs) reserved authorization
		// response query parameter names: enforced on additions, skipped for stored rows carried
		// back (#712 decisions 2, 13, 15 and 16). Any URI containing "@" is left out under the
		// rule's own code (#1034).
		if !carriedBack {
			for _, problem := range problems {
				switch problem.Rule {
				case urlmatch.RedirectURIRuleInvalidSyntax:
					if urlmatch.OmitURIInRefusal(uri) {
						return nil, nil, &codedRefusal{
							code:    refusals.invalidSyntax,
							message: i18n.NewLocalizedError(refusals.invalidSyntaxNoURI, nil),
						}
					}
					return nil, nil, i18n.NewLocalizedError(refusals.invalidSyntax, map[string]any{"uri": uri})
				case urlmatch.RedirectURIRuleReservedQueryParameter:
					if urlmatch.OmitURIInRefusal(uri) {
						return nil, nil, &codedRefusal{
							code:    refusals.reservedQueryParameter,
							message: i18n.NewLocalizedError(refusals.reservedQueryParameterNoURI, map[string]any{"parameter": problem.Parameter}),
						}
					}
					return nil, nil, i18n.NewLocalizedError(refusals.reservedQueryParameter, map[string]any{"uri": uri, "parameter": problem.Parameter})
				}
			}
		} else if len(problems) > 0 || uri != strings.TrimSpace(uri) {
			carriedBackPass = append(carriedBackPass, uri)
		}

		if _, exists := seen[uri]; exists {
			return nil, nil, i18n.NewLocalizedError(refusals.duplicate, nil)
		}
		seen[uri] = struct{}{}
		normalized = append(normalized, uri)
	}
	return normalized, carriedBackPass, nil
}
