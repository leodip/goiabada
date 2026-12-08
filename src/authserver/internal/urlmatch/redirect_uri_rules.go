package urlmatch

import (
	"net/url"
	"slices"
	"strings"

	"github.com/leodip/goiabada/core/rfc3986"
)

// authorizationResponseParamNames are the query parameter names an authorization response owns in
// a client's redirect URI. The response builder removes any registered field carrying one of them
// in the default query response mode whether or not the response emits it (#146, #576), and the
// redirect URI intakes and marker share this one declaration so they cannot drift (#712).
//
// The set is these five and not six: RFC 6749 section 4.1.2.1 also defines "error_uri", but this
// server never emits it, so reserving it would refuse or drop a registered field no response of
// ours can collide with.
var authorizationResponseParamNames = []string{"code", "state", "error", "error_description", "iss"}

// AuthorizationResponseParamNames returns the query parameter names an authorization response owns:
// code, state, error, error_description and iss. Each call returns a fresh slice.
func AuthorizationResponseParamNames() []string {
	return slices.Clone(authorizationResponseParamNames)
}

// RedirectURIList identifies which of a client's two URI lists a URI is being checked for.
type RedirectURIList int

const (
	// RedirectURIListRedirect is a client's redirect URIs list, where authorization responses go.
	// All three rules apply, reserved query parameter names included.
	RedirectURIListRedirect RedirectURIList = iota
	// RedirectURIListPostLogout is a client's sign-out redirect URIs list. Only userinfo and
	// invalid_syntax apply; sign-out removes no query parameter on its own.
	RedirectURIListPostLogout
)

// RedirectURIRule names one of the rules checked when a redirect URI or sign-out redirect URI is
// added and reported by the admin API's problem marker (#712).
type RedirectURIRule string

const (
	// RedirectURIRuleUserinfo is an http or https URI whose authority carries a userinfo
	// subcomponent, including an empty user name before "@" (RFC 9110 section 4.2.4).
	RedirectURIRuleUserinfo RedirectURIRule = "userinfo"
	// RedirectURIRuleInvalidSyntax is a URI that does not match RFC 3986 section 4.3's
	// absolute-URI grammar.
	RedirectURIRuleInvalidSyntax RedirectURIRule = "invalid_syntax"
	// RedirectURIRuleReservedQueryParameter is a redirect URI whose query contains a parameter
	// name owned by the authorization response.
	RedirectURIRuleReservedQueryParameter RedirectURIRule = "reserved_query_parameter"
)

// RedirectURIProblem is one rule a URI breaks. Parameter holds the first reserved query parameter
// name found (percent-decoded) when Rule is RedirectURIRuleReservedQueryParameter, and is empty
// otherwise.
type RedirectURIProblem struct {
	Rule      RedirectURIRule
	Parameter string
}

// CheckRedirectURIRules reports which of the rules for list uri breaks, in check order:
// userinfo, invalid_syntax, and (for the redirect URI list) reserved_query_parameter.
//
// It leaves to each caller where the older checks sit: an intake runs parse and absolute-URI
// checks first, then userinfo, then the scheme denylist (at dynamic registration) and plain-http
// check, then invalid_syntax and reserved_query_parameter; the admin API's problem marker runs
// the older checks first and reports nothing when any of them fails (#712).
func CheckRedirectURIRules(uri string, list RedirectURIList) []RedirectURIProblem {
	var problems []RedirectURIProblem
	if HasHTTPUserinfo(uri) {
		problems = append(problems, RedirectURIProblem{Rule: RedirectURIRuleUserinfo})
	}
	if !rfc3986.IsAbsoluteURI(uri) {
		problems = append(problems, RedirectURIProblem{Rule: RedirectURIRuleInvalidSyntax})
	}
	if list == RedirectURIListRedirect {
		if param, found := firstReservedQueryParam(uri); found {
			problems = append(problems, RedirectURIProblem{
				Rule:      RedirectURIRuleReservedQueryParameter,
				Parameter: param,
			})
		}
	}
	return problems
}

// OmitURIInRefusal reports whether a refusal, warning or log message must leave raw out instead
// of repeating it: any text containing "@" anywhere is treated as possible credentials so a
// password is never echoed back or written to logs, whatever the scheme, its length and whether
// it parses (RFC 3986 section 3.2.1, #738, #1034).
func OmitURIInRefusal(raw string) bool {
	return strings.ContainsRune(raw, '@')
}

// HasHTTPUserinfo reports whether raw is an http or https URI whose authority carries a userinfo
// subcomponent (including an empty user name before "@"). RFC 9110 section 4.2.4 forbids
// generating userinfo and its "@" delimiter in http and https URIs.
func HasHTTPUserinfo(raw string) bool {
	scheme, rest, hasColon := strings.Cut(raw, ":")
	if !hasColon || !isHTTPScheme(scheme) {
		return false
	}
	if !strings.HasPrefix(rest, "//") {
		return false
	}
	authority := rest[2:]
	if end := strings.IndexAny(authority, "/?#"); end >= 0 {
		authority = authority[:end]
	}
	return strings.ContainsRune(authority, '@')
}

// HasHTTPUserinfoWithin reports whether raw begins with an http or https authority that either
// contains "@" within its first maxBytes bytes or has not closed its authority ("/", "?" or "#")
// before that bound. It inspects at most maxBytes bytes so length-refusal paths stay bounded even
// on very large inputs while still omitting URI previews when a long password pushes "@" past the
// preview or scan window.
func HasHTTPUserinfoWithin(raw string, maxBytes int) bool {
	truncated := len(raw) > maxBytes
	if truncated {
		raw = raw[:maxBytes]
	}
	scheme, rest, hasColon := strings.Cut(raw, ":")
	if !hasColon || !isHTTPScheme(scheme) {
		return false
	}
	if !strings.HasPrefix(rest, "//") {
		return false
	}
	authority := rest[2:]
	if end := strings.IndexAny(authority, "/?#"); end >= 0 {
		return strings.ContainsRune(authority[:end], '@')
	}
	return truncated || strings.ContainsRune(authority, '@')
}

func isHTTPScheme(s string) bool {
	if len(s) != 4 && len(s) != 5 {
		return false
	}
	return (s[0] == 'h' || s[0] == 'H') &&
		(s[1] == 't' || s[1] == 'T') &&
		(s[2] == 't' || s[2] == 'T') &&
		(s[3] == 'p' || s[3] == 'P') &&
		(len(s) == 4 || s[4] == 's' || s[4] == 'S')
}

// firstReservedQueryParam scans raw's query component the same way writeResponseParams does:
// splitting on "&", taking the text before the first "=" of each field, percent-decoding it with
// url.QueryUnescape, and comparing against authorizationResponseParamNames. It returns the first
// reserved name found (decoded) and true, or ("", false) when none is present.
func firstReservedQueryParam(raw string) (string, bool) {
	beforeFrag, _, _ := strings.Cut(raw, "#")
	_, rawQuery, hasQuery := strings.Cut(beforeFrag, "?")
	if !hasQuery || rawQuery == "" {
		return "", false
	}
	for _, field := range strings.Split(rawQuery, "&") {
		name := field
		if eq := strings.IndexByte(field, '='); eq >= 0 {
			name = field[:eq]
		}
		if decoded, err := url.QueryUnescape(name); err == nil && slices.Contains(authorizationResponseParamNames, decoded) {
			return decoded, true
		}
	}
	return "", false
}
