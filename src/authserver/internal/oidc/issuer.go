package oidc

import (
	"errors"
	"net/url"
	"strings"
	"unicode"

	"github.com/leodip/goiabada/core/baseurl"
)

// IssuerIsAcceptable is the issuer rule, the one the general settings save applies to a changed
// issuer and the start applies to the stored one (#576 decisions 3 and 4, #713 decisions 2, 3 and
// 13). It applies the shared base-URL rule (RFC 3986 absolute URI accepted by Go's URL parser,
// http or https scheme in any case, non-empty host, no user info, query or fragment) without the
// trailing-slash refusal, and then requires the scheme to be https or the issuer to equal baseURL
// exactly.
//
// RFC 8414 section 3.3 and OpenID Connect Discovery 1.0 section 4.3 require the discovery
// document's issuer to be identical to the issuer identifier the client used to derive the
// well-known address (which may carry a path while baseURL stays at the host's root). Exact
// equality with baseURL is Goiabada's development and no-TLS exception: a new installation seeds
// baseURL as the issuer, so matching it relaxes only the scheme while still refusing a query,
// fragment, user info or non-URI. A trailing slash stays accepted on an https issuer (RFC 8414
// section 3.1, OpenID Connect Discovery 1.0 section 4.1).
func IssuerIsAcceptable(issuer, baseURL string) bool {
	if err := baseurl.Check(issuer); err != nil && !errors.Is(err, baseurl.ErrTrailingSlash) {
		return false
	}
	if issuer == baseURL {
		return true
	}
	scheme, _, _ := strings.Cut(issuer, ":")
	return strings.EqualFold(scheme, "https")
}

// IssuerHasValidURLShape checks the URL-shape conditions that ran before the issuer's length and
// angle-bracket bounds prior to #713: a non-empty Go-parseable http or https URL (https, or http
// matching baseURL exactly) with a non-empty host and no user info, query, fragment, whitespace or
// control characters. Running this before the bounds and IssuerIsAcceptable after them preserves
// every pre-#713 API error code on changed issuers (a query with angle brackets or past 60
// characters keeps issuer_uri_invalid, while https://example.org/<b> keeps issuer_angle_brackets
// and an overlong non-ASCII path keeps issuer_too_long).
func IssuerHasValidURLShape(issuer, baseURL string) bool {
	if issuer == "" {
		return false
	}
	if strings.ContainsAny(issuer, "?#") || strings.ContainsFunc(issuer, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) {
		return false
	}
	parsed, err := url.Parse(issuer)
	if err != nil {
		return false
	}
	if parsed.Opaque != "" || parsed.Hostname() == "" || parsed.User != nil {
		return false
	}
	if parsed.Scheme == "https" {
		return true
	}
	return parsed.Scheme == "http" && issuer == baseURL
}
