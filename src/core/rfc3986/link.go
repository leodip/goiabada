package rfc3986

import (
	"net/url"
	"strings"
)

// IsHTTPLink reports whether raw is an http or https link in RFC 3986 URI syntax
// (Appendix A's URI, which allows a fragment), accepted by Go's URL parser, with
// an authority and a non-empty host, and without user information. Fragments and
// queries are allowed, but non-ASCII characters and malformed percent-escapes
// are not; callers should require the percent-encoded form instead of guessing
// how to normalize a pasted value.
func IsHTTPLink(raw string) bool {
	withoutFragment, fragment, hasFragment := strings.Cut(raw, "#")
	if hasFragment && (!isValidQuery(fragment) || strings.Contains(fragment, "#")) {
		return false
	}
	if !IsAbsoluteURI(withoutFragment) {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Opaque != "" {
		return false
	}
	_, afterColon, hasColon := strings.Cut(withoutFragment, ":")
	return hasColon && strings.HasPrefix(afterColon, "//") && u.Hostname() != "" && u.User == nil
}
