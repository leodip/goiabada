// Package baseurl holds the shared base-URL rule, Check, its ErrTrailingSlash sentinel, and
// SafeToPrint. Both servers' configuration loads, the auth server's issuer rule, and the setup
// wizard's URL checks share it so they cannot disagree on which base URLs are valid or when a
// refused value is safe to print (#713).
//
// It is a package of its own, importing nothing beyond the standard library, core/errs and
// core/rfc3986, for core/adminpassword's reason: the setup wizard calls it and links whatever
// this package imports. core/guard's imports_only_lint_test.go holds it to that, from there and
// not from a test here, for the reason core/adminpassword's doc gives (#500).
package baseurl

import (
	"errors"
	"net/url"
	"strings"

	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/rfc3986"
)

// ErrTrailingSlash is returned (wrapped) by Check when a value satisfies every other base-URL
// requirement (RFC 3986 grammar, Go's URL parser, http or https scheme, non-empty host, no user
// info, no query, no fragment) and is refused only because its written path ends in "/". Callers
// that accept a trailing slash, notably the issuer rule, distinguish this refusal with
// errors.Is(err, ErrTrailingSlash) (#713 decisions 2 and 9).
var ErrTrailingSlash = errors.New(`it ends in a trailing slash, remove the trailing "/"`)

// Check answers why raw is not a valid base URL, or nil when it is (#713 decisions 9 and 13).
//
// A valid base URL is an absolute http or https URI (the scheme matched in any case, per RFC 3986
// section 3.1) accepted by both rfc3986.IsAbsoluteURI and Go's net/url.Parse, with an authority
// and a non-empty host, an optional port, an optional path whose written form does not end in "/",
// and no user info, query or fragment. A trailing "?" or "#" counts as a query or fragment, and a
// lone "/" path is a trailing slash, whereas an encoded slash such as "/tenant%2F" is not. The
// reason names no variable, flag or field: each caller says which setting the value came from.
func Check(raw string) error {
	if raw == "" {
		return errs.New("it is empty, set an http or https URL")
	}
	if containsControlByte(raw) {
		return errs.New("it is not a valid http or https URL")
	}

	// Check the RFC 3986 grammar on the part before any "#" so a URI with a fragment gets the
	// specific fragment refusal rather than a generic grammar refusal, while still requiring
	// url.Parse to accept the full raw value.
	withoutFragment, _, hasFragment := strings.Cut(raw, "#")
	if !rfc3986.IsAbsoluteURI(withoutFragment) {
		return errs.New("it is not a valid http or https URL")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return errs.New("it is not a valid http or https URL")
	}

	if u.Scheme != "http" && u.Scheme != "https" {
		return errs.New("its scheme must be http or https")
	}

	_, afterColon, hasColon := strings.Cut(withoutFragment, ":")
	if !hasColon || u.Opaque != "" || !strings.HasPrefix(afterColon, "//") {
		return errs.New("it is not a valid http or https URL")
	}

	if u.User != nil {
		return errs.New(`it has user info, remove the user info before "@"`)
	}
	if u.Hostname() == "" {
		return errs.New("it has no host")
	}
	if strings.Contains(withoutFragment, "?") {
		return errs.New(`it has a query, remove the "?" and everything after it`)
	}
	if hasFragment {
		return errs.New(`it has a fragment, remove the "#" and everything after it`)
	}

	// Inspect the path as written rather than u.Path, which decodes "%2F" into "/". Because user
	// info, query and fragment are already ruled out and the host is non-empty, everything from
	// the first "/" after "scheme://" to the end of raw is the written path.
	afterScheme := afterColon[len("//"):]
	if slash := strings.IndexByte(afterScheme, '/'); slash >= 0 && strings.HasSuffix(afterScheme[slash:], "/") {
		return errs.WithStack(ErrTrailingSlash)
	}
	return nil
}

// SafeToPrint reports whether raw can safely be quoted in a configuration refusal line without
// leaking credentials or secrets (#713 decision 12). It answers true only when raw parses cleanly
// under both RFC 3986 and Go's URL parser as a URI with an authority ("//") and carries no user
// info, query or fragment. Any value with user info, "?" or "#", or that cannot be parsed safely
// (including bare strings or opaque URIs that could be a pasted secret), answers false.
func SafeToPrint(raw string) bool {
	if raw == "" || strings.ContainsAny(raw, "?#") {
		return false
	}
	if !rfc3986.IsAbsoluteURI(raw) {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	_, afterColon, hasColon := strings.Cut(raw, ":")
	if !hasColon || u.Opaque != "" || !strings.HasPrefix(afterColon, "//") {
		return false
	}
	return u.User == nil
}

func containsControlByte(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}
