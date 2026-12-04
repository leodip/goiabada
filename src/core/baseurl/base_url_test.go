package baseurl

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCheck owns the shared base-URL rule (#713 decisions 9 and 13): an absolute http or https
// URI (scheme in any case) accepted by both the RFC 3986 grammar and Go's URL parser, with a
// non-empty host, an optional port, an optional path whose written form does not end in "/", and
// no user info, query or fragment.
//
// This table is intentionally separate from core/rfc3986's table: percent-encoded reg-name hosts
// ("https://%61uth.example") and IPvFuture literals ("https://[v1.x]") stay accepted by the
// general RFC 3986 grammar and are refused here because Go's URL parser refuses them.
func TestCheck(t *testing.T) {
	const (
		wantEmpty         = "it is empty, set an http or https URL"
		wantInvalidURI    = "it is not a valid http or https URL"
		wantWrongScheme   = "its scheme must be http or https"
		wantNoHost        = "it has no host"
		wantUserInfo      = `it has user info, remove the user info before "@"`
		wantQuery         = `it has a query, remove the "?" and everything after it`
		wantFragment      = `it has a fragment, remove the "#" and everything after it`
		wantTrailingSlash = `it ends in a trailing slash, remove the trailing "/"`
	)

	tests := []struct {
		name              string
		raw               string
		wantRefusal       string
		wantTrailingError bool
	}{
		// Accepted.
		{name: "https root", raw: "https://auth.example.com"},
		{name: "http root with port", raw: "http://localhost:9090"},
		{name: "https with port", raw: "https://auth.example.com:8443"},
		{name: "https with path", raw: "https://auth.example.com/tenant"},
		{name: "https with multi-segment path", raw: "https://auth.example.com/a/b/c"},
		{name: "doubled slash inside path stays legal", raw: "https://auth.example.com/a//b"},
		{name: "encoded trailing slash is not a trailing slash (uppercase hex)", raw: "https://auth.example.com/tenant%2F"},
		{name: "encoded trailing slash is not a trailing slash (lowercase hex)", raw: "https://auth.example.com/tenant%2f"},
		{name: "percent-encoded space in path", raw: "https://auth.example.com/a%20b"},
		{name: "pchar at-sign and colon in path", raw: "https://auth.example.com/a:b@c"},
		{name: "uppercase https scheme", raw: "HTTPS://auth.example.com"},
		{name: "uppercase http scheme", raw: "HTTP://localhost:9090"},
		{name: "mixed-case scheme", raw: "HtTpS://Auth.Example.COM:8443/Tenant"},
		{name: "bracketed IPv6 loopback", raw: "http://[::1]:9090"},
		{name: "bracketed IPv6 expanded loopback", raw: "http://[0:0:0:0:0:0:0:1]:9090"},
		{name: "bracketed IPv6 public address with path", raw: "https://[2001:db8::1]:8443/tenant"},
		{name: "IPv4 host", raw: "http://127.0.0.1:9090"},
		{name: "underscore in host (URL grammar, not DNS label rule)", raw: "http://auth_server:9090"},
		{name: "port beyond 65535 (servers check URL grammar only)", raw: "https://auth.example.com:99999"},
		{name: "empty port (RFC 3986 allows *DIGIT)", raw: "https://auth.example.com:"},

		// Refused: trailing slash (distinguishable via errors.Is(err, ErrTrailingSlash)).
		{name: "lone trailing slash", raw: "https://auth.example.com/", wantRefusal: wantTrailingSlash, wantTrailingError: true},
		{name: "trailing slash on path", raw: "https://auth.example.com/tenant/", wantRefusal: wantTrailingSlash, wantTrailingError: true},
		{name: "double trailing slash", raw: "https://auth.example.com//", wantRefusal: wantTrailingSlash, wantTrailingError: true},
		{name: "trailing slash after encoded slash", raw: "https://auth.example.com/tenant%2F/", wantRefusal: wantTrailingSlash, wantTrailingError: true},
		{name: "trailing slash on http loopback", raw: "http://localhost:9090/", wantRefusal: wantTrailingSlash, wantTrailingError: true},
		{name: "trailing slash on IPv6 URL", raw: "http://[::1]:9090/", wantRefusal: wantTrailingSlash, wantTrailingError: true},

		// Refused: user info (never classified as ErrTrailingSlash even with trailing slash).
		{name: "user and password", raw: "https://user:pass@auth.example.com", wantRefusal: wantUserInfo},
		{name: "user only", raw: "https://user@auth.example.com", wantRefusal: wantUserInfo},
		{name: "empty user info", raw: "https://@auth.example.com", wantRefusal: wantUserInfo},
		{name: "user info with trailing slash", raw: "https://user:pass@auth.example.com/", wantRefusal: wantUserInfo},
		{name: "user info with query and fragment", raw: "https://user:pass@auth.example.com/tenant?a=1#frag", wantRefusal: wantUserInfo},

		// Refused: query (never classified as ErrTrailingSlash even with trailing slash).
		{name: "query string", raw: "https://auth.example.com?tenant=x", wantRefusal: wantQuery},
		{name: "query string on path", raw: "https://auth.example.com/tenant?a=1", wantRefusal: wantQuery},
		{name: "trailing question mark", raw: "https://auth.example.com?", wantRefusal: wantQuery},
		{name: "trailing slash and query", raw: "https://auth.example.com/?tenant=x", wantRefusal: wantQuery},
		{name: "query and fragment", raw: "https://auth.example.com/tenant?a=1#frag", wantRefusal: wantQuery},

		// Refused: fragment (never classified as ErrTrailingSlash even with trailing slash).
		{name: "fragment", raw: "https://auth.example.com#frag", wantRefusal: wantFragment},
		{name: "fragment on path", raw: "https://auth.example.com/tenant#frag", wantRefusal: wantFragment},
		{name: "trailing hash", raw: "https://auth.example.com#", wantRefusal: wantFragment},
		{name: "trailing slash and fragment", raw: "https://auth.example.com/#frag", wantRefusal: wantFragment},

		// Refused: scheme.
		{name: "ftp scheme", raw: "ftp://auth.example.com", wantRefusal: wantWrongScheme},
		{name: "javascript scheme", raw: "javascript://auth.example.com", wantRefusal: wantWrongScheme},
		{name: "ftp scheme with trailing slash", raw: "ftp://auth.example.com/", wantRefusal: wantWrongScheme},

		// Refused: missing host.
		{name: "empty authority", raw: "https://", wantRefusal: wantNoHost},
		{name: "port without host", raw: "https://:443", wantRefusal: wantNoHost},
		{name: "empty authority with path", raw: "https:///path", wantRefusal: wantNoHost},
		{name: "empty authority with lone slash", raw: "https:///", wantRefusal: wantNoHost},

		// Refused: empty and non-URIs / parser refusals (decision 13).
		{name: "empty string", raw: "", wantRefusal: wantEmpty},
		{name: "bare hostname", raw: "auth.example.com", wantRefusal: wantInvalidURI},
		{name: "scheme-relative URL", raw: "//auth.example.com", wantRefusal: wantInvalidURI},
		{name: "relative path", raw: "/tenant", wantRefusal: wantInvalidURI},
		{name: "http without double slash (opaque)", raw: "http:auth.example.com", wantRefusal: wantInvalidURI},
		{name: "https with single slash (no authority)", raw: "https:/tenant", wantRefusal: wantInvalidURI},
		{name: "percent-encoded reg-name host refused by Go parser", raw: "https://%61uth.example", wantRefusal: wantInvalidURI},
		{name: "IPvFuture literal refused by Go parser", raw: "https://[v1.x]", wantRefusal: wantInvalidURI},
		{name: "IPvFuture literal with trailing slash", raw: "https://[v1.x]/", wantRefusal: wantInvalidURI},
		{name: "brackets in path", raw: "https://auth.example.com/[x]", wantRefusal: wantInvalidURI},
		{name: "space in path", raw: "https://auth.example.com/a b", wantRefusal: wantInvalidURI},
		{name: "leading space", raw: " https://auth.example.com", wantRefusal: wantInvalidURI},
		{name: "trailing space", raw: "https://auth.example.com ", wantRefusal: wantInvalidURI},
		{name: "non-ASCII host", raw: "https://bücher.example", wantRefusal: wantInvalidURI},
		{name: "non-ASCII path", raw: "https://auth.example.com/café", wantRefusal: wantInvalidURI},
		{name: "astral character in host", raw: "https://auth.\U0001F600.example.com", wantRefusal: wantInvalidURI},
		{name: "IPv6 with zone identifier", raw: "https://[fe80::1%25eth0]:8443", wantRefusal: wantInvalidURI},
		{name: "non-numeric port", raw: "https://auth.example.com:abc", wantRefusal: wantInvalidURI},
		{name: "double at-sign in authority", raw: "https://user:p@ss@auth.example.com", wantRefusal: wantInvalidURI},
		{name: "bad percent-escape in path", raw: "https://auth.example.com/%zz", wantRefusal: wantInvalidURI},
		{name: "control character NUL", raw: "https://auth.example.com/\x00", wantRefusal: wantInvalidURI},
		{name: "control character newline in fragment", raw: "https://auth.example.com#\n", wantRefusal: wantInvalidURI},
		{name: "not a URL with hash", raw: "not-a-url#frag", wantRefusal: wantInvalidURI},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := Check(tc.raw)
			if tc.wantRefusal == "" {
				assert.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Equal(t, tc.wantRefusal, err.Error())
			assert.Equal(t, tc.wantTrailingError, errors.Is(err, ErrTrailingSlash))
		})
	}
}

// TestSafeToPrint owns decision 12: a value is safe to quote in a configuration refusal only when
// it parses cleanly under both RFC 3986 and Go's URL parser as a URI with an authority and carries
// no user info, query or fragment.
func TestSafeToPrint(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want bool
	}{
		// Safe to print.
		{name: "valid https URL", raw: "https://auth.example.com", want: true},
		{name: "lone trailing slash", raw: "https://auth.example.com/", want: true},
		{name: "path trailing slash", raw: "https://auth.example.com/tenant/", want: true},
		{name: "plain http URL", raw: "http://admin.example.com", want: true},
		{name: "mixed-case scheme", raw: "HTTP://admin.example.com", want: true},
		{name: "wrong scheme without secret components", raw: "ftp://auth.example.com", want: true},
		{name: "missing host", raw: "https://", want: true},
		{name: "port without host", raw: "https://:443", want: true},
		{name: "pchar at-sign in path is not userinfo", raw: "https://auth.example.com/a:b@c", want: true},
		{name: "bracketed IPv6", raw: "http://[::1]:9090/", want: true},

		// Withheld: may hold credentials or cannot be parsed safely.
		{name: "user and password", raw: "https://user:secret@auth.example.com", want: false},
		{name: "user only", raw: "https://user@auth.example.com", want: false},
		{name: "empty user info", raw: "https://@auth.example.com", want: false},
		{name: "wrong scheme with user info", raw: "ftp://user:secret@auth.example.com", want: false},
		{name: "database URL with credentials", raw: "postgres://user:secret@db:5432/goiabada", want: false},
		{name: "query string", raw: "https://auth.example.com?token=secret", want: false},
		{name: "trailing question mark", raw: "https://auth.example.com?", want: false},
		{name: "fragment", raw: "https://auth.example.com#token=secret", want: false},
		{name: "trailing hash", raw: "https://auth.example.com#", want: false},
		{name: "plain http with user info", raw: "http://user:secret@admin.example.com", want: false},
		{name: "plain http with query", raw: "http://admin.example.com?token=secret", want: false},
		{name: "plain http with fragment", raw: "http://admin.example.com#token=secret", want: false},
		{name: "double at-sign (unparseable credentials)", raw: "https://user:p@ss@auth.example.com", want: false},
		{name: "empty string", raw: "", want: false},
		{name: "bare string (could be a pasted secret)", raw: "my-secret-password", want: false},
		{name: "opaque URI without authority", raw: "urn:secret:12345", want: false},
		{name: "mailto URI without authority", raw: "mailto:user@example.com", want: false},
		{name: "percent-encoded host refused by Go parser", raw: "https://%61uth.example", want: false},
		{name: "IPvFuture literal refused by Go parser", raw: "https://[v1.x]", want: false},
		{name: "space in path", raw: "https://auth.example.com/a b", want: false},
		{name: "non-ASCII host", raw: "https://bücher.example", want: false},
		{name: "astral character in path", raw: "https://auth.example.com/\U0001F600", want: false},
		{name: "newline in value", raw: "https://auth.example.com/\n", want: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, SafeToPrint(tc.raw))
		})
	}
}
