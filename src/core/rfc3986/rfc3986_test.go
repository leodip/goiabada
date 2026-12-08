package rfc3986

import (
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestIsAbsoluteURI owns the strict, position-aware RFC 3986 section 4.3 absolute-URI grammar
// check (#712, #713). The table moved here from authserver/internal/urlmatch with the check,
// keeping every expectation, including percent-encoded reg-name hosts and IPvFuture literals.
func TestIsAbsoluteURI(t *testing.T) {
	tests := []struct {
		name string
		uri  string
		want bool
	}{
		// Accepted: RFC 8252 examples and standard forms.
		{"RFC 8252 private-use scheme", "com.example.app:/oauth2redirect/example-provider", true},
		{"RFC 8252 claimed https", "https://app.example.com/oauth2redirect/example-provider", true},
		{"RFC 8252 IPv4 loopback", "http://127.0.0.1:51004/oauth2redirect/example-provider", true},
		{"RFC 8252 IPv6 loopback", "http://[::1]:8080/cb", true},
		{"percent-encoded path and UTF-8 query", "https://app.example/a%20b?x=%E4%BD%A0", true},
		{"private-use scheme with path and query", "com.example.app:/cb?x=1", true},
		{"private-use scheme without period", "myapp:/callback", true},
		{"private-use scheme with authority", "myapp://callback/path", true},
		{"empty port after reg-name", "https://app.example:/cb", true},
		{"empty port after IPv6 literal", "http://[::1]:/cb", true},
		{"query with all allowed query delimiters", "https://app.example/cb?a=/?:@!$&'()*+,;=", true},
		{"query with percent-encoded brackets", "https://app.example/cb?a%5B%5D=1", true},
		{"empty query", "https://app.example/cb?", true},
		{"URI with userinfo is valid RFC 3986", "https://user:pw@app.example/cb", true},
		{"URI with empty userinfo is valid RFC 3986", "https://@app.example/cb", true},
		{"URI with userinfo carrying sub-delims and pct-encoded", "https://u!$&'()*+,;=%20:p@app.example/cb", true},
		{"IPvFuture literal without path", "https://[v1.x]", true},
		{"IPvFuture literal", "https://[v1.x]/cb", true},
		{"IPvFuture uppercase V and multi-hex version", "https://[V1A.a:b!$&'()*+,;=-._~]/cb", true},
		{"IPvFuture with port", "https://[v1.x]:8443/cb", true},
		{"percent-encoded reg-name host", "https://%61uth.example", true},

		// Accepted: hier-part forms (path-abempty, path-absolute, path-rootless, path-empty).
		{"path-abempty empty", "https://app.example", true},
		{"path-abempty empty segments", "https://app.example//a//b", true},
		{"path-abempty empty authority", "file:///etc/hosts", true},
		{"path-abempty empty reg-name with port is valid RFC 3986", "https://:443/return", true},
		{"path-abempty empty reg-name with empty port is valid RFC 3986", "https://:/return", true},
		{"path-absolute root only", "com.example.app:/", true},
		{"path-absolute with empty later segment", "com.example.app:/a//b", true},
		{"path-rootless", "urn:isbn:0451450523", true},
		{"path-rootless with at-sign", "mailto:user@example.com", true},
		{"path-empty", "urn:", true},
		{"path-empty with query", "urn:?a=1", true},
		{"pchar colon and at-sign in path", "https://app.example/a:b@c/d", true},
		// RFC 3986 sections 3.3 and 2.2: pchar includes all eleven sub-delims.
		{"sub-delims in path", "https://app.example/a!$&'()*+,;=b", true},
		{"scheme with uppercase digits plus minus dot", "HTTP+S-1.0://app.example/cb", true},
		// RFC 3986 section 3.1: scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ),
		// where ALPHA = %x41-5A / %x61-7A (A-Z / a-z).
		{"RFC 3986 scheme starting with ASCII A", "A:example", true},
		{"RFC 3986 scheme starting with ASCII Z", "Z:example", true},
		{"RFC 3986 scheme starting with ASCII a", "a:example", true},
		{"RFC 3986 scheme starting with ASCII z", "z:example", true},
		{"percent-encoded hex endpoints lowercase a and uppercase F", "https://app.example/%aF", true},
		{"port range is not RFC 3986 grammar", "https://app.example:99999/cb", true},
		{"reg-name with sub-delims and pct-encoded", "https://app!$&'()*+,;=%20example/cb", true},
		{"numeric reg-name not matching IPv4 falls back to reg-name", "https://999.999.999.999/cb", true},

		// Accepted: IPv6address forms.
		{"IPv6 full 8 groups", "http://[0:0:0:0:0:0:0:1]/cb", true},
		{"IPv6 unspecified", "http://[::]/cb", true},
		{"IPv6 compressed middle", "http://[2001:db8::1]/cb", true},
		{"IPv6 trailing compression max 7 groups", "http://[1:2:3:4:5:6:7::]/cb", true},
		{"IPv6 leading compression max 7 groups", "http://[::1:2:3:4:5:6:7]/cb", true},
		{"IPv6 IPv4-mapped", "http://[::ffff:127.0.0.1]/cb", true},
		{"IPv6 full with embedded IPv4", "http://[0:0:0:0:0:ffff:127.0.0.1]/cb", true},
		{"IPv6 compressed with embedded IPv4 max 7 groups", "http://[1:2:3:4:5::127.0.0.1]/cb", true},
		{"IPv6 leading compression with embedded IPv4 max 7 groups", "http://[::1:2:3:4:5:127.0.0.1]/cb", true},

		// Refused: issue and specification probes.
		{"open bracket in path-rootless", "com.example.app:[", false},
		{"non-ASCII in path-rootless", "com.example.app:你好", false},
		{"brackets in path", "https://app.example/cb[bad]", false},
		{"brackets in query", "https://app.example/cb?a[]=1", false},
		{"space in path", "https://app.example/a b", false},
		{"space in query", "https://app.example/cb?a=b c", false},
		{"trailing ASCII space", "https://app.example/cb ", false},
		{"trailing non-breaking space U+00A0", "https://app.example/cb\u00a0", false},
		{"double quote", `https://app.example/cb"x`, false},
		{"less than", "https://app.example/cb<x", false},
		{"greater than", "https://app.example/cb>x", false},
		{"backslash", `https://app.example/cb\x`, false},
		{"caret", "https://app.example/cb^x", false},
		{"backtick", "https://app.example/cb`x", false},
		{"left brace", "https://app.example/cb{x", false},
		{"pipe", "https://app.example/cb|x", false},
		{"right brace", "https://app.example/cb}x", false},
		{"non-ASCII host", "https://bücher.example/cb", false},
		{"non-ASCII query", "https://app.example/cb?x=é", false},
		{"IPv6 literal with zone identifier", "https://[fe80::1%25eth0]/cb", false},
		{"closing bracket in host name", "https://app]example/cb", false},
		{"opening bracket mid-host", "https://app[example/cb", false},

		// Refused: missing or invalid scheme, fragments, controls.
		{"empty string", "", false},
		{"scheme-relative", "//app.example/cb", false},
		{"relative path", "/cb", false},
		{"empty scheme", ":foo", false},
		{"scheme starting with digit", "1http://app.example/cb", false},
		{"scheme with underscore", "my_app:/cb", false},
		{"scheme with invalid second byte", "a_:/cb", false},
		{"fragment with value", "https://app.example/cb#frag", false},
		{"empty fragment", "https://app.example/cb#", false},
		{"fragment after query", "https://app.example/cb?a=1#frag", false},
		{"fragment after authority", "https://app.example#frag", false},
		{"control character NUL", "https://app.example/cb\x00", false},
		{"control character LF", "https://app.example/cb\n", false},
		{"control character DEL", "https://app.example/cb\x7f", false},

		// Refused: malformed percent-escapes in each component.
		{"bad pct-escape in userinfo", "https://u%2g@app.example/cb", false},
		{"truncated pct-escape in reg-name", "https://app%2.example/cb", false},
		{"bare percent in path", "https://app.example/cb%", false},
		{"bad pct-escape in path", "https://app.example/cb%zz", false},
		{"truncated pct-escape in query", "https://app.example/cb?a=%2", false},
		// RFC 3986 section 2.1: pct-encoded = "%" HEXDIG HEXDIG (both hex digits checked).
		{"pct-escape with invalid first hex digit", "https://app.example/cb%g0", false},
		// RFC 3986 section 3.2.1: userinfo validates the byte right after a valid pct-encoded triplet.
		{"invalid byte after pct-escape in userinfo", "https://u%20^@app.example/cb", false},
		// RFC 3986 section 3.2.2: reg-name validates the byte right after a valid pct-encoded triplet.
		{"invalid byte after pct-escape in reg-name", "https://app%20^example/cb", false},
		// RFC 3986 section 3.3: path validates the byte right after a valid pct-encoded triplet
		// (the escape starts at byte 4 of "/cb%20^x").
		{"invalid byte after pct-escape in path", "https://app.example/cb%20^x", false},
		// RFC 3986 section 3.4: query validates the byte right after a valid pct-encoded triplet.
		{"invalid byte after pct-escape in query", "https://app.example/cb?a=%20^", false},

		// Refused: authority, port, userinfo, and query errors.
		{"double at-sign in authority", "https://a@b@app.example/cb", false},
		{"non-digit port", "https://app.example:80a/cb", false},
		{"double colon in reg-name authority", "https://app.example:80:90/cb", false},
		{"unclosed IP-literal bracket", "https://[::1/cb", false},
		{"garbage after IP-literal bracket", "https://[::1]x/cb", false},
		{"non-digit port after IP-literal", "https://[::1]:abc/cb", false},
		{"double bracket IP-literal", "https://[[::1]]/cb", false},
		{"brackets in userinfo", "https://u[1]@app.example/cb", false},
		// RFC 3986 section 3.2.1: first byte of userinfo is validated.
		{"invalid first userinfo byte", "https://^u@app.example/cb", false},
		// RFC 3986 section 3.2: authority = [ userinfo "@" ] host [ ":" port ]; host starts right after "@".
		{"invalid first host byte after userinfo", "https://u@^app.example/cb", false},
		// RFC 3986 section 3.2.2: first byte of reg-name is validated.
		{"invalid first reg-name byte", "https://^app.example/cb", false},
		// RFC 3986 section 3.2.3: port = *DIGIT; first byte of port is validated.
		{"invalid first port byte", "https://app.example:a80/cb", false},
		// RFC 3986 section 3.4: first byte of query is validated.
		{"invalid first query byte", "https://app.example/cb?^a=1", false},

		// Refused: invalid IPv6address literals.
		{"empty IP-literal", "https://[]/cb", false},
		{"IPv4 inside brackets", "http://[127.0.0.1]/cb", false},
		{"hostname inside brackets", "http://[localhost]/cb", false},
		{"IPv6 too few groups without compression", "http://[1:2:3:4:5:6:7]/cb", false},
		{"IPv6 too many groups without compression", "http://[1:2:3:4:5:6:7:8:9]/cb", false},
		{"IPv6 two double colons", "http://[::1::2]/cb", false},
		{"IPv6 triple colon leading", "http://[:::1]/cb", false},
		{"IPv6 triple colon trailing", "http://[1:::]/cb", false},
		{"IPv6 leading single colon", "http://[:1::]/cb", false},
		{"IPv6 trailing single colon", "http://[::1:]/cb", false},
		{"IPv6 h16 with 5 hex digits", "http://[00001::1]/cb", false},
		{"IPv6 h16 with non-hex", "http://[g::1]/cb", false},
		{"IPv6 compression with 8 explicit groups", "http://[1:2:3:4::5:6:7:8]/cb", false},
		{"IPv6 trailing compression with 8 explicit groups", "http://[1:2:3:4:5:6:7:8::]/cb", false},
		{"IPv6 leading compression with 8 explicit groups", "http://[::1:2:3:4:5:6:7:8]/cb", false},
		{"IPv6 embedded IPv4 before double colon", "http://[127.0.0.1::]/cb", false},
		{"IPv6 embedded IPv4 not at end", "http://[::127.0.0.1:1]/cb", false},
		{"IPv6 compression with 6 groups plus IPv4", "http://[1:2:3:4:5:6::127.0.0.1]/cb", false},
		{"IPv6 full with too few groups before IPv4", "http://[1:2:3:4:5:127.0.0.1]/cb", false},
		{"IPv6 embedded IPv4 only three octets", "http://[::ffff:127.0.1]/cb", false},

		// Refused: invalid IPvFuture literals.
		{"IPvFuture missing version", "https://[v.x]/cb", false},
		{"IPvFuture missing address", "https://[v1.]/cb", false},
		{"IPvFuture missing dot", "https://[v1]/cb", false},
		// RFC 3986 section 3.2.2: IPvFuture = "v" 1*HEXDIG "." 1*( unreserved / sub-delims / ":" )
		// (four or more bytes inside brackets, each missing one required piece).
		{"IPvFuture empty version four bytes", "https://[v.xy]/cb", false},
		{"IPvFuture empty address four bytes", "https://[v1A.]/cb", false},
		{"IPvFuture missing dot four bytes", "https://[v1AB]/cb", false},
		{"IPvFuture non-hex version", "https://[vG.x]/cb", false},
		{"IPvFuture percent-encoded disallowed", "https://[v1.%20]/cb", false},
		{"IPvFuture at-sign disallowed", "https://[v1.a@b]/cb", false},
		{"IPvFuture slash disallowed", "https://[v1.a/b]/cb", false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, IsAbsoluteURI(tc.uri))
		})
	}
}

// TestIsAbsoluteURI_EmbeddedIPv4DecOctet exhaustively checks RFC 3986 section 3.2.2's dec-octet
// rule across all four octet positions of an IPv4 address embedded in an IPv6 literal. Every
// 1-to-3-byte string over the ten ASCII digits plus one byte below ('-') and one above ('a')
// (1,884 strings x 4 positions = 7,536 checks) is accepted iff it equals the decimal rendering
// of an integer in 0..255.
func TestIsAbsoluteURI_EmbeddedIPv4DecOctet(t *testing.T) {
	t.Parallel()

	valid := make(map[string]bool, 256)
	for n := 0; n <= 255; n++ {
		valid[strconv.Itoa(n)] = true
	}

	const alphabet = "-0123456789a"
	octets := make([]string, 0, len(alphabet)+len(alphabet)*len(alphabet)+len(alphabet)*len(alphabet)*len(alphabet))
	for i := 0; i < len(alphabet); i++ {
		a := alphabet[i : i+1]
		octets = append(octets, a)
		for j := 0; j < len(alphabet); j++ {
			ab := a + alphabet[j:j+1]
			octets = append(octets, ab)
			for k := 0; k < len(alphabet); k++ {
				octets = append(octets, ab+alphabet[k:k+1])
			}
		}
	}

	for _, octet := range octets {
		want := valid[octet]
		for _, ipv4 := range [4]string{
			octet + ".0.0.1",
			"1." + octet + ".0.1",
			"1.0." + octet + ".1",
			"1.0.0." + octet,
		} {
			uri := "http://[::ffff:" + ipv4 + "]/cb"
			if got := IsAbsoluteURI(uri); got != want {
				t.Errorf("IsAbsoluteURI(%q) = %v, want %v", uri, got, want)
			}
		}
	}
}
