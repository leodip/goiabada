// Package rfc3986 holds the strict, position-aware RFC 3986 section 4.3 absolute-URI grammar
// check, IsAbsoluteURI. The auth server's redirect-URI and back-channel logout checks call it,
// and the base-URL and issuer rules share it so every URI check applies one grammar (#713).
//
// It is a package of its own, importing nothing beyond the standard library, for
// core/adminpassword's reason: the setup wizard reaches it through the base-URL rule and links
// whatever this package imports. core/guard's imports_only_lint_test.go holds it to that, from
// there and not from a test here, for the reason core/adminpassword's doc gives (#500).
package rfc3986

import "strings"

// IsAbsoluteURI reports whether raw matches RFC 3986 section 4.3's absolute-URI grammar:
//
//	absolute-URI = scheme ":" hier-part [ "?" query ]
//
// It reads raw directly without parsing and re-rendering, and checks every component against its
// production in RFC 3986 Appendix A: scheme, authority (userinfo, IP-literal with IPv6address or
// IPvFuture, IPv4address, reg-name, port), the four hier-part forms (path-abempty, path-absolute,
// path-rootless, path-empty), and query. Fragments, malformed percent-escapes, IPv6 zone
// identifiers (RFC 9844), non-ASCII bytes, and characters outside each component's production are
// refused.
//
// This is the general RFC 3986 grammar check and nothing narrower: it accepts IPvFuture literals
// such as "https://[v1.x]/cb", percent-encoded reg-names such as "https://%61uth.example",
// userinfo, empty hosts, and arbitrary numeric ports, because the grammar allows them. Callers
// needing narrower rules (such as OAuth2/HTTP redirect-URI rules or base-URL rules) apply them
// beside or on top of this check.
func IsAbsoluteURI(raw string) bool {
	scheme, rest, hasColon := strings.Cut(raw, ":")
	if !hasColon || !isValidScheme(scheme) {
		return false
	}
	hierPart, query, hasQuery := strings.Cut(rest, "?")
	if !isValidHierPart(hierPart) {
		return false
	}
	if hasQuery && !isValidQuery(query) {
		return false
	}
	return true
}

// isValidScheme matches:
//
//	scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )
func isValidScheme(s string) bool {
	if s == "" || !isASCIIAlpha(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !isASCIIAlpha(c) && !isASCIIDigit(c) && c != '+' && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

// isValidHierPart matches:
//
//	hier-part = "//" authority path-abempty
//	          / path-absolute
//	          / path-rootless
//	          / path-empty
func isValidHierPart(s string) bool {
	if strings.HasPrefix(s, "//") {
		rest := s[2:]
		authority := rest
		path := ""
		if slash := strings.IndexByte(rest, '/'); slash >= 0 {
			authority = rest[:slash]
			path = rest[slash:]
		}
		return isValidAuthority(authority) && isValidPathChars(path)
	}
	// Without a leading "//", s is either empty (path-empty), "/" or "/" followed by a non-slash
	// byte (path-absolute), or starts with a non-slash byte (path-rootless). Checking every unit
	// against pchar / "/" therefore matches the three non-authority productions exactly.
	return isValidPathChars(s)
}

// isValidAuthority matches:
//
//	authority = [ userinfo "@" ] host [ ":" port ]
func isValidAuthority(s string) bool {
	hostPort := s
	if at := strings.IndexByte(s, '@'); at >= 0 {
		if !isValidUserinfo(s[:at]) {
			return false
		}
		hostPort = s[at+1:]
	}
	return isValidHostPort(hostPort)
}

// isValidUserinfo matches:
//
//	userinfo = *( unreserved / pct-encoded / sub-delims / ":" )
func isValidUserinfo(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '%' {
			if !isValidPctEncoded(s, i) {
				return false
			}
			i += 2
			continue
		}
		if !isUnreserved(c) && !isSubDelim(c) && c != ':' {
			return false
		}
	}
	return true
}

// isValidHostPort matches:
//
//	host [ ":" port ]
//	host = IP-literal / IPv4address / reg-name
//	port = *DIGIT
func isValidHostPort(s string) bool {
	if strings.HasPrefix(s, "[") {
		closeIdx := strings.IndexByte(s, ']')
		if closeIdx < 0 {
			return false
		}
		if !isValidIPLiteral(s[1:closeIdx]) {
			return false
		}
		rest := s[closeIdx+1:]
		if rest == "" {
			return true
		}
		return rest[0] == ':' && isDigits(rest[1:])
	}

	host := s
	if colon := strings.IndexByte(s, ':'); colon >= 0 {
		host = s[:colon]
		if !isDigits(s[colon+1:]) {
			return false
		}
	}
	// Every valid IPv4address is also a valid reg-name (RFC 3986 section 3.2.2 disambiguates them
	// semantically by first-match-wins without narrowing the syntax of reg-name).
	return isValidRegName(host)
}

// isValidIPLiteral matches the interior of:
//
//	IP-literal = "[" ( IPv6address / IPvFuture ) "]"
func isValidIPLiteral(s string) bool {
	if s == "" {
		return false
	}
	if s[0] == 'v' || s[0] == 'V' {
		return isValidIPvFuture(s)
	}
	return isValidIPv6Address(s)
}

// isValidIPvFuture matches:
//
//	IPvFuture = "v" 1*HEXDIG "." 1*( unreserved / sub-delims / ":" )
//
// ABNF string literals are case-insensitive (RFC 3986 section 3.2.2 explicitly notes "v" is
// case-insensitive).
func isValidIPvFuture(s string) bool {
	if len(s) < 4 || (s[0] != 'v' && s[0] != 'V') {
		return false
	}
	ver, addr, hasDot := strings.Cut(s[1:], ".")
	if !hasDot || ver == "" || addr == "" {
		return false
	}
	for i := 0; i < len(ver); i++ {
		if !isHexDigit(ver[i]) {
			return false
		}
	}
	for i := 0; i < len(addr); i++ {
		c := addr[i]
		if !isUnreserved(c) && !isSubDelim(c) && c != ':' {
			return false
		}
	}
	return true
}

// isValidIPv6Address matches RFC 3986 section 3.2.2's IPv6address production:
// 8 16-bit groups (where the trailing two may be an IPv4address), or at most one "::" compressing
// one or more 16-bit zero groups (so the explicit groups sum to at most 7). Zone identifiers are
// not part of RFC 3986 (RFC 9844) and are refused.
func isValidIPv6Address(s string) bool {
	if s == "" {
		return false
	}
	left, right, hasDouble := strings.Cut(s, "::")
	if hasDouble {
		// At most one "::" is allowed; a third adjacent colon leaves a leading or trailing ":"
		// on left or right, which the group counters reject as an empty h16.
		if strings.Contains(right, "::") {
			return false
		}
		leftGroups, ok := countIPv6LeftGroups(left)
		if !ok {
			return false
		}
		rightGroups, ok := countIPv6RightGroups(right)
		if !ok {
			return false
		}
		return leftGroups+rightGroups <= 7
	}
	groups, ok := countIPv6RightGroups(s)
	return ok && groups == 8
}

// countIPv6LeftGroups counts colon-separated h16 groups before "::". An IPv4address may appear
// only as ls32 at the end of an IPv6address, never before "::".
func countIPv6LeftGroups(s string) (int, bool) {
	if s == "" {
		return 0, true
	}
	parts := strings.Split(s, ":")
	for _, p := range parts {
		if !isValidH16(p) {
			return 0, false
		}
	}
	return len(parts), true
}

// countIPv6RightGroups counts 16-bit groups in the part after "::" (or the whole uncompressed
// address), allowing a trailing IPv4address as ls32 (2 groups).
func countIPv6RightGroups(s string) (int, bool) {
	if s == "" {
		return 0, true
	}
	parts := strings.Split(s, ":")
	groups := 0
	for i, p := range parts {
		if i == len(parts)-1 && strings.ContainsRune(p, '.') {
			if !isValidIPv4Address(p) {
				return 0, false
			}
			groups += 2
		} else {
			if !isValidH16(p) {
				return 0, false
			}
			groups++
		}
	}
	return groups, true
}

// isValidH16 matches: h16 = 1*4HEXDIG
func isValidH16(s string) bool {
	if len(s) == 0 || len(s) > 4 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isHexDigit(s[i]) {
			return false
		}
	}
	return true
}

// isValidIPv4Address matches:
//
//	IPv4address = dec-octet "." dec-octet "." dec-octet "." dec-octet
func isValidIPv4Address(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return false
	}
	for _, part := range parts {
		if !isValidDecOctet(part) {
			return false
		}
	}
	return true
}

// isValidDecOctet matches RFC 3986's dec-octet (0-255 with no leading zeros on multi-digit
// octets).
func isValidDecOctet(s string) bool {
	switch len(s) {
	case 1:
		return isASCIIDigit(s[0])
	case 2:
		return s[0] >= '1' && s[0] <= '9' && isASCIIDigit(s[1])
	case 3:
		if s[0] == '1' {
			return isASCIIDigit(s[1]) && isASCIIDigit(s[2])
		}
		if s[0] == '2' {
			if s[1] >= '0' && s[1] <= '4' {
				return isASCIIDigit(s[2])
			}
			if s[1] == '5' {
				return s[2] >= '0' && s[2] <= '5'
			}
		}
		return false
	default:
		return false
	}
}

// isValidRegName matches:
//
//	reg-name = *( unreserved / pct-encoded / sub-delims )
func isValidRegName(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '%' {
			if !isValidPctEncoded(s, i) {
				return false
			}
			i += 2
			continue
		}
		if !isUnreserved(c) && !isSubDelim(c) {
			return false
		}
	}
	return true
}

// isValidPathChars matches *( pchar / "/" ).
func isValidPathChars(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '%' {
			if !isValidPctEncoded(s, i) {
				return false
			}
			i += 2
			continue
		}
		if !isUnreserved(c) && !isSubDelim(c) && c != ':' && c != '@' && c != '/' {
			return false
		}
	}
	return true
}

// isValidQuery matches:
//
//	query = *( pchar / "/" / "?" )
func isValidQuery(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '%' {
			if !isValidPctEncoded(s, i) {
				return false
			}
			i += 2
			continue
		}
		if !isUnreserved(c) && !isSubDelim(c) && c != ':' && c != '@' && c != '/' && c != '?' {
			return false
		}
	}
	return true
}

func isValidPctEncoded(s string, i int) bool {
	return i+2 < len(s) && isHexDigit(s[i+1]) && isHexDigit(s[i+2])
}

func isDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isASCIIDigit(s[i]) {
			return false
		}
	}
	return true
}

func isASCIIAlpha(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

func isASCIIDigit(c byte) bool {
	return c >= '0' && c <= '9'
}

func isHexDigit(c byte) bool {
	return isASCIIDigit(c) || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f')
}

func isUnreserved(c byte) bool {
	return isASCIIAlpha(c) || isASCIIDigit(c) || c == '-' || c == '.' || c == '_' || c == '~'
}

func isSubDelim(c byte) bool {
	switch c {
	case '!', '$', '&', '\'', '(', ')', '*', '+', ',', ';', '=':
		return true
	}
	return false
}
