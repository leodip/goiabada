package httpmw

import (
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"github.com/leodip/goiabada/core/errs"
)

// RealIP resolves the real client IP for each request and writes it
// into r.RemoteAddr (as a bare IP, without a port), so that every downstream
// consumer (rate limiter, session/audit IP, request logger) shares one
// trustworthy value. An address read from X-Forwarded-For or X-Real-IP is
// written in canonical text: IPv6 in RFC 5952 §4 form, with an IPv4-mapped
// IPv6 address unmapped to IPv4 dotted decimal (as the rate limiter and the
// connection's own address already are).
//
// It replaces chi's middleware.RealIP, which trusts the leftmost
// X-Forwarded-For entry and is therefore spoofable: a client can put anything
// it likes at the left of that header. Trust here instead flows from the
// unspoofable socket peer inward. See resolveClientIP.
//
// trustProxyHeaders is the master switch:
//   - false (default): headers are ignored and the socket peer is used. Secure
//     default, correct when there is no reverse proxy.
//   - true, trustedProxies empty: a single proxy hop is trusted (the rightmost
//     non-empty X-Forwarded-For entry, or X-Real-IP when X-Forwarded-For has no
//     non-empty entry). Sound behind one proxy that sets or appends to
//     X-Forwarded-For the address it received the connection from, so that the
//     rightmost entry is the one it wrote, as long as every caller passes
//     through that proxy: a caller reaching the server without passing it
//     chooses the address it is resolved to.
//   - true, trustedProxies set (the ranges ParseTrustedProxies returns): the
//     forwarded chain is walked from the right, crossing only trusted hops,
//     which is spoof-resistant across multiple proxies / a CDN.
//
// In both trusted modes, an X-Forwarded-For entry that does not parse as an IP
// address (with or without a port) stops the walk: nothing to its left is read,
// X-Real-IP does not overrule it, and the client is the last listed proxy
// passed or the socket peer when none was passed. Empty entries are ignored, as
// RFC 9110 §5.6.1.2 requires of a list recipient.
//
// X-Forwarded-For is read across every field line it arrives on, joined in
// order into one list, as RFC 9110 §5.3 lets a recipient combine a list field.
// A proxy that adds its own line after the client's, as HAProxy's option
// forwardfor does, therefore still writes the rightmost entry, and a value split
// over several lines resolves as it would on one. X-Real-IP holds one address:
// sent on more than one line it is ignored, and the peer used when
// X-Forwarded-For has no non-empty entry, as for a value that is not an IP
// address. A field that is not a list must not be repeated, so one of the lines
// did not come from the proxy.
func RealIP(trustProxyHeaders bool, trustedProxies []*net.IPNet) func(next http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.RemoteAddr = resolveClientIP(
				r.RemoteAddr,
				strings.Join(r.Header.Values("X-Forwarded-For"), ", "),
				singleFieldLine(r.Header, "X-Real-IP"),
				trustProxyHeaders,
				trustedProxies,
			)
			next.ServeHTTP(w, r)
		})
	}
}

// singleFieldLine returns the value of a header that must come on one field
// line, or "" when it is absent or arrives on more than one.
func singleFieldLine(h http.Header, name string) string {
	if values := h.Values(name); len(values) == 1 {
		return values[0]
	}
	return ""
}

// resolveClientIP determines the client IP from the unspoofable socket peer, the
// X-Forwarded-For value (every field line, joined in order) and the X-Real-IP
// value (its one field line), and the set of trusted proxies.
//
// A client controls the left of the X-Forwarded-For chain; the proxies you
// control append on the right. So trust flows from the socket peer (the right)
// inward: we anchor to the peer and walk X-Forwarded-For right-to-left, crossing
// only hops that are themselves trusted proxies, and stop at the first untrusted
// entry, which is the real client. An entry that does not parse as an IP address
// (with or without a port) is an unidentified hop (RFC 7239 §8.1): the walk
// stops there, returning the last listed proxy passed or the peer when none was
// passed, without reading anything to its left or falling back to X-Real-IP. A
// forged leftmost entry is never reached. Any address taken from
// X-Forwarded-For or X-Real-IP is returned in canonical text (RFC 5952 §4 for
// IPv6, with IPv4-mapped IPv6 unmapped to IPv4).
func resolveClientIP(remoteAddr, xff, xRealIP string, trustProxyHeaders bool, trusted []*net.IPNet) string {
	peer := hostOnly(remoteAddr)

	if !trustProxyHeaders {
		return peer
	}

	// With a configured allowlist, only believe forwarded headers when the
	// connection actually arrived from a trusted proxy. If it did not, someone
	// reached us directly and their headers cannot be trusted.
	if len(trusted) > 0 && !ipInAny(peer, trusted) {
		return peer
	}

	entries := splitXFF(xff)
	if len(entries) == 0 {
		// X-Real-IP is read only when X-Forwarded-For has no non-empty entry.
		// A header that does not carry an IP is not evidence of anything, and
		// adopting it would put a bucket, an audit entry and a session record
		// under a caller-chosen string (#219). Return canonical text (RFC 5952
		// §4 for IPv6, IPv4-mapped unmapped) (#717, #950).
		if parsed := parseHeaderIP(xRealIP); parsed != nil {
			return parsed.String()
		}
		return peer
	}

	// The socket peer is our proxy (implied by trustProxyHeaders, and verified
	// above when an allowlist is configured), so walk right-to-left while each
	// entry is a listed proxy. An entry that does not parse as an IP (with or
	// without a valid numeric port) ends the walk at the last listed proxy
	// passed, or at peer when none was passed, so an unparseable value written
	// by a proxy never exposes entries to its left (#950). Each parsed address
	// is formatted in canonical text (RFC 5952 §4 for IPv6, IPv4-mapped
	// unmapped) (#717, #950).
	client := peer
	for i := len(entries) - 1; i >= 0; i-- {
		parsed := parseHeaderIP(entries[i])
		if parsed == nil {
			break
		}
		client = parsed.String()
		if !parsedInAny(parsed, trusted) {
			break
		}
	}
	return client
}

// ParseTrustedProxies converts the configured trusted-proxy entries, each a
// CIDR range or a bare IP, into the ranges RealIP walks. Each entry is
// trimmed and an empty one is skipped. A bare address Go reads as IPv4 becomes
// that host's /32, and so does its IPv4-mapped IPv6 spelling (::ffff:10.0.0.1):
// the peer Go reports for that proxy is the IPv4 address, and appending /32 to
// the IPv6 text instead yields ::/32, a range that trusts ::1 and not the proxy
// (#425). Any other bare address becomes its /128, and net.ParseCIDR decides
// everything else, a CIDR with host bits set standing for its network.
//
// Every refused entry is named in the one error returned, and a list with any
// refused entry yields no ranges at all. The caller refuses to start on that
// error rather than skipping the entry: an operator who listed a proxy asked
// for a restriction, and a list whose only entries are typos would otherwise
// leave it empty, which RealIP reads as trusting any single hop
// (#425).
func ParseTrustedProxies(entries []string) ([]*net.IPNet, error) {
	var out []*net.IPNet
	var refused []string
	for _, e := range entries {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		cidr := e
		if !strings.Contains(e, "/") {
			if ip := net.ParseIP(e); ip != nil {
				if ip4 := ip.To4(); ip4 != nil {
					cidr = ip4.String() + "/32"
				} else {
					cidr = e + "/128"
				}
			}
		}
		_, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			refused = append(refused, e)
			continue
		}
		out = append(out, ipNet)
	}
	if len(refused) > 0 {
		quoted := make([]string, len(refused))
		for i, e := range refused {
			quoted[i] = strconv.Quote(e)
		}
		return nil, errs.Errorf("the trusted proxy list has entries that are neither an IP address nor a CIDR range: %s",
			strings.Join(quoted, ", "))
	}
	return out, nil
}

// splitXFF splits an X-Forwarded-For header on commas into non-empty entries
// after trimming HTTP optional whitespace (OWS = *( SP / HTAB ), RFC 9110
// §5.6.3), ignoring empty list elements as RFC 9110 §5.6.1.2 requires of a list
// recipient.
//
// Entries that do not parse as an IP address — including elements holding only
// non-HTTP whitespace — are kept here rather than dropped so resolveClientIP
// encounters them in order and stops the walk there: a proxy entry such as
// "unknown", an obfuscated identifier, or an IPv6 address with a zone
// (fe80::1%eth0, which parseHeaderIP rejects) must halt the walk rather than
// exposing caller-controlled entries to its left or falling back to X-Real-IP
// (#219, #950).
func splitXFF(xff string) []string {
	if trimOWS(xff) == "" {
		return nil
	}
	parts := strings.Split(xff, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if entry := trimOWS(p); entry != "" {
			out = append(out, entry)
		}
	}
	return out
}

// trimOWS strips leading and trailing HTTP optional whitespace (SP and HTAB,
// RFC 9110 §5.6.3).
func trimOWS(s string) string {
	return strings.Trim(s, " \t")
}

// parseHeaderIP parses a forwarded-header entry (an X-Forwarded-For element or
// X-Real-IP value) as a complete bare IP address or an IP address with a valid
// numeric port, trimming only HTTP optional whitespace and rejecting IPv6 zone
// identifiers. Anything else returns nil so the walk stops rather than
// discarding a malformed suffix (#950).
//
// IPv4-mapped IPv6 addresses are unmapped so String() emits canonical text
// (RFC 5952 §4 for IPv6, dotted decimal for IPv4) and matches trusted ranges.
func parseHeaderIP(entry string) net.IP {
	entry = trimOWS(entry)
	if entry == "" {
		return nil
	}
	if addr, err := netip.ParseAddr(entry); err == nil {
		if addr.Zone() != "" {
			return nil
		}
		return net.IP(addr.Unmap().AsSlice())
	}
	if ap, err := netip.ParseAddrPort(entry); err == nil {
		addr := ap.Addr()
		if addr.Zone() != "" {
			return nil
		}
		return net.IP(addr.Unmap().AsSlice())
	}
	return nil
}

// hostOnly strips a :port suffix from a socket peer address (r.RemoteAddr),
// returning the bare host/IP. Header entries use parseHeaderIP instead.
func hostOnly(addr string) string {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return addr
}

// ipInAny reports whether ip (a bare IP string) falls inside any of the ranges.
func ipInAny(ip string, ranges []*net.IPNet) bool {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	return parsedInAny(parsed, ranges)
}

// parsedInAny reports whether parsed falls inside any of the ranges.
func parsedInAny(parsed net.IP, ranges []*net.IPNet) bool {
	for _, r := range ranges {
		if r.Contains(parsed) {
			return true
		}
	}
	return false
}
