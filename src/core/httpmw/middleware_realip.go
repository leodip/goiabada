package httpmw

import (
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/leodip/goiabada/core/errs"
)

// RealIP resolves the real client IP for each request and writes it
// into r.RemoteAddr (as a bare IP, without a port), so that every downstream
// consumer (rate limiter, session/audit IP, request logger) shares one
// trustworthy value.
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
//     X-Forwarded-For entry, or X-Real-IP when there is none). Sound behind one
//     proxy that sets or appends to X-Forwarded-For the address it received the
//     connection from, so that the rightmost entry is the one it wrote, as long
//     as every caller passes through that proxy: a caller reaching the server
//     without passing it chooses the address it is resolved to.
//   - true, trustedProxies set (the ranges ParseTrustedProxies returns): the
//     forwarded chain is walked from the right, crossing only trusted hops,
//     which is spoof-resistant across multiple proxies / a CDN.
//
// X-Forwarded-For is read across every field line it arrives on, joined in
// order into one list, as RFC 9110 §5.3 lets a recipient combine a list field.
// A proxy that adds its own line after the client's, as HAProxy's option
// forwardfor does, therefore still writes the rightmost entry, and a value split
// over several lines resolves as it would on one. X-Real-IP holds one address:
// sent on more than one line it is ignored, and the peer used when
// X-Forwarded-For has no address, as for a value that is not an IP address. A
// field that is not a list must not be repeated, so one of the lines did not
// come from the proxy.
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
// entry, which is the real client. A forged leftmost entry is never reached.
func resolveClientIP(remoteAddr, xff, xRealIP string, trustProxyHeaders bool, trusted []*net.IPNet) string {
	peer := hostOnly(remoteAddr)
	if canonical := canonicalIP(peer); canonical != "" {
		peer = canonical
	}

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
		// Same check splitXFF applies: a header that does not carry an IP is not
		// evidence of anything, and adopting it would put a bucket, an audit entry
		// and a session record under a caller-chosen string (#219).
		if ip := canonicalIP(hostOnly(xRealIP)); ip != "" {
			return ip
		}
		return peer
	}

	// The socket peer is our proxy (implied by trustProxyHeaders, and verified
	// above when an allowlist is configured), so adopt the rightmost entry and
	// keep walking left only while each adopted entry is itself a trusted proxy.
	client := peer
	for i := len(entries) - 1; i >= 0; i-- {
		client = entries[i]
		if !ipInAny(client, trusted) {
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

// splitXFF splits an X-Forwarded-For header into normalized, non-empty IPs.
//
// Entries that net.ParseIP rejects are dropped rather than carried through: the header
// is caller-controlled, so without this a value like "<script>" becomes a rate-limit
// bucket, an audit field and a session record. Dropping an entry does not reject the
// whole header, so a chain whose garbage is followed by a real client still resolves to
// that client (#219).
//
// This drops an address carrying an IPv6 zone (fe80::1%eth0), which net.ParseIP rejects:
// a link-local address with a zone is not a client this server can be reached from.
func splitXFF(xff string) []string {
	if strings.TrimSpace(xff) == "" {
		return nil
	}
	parts := strings.Split(xff, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if ip := canonicalIP(hostOnly(p)); ip != "" {
			out = append(out, ip)
		}
	}
	return out
}

// canonicalIP returns the canonical spelling of an IP address, or "" when host is not one.
//
// The forwarded headers are caller-controlled, so an entry is adopted for what it parses
// to rather than as sent: ::1 and 0:0:0:0:0:0:0:1 are the same client, and a rate-limit
// bucket, an audit field and a session record should not depend on which spelling a proxy
// chose (#717).
func canonicalIP(host string) string {
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	return ""
}

// hostOnly strips a :port suffix if present, returning the bare host/IP.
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
	for _, r := range ranges {
		if r.Contains(parsed) {
			return true
		}
	}
	return false
}
