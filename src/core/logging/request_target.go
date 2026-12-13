package logging

import (
	"fmt"
	"net/url"
	"sort"
	"strings"
)

const (
	// redactedValue stands in for the value of every query parameter whose name is
	// not on loggableQueryParams.
	redactedValue = "[redacted]"

	// maxLoggedTarget bounds the whole rendered request target. A real authorize
	// request renders to a couple of hundred bytes, while a client can put about
	// 64 KiB in the request line (both servers bound the header block at 64 KiB,
	// #426, still sixteen times this bound), and redaction barely shortens that
	// because the parameter names survive. Without this bound an unauthenticated
	// caller writes all of that to the log per request (#159).
	maxLoggedTarget = 4096

	// maxLoggedQueryComponent bounds each rendered parameter name and each retained
	// value on its own, before they are assembled.
	//
	// Why it exists: the allowlist below bounds which parameters keep a value, and
	// nothing at all about the bytes inside those values or inside a parameter
	// name. Nothing validates either before they are logged, so a relying party
	// that misbuilds its authorize URL and puts a real ID token where client_id
	// goes writes a live credential to the log in full. Delete this and that
	// happens again.
	//
	// Why 512 and not 256: every name below but scope is comfortable at either
	// bound, and scope is the outlier, since a client granted twenty or so
	// resource:permission pairs passes 256 legitimately, and scope is the value an
	// operator reads when diagnosing consent and scope filtering. A JWT loses its
	// signature well before either bound, so a clipped token cannot be replayed.
	//
	// This is a bound and not an absence guarantee: a secret shorter than it is
	// still written whole (#159).
	maxLoggedQueryComponent = 512
)

// loggableQueryParams is the set of query parameter names whose value is written
// to the log. Everything else is replaced by redactedValue.
//
// This is an allowlist rather than a denylist because a denylist fails open: a
// parameter nobody has assessed yet is logged in full on the day it lands. Every
// name here is drawn from a fixed vocabulary or is a number, and together they are
// what a support question turns on, which client, which flow, which ACR, which
// page, and whether a sign-in or a console URL asked for safe mode: only
// goiabada_safe_mode=true turns it on, so a redacted value would leave an operator
// helping a locked-out administrator unable to tell whether it did (#816).
//
// Matching is deliberately case-sensitive, which is the fail-closed direction for
// an allowlist: the server's own reads are case-sensitive, so Client_ID is not a
// parameter it acts on, and treating it as one would print an attacker-chosen
// value under a name that only looks familiar (#159).
var loggableQueryParams = map[string]struct{}{
	"client_id": {}, "response_type": {}, "response_mode": {}, "scope": {},
	"prompt": {}, "max_age": {}, "acr_values": {}, "code_challenge_method": {},
	"ui_locales": {}, "goiabada_safe_mode": {}, "error": {}, "page": {}, "size": {},
}

// RequestTargetForLog renders what a log line may say about a request target.
//
// The property that makes it safe: every query value that reaches the output has
// passed one of two gates, an exact case-sensitive match against
// loggableQueryParams, or being empty. There is no third path, no fallback that
// writes the raw query, and no branch where a parse failure degrades to printing
// what arrived. Deleting loggableQueryParams makes this redact every query value
// rather than log it. In the path, any item segment under the account or admin
// remembered-browsers API families (other than /forget-all) is replaced by
// redactedValue before the whole-target cap runs, so a management ID, cookie or
// digest submitted there does not reach the log.
//
// It sits beside FieldForLog because three sites log a request target and none
// may do it differently: the request logger and the CSRF refusal in
// core/httpmw, and the auth server's API debug middleware (#159, #442).
func RequestTargetForLog(u *url.URL) string {
	// The escaped path and never u.Path: Path is decoded, so a request for
	// /auth/%0d%0aFAKE reaches a handler carrying a real CRLF. slog's handlers
	// escape that today, but slog.SetDefault is process-global and a log line that
	// is safe only because of the handler currently installed is safe by accident.
	pathHead, pathLen := pathForLog(u)
	if u.RawQuery == "" {
		return truncateCounted(pathHead, maxLoggedTarget, pathLen)
	}

	values, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		// Fail closed. ParseQuery returns a PARTIAL map beside its error, and using
		// it would log whatever happened to parse out of a query the server itself
		// will not accept: ?client_id=c;id_token_hint=<JWT> is refused here and by
		// r.FormValue alike, and a renderer that split the raw query instead would
		// log that whole token as one value under the safe name client_id.
		target := clipped{limit: maxLoggedTarget}
		target.writeCounted(pathHead, pathLen)
		target.writeString(fmt.Sprintf("?[unparsable query, %d bytes]", len(u.RawQuery)))
		return target.string()
	}

	names := make([]string, 0, len(values))
	for name := range values {
		names = append(names, name)
	}
	sort.Strings(names)

	target := clipped{limit: maxLoggedTarget}
	target.writeCounted(pathHead, pathLen)
	target.writeString("?")
	first := true
	for _, name := range names {
		_, loggable := loggableQueryParams[name]
		for _, value := range values[name] {
			if !first {
				target.writeString("&")
			}
			first = false
			// Escape first, clip second, so the bytes counted are the bytes the log
			// receives. A cut can land inside a %XX escape and leave a trailing %E;
			// the marker immediately after states the true byte count, so nothing
			// reads as a value it is not.
			target.writeQueryComponent(name)
			target.writeString("=")
			switch {
			case value == "":
				// Nothing to withhold, and "name=" is what arrived.
			case loggable:
				target.writeQueryComponent(value)
			default:
				// No clip needed: this is eleven bytes whatever arrived.
				target.writeString(redactedValue)
			}
		}
	}
	// The whole-target cap runs last, after redaction, so no cut can expose part of
	// a value redaction removed.
	return target.string()
}

// clipped accumulates a rendered string while keeping only its first limit
// bytes, counting every byte it is offered so that the truncation marker can
// still report the true length.
//
// It exists because every cap here used to run on a fully assembled string, so
// an unauthenticated client could make the server do work far out of proportion
// to the ~4 KB that reaches the log: 9000 query parameters assembled to about
// 900 KB before 4096 bytes of it were kept. The output is unchanged; only the
// discarded suffix is now counted rather than built (#159).
type clipped struct {
	b     strings.Builder
	limit int
	n     int
}

func (c *clipped) writeString(s string) {
	c.writeCounted(s, len(s))
}

// writeCounted writes a fragment the caller has already clipped itself, counting
// the total it stands for rather than the bytes handed over. It is how a
// component deliberately never rendered in full still reaches the target's
// truncation marker with its true length.
func (c *clipped) writeCounted(head string, total int) {
	c.n += total
	if room := c.limit - c.b.Len(); room > 0 {
		c.b.WriteString(clip(head, room))
	}
}

// writeQueryComponent writes one rendered parameter name or retained value.
//
// Once the target's own bound is reached it stops escaping altogether and only
// counts: no further byte can reach the output, and all the marker needs is the
// length. That is what keeps a query of 9000 parameters costing what parsing it
// cost rather than a multiple of it (#159).
func (c *clipped) writeQueryComponent(s string) {
	if c.b.Len() >= c.limit {
		c.n += queryComponentLen(s)
		return
	}
	c.writeString(queryComponentForLog(s))
}

func (c *clipped) string() string {
	return truncateCounted(c.b.String(), c.limit, c.n)
}

// clip returns the first limit bytes of s, and s itself when it is shorter.
func clip(s string, limit int) string {
	if len(s) > limit {
		return s[:limit]
	}
	return s
}

// queryComponentForLog renders one parameter name or one retained value: escaped
// with url.QueryEscape, then clipped at maxLoggedQueryComponent.
//
// url.QueryEscape maps each byte independently, so the escaped form of a prefix
// is a prefix of the escaped form, and escaping maxLoggedQueryComponent input
// bytes always yields at least that many output bytes. Escaping just that much
// therefore gives the exact bytes the clip retains, and queryEscapedLen counts
// the rest without building it. A 900000-byte value costs one scan instead of a
// 2.7 MB string that is then thrown away (#159).
func queryComponentForLog(s string) string {
	head := s
	if len(head) > maxLoggedQueryComponent {
		head = head[:maxLoggedQueryComponent]
	}
	return truncateCounted(url.QueryEscape(head), maxLoggedQueryComponent, queryEscapedLen(s))
}

// queryComponentLen returns the length queryComponentForLog(s) would have,
// without rendering it. TestQueryComponentLen_MatchesQueryComponentForLog pins
// the two together.
func queryComponentLen(s string) int {
	full := queryEscapedLen(s)
	if full <= maxLoggedQueryComponent {
		return full
	}
	return maxLoggedQueryComponent + len(truncationMarker(maxLoggedQueryComponent, full))
}

// queryEscapedLen returns the length url.QueryEscape(s) would have, without
// building it.
//
// url.QueryEscape keeps the RFC 3986 section 2.3 unreserved characters as they
// are, writes a space as "+", and writes every other byte as a three-byte %XX
// escape. That table is duplicated here rather than called, so
// TestQueryEscapedLen_MatchesTheStandardLibrary pins it against url.QueryEscape
// for all 256 byte values: a toolchain that ever changed the rule fails that
// test rather than silently mis-reporting a length in a truncation marker.
func queryEscapedLen(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == ' ' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			n++
			continue
		}
		n += 3
	}
	return n
}

// escapedPathForLog renders u's path exactly as u.EscapedPath() would, but keeps
// only the first limit bytes of it and returns the true rendered length
// alongside, so the caller's truncation marker can still report it.
//
// It exists because EscapedPath renders the whole path however long that is: a
// 900000-byte path of bytes needing escaping cost 5,416,840 B of allocation to
// produce the 4096 that reach the log. net/http allocates a comparable amount
// parsing that same request before any of this runs, which is what bounds the
// input, but that is a reason to keep this proportionate rather than a licence to
// pay it a second time: with logging on, the process paid it twice (#159).
//
// The semantics have to match EscapedPath byte for byte, so net/url's two
// branches are reproduced rather than approximated, and
// TestEscapedPathForLog_MatchesEscapedPath pins the whole function against the
// standard library over both of them.
func escapedPathForLog(u *url.URL, limit int) (head string, total int) {
	// Branch one: the request carried an encoding of its own and it is a valid
	// one, so EscapedPath hands it straight back and nothing needs rendering. This
	// is the branch every request through net/http takes whose path holds a byte
	// the default escaping would write differently.
	if u.RawPath != "" && rawPathEncodes(u.RawPath, u.Path) {
		return clip(u.RawPath, limit), len(u.RawPath)
	}
	if u.Path == "*" {
		// The asterisk-form request target, which net/url leaves alone.
		return "*", 1
	}

	// Branch two: escape u.Path, but only as far as the clip reaches. Each byte
	// escapes independently to one or three bytes, so the first limit input bytes
	// always yield at least limit output bytes, and they are exactly the ones kept.
	return clip(escapePathForLog(clip(u.Path, limit)), limit), pathEscapedLen(u.Path)
}

// IsRememberedBrowserAPIPath reports whether u targets either remembered-browser
// management API family: /api/v1/account/remembered-browsers or
// /api/v1/admin/users/{id}/remembered-browsers (including collection, /forget-all,
// item paths and percent-encoded variants).
func IsRememberedBrowserAPIPath(u *url.URL) bool {
	if u == nil {
		return false
	}
	if u.RawPath != "" && rawPathEncodes(u.RawPath, u.Path) {
		return matchRememberedBrowserPath(u.RawPath, true).matched
	}
	return matchRememberedBrowserPath(u.Path, false).matched
}

// pathForLog renders u's path for RequestTargetForLog, masking any item segment
// under either remembered-browser API family before applying the target cap.
func pathForLog(u *url.URL) (head string, total int) {
	if u.RawPath != "" && rawPathEncodes(u.RawPath, u.Path) {
		m := matchRememberedBrowserPath(u.RawPath, true)
		if m.redactFrom < 0 {
			return clip(u.RawPath, maxLoggedTarget), len(u.RawPath)
		}
		return combineRedactedPath(clip(u.RawPath[:m.redactFrom], maxLoggedTarget), m.redactFrom, m.keepTrailingSlash)
	}
	if u.Path == "*" {
		return "*", 1
	}
	m := matchRememberedBrowserPath(u.Path, false)
	if m.redactFrom < 0 {
		return clip(escapePathForLog(clip(u.Path, maxLoggedTarget)), maxLoggedTarget), pathEscapedLen(u.Path)
	}
	prefix := u.Path[:m.redactFrom]
	return combineRedactedPath(clip(escapePathForLog(clip(prefix, maxLoggedTarget)), maxLoggedTarget), pathEscapedLen(prefix), m.keepTrailingSlash)
}

func combineRedactedPath(prefixHead string, prefixLen int, keepTrailingSlash bool) (string, int) {
	c := clipped{limit: maxLoggedTarget}
	c.writeCounted(prefixHead, prefixLen)
	c.writeString(redactedValue)
	if keepTrailingSlash {
		c.writeString("/")
	}
	return c.b.String(), c.n
}

type rememberedBrowserPathMatch struct {
	matched           bool
	redactFrom        int
	keepTrailingSlash bool
}

// matchRememberedBrowserPath classifies paths in the account and admin
// remembered-browser management families without allocating. When redactFrom >= 0,
// everything in path from that byte offset onward is an item tail to replace with
// redactedValue (preserving a trailing slash when keepTrailingSlash is true).
func matchRememberedBrowserPath(path string, encoded bool) rememberedBrowserPathMatch {
	none := rememberedBrowserPathMatch{redactFrom: -1}
	if !strings.HasPrefix(path, "/") {
		return none
	}
	pos := 1

	seg, end, hasSlash := nextPathSegment(path, pos)
	if !hasSlash || !pathSegmentEquals(seg, "api", encoded) {
		return none
	}
	pos = end + 1

	seg, end, hasSlash = nextPathSegment(path, pos)
	if !hasSlash || !pathSegmentEquals(seg, "v1", encoded) {
		return none
	}
	pos = end + 1

	seg, end, hasSlash = nextPathSegment(path, pos)
	if !hasSlash {
		return none
	}
	switch {
	case pathSegmentEquals(seg, "account", encoded):
		pos = end + 1
	case pathSegmentEquals(seg, "admin", encoded):
		pos = end + 1
		seg, end, hasSlash = nextPathSegment(path, pos)
		if !hasSlash || !pathSegmentEquals(seg, "users", encoded) {
			return none
		}
		pos = end + 1
		_, end, hasSlash = nextPathSegment(path, pos)
		if !hasSlash {
			return none
		}
		pos = end + 1
	default:
		return none
	}

	rbStart := pos
	seg, end, hasSlash = nextPathSegment(path, rbStart)
	switch {
	case pathSegmentEquals(seg, "remembered-browsers", encoded):
		if !hasSlash {
			return rememberedBrowserPathMatch{matched: true, redactFrom: -1}
		}
		tailStart := end + 1
		tail := path[tailStart:]
		if isSafeRememberedBrowserTail(tail) {
			return rememberedBrowserPathMatch{matched: true, redactFrom: -1}
		}
		return rememberedBrowserPathMatch{
			matched:           true,
			redactFrom:        tailStart,
			keepTrailingSlash: strings.HasSuffix(tail, "/"),
		}
	case encoded:
		// A client that percent-encoded the slash after remembered-browsers
		// (e.g. /api/v1/account/remembered-browsers%2F<secret>) must not leak
		// what follows the encoded separator.
		prefixLen, ok := matchEncodedSegmentPrefix(seg, "remembered-browsers/")
		if !ok {
			return none
		}
		tailStart := rbStart + prefixLen
		tail := path[tailStart:]
		if tail == "" || isAllSlashes(tail) {
			return rememberedBrowserPathMatch{matched: true, redactFrom: -1}
		}
		return rememberedBrowserPathMatch{
			matched:           true,
			redactFrom:        tailStart,
			keepTrailingSlash: strings.HasSuffix(tail, "/"),
		}
	default:
		return none
	}
}

func nextPathSegment(path string, start int) (seg string, end int, hasSlash bool) {
	if slash := strings.IndexByte(path[start:], '/'); slash >= 0 {
		end = start + slash
		return path[start:end], end, true
	}
	return path[start:], len(path), false
}

func pathSegmentEquals(seg, want string, encoded bool) bool {
	if !encoded {
		return seg == want
	}
	n, ok := matchEncodedSegmentPrefix(seg, want)
	return ok && n == len(seg)
}

func matchEncodedSegmentPrefix(seg, want string) (int, bool) {
	i, j := 0, 0
	for j < len(want) {
		if i >= len(seg) {
			return 0, false
		}
		var b byte
		if seg[i] == '%' {
			if i+2 >= len(seg) || !isHexDigit(seg[i+1]) || !isHexDigit(seg[i+2]) {
				return 0, false
			}
			b = unhexDigit(seg[i+1])<<4 | unhexDigit(seg[i+2])
			i += 3
		} else {
			b = seg[i]
			i++
		}
		if b != want[j] {
			return 0, false
		}
		j++
	}
	return i, true
}

func isSafeRememberedBrowserTail(tail string) bool {
	return tail == "" || tail == "forget-all" || tail == "forget-all/" || isAllSlashes(tail)
}

func isAllSlashes(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != '/' {
			return false
		}
	}
	return true
}

// rawPathEncodes reports what url.URL.EscapedPath's first branch decides: that
// rawPath is a valid path encoding and that unescaping it yields exactly path,
// in which case EscapedPath returns rawPath untouched.
//
// net/url reaches that answer as validEncoded followed by unescape, which builds
// the decoded string only to compare it and throw it away. This walks the two
// strings together and allocates nothing.
func rawPathEncodes(rawPath, path string) bool {
	decoded := 0
	for i := 0; i < len(rawPath); {
		var b byte
		switch c := rawPath[i]; {
		case c == '%':
			if i+2 >= len(rawPath) || !isHexDigit(rawPath[i+1]) || !isHexDigit(rawPath[i+2]) {
				return false
			}
			b = unhexDigit(rawPath[i+1])<<4 | unhexDigit(rawPath[i+2])
			i += 3
		case rawPathByteIsLiteral(c):
			b = c
			i++
		default:
			return false
		}
		if decoded >= len(path) || path[decoded] != b {
			return false
		}
		decoded++
	}
	return decoded == len(path)
}

// escapePathForLog is net/url's whole-path escaper, which the package does not
// export: url.PathEscape uses the path-SEGMENT rule and escapes "/" as well, so
// it renders a different string.
func escapePathForLog(s string) string {
	n := pathEscapedLen(s)
	if n == len(s) {
		// The common case, an ordinary request path: allocates nothing.
		return s
	}

	var b strings.Builder
	b.Grow(n)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if pathSafeBytes[c] {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hexDigits[c>>4])
		b.WriteByte(hexDigits[c&0x0f])
	}
	return b.String()
}

// pathEscapedLen returns the length escapePathForLog(s) would have, without
// building it.
func pathEscapedLen(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		if pathSafeBytes[s[i]] {
			n++
			continue
		}
		n += 3
	}
	return n
}

// pathSafeBytes is pathByteIsSafe as a lookup, derived from it rather than
// written out again, so the rule is still stated in exactly one place.
//
// It exists because this scan is the one part of rendering that stays
// proportional to the whole path however little of it is kept: the truncation
// marker reports the true escaped length, so every byte has to be looked at even
// when 4096 of them survive. Measured on 900000 bytes needing escaping, the
// thirteen-case switch took 505 microseconds and the lookup 317 (#159).
var pathSafeBytes = func() (safe [256]bool) {
	for c := 0; c < 256; c++ {
		safe[c] = pathByteIsSafe(byte(c))
	}
	return
}()

// pathByteIsSafe reports whether net/url leaves c as it is when escaping a whole
// path: the RFC 3986 section 2.3 unreserved characters, plus the reserved
// characters it allows in a path, which is every one of "$&+,/:;=@" and not "?".
//
// That table is duplicated here rather than called, so
// TestPathEscapedLen_MatchesTheStandardLibrary pins it against EscapedPath for
// all 256 byte values: a toolchain that ever changed the rule fails that test
// rather than silently mis-reporting a length in a truncation marker.
func pathByteIsSafe(c byte) bool {
	switch {
	case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		return true
	}
	switch c {
	case '-', '_', '.', '~', '$', '&', '+', ',', '/', ':', ';', '=', '@':
		return true
	}
	return false
}

// rawPathByteIsLiteral reports whether net/url's validEncoded accepts c in a
// path without escaping. It is pathByteIsSafe plus the RFC 3986 sub-delims and
// the brackets that validEncoded lists explicitly.
func rawPathByteIsLiteral(c byte) bool {
	switch c {
	case '!', '\'', '(', ')', '*', '[', ']':
		return true
	}
	return pathByteIsSafe(c)
}

func isHexDigit(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

func unhexDigit(c byte) byte {
	switch {
	case '0' <= c && c <= '9':
		return c - '0'
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10
	}
	return c - 'A' + 10
}
