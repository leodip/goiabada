package sessionstore

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/rand"
	"encoding/gob"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/leodip/goiabada/core/errs"
)

const (
	// SessionIDBytes is how much entropy the identifier carries, 256 bits, hex encoded
	// to 64 characters. OWASP's session management guidance asks for at least 64 bits
	// and at least 16 hexadecimal characters; this is four times both (#266).
	SessionIDBytes = 32

	// PreAuthLifetime is how long a browser session that has not yet authenticated
	// lives. It is short on purpose: /auth/authorize validates a request before it writes
	// anything, and every request that passes that validation saves a session, so an
	// unauthenticated caller costs a row for each one it sends. The authorize admission
	// tier bounds how fast one address may spend them while the rate limiter switch is on
	// (#504), and this constant is what bounds how many of them can be alive at once.
	// Generous for a first sign-in that includes installing an authenticator app and
	// scanning a code, and far shorter than the day an authenticated session may run for
	// (#266).
	//
	// The admin console writes no such row: its sign-in handshake rides in a sealed
	// cookie, which lives this long too, until the callback creates the authenticated
	// session (#620).
	PreAuthLifetime = 30 * time.Minute

	// TouchThreshold is how stale last_accessed may get before a read writes it back.
	// Without it every request would put a write in front of a page render, which on
	// SQLite means an fsync on the single connection the whole process shares. Ten
	// seconds is 0.1% of the default two hour idle window, so no configuration makes
	// the staleness observable to anyone (#266).
	TouchThreshold = 10 * time.Second

	// MaxCookieMaxAgeInSeconds is the longest Max-Age a persistent cookie of the auth server asks
	// for: 400 days, the most RFC 6265bis lets a user agent keep a cookie, which reduces a longer
	// one to its own limit. Past it the cookie's real lifetime would depend on the browser, so the
	// sign-in cookie this store writes and the device cookie both stop here, and the session row's
	// own expiry stays the one that decides (#743 decisions 1 and 6).
	MaxCookieMaxAgeInSeconds = 400 * 24 * 60 * 60

	// MaxSessionWireBytes bounds one whole session request or response body on the wire,
	// the JSON envelope included. The session endpoint applies it to what it reads and
	// the HTTP backend applies it to what it reads back, so it is the outermost of the
	// two ceilings here and both directions carry the same one.
	MaxSessionWireBytes = 1 << 20

	// sessionEnvelopeBytes is how much of MaxSessionWireBytes the JSON around a blob is
	// allowed to occupy, and subtracting it is what makes MaxSessionDataBytes a size that
	// can actually cross the wire.
	//
	// The largest envelope is 105 bytes: a write request is
	// {"id":<64 chars>,"data":<blob>,"authenticated":true} and a load response is
	// {"data":<blob>,"lastAccessed":<RFC 3339 nanos>,"expiresAt":<RFC 3339 nanos>}, plus
	// the newline json.Encoder appends. The blob is this store's own base64, so JSON has
	// nothing in it to escape and the encoded length is the stored length. 4 KiB is
	// roughly forty times what is needed, which is deliberate: an allowance sized to the
	// current field names would have to be revisited every time one is added, and the
	// only thing it costs is 4 KiB off a ceiling nothing legitimate approaches.
	sessionEnvelopeBytes = 4096

	// MaxSessionDataBytes bounds an encoded session blob, and it is the ceiling that
	// actually binds rather than one the store advertises and does not enforce, which is
	// the defect #266 exists to retire. The store checks it on the way in, against the
	// sealed length rather than the plaintext one, so an oversized session fails its save
	// with a clear error instead of being written and then refused somewhere further
	// along. It is the store's own check since #270: the codec that used to carry it left
	// with securecookie, and a ceiling nothing enforces is the defect above.
	//
	// It sits below MaxSessionWireBytes rather than equal to it, because a blob equal to
	// the wire ceiling cannot fit through the wire once its envelope is added: the write
	// would be refused as oversized by the endpoint and the read truncated before it
	// decoded, both at the exact size the store had just admitted. Deriving one from the
	// other is what keeps "the store refuses first, and with a better error" true at the
	// boundary and not only in the middle of the range (final review, round 2, finding 3).
	//
	// The largest real payload is an admin console session holding a full token set,
	// about 13 KB of ciphertext, so nothing a deployment can legitimately produce comes
	// near either number.
	MaxSessionDataBytes = MaxSessionWireBytes - sessionEnvelopeBytes

	// hostCookiePrefix is the __Host- prefix, which a browser accepts only on a cookie
	// that is Secure, carries no Domain and has Path=/. What it buys here is that a
	// sibling subdomain can no longer set a cookie this server will receive, which is
	// the practical way an attacker plants a session identifier, and planting one is
	// the attack a server-side store newly exposes (#266).
	hostCookiePrefix = "__Host-"

	// legacyMaxChunks is how many chunk cookies ChunkedCookieStore could have written.
	// It is repeated here rather than referenced because that store is being deleted
	// and this value has to outlive it: browsers are still carrying its cookies and
	// something has to name them to delete them.
	legacyMaxChunks = 50
)

// ErrNotFound is "there is no such session". It is a different answer from any other
// error, and the difference is load bearing: not found means the session is gone, which
// is a fresh session, while any other error means the lookup could not be performed,
// which is a refused request. Collapsing the second into the first would sign everyone
// out during a database interruption and leave nothing to diagnose it by (#266).
//
// Stdlib errors.New and not errs.New, which is the rule for every package-level sentinel in
// this tree: errs.New captures a stack where it is called, and a package-level var is called
// during init, so the frames would be runtime.doInit rather than the site that raised it. Worse,
// errs.WithStack is the identity on an error whose tree already carries a stack, so the
// WithStack below would silently record nothing. Matched with errors.Is, so it loses no
// diagnosis by having no frames of its own (#279 decision 5).
var ErrNotFound = errors.New("session not found")

// Record is what the storage half knows about a session: the ciphertext, and the two
// timestamps that govern the container it sits in. Nothing here describes the session's
// contents, which the storage half holds no key for (#266).
type Record struct {
	Data         []byte
	LastAccessed time.Time
	ExpiresAt    time.Time
}

// Backend is the storage half of the store. It carries ciphertext and knows nothing
// about session contents, which is what lets one store serve a module that has a
// database and one that does not: the auth server's backend writes rows, the admin
// console's calls an endpoint, and neither can read what it is holding (#266).
//
// No method takes an owner. The owner is fixed when a backend is constructed, so no
// call can name another application's rows however it is composed.
//
// Load, Update and Touch answer ErrNotFound when there is no such session. Every other
// error means the operation could not be performed. A session whose ExpiresAt is not after
// now is no such session, whether or not its row has been reaped yet: the engines read,
// update and touch only where expires_at > now, and a backend that answered for an expired
// row would keep a session alive past the deadline it reported (#431).
//
// The context is the request's. It carries the settings the auth server's middleware has
// already read, which is what saves the database backend a second read of them, and it
// is what will carry a deadline to the backend that speaks over the network.
type Backend interface {
	Load(ctx context.Context, id string) (*Record, error)
	// Create writes a new session and returns the expires_at it chose, which is what
	// the browser cookie's own expiry is set from.
	Create(ctx context.Context, id string, data []byte, authenticated bool) (time.Time, error)
	// Update replaces an existing session's contents. It never inserts: a session that
	// is gone stays gone, because the request that removed it was most likely rotating
	// the identifier, and re-creating the row would undo that rotation.
	Update(ctx context.Context, id string, data []byte, authenticated bool) (time.Time, error)
	Touch(ctx context.Context, id string, authenticated bool) (time.Time, error)
	Delete(ctx context.Context, id string) error
}

// ExpiresAt computes when a browser session stops being usable.
//
// Two phases. A session that has not authenticated gets a flat PreAuthLifetime and
// neither setting is consulted: an idle timeout means "this person stopped using the
// application", which says nothing about a form nobody submitted.
//
// Once it has authenticated, the deadline is at most maxLifetime after createdAt,
// the row's creation instant; an update or touch recomputes it from that same instant
// and never moves it. When idleTimeout is positive (the admin console's browser
// sessions, which have no separate user_sessions row and are touched on every console
// request), the earlier of now + idleTimeout and createdAt + maxLifetime applies. When
// idleTimeout is zero or negative (the auth server's signed-in browser sessions, #1107
// decision 2), the browser row has no idle deadline of its own and ends at
// createdAt + maxLifetime: user_sessions alone enforces the idle timeout, because a
// token refresh counts as activity on the user session without carrying the browser
// cookie and cannot move a browser-session idle deadline. Where a rotation creates a
// browser row later than the user session started, the user session still decides (#266).
func ExpiresAt(now, createdAt time.Time, authenticated bool, idleTimeout, maxLifetime time.Duration) time.Time {
	if !authenticated {
		return now.Add(PreAuthLifetime)
	}

	absoluteDeadline := createdAt.Add(maxLifetime)
	if idleTimeout <= 0 {
		return absoluteDeadline
	}

	idleDeadline := now.Add(idleTimeout)
	if absoluteDeadline.Before(idleDeadline) {
		return absoluteDeadline
	}
	return idleDeadline
}

// ServerSideStore keeps session contents in a Backend and puts nothing in the browser
// but an opaque, signed identifier. It implements this package's own Store, so the
// hundred places that already take that interface are untouched (#266).
type ServerSideStore struct {
	// current seals everything this store writes, and is tried first on everything it
	// opens. It holds one AEAD each for the cookie, the stored blob and values cookies, derived from
	// the deployment's configured key pair, so a backend that is somebody else's server
	// holds bytes it cannot read.
	current *sealer

	// previous is the pair the deployment is rotating away from, or nil when it is not
	// rotating. It is only ever used to open: everything written is sealed with current,
	// so a session touched after the restart moves onto the new pair by itself and the
	// operator removes the previous pair once the maximum session lifetime has passed
	// (decision 10, #270).
	//
	// That wait retires every *signed-in* session and not quite everything: an
	// unauthenticated one gets a flat PreAuthLifetime that ExpiresAt renews on each
	// touch, so a sign-in someone keeps returning to has no bound in the configured
	// maximum at all. Removing the previous pair can therefore still restart a ceremony
	// in progress, which costs that person the form they were filling in and nothing
	// more. Waiting longer does not fix it, because the window slides; that is why the
	// documented guarantee is scoped to signed-in sessions (#269).
	previous *sealer

	// options are the cookie defaults. MaxAge is not read from here: it is decided per
	// save, from lifetime and the row's own expiry.
	options *Options

	// backend is the storage half.
	backend Backend

	// authenticatedKey is the session.Values key whose presence means this session has
	// authenticated. It differs per module because the two modules keep different things
	// there, and only the store can see inside the blob to check it.
	authenticatedKey string

	// secure drives both the cookie's Secure attribute and the __Host- prefix. A
	// prefixed cookie is rejected by the browser over plain http, so a development
	// deployment gets the bare name.
	secure bool

	// lifetime decides whether the cookie outlives the browser.
	lifetime CookieLifetime

	// random is crypto/rand in production. It is a field so a test can make the CSPRNG
	// fail, which is the one failure this store must not paper over, without swapping a
	// package global every other store in the process would read too (#431).
	random io.Reader

	// now is the clock, replaceable in tests.
	now func() time.Time
}

// CookieLifetime is whether the browser keeps the session cookie past its own restart:
// RFC 6265 section 5.3's persistent-flag, which a cookie gets by carrying Max-Age or
// Expires. It is a type of its own rather than a bool beside secure so the two cannot be
// swapped at a call site, and each binary states its choice where it builds its store (#431).
//
// The trade is argued in full in #266: the cost of no expiry is paid by everyone every
// working day, and the gain is paid out once, to whoever loses a laptop. So the administrator's
// cookie never persists, and whether the end user's does is the deployment's setting and, where
// it lets them, the user's own answer, decided per write by the store's KeepSignedIn (#743
// decisions 2 and 5).
type CookieLifetime struct {
	persistent   bool
	keepSignedIn KeepSignedIn
	maxLifetime  MaxLifetime
}

// BrowserSessionCookie carries neither Max-Age nor Expires, so the browser drops it when it
// closes and the tokens it names are never a handle left on disk. The admin console's. The zero
// value, so a store nobody chose for is the one that keeps least.
var BrowserSessionCookie = CookieLifetime{}

// PersistentCookie is the auth server's lifetime. A sign-in in progress always carries a Max-Age
// from its row's own expires_at, the flat PreAuthLifetime, so a browser restart mid-sign-in keeps
// the steps already done. A signed-in session carries one, set per save and per refresh (see
// Refreshing) from its row's expires_at, only while keepSignedIn answers true for it; otherwise
// its cookie carries neither Max-Age nor Expires and ends with the browser. A persistent cookie
// therefore never holds a handle that outlives what it names, nor drops one before it.
//
// keepSignedIn must not be nil: NewServerSideStore refuses the lifetime without it rather than
// choose for the deployment.
func PersistentCookie(keepSignedIn KeepSignedIn) CookieLifetime {
	return CookieLifetime{persistent: true, keepSignedIn: keepSignedIn}
}

// WithMaxLifetime returns a copy of l that asks maxLifetime for a signed-in session's maximum
// lifetime on every create, update, conditional update and touch, and hands the answer to the
// backend with the write (#1107 decision 9). A nil rule leaves the store behaving as before, with
// the backend choosing the lifetime on its own.
func (l CookieLifetime) WithMaxLifetime(maxLifetime MaxLifetime) CookieLifetime {
	l.maxLifetime = maxLifetime
	return l
}

// KeepSignedIn answers, for a signed-in session whose cookie is about to be written, whether that
// cookie outlives the browser. It is handed the request's context and the session's values, which
// only the store can open, so a binary decides from its own settings and from what the session
// recorded without the store knowing either. An error refuses the write of the cookie, as any
// other failure to name a session does.
type KeepSignedIn func(ctx context.Context, values map[string]any) (bool, error)

// MaxLifetime answers, for a signed-in session about to be written or touched, how long the
// session may live from its row's creation. It is handed the request's context and the session's
// opened values, which only the store can read, so a binary decides from its own settings and what
// the session points to without the store knowing either. An error refuses the write or touch, as
// any other failure to name a session does (#1107 decision 9).
type MaxLifetime func(ctx context.Context, values map[string]any) (time.Duration, error)

// maxLifetimeContextKey is the unexported context key carrying the maximum lifetime the store's
// MaxLifetime rule answered for a signed-in session write (#1107 decision 9).
type maxLifetimeContextKey struct{}

// WithMaxLifetime returns a context derived from ctx carrying maxLifetime for a backend write
// (#1107 decision 9). ServerSideStore attaches it on create, update, conditional update and touch
// of a signed-in session when built with a MaxLifetime rule; backends that honor it read it with
// MaxLifetimeFrom.
func WithMaxLifetime(ctx context.Context, maxLifetime time.Duration) context.Context {
	return context.WithValue(ctx, maxLifetimeContextKey{}, maxLifetime)
}

// MaxLifetimeFrom returns the maximum lifetime a store's MaxLifetime rule attached to ctx for this
// backend write, and whether one was supplied (#1107 decision 9).
func MaxLifetimeFrom(ctx context.Context) (time.Duration, bool) {
	d, ok := ctx.Value(maxLifetimeContextKey{}).(time.Duration)
	return d, ok
}

// NewServerSideStore builds a store over the given backend.
//
// current is the deployment's configured session key pair. previous is the pair it is
// rotating away from, or nil when it is not rotating: a zero-value KeyPair is not the same
// thing and must not be passed instead, because HKDF derives a perfectly valid key from
// two empty inputs and the store would then hold a second opening key anybody can
// recompute (decision 10).
//
// The error is the key derivation's, so a deployment whose keys cannot build a cipher
// fails at startup rather than at its first save.
//
// Everything the store is configured with arrives here; nothing is set on it afterwards.
func NewServerSideStore(backend Backend, authenticatedKey string, secure bool, lifetime CookieLifetime,
	current KeyPair, previous *KeyPair) (*ServerSideStore, error) {

	if lifetime.persistent && lifetime.keepSignedIn == nil {
		return nil, errs.New("a persistent session cookie needs the rule deciding whether a signed-in session's cookie outlives the browser")
	}

	currentSealer, err := newSealer(current)
	if err != nil {
		return nil, errs.Wrap(err, "unable to build the session store's current keys")
	}

	var previousSealer *sealer
	if previous != nil {
		previousSealer, err = newSealer(*previous)
		if err != nil {
			return nil, errs.Wrap(err, "unable to build the session store's previous keys")
		}
	}

	return &ServerSideStore{
		current:  currentSealer,
		previous: previousSealer,
		options: &Options{
			Path:     "/",
			HTTPOnly: true,
			Secure:   secure,
			SameSite: http.SameSiteLaxMode,
		},
		backend:          backend,
		authenticatedKey: authenticatedKey,
		secure:           secure,
		lifetime:         lifetime,
		random:           rand.Reader,
		now:              func() time.Time { return time.Now().UTC() },
	}, nil
}

// OpenCookie returns the session identifier a cookie value carries, for the logical
// session name it was sealed under.
//
// Exported because the store is the only thing that can do it and two test tiers need to:
// asserting that a rotation changed the identifier means reading the identifier, and
// comparing cookie values proves nothing at all, since every seal draws a fresh nonce and
// the value therefore changes whether the identifier did or not.
//
// Every failure is one error and the caller's answer to all of them is a fresh session.
func (s *ServerSideStore) OpenCookie(name, value string) (string, error) {
	id, err := s.openWithEither(func(sl *sealer) cipher.AEAD { return sl.cookie }, name, value)
	if err != nil {
		return "", err
	}
	return string(id), nil
}

// openWithEither opens a value with the current keys, and failing that with the previous
// ones when the deployment is rotating.
//
// The current pair is tried first because it is what everything is sealed with, so the
// second attempt only ever happens for a value written before the restart. Nothing is
// re-sealed here: the next Save does that with the current pair, and the maximum session
// lifetime bounds how long anything sealed under the previous pair can still be alive,
// which is what tells an operator when the previous variables can come out (decision 10).
//
// The error returned is the last one, from whichever attempt was made last. Both mean the
// same thing to every caller -- a value this deployment cannot open -- and no caller
// distinguishes them.
func (s *ServerSideStore) openWithEither(pick func(*sealer) cipher.AEAD, name, value string) ([]byte, error) {
	plaintext, err := open(pick(s.current), name, value)
	if err == nil {
		return plaintext, nil
	}

	if s.previous == nil {
		return nil, err
	}
	return open(pick(s.previous), name, value)
}

// sealSessionData serialises the session's contents and seals them for the backend.
//
// Values is gob encoded, so its Go type is the stored wire type: map[string]any since
// #269. gob needs nothing registered for the strings and booleans this repository stores,
// and the admin console's sessionkeys registers the one struct type a session holds.
//
// The length check is here rather than at either caller because both of them write the
// blob and a ceiling enforced on one path is not a ceiling. It is applied to the sealed
// length, which is what the backend and the wire actually carry.
func (s *ServerSideStore) sealSessionData(session *Session) (string, error) {
	return s.sealValues(session.Name(), session.Values)
}

// sealValues is sealSessionData for values that are not yet a session's: what a conditional
// write builds from a fresh read before it knows the write will land.
func (s *ServerSideStore) sealValues(name string, values map[string]any) (string, error) {
	var buf bytes.Buffer
	if err := gob.NewEncoder(&buf).Encode(values); err != nil {
		return "", errs.Wrap(err, "unable to encode the browser session")
	}

	encoded, err := seal(s.random, s.current.data, name, buf.Bytes())
	if err != nil {
		return "", errs.Wrap(err, "unable to encode the browser session")
	}

	if len(encoded) > MaxSessionDataBytes {
		return "", errs.Errorf(
			"unable to encode the browser session: the value is too long (%d bytes, ceiling %d)",
			len(encoded), MaxSessionDataBytes)
	}

	return encoded, nil
}

// openSessionData opens and decodes a stored blob, the reverse of sealValues. The map is never
// nil, which is the contract NewSession gives every caller of Values.
func (s *ServerSideStore) openSessionData(name string, data []byte) (map[string]any, error) {
	plaintext, err := s.openWithEither(func(sl *sealer) cipher.AEAD { return sl.data }, name, string(data))
	if err != nil {
		return nil, err
	}

	values := make(map[string]any)
	//nolint:gosec // G709: plaintext is what the AEAD just authenticated under this deployment's key, so only this store can have written it
	if err := gob.NewDecoder(bytes.NewReader(plaintext)).Decode(&values); err != nil {
		return nil, errs.Wrap(err, "unable to decode the browser session")
	}
	return values, nil
}

// CookieName is the name the cookie physically carries, which is not the name callers
// pass in. The logical name is what the codecs sign under and what the storage layer
// records as the owner, and it stays the same whatever scheme the deployment runs on;
// the physical name gains the __Host- prefix on https. Deriving one from the other would
// make every live session unreadable the moment a deployment moved between the two.
func (s *ServerSideStore) CookieName(logicalName string) string {
	if s.secure {
		return hostCookiePrefix + logicalName
	}
	return logicalName
}

// StaleCookieNames lists the cookies left behind by the chunked cookie store, for the
// layer that has an http.ResponseWriter to delete them with. Left alone they ride along
// in every request until their own expiry, which is a year on the admin console, so
// nobody would see any improvement until then.
//
// The bare logical name is included only on https, where the live cookie is prefixed.
// On plain http the bare name IS the live cookie, and deleting it would delete the
// session the same response just wrote. Returning only names that are always safe to
// delete is the point of this being a function rather than a comment.
func (s *ServerSideStore) StaleCookieNames(logicalName string) []string {
	names := make([]string, 0, legacyMaxChunks+1)
	if s.secure {
		names = append(names, logicalName)
	}
	for i := 0; i < legacyMaxChunks; i++ {
		names = append(names, chunkCookieName(logicalName, i))
	}
	return names
}

// Get returns the session for this request, memoised per request so the several
// middlewares that ask for it cost one load between them.
//
// The memoised value is the (session, error) pair, not just the session: a lookup that
// failed has to give every middleware on the request the same refusal, and a second Get
// that quietly retried would answer one middleware differently from the last. On the
// admin console each miss is also an HTTP round trip to the auth server, so the cache is
// what keeps a request at one of those rather than three. Why the cache lives on the
// request rather than in a middleware, and what depends on it, is at registryFor (#269).
func (s *ServerSideStore) Get(r *http.Request, name string) (*Session, error) {
	reg := registryFor(r)
	if hit, ok := reg.sessions[name]; ok {
		return hit.session, hit.err
	}

	session, err := s.New(r, name)
	reg.sessions[name] = registryEntry{session: session, err: err}
	return session, err
}

// New loads the session named by the request's cookie, or returns a fresh one.
//
// This is the store's own method and not part of Store (#269): its only caller is Get,
// which memoises what it returns, so the rule below that it never returns a nil session
// is the store's own to keep rather than an obligation on everything that implements
// the interface.
//
// Four outcomes, and they are deliberately distinct (#266):
//
//   - no cookie: a fresh session, and the backend is never consulted, so a visitor
//     presenting nothing costs no read at all
//   - a cookie that does not decode: a fresh session, which is what the cookie store did
//     with a corrupt value and what a rotated key or a tampered cookie should do
//   - a valid cookie naming no row: a fresh session. The session expired, was logged out
//     or was reaped, and all three mean the same thing to the browser
//   - a lookup that failed: the error is returned, and the middleware answers 500. This
//     is the one that must not become a fresh session: failing open would discard every
//     session in flight during any database interruption, and would hand anyone who can
//     briefly disrupt the database a way to sign everybody out
func (s *ServerSideStore) New(r *http.Request, name string) (*Session, error) {
	session, record, err := s.load(r, name)
	if err != nil || record == nil {
		return session, err
	}

	if err := s.touchIfStale(r, session, record); err != nil {
		if errors.Is(err, ErrNotFound) {
			// The row went away between the read and the touch, so the session is gone
			// even though it was there a moment ago. A fresh session is the honest
			// answer, and it has to be a new one: the session read a moment ago is
			// holding the contents that just stopped existing.
			return s.freshSession(name), nil
		}
		// A fresh session rather than the one just loaded, and non-nil for the reason
		// above. The error is what every caller acts on; a caller that somehow did not
		// would get an empty session rather than the live contents of a session whose
		// liveness could not be confirmed.
		return s.freshSession(name), err
	}

	return session, nil
}

// GetFresh loads the session the request's cookie names as the backend holds it now, past the
// request's memo: Get answers every later caller on a request from the session it loaded first
// (#269), which is the copy the request began with and not the row another request may have
// written since. It neither consults nor fills that memo, so the request's own session, the one
// a later Save writes, is untouched, and it never writes, not even a touch: whether the request
// touches its session is Get's to decide, once. Its outcomes are New's: no cookie, a cookie that does not
// decode and a row gone are a fresh session; a lookup that failed is the error, beside a
// non-nil session, and never a fresh session on its own (#266). The load runs on the request's
// context, so a caller bounds it by handing in a request carrying its own deadline (#621).
func (s *ServerSideStore) GetFresh(r *http.Request, name string) (*Session, error) {
	session, _, err := s.load(r, name)
	return session, err
}

// load is New without the touch: the session the cookie names and the record it was opened
// from, which is nil whenever the session is a fresh one.
func (s *ServerSideStore) load(r *http.Request, name string) (*Session, *Record, error) {
	session := s.freshSession(name)

	cookie, err := r.Cookie(s.CookieName(name))
	if err != nil {
		return session, nil, nil
	}

	id, err := s.OpenCookie(name, cookie.Value)
	if err != nil {
		slog.DebugContext(requestContext(r), "browser session cookie did not decode, starting a fresh session",
			"session_name", name)
		return session, nil, nil
	}

	record, err := s.backend.Load(requestContext(r), id)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return session, nil, nil
		}
		// The session goes back beside the error, and it must not be nil. That is this
		// store's own rule now rather than an interface's: New is not on Store any more
		// (#269), and Get memoises whatever New returns, so a nil session here would be
		// handed to every middleware that asks and dereferenced by whichever one looks
		// at Values before it looks at the error -- on the one path that exists to make
		// a storage fault diagnosable.
		//
		// Nothing fails open as a result. The cookie-reset middleware passes a non-decode
		// error along, and because Get memoises the (session, error) pair the next
		// middleware to ask receives the same error and answers 500 with the cause
		// logged, which is the refusal this store owes a lookup it could not perform
		// (#266).
		return session, nil, errs.Wrap(err, "unable to load the browser session")
	}

	values, err := s.openSessionData(name, record.Data)
	if err != nil {
		slog.WarnContext(requestContext(r), "stored browser session data did not decode, starting a fresh session",
			"error", err, "session_name", name)
		return session, nil, nil
	}
	session.Values = values

	session.ID = id
	session.IsNew = false

	return session, record, nil
}

// freshSession is a session nobody has stored yet: no identifier, no contents, and the
// store's default cookie options.
func (s *ServerSideStore) freshSession(name string) *Session {
	session := NewSession(s, name)
	opts := *s.options
	session.Options = &opts
	session.IsNew = true
	return session
}

// touchIfStale records that a live session was used, but only once the stored timestamp
// has gone stale. Writing on every request would put a write in front of every page, and
// on SQLite that is an fsync on the one connection the whole process shares.
//
// A store whose cookie can outlive the browser touches only on a request Refreshing wraps, and then
// sends the session's cookie again, with the Max-Age cookieMaxAge decides from the row's new expiry.
// A sign-in in progress gets its renewed PreAuthLifetime, so a sign-in whose pages keep being loaded
// does not lose its cookie while its row lives on. A signed-in session gets what its KeepSignedIn
// answers now: the row's new expiry, so the row and the cookie move together, or neither Max-Age nor
// Expires. The second is sent too because the browser may still hold a cookie written under an
// earlier answer, from before an upgrade or a stricter setting, and only a cookie of the same name
// and path replaces it. The cookie is sealed here, so a failure is this read's, and sent when the
// response's headers go out, as Refreshing describes. On any other request it reads without
// touching (#743 decisions 8 and 9). A store whose cookie always ends with the browser touches on
// every read.
func (s *ServerSideStore) touchIfStale(r *http.Request, session *Session, record *Record) error {
	if s.now().Sub(record.LastAccessed) <= TouchThreshold {
		return nil
	}

	refresh := refreshFor(r)
	if s.lifetime.persistent && refresh == nil {
		return nil
	}

	ctx := requestContext(r)
	authenticated := s.isAuthenticated(session)
	writeCtx, err := s.writeContext(ctx, session.Values, authenticated)
	if err != nil {
		return err
	}
	expiresAt, err := s.backend.Touch(writeCtx, session.ID, authenticated)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return err
		}
		return errs.Wrap(err, "unable to touch the browser session")
	}

	if !s.lifetime.persistent {
		return nil
	}
	maxAge, err := s.cookieMaxAge(ctx, session, expiresAt)
	if err != nil {
		return err
	}
	cookie, err := s.sessionCookie(session, session.ID, maxAge)
	if err != nil {
		return err
	}
	id, data := session.ID, record.Data
	refresh.hold(cookie, func() bool { return s.stillAsRead(ctx, id, data) })
	return nil
}

// stillAsRead reports whether the row id names is still there holding data, the contents the
// refresh read, which a refreshed cookie is sent only while: another request of the browser may
// have rotated the session away, ended it, or written it anew since this one read it, and answered
// with a cookie of its own. Every write seals with a fresh nonce, so any write in between changes
// the contents, while a touch leaves them as they are. A read that fails sends no cookie either,
// since the browser then keeps the one it has; the failure is logged, unless the request was
// abandoned, which ends its reads too.
func (s *ServerSideStore) stillAsRead(ctx context.Context, id string, data []byte) bool {
	record, err := s.backend.Load(ctx, id)
	if err == nil {
		return bytes.Equal(record.Data, data)
	}
	if !errors.Is(err, ErrNotFound) && ctx.Err() == nil {
		slog.WarnContext(ctx, "unable to read the browser session before sending its refreshed cookie, sending none",
			"error", err)
	}
	return false
}

// Save writes the session to the backend and names it with a cookie.
//
// A session that was loaded is updated and never inserted. If the update finds no row,
// the session is gone and Save fails rather than putting it back: the request that
// removed it was most likely rotating the identifier, and re-creating the row here would
// undo the rotation from a request still in flight under the old identifier.
//
// That failure deliberately writes no cookie either, not even a deletion. A deletion
// emitted here would clobber the cookie the rotating request just set, which is exactly
// the outcome the rule above exists to prevent.
func (s *ServerSideStore) Save(r *http.Request, w http.ResponseWriter, session *Session) error {
	ctx := requestContext(r)

	if session.Options != nil && session.Options.MaxAge < 0 {
		return s.deleteSession(ctx, w, session)
	}

	encoded, err := s.sealSessionData(session)
	if err != nil {
		return err
	}

	authenticated := s.isAuthenticated(session)
	writeCtx, err := s.writeContext(ctx, session.Values, authenticated)
	if err != nil {
		return err
	}

	if session.ID == "" {
		id, createErr := s.newSessionID()
		if createErr != nil {
			return createErr
		}

		expiresAt, createErr := s.backend.Create(writeCtx, id, []byte(encoded), authenticated)
		if createErr != nil {
			return errs.Wrap(createErr, "unable to create the browser session")
		}

		session.ID = id
		return s.setCookie(ctx, w, session, id, expiresAt)
	}

	expiresAt, err := s.backend.Update(writeCtx, session.ID, []byte(encoded), authenticated)
	if err != nil {
		return errs.Wrap(err, "unable to update the browser session")
	}

	return s.setCookie(ctx, w, session, session.ID, expiresAt)
}

// deleteSession removes the row and expires the cookie. Emptying the values and saving
// is not enough under a server-side store: it would leave a live row holding an empty
// session, where logging out has to actively invalidate both halves.
func (s *ServerSideStore) deleteSession(ctx context.Context, w http.ResponseWriter, session *Session) error {
	if session.ID != "" {
		if err := s.backend.Delete(ctx, session.ID); err != nil {
			return errs.Wrap(err, "unable to delete the browser session")
		}
		session.ID = ""
	}

	opts := *session.Options
	opts.MaxAge = -1
	setOnlyCookie(w, s.buildCookie(session.Name(), "", &opts))
	return nil
}

// setCookie writes the identifier into the browser, with the Max-Age cookieMaxAge decides.
func (s *ServerSideStore) setCookie(ctx context.Context, w http.ResponseWriter, session *Session, id string, expiresAt time.Time) error {
	maxAge, err := s.cookieMaxAge(ctx, session, expiresAt)
	if err != nil {
		return err
	}
	return s.writeCookie(w, session, id, maxAge)
}

// cookieMaxAge decides whether the cookie naming session outlives the browser, and for how long.
//
// The cookie's own expiry follows the row's, when it has one: the browser then never holds a
// handle that outlives what it names, and the operator's session maximum lifetime governs both
// halves through one setting. A row that lives longer than MaxCookieMaxAgeInSeconds gets a cookie asking
// for that, which a browser keeps whole. A sign-in in progress always has one under a persistent
// lifetime, its flat PreAuthLifetime, and a signed-in session only while the lifetime's
// KeepSignedIn answers true for the values it holds (#743 decisions 2 and 5). Otherwise the answer
// is zero, which net/http renders as neither Max-Age nor Expires, so the browser drops the cookie
// when it closes and the tokens inside never reach disk.
func (s *ServerSideStore) cookieMaxAge(ctx context.Context, session *Session, expiresAt time.Time) (int, error) {
	if !s.lifetime.persistent {
		return 0, nil
	}

	if s.isAuthenticated(session) {
		keep, err := s.lifetime.keepSignedIn(ctx, session.Values)
		if err != nil {
			// Reported rather than guessed, for the reason writeCookie reports a failed seal: the row
			// is written, and a save that returns nil having issued no cookie looks like success.
			return 0, errs.Wrap(err, "unable to decide whether the browser session cookie outlives the browser")
		}
		if !keep {
			return 0, nil
		}
	}

	remaining := int(expiresAt.Sub(s.now()).Seconds())
	return max(1, min(remaining, MaxCookieMaxAgeInSeconds)), nil
}

// writeCookie seals the identifier and writes it into the browser with maxAge, zero for a cookie
// that ends with the browser.
func (s *ServerSideStore) writeCookie(w http.ResponseWriter, session *Session, id string, maxAge int) error {
	cookie, err := s.sessionCookie(session, id, maxAge)
	if err != nil {
		return err
	}
	setOnlyCookie(w, cookie)
	return nil
}

// setOnlyCookie sets cookie in place of any the answer already sets under its name. A request can
// write the session more than once, such as a sign-in that rotates the identifier for a session it
// then finds gone and rotates again for a new one, and only the last names a stored row. RFC 6265
// section 4.1.1: a server SHOULD NOT send two Set-Cookie fields of one name in one response.
func setOnlyCookie(w http.ResponseWriter, cookie *http.Cookie) {
	const field = "Set-Cookie"
	earlier := w.Header().Values(field)
	w.Header().Del(field)
	for _, line := range earlier {
		if !strings.HasPrefix(line, cookie.Name+"=") {
			w.Header().Add(field, line)
		}
	}
	http.SetCookie(w, cookie)
}

// sessionCookie is the cookie naming id, sealed, with session's options and maxAge.
func (s *ServerSideStore) sessionCookie(session *Session, id string, maxAge int) (*http.Cookie, error) {
	encodedID, err := seal(s.random, s.current.cookie, session.Name(), []byte(id))
	if err != nil {
		// The row is already written at this point, so the session exists and the
		// browser is about to be told nothing about it. That is reported rather than
		// logged: a save that returns nil having issued no cookie looks like success
		// and behaves like a silent sign-out on the very next request.
		return nil, errs.Wrap(err, "unable to encode the browser session identifier")
	}

	opts := *session.Options
	opts.MaxAge = maxAge
	return s.buildCookie(session.Name(), encodedID, &opts), nil
}

// DeletionCookie is the cookie that removes name from the browser.
//
// The attributes are not decoration and getting them wrong fails silently, which is why
// this lives on the store rather than at the caller. A browser matches a deletion to the
// cookie it replaces by name, domain and path, so the path must be the one the cookie was
// set with; and a __Host- prefixed cookie is refused outright unless it is Secure, so a
// deletion missing that attribute does nothing at all to the very cookie this store sets
// on an https deployment (#266).
//
// The name is physical and passed in whole, because the two callers name different
// things: CookieName for this store's own cookie, and StaleCookieNames for what the
// chunked cookie store left behind.
func (s *ServerSideStore) DeletionCookie(name string) *http.Cookie {
	//nolint:gosec // G124: Secure, HttpOnly and SameSite come from the store's options, set per deployment
	return &http.Cookie{
		Name:  name,
		Value: "",
		Path:  s.options.Path,
		// Both, and not one or the other: Max-Age is what a current browser acts on, and
		// the expiry in the past is what one that predates it acts on.
		MaxAge:   -1,
		Expires:  time.Unix(0, 0).UTC(),
		Secure:   s.secure,
		HttpOnly: s.options.HTTPOnly,
		SameSite: s.options.SameSite,
	}
}

func (s *ServerSideStore) buildCookie(logicalName, value string, options *Options) *http.Cookie {
	//nolint:gosec // G124: Secure, HttpOnly and SameSite come from the store's options, set per deployment
	cookie := &http.Cookie{
		Name:     s.CookieName(logicalName),
		Value:    value,
		Path:     options.Path,
		Domain:   options.Domain,
		MaxAge:   options.MaxAge,
		Secure:   options.Secure,
		HttpOnly: options.HTTPOnly,
		SameSite: options.SameSite,
	}
	if options.MaxAge < 0 {
		// A negative MaxAge means this cookie is being removed, and a removal carries both
		// attributes for the reason DeletionCookie states below: Max-Age is what a current
		// browser acts on, and the expiry in the past is what one that predates it acts on.
		// Set here rather than at the caller so the logout path and the stale-cookie sweep
		// cannot drift apart, which they had (#266).
		cookie.Expires = time.Unix(0, 0).UTC()
	}
	return cookie
}

// isAuthenticated reports whether this session has signed in, which decides which of the
// two lifetimes applies to it. Only the store can answer it, because only the store can
// see inside the blob; what it produces is a boolean about the container, not about the
// contents, which is why it can cross a module boundary without telling anyone anything.
func (s *ServerSideStore) isAuthenticated(session *Session) bool {
	return s.valuesAreAuthenticated(session.Values)
}

func (s *ServerSideStore) valuesAreAuthenticated(values map[string]any) bool {
	value, ok := values[s.authenticatedKey]
	if !ok || value == nil {
		return false
	}
	if str, isString := value.(string); isString {
		return str != ""
	}
	return true
}

// writeContext asks the store's optional MaxLifetime rule for a signed-in session about to be
// written or touched, and attaches the answer to ctx for the backend (#1107 decision 9). An
// unauthenticated session and a store built with no MaxLifetime rule pass ctx through unchanged.
func (s *ServerSideStore) writeContext(ctx context.Context, values map[string]any, authenticated bool) (context.Context, error) {
	if !authenticated || s.lifetime.maxLifetime == nil {
		return ctx, nil
	}
	maxLifetime, err := s.lifetime.maxLifetime(ctx, values)
	if err != nil {
		return nil, errs.Wrap(err, "unable to decide the browser session's maximum lifetime")
	}
	return WithMaxLifetime(ctx, maxLifetime), nil
}

// requestContext is the request's context, or a background one when there is no request
// behind the call. Nothing in the store requires a request; the context only ever carries
// what a backend may use to save itself work.
func requestContext(r *http.Request) context.Context {
	if r == nil {
		return context.Background() //nolint:forbidigo // session store maintenance paths have no HTTP request above them
	}
	return r.Context()
}

// chunkCookieName is the name ChunkedCookieStore gave its nth data cookie. It is
// reproduced here so the names survive the store that created them.
func chunkCookieName(logicalName string, n int) string {
	return logicalName + "-chunk-" + strconv.Itoa(n)
}

// newSessionID returns 256 bits from the CSPRNG, hex encoded.
//
// Deliberately not securerandom.String: that helper has no error return at all, because a
// CSPRNG failure there ends the process (#211, closed by #278).
// A save does have one, so an entropy failure costs the one save -- no cookie, no backend
// row -- rather than the server. It also keeps that failure reachable from a test through
// the store's random field, which is what pins the behaviour; the helper reads crypto/rand
// directly and nothing can make it fail in-process.
func (s *ServerSideStore) newSessionID() (string, error) {
	buf := make([]byte, SessionIDBytes)
	if _, err := io.ReadFull(s.random, buf); err != nil {
		return "", errs.Wrap(err, "unable to read from the random number generator")
	}
	return hex.EncodeToString(buf), nil
}
