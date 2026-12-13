package rememberedbrowser

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding"
	"encoding/gob"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
)

var (
	_ encoding.TextMarshaler = Secret{}
	_ json.Marshaler         = Secret{}
	_ gob.GobEncoder         = Secret{}
	_ fmt.Stringer           = Secret{}
	_ fmt.GoStringer         = Secret{}
	_ slog.LogValuer         = Secret{}

	_ encoding.TextMarshaler = IssuedCookie{}
	_ json.Marshaler         = IssuedCookie{}
	_ gob.GobEncoder         = IssuedCookie{}
	_ fmt.Stringer           = IssuedCookie{}
	_ fmt.GoStringer         = IssuedCookie{}
	_ slog.LogValuer         = IssuedCookie{}
)

const (
	// secretBytes is the CSPRNG entropy carried by a remembered-browser cookie: 32 bytes encoded
	// as 64 unquoted lowercase hex characters (#1169 decision 2).
	secretBytes     = 32
	secretHexLength = secretBytes * 2
	redactedSecret  = "[redacted]"
)

// ErrSecretNotSerializable is returned when code attempts to marshal a remembered-browser secret
// or transient cookie candidate into text, JSON, or gob storage.
var ErrSecretNotSerializable = errors.New("remembered-browser secret cannot be serialized")

// Secret is a validated canonical remembered-browser cookie secret: 64 unquoted lowercase hex
// characters encoding 32 cryptographically random bytes.
//
// Its raw text is captured inside an unexported closure rather than a struct field, redacted
// across formatting and logging, and refused by text, JSON, and gob marshalers so the secret
// cannot leak even through reflection or %+v/%s on an enclosing struct, nor reach persisted
// ceremonies, browser sessions, URLs, API responses, or telemetry (#1169 decisions 6 and 7).
type Secret struct {
	read func() string
}

// ParseSecret reports whether raw is a canonical 64-character unquoted lowercase hex secret and
// returns it.
func ParseSecret(raw string) (Secret, bool) {
	if !isCanonicalSecret(raw) {
		return Secret{}, false
	}
	return Secret{read: func() string { return raw }}, true
}

// MintSecret draws 32 cryptographically random bytes and returns their canonical lowercase hex
// Secret. Callers mint a fresh independent secret only for an approved creation.
func MintSecret() Secret {
	buf := make([]byte, secretBytes)
	_, _ = rand.Read(buf) // cannot fail: crypto/rand ends the process rather than return an error
	encoded := hex.EncodeToString(buf)
	clear(buf)
	return Secret{read: func() string { return encoded }}
}

func isCanonicalSecret(raw string) bool {
	if len(raw) != secretHexLength {
		return false
	}
	for i := range len(raw) {
		b := raw[i]
		if (b < '0' || b > '9') && (b < 'a' || b > 'f') {
			return false
		}
	}
	return true
}

func (s Secret) raw() string {
	if s.read == nil {
		return ""
	}
	return s.read()
}

// IsZero reports whether s holds no valid secret.
func (s Secret) IsZero() bool {
	return s.read == nil || !isCanonicalSecret(s.read())
}

// Digest returns the private SHA-256 digest of s's canonical lowercase hex cookie text for
// database storage and lookup (#1169 decisions 3 and 7). A zero secret returns the zero digest.
func (s Secret) Digest() record.RememberedBrowserSecretHash {
	if s.IsZero() {
		return record.RememberedBrowserSecretHash{}
	}
	digest, ok := record.HashRememberedBrowserSecret(s.raw())
	if !ok {
		return record.RememberedBrowserSecretHash{}
	}
	return digest
}

// Equal reports whether s and other hold the same non-zero secret in constant time.
func (s Secret) Equal(other Secret) bool {
	if s.IsZero() || other.IsZero() {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(s.read()), []byte(other.read())) == 1
}

// String redacts the secret so formatting never discloses it.
func (s Secret) String() string {
	return redactedSecret
}

// GoString redacts the secret so %#v formatting never discloses it.
func (s Secret) GoString() string {
	return redactedSecret
}

// LogValue redacts the secret so structured logs never disclose it.
func (s Secret) LogValue() slog.Value {
	return slog.StringValue(redactedSecret)
}

// MarshalText refuses to serialize the secret.
func (s Secret) MarshalText() ([]byte, error) {
	return nil, errs.WithStack(ErrSecretNotSerializable)
}

// MarshalJSON refuses to serialize the secret.
func (s Secret) MarshalJSON() ([]byte, error) {
	return nil, errs.WithStack(ErrSecretNotSerializable)
}

// GobEncode refuses to serialize the secret into session or gob storage.
func (s Secret) GobEncode() ([]byte, error) {
	return nil, errs.WithStack(ErrSecretNotSerializable)
}

type issuedCookieAction uint8

const (
	issuedCookiePeek issuedCookieAction = iota
	issuedCookieTake
	issuedCookieDiscard
)

// IssuedCookie is a transient, single-use cookie candidate minted for one approved, committed
// remembered-browser creation (#1169 decisions 2 and 6). It holds a freshly minted secret and its
// committed UTC deadline inside an unexported closure so copying the value still emits at most
// once, reflection and formatting never disclose the secret, and Discard wipes it cleanly. The
// zero value represents no candidate.
type IssuedCookie struct {
	access func(issuedCookieAction) (string, time.Time, bool)
}

// MintIssuedCookie mints a fresh independent secret bound to expiresAt in UTC. A zero deadline
// returns the zero IssuedCookie.
func MintIssuedCookie(expiresAt time.Time) IssuedCookie {
	if expiresAt.IsZero() {
		return IssuedCookie{}
	}
	return newIssuedCookie(MintSecret(), expiresAt)
}

// newIssuedCookie binds a freshly minted Secret inside package rememberedbrowser to its committed
// UTC deadline. Keeping this constructor unexported ensures external callers cannot adopt an
// arbitrary presented Secret into an IssuedCookie (#1169 decisions 2 and 5).
func newIssuedCookie(secret Secret, expiresAt time.Time) IssuedCookie {
	if secret.IsZero() || expiresAt.IsZero() {
		return IssuedCookie{}
	}
	deadline := expiresAt.UTC()
	emitted := false
	return IssuedCookie{
		access: func(action issuedCookieAction) (string, time.Time, bool) {
			switch action {
			case issuedCookiePeek:
				if emitted || secret.IsZero() || deadline.IsZero() {
					return "", time.Time{}, false
				}
				return "", time.Time{}, true
			case issuedCookieTake:
				if emitted || secret.IsZero() || deadline.IsZero() {
					return "", time.Time{}, false
				}
				value := secret.raw()
				exp := deadline
				secret = Secret{}
				deadline = time.Time{}
				emitted = true
				return value, exp, true
			case issuedCookieDiscard:
				secret = Secret{}
				deadline = time.Time{}
				emitted = true
				return "", time.Time{}, false
			default:
				return "", time.Time{}, false
			}
		},
	}
}

// IsZero reports whether c holds no unconsumed candidate.
func (c IssuedCookie) IsZero() bool {
	if c.access == nil {
		return true
	}
	_, _, ok := c.access(issuedCookiePeek)
	return !ok
}

// TakeForHeader consumes the transient candidate once, clearing its held secret and returning the
// canonical wire value and UTC deadline. A zero, discarded, or already-consumed candidate returns
// ("", time.Time{}, false) so one candidate can never be emitted twice.
func (c IssuedCookie) TakeForHeader() (value string, expiresAt time.Time, ok bool) {
	if c.access == nil {
		return "", time.Time{}, false
	}
	return c.access(issuedCookieTake)
}

// Discard clears the candidate in memory so an unemitted secret cannot be emitted later.
func (c IssuedCookie) Discard() {
	if c.access == nil {
		return
	}
	_, _, _ = c.access(issuedCookieDiscard)
}

// String redacts the candidate so formatting never discloses its secret.
func (c IssuedCookie) String() string {
	return redactedSecret
}

// GoString redacts the candidate so %#v formatting never discloses its secret.
func (c IssuedCookie) GoString() string {
	return redactedSecret
}

// LogValue redacts the candidate so structured logs never disclose its secret.
func (c IssuedCookie) LogValue() slog.Value {
	return slog.StringValue(redactedSecret)
}

// MarshalText refuses to serialize the candidate.
func (c IssuedCookie) MarshalText() ([]byte, error) {
	return nil, errs.WithStack(ErrSecretNotSerializable)
}

// MarshalJSON refuses to serialize the candidate.
func (c IssuedCookie) MarshalJSON() ([]byte, error) {
	return nil, errs.WithStack(ErrSecretNotSerializable)
}

// GobEncode refuses to serialize the candidate into session or gob storage.
func (c IssuedCookie) GobEncode() ([]byte, error) {
	return nil, errs.WithStack(ErrSecretNotSerializable)
}
