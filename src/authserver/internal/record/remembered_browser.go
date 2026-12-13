package record

import (
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"database/sql/driver"
	"encoding"
	"encoding/gob"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/leodip/goiabada/core/errs"
)

const (
	// RememberedBrowserManagementIDHexLen is the length of a canonical management ID: 16 random
	// bytes encoded as 32 lowercase ASCII hex characters (#1169 decision 3).
	RememberedBrowserManagementIDHexLen = 32

	// RememberedBrowserSecretHashHexLen is the length of a canonical SHA-256 cookie digest: 32
	// bytes encoded as 64 lowercase ASCII hex characters (#1169 decision 3).
	RememberedBrowserSecretHashHexLen = 64

	// RememberedBrowserNameMaxLen and RememberedBrowserOSMaxLen match the display-label bounds of
	// useragent.Labels (user_sessions.device_name and device_os) (#1169 decision 3).
	RememberedBrowserNameMaxLen = 256
	RememberedBrowserOSMaxLen   = 64

	redactedRememberedBrowserSecretHash = "[redacted]"
)

// ErrRememberedBrowserSecretHashNotSerializable is returned when code attempts to marshal a
// remembered-browser secret digest into text, JSON, or gob storage.
var ErrRememberedBrowserSecretHashNotSerializable = errors.New("remembered-browser secret hash cannot be serialized")

var (
	_ encoding.TextMarshaler = RememberedBrowserSecretHash{}
	_ json.Marshaler         = RememberedBrowserSecretHash{}
	_ gob.GobEncoder         = RememberedBrowserSecretHash{}
	_ fmt.Stringer           = RememberedBrowserSecretHash{}
	_ fmt.GoStringer         = RememberedBrowserSecretHash{}
	_ slog.LogValuer         = RememberedBrowserSecretHash{}
	_ driver.Valuer          = RememberedBrowserSecretHash{}
)

// RememberedBrowser is the safe projection of one remembered_browsers row (#1169 decision 3).
//
// The row's secret_hash column is intentionally absent from this struct and omitted from every
// SELECT column list so digests stay confined to private storage writes and lookup predicates and
// can never be returned, formatted, marshaled, or logged through a loaded record (#1169 decision 7).
type RememberedBrowser struct {
	ID                  int64        `db:"id" fieldtag:"pk"`
	UserID              int64        `db:"user_id" fieldtag:"dont-update"`
	ManagementID        string       `db:"management_id" fieldtag:"dont-update"`
	BrowserName         string       `db:"browser_name"`
	BrowserOS           string       `db:"browser_os"`
	CreatedAt           time.Time    `db:"created_at" fieldtag:"dont-update"`
	LastUsedAt          sql.NullTime `db:"last_used_at"`
	ExpiresAt           time.Time    `db:"expires_at"`
	AuthStateGeneration int64        `db:"auth_state_generation" fieldtag:"dont-update"`
	OTPConfigGeneration int64        `db:"otp_config_generation" fieldtag:"dont-update"`
}

// RememberedBrowserSecretHash is the SHA-256 digest of a canonical remembered-browser cookie
// secret, stored privately as 64 lowercase ASCII hex characters in remembered_browsers.secret_hash
// (#1169 decisions 3 and 7).
//
// Its bytes are unexported, formatted and logged as "[redacted]", and refused by text, JSON, and
// gob marshalers so digests stay confined to private storage writes and lookup predicates.
type RememberedBrowserSecretHash struct {
	sum   [32]byte
	valid bool
}

// IsCanonicalRememberedBrowserManagementID reports whether id is exactly 32 lowercase ASCII hex
// characters. Noncanonical IDs (empty, wrong length, uppercase, whitespace, non-hex) are rejected
// before database comparisons (#1169 decision 3).
func IsCanonicalRememberedBrowserManagementID(id string) bool {
	return isLowerASCIIHex(id, RememberedBrowserManagementIDHexLen)
}

// HashRememberedBrowserSecret hashes a canonical 64-character lowercase hex cookie secret with
// SHA-256 over the canonical ASCII text and returns its private digest (#1169 decision 3).
func HashRememberedBrowserSecret(canonicalSecret string) (RememberedBrowserSecretHash, bool) {
	if !isLowerASCIIHex(canonicalSecret, RememberedBrowserSecretHashHexLen) {
		return RememberedBrowserSecretHash{}, false
	}
	return RememberedBrowserSecretHash{
		sum:   sha256.Sum256([]byte(canonicalSecret)),
		valid: true,
	}, true
}

// ParseRememberedBrowserSecretHash parses a canonical 64-character lowercase ASCII hex SHA-256
// digest.
func ParseRememberedBrowserSecretHash(raw string) (RememberedBrowserSecretHash, bool) {
	if !isLowerASCIIHex(raw, RememberedBrowserSecretHashHexLen) {
		return RememberedBrowserSecretHash{}, false
	}
	var sum [32]byte
	n, err := hex.Decode(sum[:], []byte(raw))
	if err != nil || n != len(sum) {
		return RememberedBrowserSecretHash{}, false
	}
	return RememberedBrowserSecretHash{
		sum:   sum,
		valid: true,
	}, true
}

func isLowerASCIIHex(s string, exactLen int) bool {
	if len(s) != exactLen {
		return false
	}
	for i := range len(s) {
		b := s[i]
		if (b < '0' || b > '9') && (b < 'a' || b > 'f') {
			return false
		}
	}
	return true
}

// IsZero reports whether h holds no valid digest.
func (h RememberedBrowserSecretHash) IsZero() bool {
	return !h.valid
}

// Equal reports whether h and other hold the same non-zero digest in constant time.
func (h RememberedBrowserSecretHash) Equal(other RememberedBrowserSecretHash) bool {
	if !h.valid || !other.valid {
		return false
	}
	return subtle.ConstantTimeCompare(h.sum[:], other.sum[:]) == 1
}

// Value returns the 64-character lowercase hex digest for database/sql binding.
func (h RememberedBrowserSecretHash) Value() (driver.Value, error) {
	if !h.valid {
		return nil, errs.New("remembered-browser secret hash is empty")
	}
	return hex.EncodeToString(h.sum[:]), nil
}

// String redacts the digest so formatting never discloses it.
func (h RememberedBrowserSecretHash) String() string {
	return redactedRememberedBrowserSecretHash
}

// GoString redacts the digest so %#v formatting never discloses it.
func (h RememberedBrowserSecretHash) GoString() string {
	return redactedRememberedBrowserSecretHash
}

// LogValue redacts the digest so structured logs never disclose it.
func (h RememberedBrowserSecretHash) LogValue() slog.Value {
	return slog.StringValue(redactedRememberedBrowserSecretHash)
}

// MarshalText refuses to serialize the digest.
func (h RememberedBrowserSecretHash) MarshalText() ([]byte, error) {
	return nil, errs.WithStack(ErrRememberedBrowserSecretHashNotSerializable)
}

// MarshalJSON refuses to serialize the digest.
func (h RememberedBrowserSecretHash) MarshalJSON() ([]byte, error) {
	return nil, errs.WithStack(ErrRememberedBrowserSecretHashNotSerializable)
}

// GobEncode refuses to serialize the digest.
func (h RememberedBrowserSecretHash) GobEncode() ([]byte, error) {
	return nil, errs.WithStack(ErrRememberedBrowserSecretHashNotSerializable)
}
