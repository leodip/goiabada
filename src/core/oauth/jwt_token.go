package oauth

import (
	"math"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type JWTToken struct {
	TokenBase64 string
	// Header is the token's JOSE header, as the parser that verified it read it. The auth server's
	// access-token check reads its typ (RFC 9068 section 4); a parser that does not fill it leaves
	// it nil.
	Header map[string]interface{}
	Claims jwt.MapClaims
}

// maxSafeFloat64Int is 2^53-1, the largest integer a float64 represents UNAMBIGUOUSLY.
// 2^53 itself is representable, but so is 2^53+1 as the same float64, so a parsed claim of
// 2^53 cannot be distinguished from one that was larger. Anything above this is therefore
// treated as malformed rather than silently accepted as a different number than was sent.
const maxSafeFloat64Int = float64(1<<53 - 1)

func (t JWTToken) StringClaim(claimName string) string {
	if t.Claims[claimName] != nil {
		s, ok := t.Claims[claimName].(string)
		if ok {
			return s
		}
	}
	return ""
}

func (t JWTToken) TimeClaim(claimName string) time.Time {
	if t.Claims[claimName] != nil {
		f64, ok := t.Claims[claimName].(float64)
		if ok {
			return time.Unix(int64(f64), 0)
		}
	}

	var zeroValue time.Time
	return zeroValue
}

// IntClaim returns an integral numeric claim, reporting whether a PRESENT claim
// parsed. It does not distinguish absent from malformed: both yield (0, false). A caller
// that needs the distinction tests raw map presence first, which is the idiom
// RequireUserBoundToken already uses for auth_time.
//
// The float64 assertion is not an oversight. Claims arrive through encoding/json via
// jwt.MapClaims, so every JSON number is a float64, exactly as TimeClaim assumes.
// Asserting to int here would reject every well-formed token (#106 decision 15).
//
// Rejects non-integral, negative, and values beyond the range float64 represents
// exactly, since none of those can be a generation counter that started at 0.
func (t JWTToken) IntClaim(claimName string) (int64, bool) {
	raw, ok := t.Claims[claimName]
	if !ok || raw == nil {
		return 0, false
	}

	f64, ok := raw.(float64)
	if !ok {
		return 0, false
	}
	if f64 != math.Trunc(f64) {
		return 0, false
	}
	if f64 < 0 {
		return 0, false
	}
	if f64 > maxSafeFloat64Int {
		return 0, false
	}

	return int64(f64), true
}

func (t JWTToken) HasScope(scope string) bool {
	if t.Claims["scope"] != nil {
		scopesStr, ok := t.Claims["scope"].(string)
		if ok {
			scopesArr := strings.Split(scopesStr, " ")
			for _, v := range scopesArr {
				if v == scope {
					return true
				}
			}
		}
	}
	return false
}

// HasAuthMethod checks an exact amr member on an already verified token.
func (t JWTToken) HasAuthMethod(method string) bool {
	switch methods := t.Claims["amr"].(type) {
	case []any:
		for _, value := range methods {
			if value == method {
				return true
			}
		}
	case []string:
		for _, value := range methods {
			if value == method {
				return true
			}
		}
	}
	return false
}

const AdminVerificationWindow = 30 * time.Minute

// WithinAdminVerificationWindow uses the original authentication instant, including
// after a token refresh. At exactly 30 minutes the proof has expired.
func (t JWTToken) WithinAdminVerificationWindow(now time.Time) bool {
	seconds, ok := t.IntClaim("auth_time")
	age := now.Sub(time.Unix(seconds, 0))
	return ok && age >= 0 && age < AdminVerificationWindow
}
