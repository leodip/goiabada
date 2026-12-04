// Package emailaddress holds the shared email address format rule (CheckFormat) and the
// 254-character bound (MaxLength, CheckLength). The auth server's account email validator, its
// first-start check of GOIABADA_ADMIN_EMAIL and the setup wizard all call it so they cannot
// disagree on which email addresses are accepted (#713 decisions 5, 6 and 11).
//
// It is a package of its own, importing nothing beyond core/errs, core/dnslabel and the standard
// library, for core/adminpassword's reason: the setup wizard calls it and links whatever this
// package imports. core/guard's imports_only_lint_test.go holds it to that, from there and not
// from a test here, for the reason core/adminpassword's doc gives (#500).
package emailaddress

import (
	"errors"
	"strings"
	"unicode/utf16"

	"github.com/leodip/goiabada/core/dnslabel"
	"github.com/leodip/goiabada/core/errs"
)

// ErrDomainLabel is returned (wrapped) by CheckFormat when an address satisfies every other
// format condition (valid local part, allowed domain characters, no consecutive dots, non-empty
// text before the final dot, and a final label of two or more ASCII letters) and fails only the
// RFC 1123 domain-label rule (an empty leading label before a multi-label domain, a label
// starting or ending with '-', or a label longer than 63 characters). Callers that enforce
// MaxLength after CheckFormat can check errors.Is(err, ErrDomainLabel) so an overlong address
// that previously reached their length refusal keeps that caller's length error code (#713).
var ErrDomainLabel = errors.New("its domain has an invalid label")

// MaxLength is the longest email address SMTP can carry, in characters: RFC 5321 section
// 4.5.3.1.3 bounds a path at 256 octets, its angle brackets included (#632, #713 decision 11).
// It is defined beside CheckFormat as a bound of its own so callers keep "too long" and
// "badly formed" as separate outcomes.
const MaxLength = 254

// maxLocalPartLength is the longest part of an address before the @, in characters: RFC 5321
// section 4.5.3.1.1 caps it at 64 octets, and a compliant server will not deliver to a longer one.
// The format rule admits ASCII alone, so octets and characters are the same count (#632).
const maxLocalPartLength = 64

// CheckFormat reports why address does not satisfy the shared email format rule, or nil when it
// does (#713 decisions 6 and 11): today's local-part checks (1 to 64 ASCII characters from
// a-z, A-Z, 0-9, '.', '_', '%', '+', '-', no leading or trailing '.', no consecutive dots),
// a single '@', a domain of at least two labels where every label passes core/dnslabel.Check
// (RFC 1123 section 2.1), and a final label of two or more ASCII letters.
//
// CheckFormat does not check MaxLength; callers check total length separately via CheckLength or
// MaxLength so "too long" and "badly formed" remain distinct outcomes. Refusals name no variable,
// flag or field and do not quote the address.
func CheckFormat(address string) error {
	if address == "" {
		return errs.New("it is empty")
	}
	localPart, domain, hasAt := strings.Cut(address, "@")
	if !hasAt {
		return errs.New("it must contain '@'")
	}
	if strings.Contains(domain, "@") {
		return errs.New("it must contain only one '@'")
	}
	if localPart == "" {
		return errs.New("it must have text before '@'")
	}
	if domain == "" {
		return errs.New("it must have text after '@'")
	}
	if err := checkLocalPart(localPart); err != nil {
		return err
	}
	return checkDomain(domain)
}

// CheckLength reports why address exceeds MaxLength, counted in UTF-16 code units (the unit
// inputvalidation.TextLength counts every bound on typed text in), or nil when it does not
// (#713 decision 11). Refusals name no variable, flag or field and do not quote the address.
func CheckLength(address string) error {
	n := 0
	for _, r := range address {
		n += utf16.RuneLen(r)
	}
	if n > MaxLength {
		return errs.Errorf("it is %d characters long, and an email address allows at most %d characters", n, MaxLength)
	}
	return nil
}

func checkLocalPart(localPart string) error {
	for i := 0; i < len(localPart); i++ {
		if !isLocalPartByte(localPart[i]) {
			return errs.New("its local part contains an invalid character (only a-z, A-Z, 0-9, '.', '_', '%', '+', '-' allowed)")
		}
	}
	if len(localPart) > maxLocalPartLength {
		return errs.Errorf("its local part is longer than %d characters", maxLocalPartLength)
	}
	if localPart[0] == '.' || localPart[len(localPart)-1] == '.' {
		return errs.New("its local part cannot start or end with '.'")
	}
	if strings.Contains(localPart, "..") {
		return errs.New("its local part cannot contain consecutive dots")
	}
	return nil
}

func checkDomain(domain string) error {
	for _, r := range domain {
		if !isDomainRune(r) {
			return errs.Errorf("its domain has an invalid label: invalid character %q (only a-z, A-Z, 0-9, '.', '-' allowed)", r)
		}
	}
	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return errs.New("its domain must contain '.'")
	}
	if strings.Contains(domain, "..") {
		return errs.New("its domain has an invalid label: label cannot be empty")
	}
	if len(labels) == 2 && labels[0] == "" {
		return errs.New("its domain has an invalid label: label cannot be empty")
	}
	last := labels[len(labels)-1]
	if last == "" {
		return errs.New("its domain has an invalid label: label cannot be empty")
	}
	if len(last) < 2 || !isASCIILetters(last) {
		return errs.New("its domain must end in a label of two or more ASCII letters")
	}
	for _, label := range labels {
		if err := dnslabel.Check(label); err != nil {
			return errs.Errorf("%w: %w", ErrDomainLabel, err)
		}
	}
	return nil
}

func isDomainRune(r rune) bool {
	return (r >= 'a' && r <= 'z') ||
		(r >= 'A' && r <= 'Z') ||
		(r >= '0' && r <= '9') ||
		r == '.' || r == '-'
}

func isLocalPartByte(b byte) bool {
	return (b >= 'a' && b <= 'z') ||
		(b >= 'A' && b <= 'Z') ||
		(b >= '0' && b <= '9') ||
		b == '.' || b == '_' || b == '%' || b == '+' || b == '-'
}

func isASCIILetters(s string) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if (b < 'a' || b > 'z') && (b < 'A' || b > 'Z') {
			return false
		}
	}
	return true
}
