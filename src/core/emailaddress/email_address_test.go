package emailaddress

import (
	"errors"
	"strings"
	"testing"
)

// addressOfLength builds a well-formed address of exactly n ASCII characters (n >= 70): a
// 64-character local part and a domain of RFC 1123 labels of at most 63 characters ending in .com.
func addressOfLength(n int) string {
	remaining := n - 64 - len("@.com")
	var labels []string
	for remaining > 63 {
		labels = append(labels, strings.Repeat("d", 61))
		remaining -= 62
	}
	labels = append(labels, strings.Repeat("d", remaining), "com")
	return strings.Repeat("a", 64) + "@" + strings.Join(labels, ".")
}

// TestCheckFormat owns the shared email address format rule (#713 decisions 6 and 11): the
// application's local-part checks, a domain of RFC 1123 labels (core/dnslabel), and a final label
// of two or more ASCII letters. Total length (MaxLength = 254) is checked separately by
// CheckLength so callers keep "too long" and "badly formed" as distinct outcomes.
func TestCheckFormat(t *testing.T) {
	label63 := strings.Repeat("a", 62) + "1"
	tld63 := strings.Repeat("a", 63)
	addr255 := addressOfLength(255)
	if len(addr255) != 255 {
		t.Fatalf("addressOfLength(255) has length %d, want 255", len(addr255))
	}

	tests := []struct {
		name        string
		address     string
		wantRefusal string
	}{
		// Accepted addresses.
		{name: "ordinary address", address: "user@example.com"},
		{name: "uppercase letters", address: "User.Name+Tag_1%2-3@Sub-1.Example.COM"},
		{name: "minimal local part and two-letter tld", address: "a@b.co"},
		{name: "all-digit non-final domain label", address: "user@123.com"},
		{name: "inner hyphens in non-final domain label", address: "user@xn--bcher-kva.de"},
		{name: "64-character local part", address: strings.Repeat("a", 64) + "@example.com"},
		{name: "63-character domain label", address: "user@" + label63 + ".com"},
		{name: "63-character final label", address: "user@example." + tld63},
		{name: "255-character well-formed address passes format check", address: addr255},

		// Refused: missing or extra @ / empty halves.
		{name: "empty", address: "", wantRefusal: "it is empty"},
		{name: "no at sign", address: "userexample.com", wantRefusal: "it must contain '@'"},
		{name: "two at signs", address: "a@b@example.com", wantRefusal: "it must contain only one '@'"},
		{name: "empty local part", address: "@example.com", wantRefusal: "it must have text before '@'"},
		{name: "empty domain", address: "user@", wantRefusal: "it must have text after '@'"},

		// Refused: local-part checks.
		{name: "65-character local part", address: strings.Repeat("a", 65) + "@example.com", wantRefusal: "its local part is longer than 64 characters"},
		{name: "space in local part", address: "a b@example.com", wantRefusal: "its local part contains an invalid character"},
		{name: "consecutive dots in local part", address: "a..b@example.com", wantRefusal: "its local part cannot contain consecutive dots"},
		{name: "leading dot in local part", address: ".user@example.com", wantRefusal: "its local part cannot start or end with '.'"},
		{name: "trailing dot in local part", address: "user.@example.com", wantRefusal: "its local part cannot start or end with '.'"},
		{name: "less-than in local part", address: "a<b@example.com", wantRefusal: "its local part contains an invalid character"},
		{name: "greater-than in local part", address: "a>b@example.com", wantRefusal: "its local part contains an invalid character"},
		{name: "non-ASCII in local part", address: "josé@example.com", wantRefusal: "its local part contains an invalid character"},
		{name: "33 two-byte runes in local part refused as invalid character", address: strings.Repeat("é", 33) + "@example.com", wantRefusal: "its local part contains an invalid character"},
		{name: "leading space", address: " user@example.com", wantRefusal: "its local part contains an invalid character"},

		// Refused: domain structure and RFC 1123 labels.
		{name: "single-label domain", address: "admin@localhost", wantRefusal: "its domain must contain '.'"},
		{name: "leading dot in domain", address: "user@.example.com", wantRefusal: "label cannot be empty"},
		{name: "empty first label before tld", address: "user@.com", wantRefusal: "label cannot be empty"},
		{name: "consecutive dots in domain", address: "user@example..com", wantRefusal: "label cannot be empty"},
		{name: "trailing dot in domain", address: "user@example.com.", wantRefusal: "label cannot be empty"},
		{name: "leading hyphen in domain label", address: "user@-example.com", wantRefusal: "label cannot start or end with '-'"},
		{name: "trailing hyphen in domain label", address: "user@example-.com", wantRefusal: "label cannot start or end with '-'"},
		{name: "leading hyphen in subdomain label", address: "user@sub.-example.com", wantRefusal: "label cannot start or end with '-'"},
		{name: "trailing hyphen in subdomain label", address: "user@sub.example-.com", wantRefusal: "label cannot start or end with '-'"},
		{name: "64-character domain label", address: "user@" + label63 + "b.com", wantRefusal: "label too long (max 63 characters)"},
		{name: "64-character final label", address: "user@example." + tld63 + "b", wantRefusal: "label too long (max 63 characters)"},
		{name: "underscore in domain", address: "user@bad_domain.com", wantRefusal: "invalid character '_'"},
		{name: "space in domain", address: "user@bad domain.com", wantRefusal: "invalid character ' '"},
		{name: "non-ASCII in domain", address: "user@exámple.com", wantRefusal: "invalid character 'á'"},
		{name: "trailing newline", address: "user@example.com\n", wantRefusal: "invalid character '\\n'"},

		// Refused: final label must be two or more ASCII letters (decision 6).
		{name: "one-letter tld", address: "user@example.c", wantRefusal: "its domain must end in a label of two or more ASCII letters"},
		{name: "numeric tld", address: "user@host.1", wantRefusal: "its domain must end in a label of two or more ASCII letters"},
		{name: "IPv4 literal as domain", address: "user@10.0.0.5", wantRefusal: "its domain must end in a label of two or more ASCII letters"},
		{name: "alphanumeric tld", address: "user@example.c1", wantRefusal: "its domain must end in a label of two or more ASCII letters"},
		{name: "punycode tld", address: "user@example.xn--p1ai", wantRefusal: "its domain must end in a label of two or more ASCII letters"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckFormat(tc.address)
			if tc.wantRefusal == "" {
				if err != nil {
					t.Fatalf("CheckFormat(%q) = %v, want nil", tc.address, err)
				}
				return
			}
			if err == nil {
				t.Fatalf("CheckFormat(%q) = nil, want error containing %q", tc.address, tc.wantRefusal)
			}
			if !strings.Contains(err.Error(), tc.wantRefusal) {
				t.Errorf("CheckFormat(%q) = %q, want error containing %q", tc.address, err.Error(), tc.wantRefusal)
			}
		})
	}
}

// TestCheckLength owns the 254-character bound (RFC 5321 section 4.5.3.1.3), counted in UTF-16
// code units as inputvalidation.TextLength counts every typed-text bound (#713 decision 11).
func TestCheckLength(t *testing.T) {
	if MaxLength != 254 {
		t.Fatalf("MaxLength = %d, want 254", MaxLength)
	}
	addr254 := addressOfLength(254)
	addr255 := addressOfLength(255)
	if len(addr254) != 254 || len(addr255) != 255 {
		t.Fatalf("fixture lengths = %d, %d; want 254, 255", len(addr254), len(addr255))
	}

	tests := []struct {
		name        string
		address     string
		wantRefusal string
	}{
		{name: "empty", address: ""},
		{name: "ordinary address", address: "user@example.com"},
		{name: "exactly 254 ASCII characters", address: addr254},
		{name: "255 ASCII characters", address: addr255, wantRefusal: "it is 255 characters long, and an email address allows at most 254 characters"},
		{name: "254 UTF-16 code units with an astral rune", address: strings.Repeat("a", 252) + "\U0001F600"},
		{name: "255 UTF-16 code units with an astral rune", address: strings.Repeat("a", 253) + "\U0001F600", wantRefusal: "it is 255 characters long, and an email address allows at most 254 characters"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckLength(tc.address)
			if tc.wantRefusal == "" {
				if err != nil {
					t.Fatalf("CheckLength(%q) = %v, want nil", tc.address, err)
				}
				return
			}
			if err == nil {
				t.Fatalf("CheckLength(%q) = nil, want %q", tc.address, tc.wantRefusal)
			}
			if err.Error() != tc.wantRefusal {
				t.Errorf("CheckLength(%q) = %q, want %q", tc.address, err.Error(), tc.wantRefusal)
			}
		})
	}
}

// TestCheckFormat_DistinguishesDomainLabelFailures pins ErrDomainLabel so callers that check
// format before MaxLength can distinguish newly introduced RFC 1123 domain-label failures from
// pre-existing format failures (#713).
func TestCheckFormat_DistinguishesDomainLabelFailures(t *testing.T) {
	domainLabelOnly := []string{
		"user@.example.com",
		"user@-example.com",
		"user@example-.com",
		"user@" + strings.Repeat("a", 64) + ".com",
		"user@example." + strings.Repeat("a", 64),
		strings.Repeat("a", 64) + "@" + strings.Repeat("b", 186) + ".com",
	}
	for _, addr := range domainLabelOnly {
		err := CheckFormat(addr)
		if !errors.Is(err, ErrDomainLabel) {
			t.Errorf("CheckFormat(%q) = %v, want errors.Is(err, ErrDomainLabel)", addr, err)
		}
	}

	otherFormatErrors := []string{
		"",
		"not-an-address",
		"user@.com",
		"user@example..com",
		"user@example.com.",
		"user@bad_domain.com",
		"user@host.1",
		"user@" + strings.Repeat("b", 250) + ".1",
		strings.Repeat("a", 65) + "@" + strings.Repeat("b", 190) + ".com",
	}
	for _, addr := range otherFormatErrors {
		err := CheckFormat(addr)
		if err == nil {
			t.Errorf("CheckFormat(%q) = nil, want non-nil error", addr)
			continue
		}
		if errors.Is(err, ErrDomainLabel) {
			t.Errorf("CheckFormat(%q) = %v, must not wrap ErrDomainLabel", addr, err)
		}
	}
}
