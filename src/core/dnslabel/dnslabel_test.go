package dnslabel

import (
	"strings"
	"testing"
)

// TestCheck owns the shared RFC 1123 section 2.1 host name label rule (#713 decision 7): 1 to 63
// ASCII letters, digits and hyphens, starting and ending with a letter or digit.
func TestCheck(t *testing.T) {
	const (
		wantEmpty   = "label cannot be empty"
		wantTooLong = "label too long (max 63 characters)"
		wantHyphen  = "label cannot start or end with '-'"
	)
	label63 := strings.Repeat("a", 62) + "1"

	tests := []struct {
		name        string
		label       string
		wantRefusal string
	}{
		// Accepted: RFC 1123 section 2.1 relaxes RFC 952 to allow digits at either end.
		{name: "single lowercase letter", label: "a"},
		{name: "single uppercase letter", label: "Z"},
		{name: "single digit", label: "0"},
		{name: "mixed letters and digits", label: "Mail1"},
		{name: "leading digit", label: "1mail"},
		{name: "all digits", label: "123"},
		{name: "inner hyphen", label: "auth-1"},
		{name: "consecutive inner hyphens", label: "xn--bcher-kva"},
		{name: "63 characters", label: label63},

		// Refused: length bounds.
		{name: "empty", label: "", wantRefusal: wantEmpty},
		{name: "64 characters", label: label63 + "b", wantRefusal: wantTooLong},

		// Refused: leading or trailing hyphen.
		{name: "lone hyphen", label: "-", wantRefusal: wantHyphen},
		{name: "leading hyphen", label: "-bad", wantRefusal: wantHyphen},
		{name: "trailing hyphen", label: "bad-", wantRefusal: wantHyphen},
		{name: "leading and trailing hyphen", label: "-bad-", wantRefusal: wantHyphen},
		{name: "digit with trailing hyphen", label: "1-", wantRefusal: wantHyphen},

		// Refused: characters outside ASCII letters, digits and hyphens.
		{name: "dot", label: "a.b", wantRefusal: "invalid character '.' (only a-z, A-Z, 0-9, '-' allowed)"},
		{name: "underscore", label: "auth_1", wantRefusal: "invalid character '_' (only a-z, A-Z, 0-9, '-' allowed)"},
		{name: "space", label: "a b", wantRefusal: "invalid character ' ' (only a-z, A-Z, 0-9, '-' allowed)"},
		{name: "open bracket", label: "[", wantRefusal: "invalid character '[' (only a-z, A-Z, 0-9, '-' allowed)"},
		{name: "non-ASCII letter", label: "bré", wantRefusal: "invalid character 'é' (only a-z, A-Z, 0-9, '-' allowed)"},
		{name: "invalid UTF-8 byte", label: "\xff", wantRefusal: "invalid character '\ufffd' (only a-z, A-Z, 0-9, '-' allowed)"},
		{name: "NUL byte", label: "a\x00b", wantRefusal: "invalid character '\\x00' (only a-z, A-Z, 0-9, '-' allowed)"},
		{name: "slash", label: "a/b", wantRefusal: "invalid character '/' (only a-z, A-Z, 0-9, '-' allowed)"},
		{name: "colon", label: "a:b", wantRefusal: "invalid character ':' (only a-z, A-Z, 0-9, '-' allowed)"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := Check(tc.label)
			if tc.wantRefusal == "" {
				if err != nil {
					t.Fatalf("Check(%q) = %v, want nil", tc.label, err)
				}
				return
			}
			if err == nil {
				t.Fatalf("Check(%q) = nil, want %q", tc.label, tc.wantRefusal)
			}
			if err.Error() != tc.wantRefusal {
				t.Errorf("Check(%q) = %q, want %q", tc.label, err.Error(), tc.wantRefusal)
			}
		})
	}
}
