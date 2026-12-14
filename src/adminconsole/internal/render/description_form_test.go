package render

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestResolveSubmittedDescription(t *testing.T) {
	hundredLF := strings.Repeat("a", 98) + "\nb"
	hundredCRLF := strings.Repeat("a", 98) + "\r\nb"

	cases := []struct {
		name        string
		original    string
		submitted   string
		wantValue   string
		wantChanged bool
	}{
		{"unchanged single line", "Billing API", "Billing API", "Billing API", false},
		{"unchanged empty creation", "", "", "", false},
		{"creation normalizes CRLF and trims outer whitespace", "", "  line 1\r\n\r\n  line 2  ", "line 1\n\n  line 2", true},
		{"unchanged internal LF submitted as CRLF", "a\nb", "a\r\nb", "a\nb", false},
		{"unchanged internal CRLF submitted as CRLF", "a\r\nb", "a\r\nb", "a\r\nb", false},
		{"unchanged internal lone CR submitted as CRLF", "a\rb", "a\r\nb", "a\rb", false},
		{"unchanged mixed LF CRLF lone CR submitted as CRLF", "a\nb\r\nc\rd", "a\r\nb\r\nc\r\nd", "a\nb\r\nc\rd", false},
		{"unchanged outer spaces and blank lines submitted as CRLF", "\n  a\r\nb  \n", "\r\n  a\r\nb  \r\n", "\n  a\r\nb  \n", false},
		{"removing outer whitespace is a real edit", "  a\nb  ", "a\r\nb", "a\nb", true},
		{"removing line break is a real edit", "a\nb", "ab", "ab", true},
		{"multiline edit normalizes CRLF and lone CR to LF with outer trimming and keeps internal spaces and blank lines", "a\r\nb", "  line 1\r\n\r\n  line 2\rline 3  ", "line 1\n\n  line 2\nline 3", true},
		{"LF-CR pair normalizes to two LFs", "old", "a\n\rb", "a\n\nb", true},
		{"clearing multiline description", "a\nb", "", "", true},
		{"whitespace-only clears to empty", "a\nb", " \r\n ", "", true},
		{"100-unit LF edit submitted as 101-unit CRLF normalizes to 100-unit LF", "a\nb", hundredCRLF, hundredLF, true},
		{"unchanged 100-unit LF submitted as 101-unit CRLF preserves original", hundredLF, hundredCRLF, hundredLF, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotValue, gotChanged := ResolveSubmittedDescription(tc.original, tc.submitted)
			assert.Equal(t, tc.wantValue, gotValue)
			assert.Equal(t, tc.wantChanged, gotChanged)
		})
	}
}
