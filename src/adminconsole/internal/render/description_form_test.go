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
		{"unchanged internal LF submitted as CRLF", "a\nb", "a\r\nb", "a\nb", false},
		{"unchanged internal CRLF submitted as CRLF", "a\r\nb", "a\r\nb", "a\r\nb", false},
		{"unchanged internal lone CR submitted as CRLF", "a\rb", "a\r\nb", "a\rb", false},
		{"removing line break is a real edit", "a\nb", "ab", "ab", true},
		{"multiline edit normalizes CRLF and lone CR to LF with outer trimming", "a\r\nb", "  line 1\r\nline 2\rline 3  ", "line 1\nline 2\nline 3", true},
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

func TestUseMultilineDescription(t *testing.T) {
	assert.False(t, UseMultilineDescription("", ""))
	assert.False(t, UseMultilineDescription("Single line", "Edited single line"))
	assert.True(t, UseMultilineDescription("a\nb", "one line"))
	assert.True(t, UseMultilineDescription("a\r\nb", ""))
	assert.True(t, UseMultilineDescription("a\rb", "ab"))
	assert.True(t, UseMultilineDescription("Single line", "line 1\nline 2"))
	assert.True(t, UseMultilineDescription("Single line", "line 1\rline 2"))
}
