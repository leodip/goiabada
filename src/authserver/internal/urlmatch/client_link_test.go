package urlmatch

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestParseClientLink(t *testing.T) {
	tests := []struct {
		name string
		uri  string
		want bool
	}{
		{"http link", "http://app.example", true},
		{"https link with a query and fragment", "https://app.example/legal?doc=privacy#section-2", true},
		{"uppercase scheme", "HTTPS://app.example/legal", true},
		{"fragment without a path", "https://app.example#privacy", true},
		{"slash and question mark in fragment", "https://app.example/#section/2?x", true},
		{"empty fragment", "https://app.example/legal#", true},
		{"IPv6 host", "http://[::1]:8080/legal", true},
		{"percent-encoded path", "https://app.example/a%20b", true},

		{"userinfo", "https://user:pw@app.example/legal", false},
		{"empty userinfo", "https://@app.example/legal", false},
		{"missing host", "https:///legal", false},
		{"opaque URI", "https:legal", false},
		{"relative reference", "/legal", false},
		{"non-http scheme", "ftp://app.example/legal", false},
		{"brackets in path", "https://app.example/legal[1]", false},
		{"braces in path", "https://app.example/legal{1}", false},
		{"space in path", "https://app.example/a b", false},
		{"non-ASCII path", "https://app.example/privacidadé", false},
		{"bad percent escape", "https://app.example/legal%zz", false},
		{"bad query escape", "https://app.example/legal?doc=%zz", false},
		{"bad fragment escape", "https://app.example/legal#section%zz", false},
		{"space in fragment", "https://app.example/legal#section 2", false},
		{"second fragment delimiter", "https://app.example/legal#one#two", false},
		{"non-ASCII host", "https://bücher.example/legal", false},
		{"invalid port", "https://app.example:abc/legal", false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, ParseClientLink(tc.uri) != nil)
		})
	}
}
