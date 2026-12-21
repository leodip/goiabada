package urlmatch

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestIsLocalAccountPath(t *testing.T) {
	cases := []struct {
		name string
		path string
		want bool
	}{
		{name: "account root", path: "/account", want: true},
		{name: "account subpath with query", path: "/account/password?flow=abc", want: true},
		{name: "empty path", path: "", want: false},
		{name: "header injection CRLF", path: "/account/password\r\nX: 1", want: false},
		{name: "absolute URL with scheme and host", path: "https://evil.example/account", want: false},
		{name: "protocol-relative URL", path: "//evil.example/account", want: false},
		{name: "triple slash path", path: "///account", want: false},
		{name: "sibling prefix /account-evil", path: "/account-evil", want: false},
		{name: "non-account local path", path: "/auth/authorize", want: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, IsLocalAccountPath(tc.path))
		})
	}
}
