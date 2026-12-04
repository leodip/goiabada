package apihandlers

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/recovery"
	"github.com/leodip/goiabada/authserver/internal/urlmatch"
)

// TestRecoveryAdminConsoleURI_MatchesAdminAPINewAddressRules pins decision 7 of #738:
// `recover --register-admin-console-uris` holds each of the console's two addresses to the rules
// the Admin API holds a newly added address to on its own list, where "accepted" means accepted
// and stored unchanged (the Admin API trims leading/trailing whitespace before storing, while the
// recovery command registers byte for byte and refuses values trimming would change).
//
// Each row states independent expected outcomes for both lists and verifies that recovery and the
// Admin API's normalizeURIList agree with the table and with each other.
func TestRecoveryAdminConsoleURI_MatchesAdminAPINewAddressRules(t *testing.T) {
	atMaxBytes := "https://admin.example.com/" + strings.Repeat("a", record.RedirectURIMaxBytes-len("https://admin.example.com/"))
	pastMaxBytes := atMaxBytes + "a"

	cases := []struct {
		name           string
		uri            string
		wantRedirect   bool
		wantPostLogout bool
	}{
		{
			name:           "valid https base URL",
			uri:            "https://admin.example.com",
			wantRedirect:   true,
			wantPostLogout: true,
		},
		{
			name:           "valid https callback URL",
			uri:            "https://admin.example.com/auth/callback",
			wantRedirect:   true,
			wantPostLogout: true,
		},
		{
			name:           "valid https with port and subpath",
			uri:            "https://admin.example.com:8443/console/auth/callback",
			wantRedirect:   true,
			wantPostLogout: true,
		},
		{
			name:           "loopback http localhost",
			uri:            "http://localhost:9091/auth/callback",
			wantRedirect:   true,
			wantPostLogout: true,
		},
		{
			name:           "loopback http 127.0.0.1",
			uri:            "http://127.0.0.1:9091",
			wantRedirect:   true,
			wantPostLogout: true,
		},
		{
			name:           "loopback http IPv6 ::1",
			uri:            "http://[::1]:9091",
			wantRedirect:   true,
			wantPostLogout: true,
		},
		{
			name:           "loopback http expanded IPv6 ::1",
			uri:            "http://[0:0:0:0:0:0:0:1]:9091/auth/callback",
			wantRedirect:   true,
			wantPostLogout: true,
		},
		{
			name:           "plain http off loopback",
			uri:            "http://admin.example.com",
			wantRedirect:   false,
			wantPostLogout: false,
		},
		{
			name:           "uppercase HTTP off loopback",
			uri:            "HTTP://admin.example.com/auth/callback",
			wantRedirect:   false,
			wantPostLogout: false,
		},
		{
			name:           "plain http on localhost-prefixed host",
			uri:            "http://localhost.attacker.example/auth/callback",
			wantRedirect:   false,
			wantPostLogout: false,
		},
		{
			name:           "plain http on 127.0.0.2",
			uri:            "http://127.0.0.2:9091",
			wantRedirect:   false,
			wantPostLogout: false,
		},
		{
			name:           "userinfo with username and password",
			uri:            "https://alice:secret@admin.example.com/auth/callback",
			wantRedirect:   false,
			wantPostLogout: false,
		},
		{
			name:           "userinfo on loopback http",
			uri:            "http://alice@localhost:9091",
			wantRedirect:   false,
			wantPostLogout: false,
		},
		{
			name:           "empty userinfo before at-sign",
			uri:            "https://@admin.example.com",
			wantRedirect:   false,
			wantPostLogout: false,
		},
		{
			name:           "fragment",
			uri:            "https://admin.example.com/auth/callback#frag",
			wantRedirect:   false,
			wantPostLogout: false,
		},
		{
			name:           "empty trailing fragment",
			uri:            "https://admin.example.com#",
			wantRedirect:   false,
			wantPostLogout: false,
		},
		{
			name:           "cannot be parsed (missing scheme before colon)",
			uri:            "://admin.example.com",
			wantRedirect:   false,
			wantPostLogout: false,
		},
		{
			name:           "cannot be parsed (control char and password)",
			uri:            "https://alice:secret@admin.example.com/\x7f",
			wantRedirect:   false,
			wantPostLogout: false,
		},
		{
			name:           "scheme-relative URI",
			uri:            "//admin.example.com/auth/callback",
			wantRedirect:   false,
			wantPostLogout: false,
		},
		{
			name:           "relative path",
			uri:            "/auth/callback",
			wantRedirect:   false,
			wantPostLogout: false,
		},
		{
			name:           "hostless https URI",
			uri:            "https:///admin.example.com",
			wantRedirect:   false,
			wantPostLogout: false,
		},
		{
			name:           "reserved query parameter code",
			uri:            "https://admin.example.com/auth/callback?code=1",
			wantRedirect:   false,
			wantPostLogout: true,
		},
		{
			name:           "reserved query parameter state",
			uri:            "https://admin.example.com/auth/callback?state=1",
			wantRedirect:   false,
			wantPostLogout: true,
		},
		{
			name:           "reserved query parameter error",
			uri:            "https://admin.example.com/auth/callback?error=1",
			wantRedirect:   false,
			wantPostLogout: true,
		},
		{
			name:           "reserved query parameter error_description",
			uri:            "https://admin.example.com/auth/callback?error_description=1",
			wantRedirect:   false,
			wantPostLogout: true,
		},
		{
			name:           "reserved query parameter iss",
			uri:            "https://admin.example.com/auth/callback?iss=1",
			wantRedirect:   false,
			wantPostLogout: true,
		},
		{
			name:           "non-reserved query parameter",
			uri:            "https://admin.example.com/auth/callback?tenant=acme",
			wantRedirect:   true,
			wantPostLogout: true,
		},
		{
			name:           "non-RFC 3986 syntax (unencoded bracket in path)",
			uri:            "https://admin.example.com/[",
			wantRedirect:   false,
			wantPostLogout: false,
		},
		{
			name:           "non-RFC 3986 syntax (unencoded non-ASCII)",
			uri:            "https://admin.example.com/café",
			wantRedirect:   false,
			wantPostLogout: false,
		},
		{
			name:           "at 2048-byte limit",
			uri:            atMaxBytes,
			wantRedirect:   true,
			wantPostLogout: true,
		},
		{
			name:           "past 2048-byte limit",
			uri:            pastMaxBytes,
			wantRedirect:   false,
			wantPostLogout: false,
		},
		{
			name:           "empty string",
			uri:            "",
			wantRedirect:   false,
			wantPostLogout: false,
		},
		{
			name:           "whitespace only",
			uri:            "   ",
			wantRedirect:   false,
			wantPostLogout: false,
		},
		{
			name:           "leading space",
			uri:            " https://admin.example.com",
			wantRedirect:   false,
			wantPostLogout: false,
		},
		{
			name:           "trailing space",
			uri:            "https://admin.example.com ",
			wantRedirect:   false,
			wantPostLogout: false,
		},
		{
			name:           "trailing non-breaking space",
			uri:            "https://admin.example.com\u00a0",
			wantRedirect:   false,
			wantPostLogout: false,
		},
	}

	lists := []struct {
		name     string
		list     urlmatch.RedirectURIList
		refusals uriListRefusals
		want     func(wantRedirect, wantPostLogout bool) bool
	}{
		{
			name:     "redirect_uri",
			list:     urlmatch.RedirectURIListRedirect,
			refusals: redirectURIRefusals,
			want:     func(r, _ bool) bool { return r },
		},
		{
			name:     "post_logout_redirect_uri",
			list:     urlmatch.RedirectURIListPostLogout,
			refusals: postLogoutRedirectURIRefusals,
			want:     func(_, p bool) bool { return p },
		},
	}

	for _, tc := range cases {
		for _, l := range lists {
			t.Run(tc.name+"/"+l.name, func(t *testing.T) {
				wantAccept := l.want(tc.wantRedirect, tc.wantPostLogout)

				normalized, _, apiErr := normalizeURIList([]string{tc.uri}, []string{}, l.list, l.refusals)
				apiAcceptedUnchanged := apiErr == nil && len(normalized) == 1 && normalized[0] == tc.uri

				recoveryErr := recovery.CheckAdminConsoleURI(tc.uri, l.list)
				recoveryAccepted := recoveryErr == nil

				assert.Equal(t, wantAccept, apiAcceptedUnchanged,
					"Admin API new-address unchanged acceptance for %q (err=%v, normalized=%v)", tc.uri, apiErr, normalized)
				assert.Equal(t, wantAccept, recoveryAccepted,
					"recovery CheckAdminConsoleURI acceptance for %q (err=%v)", tc.uri, recoveryErr)
				assert.Equal(t, apiAcceptedUnchanged, recoveryAccepted,
					"recovery and Admin API disagreed on %q", tc.uri)
			})
		}
	}
}
