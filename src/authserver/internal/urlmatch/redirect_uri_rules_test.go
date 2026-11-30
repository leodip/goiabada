package urlmatch

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAuthorizationResponseParamNames(t *testing.T) {
	names := AuthorizationResponseParamNames()
	require.Equal(t, []string{"code", "state", "error", "error_description", "iss"}, names)

	// Mutating the returned slice must not affect subsequent calls.
	names[0] = "mutated"
	assert.Equal(t, []string{"code", "state", "error", "error_description", "iss"}, AuthorizationResponseParamNames())
}

// TestCheckRedirectURIRules pins which of the three registration/marker rules (userinfo,
// invalid_syntax, reserved_query_parameter) a URI breaks for each list, and in what order (#712).
func TestCheckRedirectURIRules(t *testing.T) {
	tests := []struct {
		name string
		uri  string
		list RedirectURIList
		want []RedirectURIProblem
	}{
		// Clean URIs.
		{
			name: "clean https redirect URI",
			uri:  "https://app.example/cb?lang=en",
			list: RedirectURIListRedirect,
		},
		{
			name: "clean private-use redirect URI",
			uri:  "com.example.app:/oauth2redirect/example-provider",
			list: RedirectURIListRedirect,
		},
		{
			name: "userinfo on non-http scheme is allowed",
			uri:  "myapp://user:pw@app.example/cb",
			list: RedirectURIListRedirect,
		},
		{
			name: "at-sign in path and query is not userinfo",
			uri:  "https://app.example/user@host/cb?email=a@b.example",
			list: RedirectURIListRedirect,
		},
		{
			name: "non-reserved similar query names on redirect list",
			uri:  "https://app.example/cb?mystate=1&error_uri=https%3A%2F%2Fx&State=2&x=code",
			list: RedirectURIListRedirect,
		},
		{
			name: "sign-out list allows all authorization response parameter names",
			uri:  "https://app.example/bye?code=1&state=fixed&error=e&error_description=d&iss=i",
			list: RedirectURIListPostLogout,
		},

		// Single rule: userinfo.
		{
			name: "https user and password",
			uri:  "https://user:pw@app.example/cb",
			list: RedirectURIListRedirect,
			want: []RedirectURIProblem{{Rule: RedirectURIRuleUserinfo}},
		},
		{
			name: "http userinfo on loopback",
			uri:  "http://user@localhost/cb",
			list: RedirectURIListRedirect,
			want: []RedirectURIProblem{{Rule: RedirectURIRuleUserinfo}},
		},
		{
			name: "empty user name before at-sign counts as userinfo",
			uri:  "https://@app.example/cb",
			list: RedirectURIListRedirect,
			want: []RedirectURIProblem{{Rule: RedirectURIRuleUserinfo}},
		},
		{
			name: "uppercase HTTP scheme with userinfo",
			uri:  "HTTP://user:pw@localhost/cb",
			list: RedirectURIListPostLogout,
			want: []RedirectURIProblem{{Rule: RedirectURIRuleUserinfo}},
		},
		{
			name: "mixed-case HTTPS scheme with empty userinfo",
			uri:  "HttpS://@app.example/cb",
			list: RedirectURIListPostLogout,
			want: []RedirectURIProblem{{Rule: RedirectURIRuleUserinfo}},
		},

		// Single rule: invalid_syntax.
		{
			name: "brackets in path on redirect list",
			uri:  "https://app.example/cb[bad]",
			list: RedirectURIListRedirect,
			want: []RedirectURIProblem{{Rule: RedirectURIRuleInvalidSyntax}},
		},
		{
			name: "non-ASCII on sign-out list",
			uri:  "com.example.app:你好",
			list: RedirectURIListPostLogout,
			want: []RedirectURIProblem{{Rule: RedirectURIRuleInvalidSyntax}},
		},
		{
			name: "fragment carrying reserved name is syntax only, not reserved query",
			uri:  "https://app.example/cb#?state=1",
			list: RedirectURIListRedirect,
			want: []RedirectURIProblem{{Rule: RedirectURIRuleInvalidSyntax}},
		},

		// Single rule: reserved_query_parameter (redirect list only).
		{
			name: "reserved code parameter",
			uri:  "https://app.example/cb?code=1",
			list: RedirectURIListRedirect,
			want: []RedirectURIProblem{{Rule: RedirectURIRuleReservedQueryParameter, Parameter: "code"}},
		},
		{
			name: "reserved state parameter",
			uri:  "https://app.example/cb?lang=en&state=fixed",
			list: RedirectURIListRedirect,
			want: []RedirectURIProblem{{Rule: RedirectURIRuleReservedQueryParameter, Parameter: "state"}},
		},
		{
			name: "reserved error parameter",
			uri:  "https://app.example/cb?error=route&lang=en",
			list: RedirectURIListRedirect,
			want: []RedirectURIProblem{{Rule: RedirectURIRuleReservedQueryParameter, Parameter: "error"}},
		},
		{
			name: "reserved error_description parameter",
			uri:  "https://app.example/cb?error_description=boom",
			list: RedirectURIListRedirect,
			want: []RedirectURIProblem{{Rule: RedirectURIRuleReservedQueryParameter, Parameter: "error_description"}},
		},
		{
			name: "reserved iss parameter",
			uri:  "https://app.example/cb?iss=https%3A%2F%2Fevil.example",
			list: RedirectURIListRedirect,
			want: []RedirectURIProblem{{Rule: RedirectURIRuleReservedQueryParameter, Parameter: "iss"}},
		},
		{
			name: "percent-encoded reserved parameter name is decoded",
			uri:  "https://app.example/cb?%73tate=x",
			list: RedirectURIListRedirect,
			want: []RedirectURIProblem{{Rule: RedirectURIRuleReservedQueryParameter, Parameter: "state"}},
		},
		{
			name: "percent-encoded underscore in error_description",
			uri:  "https://app.example/cb?error%5Fdescription=x",
			list: RedirectURIListRedirect,
			want: []RedirectURIProblem{{Rule: RedirectURIRuleReservedQueryParameter, Parameter: "error_description"}},
		},
		{
			name: "valueless reserved query parameter",
			uri:  "https://app.example/cb?state",
			list: RedirectURIListRedirect,
			want: []RedirectURIProblem{{Rule: RedirectURIRuleReservedQueryParameter, Parameter: "state"}},
		},
		{
			name: "empty-value reserved query parameter",
			uri:  "https://app.example/cb?code=",
			list: RedirectURIListRedirect,
			want: []RedirectURIProblem{{Rule: RedirectURIRuleReservedQueryParameter, Parameter: "code"}},
		},
		{
			name: "multiple reserved parameters reports the first found",
			uri:  "https://app.example/cb?lang=en&state=1&code=2",
			list: RedirectURIListRedirect,
			want: []RedirectURIProblem{{Rule: RedirectURIRuleReservedQueryParameter, Parameter: "state"}},
		},
		{
			name: "reserved parameter after empty field",
			uri:  "https://app.example/cb?&&iss=x",
			list: RedirectURIListRedirect,
			want: []RedirectURIProblem{{Rule: RedirectURIRuleReservedQueryParameter, Parameter: "iss"}},
		},
		{
			name: "reserved parameter on private-use scheme",
			uri:  "com.example.app:/cb?code=1",
			list: RedirectURIListRedirect,
			want: []RedirectURIProblem{{Rule: RedirectURIRuleReservedQueryParameter, Parameter: "code"}},
		},

		// Multiple rules broken, in check order: userinfo, invalid_syntax, reserved_query_parameter.
		{
			name: "userinfo and invalid_syntax",
			uri:  "https://user:pw@app.example/cb[bad]",
			list: RedirectURIListRedirect,
			want: []RedirectURIProblem{
				{Rule: RedirectURIRuleUserinfo},
				{Rule: RedirectURIRuleInvalidSyntax},
			},
		},
		{
			name: "userinfo and reserved_query_parameter",
			uri:  "https://user:pw@app.example/cb?state=y",
			list: RedirectURIListRedirect,
			want: []RedirectURIProblem{
				{Rule: RedirectURIRuleUserinfo},
				{Rule: RedirectURIRuleReservedQueryParameter, Parameter: "state"},
			},
		},
		{
			name: "invalid_syntax and reserved_query_parameter including skipped unparseable field",
			uri:  "https://app.example/cb?%zz=1&%73tate=y",
			list: RedirectURIListRedirect,
			want: []RedirectURIProblem{
				{Rule: RedirectURIRuleInvalidSyntax},
				{Rule: RedirectURIRuleReservedQueryParameter, Parameter: "state"},
			},
		},
		{
			name: "all three rules on redirect list",
			uri:  "https://user:pw@app.example/cb[x]?state=y",
			list: RedirectURIListRedirect,
			want: []RedirectURIProblem{
				{Rule: RedirectURIRuleUserinfo},
				{Rule: RedirectURIRuleInvalidSyntax},
				{Rule: RedirectURIRuleReservedQueryParameter, Parameter: "state"},
			},
		},
		{
			name: "sign-out list reports userinfo and invalid_syntax only, not reserved_query_parameter",
			uri:  "https://user:pw@app.example/cb[x]?state=y",
			list: RedirectURIListPostLogout,
			want: []RedirectURIProblem{
				{Rule: RedirectURIRuleUserinfo},
				{Rule: RedirectURIRuleInvalidSyntax},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, CheckRedirectURIRules(tc.uri, tc.list))
		})
	}
}

func TestHasHTTPUserinfoWithin(t *testing.T) {
	tests := []struct {
		name     string
		raw      string
		maxBytes int
		want     bool
	}{
		{"plain https without userinfo", "https://app.example/cb", 2048, false},
		{"https with userinfo", "https://alice:pw@app.example/cb", 2048, true},
		{"uppercase scheme with userinfo", "HTTPS://alice:pw@app.example/cb", 2048, true},
		{"custom scheme with at-sign", "myapp://alice:pw@host/cb", 2048, false},
		{"at-sign in query only", "https://app.example/cb?email=a@b.example", 2048, false},
		{"overlong ordinary URI closes authority within bound", "https://app.example/" + strings.Repeat("a", 3000), 2048, false},
		{"overlong URI with userinfo inside bound", "https://alice:pw@app.example/" + strings.Repeat("a", 3000), 2048, true},
		{"overlong URI whose password pushes at-sign past 80 bytes", "https://alice:" + strings.Repeat("p", 120) + "@app.example/" + strings.Repeat("a", 3000), 2048, true},
		{"overlong URI whose password pushes at-sign past scan bound", "https://alice:" + strings.Repeat("p", 2100) + "@app.example/cb", 2048, true},
		{"short authority without slash and without at-sign", "https://app.example", 2048, false},
		{"short authority without slash with at-sign", "https://alice:pw@app.example", 2048, true},
		{"non-url overlong string", "not a url " + strings.Repeat("x", 3000), 2048, false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, HasHTTPUserinfoWithin(tc.raw, tc.maxBytes))
		})
	}
}
