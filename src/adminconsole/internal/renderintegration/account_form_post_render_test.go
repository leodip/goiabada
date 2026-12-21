package renderintegration

import (
	"io/fs"
	"regexp"
	"strings"
	"testing"

	"github.com/leodip/goiabada/adminconsole/web"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The two form-post relay pages (account-card launch #1277 and logout #350 decision 2) through the
// real layout: each carries id_token_hint in a POST request body rather than in a top-level URL
// where it would reach browser history and proxy access logs, auto-submits via form-post.js, and
// provides a plain submit button for browsers without JavaScript.
func TestRender_AccountFormPostTemplates(t *testing.T) {
	// Hosts deliberately do not start with "auth." or "account.": rawKeyRe in helpers_test.go
	// treats those prefixes followed by dotted segments as leaked catalog keys.
	const hint = "eyJhbGciOiJSUzI1NiJ9.e30.sig"

	cases := []struct {
		name     string
		template string
		endpoint string
		params   map[string]string
	}{
		{
			name:     "account launch",
			template: "/account_launch_form_post.html",
			endpoint: "https://op.example.com/account/launch",
			params: map[string]string{
				"id_token_hint": hint,
				"client_id":     "admin-console-client",
				"card":          "profile",
				"return_uri":    "https://console.example.com/",
				"state":         "launch-state",
			},
		},
		{
			name:     "account logout",
			template: "/account_logout_form_post.html",
			endpoint: "https://op.example.com/auth/logout",
			params: map[string]string{
				"id_token_hint":            hint,
				"post_logout_redirect_uri": "https://console.example.com/",
				"state":                    "a-state",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := renderWithLayout(t, "/layouts/no_menu_layout.html", tc.template,
				map[string]interface{}{"endpoint": tc.endpoint, "params": tc.params})

			assert.Equal(t, 1, strings.Count(out, "<form "), "exactly one form, so document.forms is unambiguous")
			assert.Regexp(t, `<form\b[^>]*\bmethod="post"[^>]*\baction="`+regexp.QuoteMeta(tc.endpoint)+`"[^>]*\bdata-auto-submit>`, out,
				"the form must POST directly to the endpoint with data-auto-submit")

			for name, value := range tc.params {
				assert.Containsf(t, out, `<input type="hidden" name="`+name+`" value="`+value+`">`,
					"%s must reach the form as a hidden input", name)
			}

			// The hint reaches the page exactly once, in its hidden input. A second occurrence
			// would put it in a URL (action, link, or script), which is the leak POST binding closes.
			assert.Equal(t, 1, strings.Count(out, hint),
				"id_token_hint must appear only once in the document, never in action or a query string")
			assert.NotContains(t, out, tc.endpoint+"?", "nothing may turn the endpoint into a query string")

			assert.Contains(t, out, `<script src="/static/form-post.js?v=`, "the page loads the script that submits it")
			assert.Regexp(t, `(?s)<button class="[^"]*" type="submit">[^<]+</button>\s*</form>`, out,
				"a browser without JavaScript still needs a plain submit button")
		})
	}

	script, err := fs.ReadFile(web.StaticFS(), "form-post.js")
	require.NoError(t, err)
	assert.Contains(t, string(script), `document.querySelectorAll("form[data-auto-submit]")`)
	assert.Contains(t, string(script), `form.submit();`)
}
