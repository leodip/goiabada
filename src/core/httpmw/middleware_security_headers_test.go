package httpmw

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestSecurityHeaders pins every baseline header SecurityHeaders emits for both plain HTTP and
// HTTPS responses.
//
// Referrer-Policy is same-origin rather than no-referrer: under no-referrer browsers send
// "Origin: null" on form POSTs, which fails CSRF origin checks on browsers predating
// Sec-Fetch-Site, while same-origin still keeps authorization codes and state values out of
// cross-origin Referer headers.
//
// Content-Security-Policy restricts scripts, styles, fonts and images to 'self' (plus data: for
// built-in icons, QR codes and the cropper) and blocks objects, base-uri and framing (#518, #816),
// without setting default-src, connect-src, frame-src or form-action.
func TestSecurityHeaders(t *testing.T) {
	tests := []struct {
		name   string
		secure bool
		want   map[string]string
	}{
		{
			name:   "insecure omits HSTS",
			secure: false,
			want: map[string]string{
				"X-Frame-Options":           "DENY",
				"Content-Security-Policy":   "script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
				"X-Content-Type-Options":    "nosniff",
				"Referrer-Policy":           "same-origin",
				"Strict-Transport-Security": "",
			},
		},
		{
			name:   "secure includes HSTS",
			secure: true,
			want: map[string]string{
				"X-Frame-Options":           "DENY",
				"Content-Security-Policy":   "script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
				"X-Content-Type-Options":    "nosniff",
				"Referrer-Policy":           "same-origin",
				"Strict-Transport-Security": "max-age=31536000; includeSubDomains",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			called := false
			handler := SecurityHeaders(tt.secure)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				called = true
				w.WriteHeader(http.StatusOK)
			}))

			req := httptest.NewRequest(http.MethodGet, "/", nil)
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			if !called {
				t.Fatal("expected next handler to be called")
			}

			for header, want := range tt.want {
				if got := rr.Header().Get(header); got != want {
					t.Errorf("header %q = %q, want %q", header, got, want)
				}
			}
		})
	}
}

// TestSecurityHeaders_ScriptPolicyRunsOnlyTheServersOwnScriptFiles says why the
// Content-Security-Policy is what it is, so that relaxing it fails with a reason rather than
// a string mismatch in the table above (#518).
//
// script-src is exactly 'self': a browser runs the script files this origin serves and
// nothing else, so markup that reaches a page through a missed sink cannot run an inline
// <script>, an on… attribute, a javascript: URL or eval (CSP
// Level 3 §6.1.10). Every built-in page keeps its scripts in static files (#617),
// and this policy itself refuses any inline script in the browser, so nothing needs more:
//
//   - 'unsafe-inline' and 'unsafe-eval' switch the protection off for what it exists to stop.
//   - A nonce or a hash marks an inline script as allowed, and there is none to mark; a
//     nonce would also need per-request state threaded through every layout, for nothing
//     'self' refuses that a page needs.
//   - 'strict-dynamic' trusts whatever an allowed script loads, and makes a browser ignore
//     'self' altogether.
//   - A scheme (https:, data:, blob:), a host or a wildcard allows scripts from elsewhere;
//     every script both servers load is a same-origin /static/ file, vendored ones included.
//
// object-src is 'none' because, with no default-src sent, a policy without it leaves
// <object> and <embed> unrestricted (§6.1.9). base-uri is 'none' because an injected <base
// href> would move every relative form action, the password form's /auth/pwd among them, to
// another origin, which script-src does not stop (§6.3.1); no page uses a <base>, so one that
// reaches a page is refused visibly rather than allowed for the same origin.
// frame-ancestors 'none' is the clickjacking protection the header carried before.
func TestSecurityHeaders_ScriptPolicyRunsOnlyTheServersOwnScriptFiles(t *testing.T) {
	for _, secure := range []bool{false, true} {
		handler := SecurityHeaders(secure)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))

		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/auth/pwd", nil))

		if got := rr.Header().Values("Content-Security-Policy"); len(got) != 1 {
			t.Fatalf("Content-Security-Policy sent %d times (secure=%v), want once: a browser "+
				"enforces every policy it receives, so a second one can only tighten the first, "+
				"and the value under test here would no longer be the whole policy", len(got), secure)
		}
		if got := rr.Header().Get("Content-Security-Policy-Report-Only"); got != "" {
			t.Errorf("Content-Security-Policy-Report-Only is %q (secure=%v); a report-only policy "+
				"enforces nothing, and the policy is enforced from the release that ships it", got, secure)
		}

		directives := map[string][]string{}
		for _, directive := range strings.Split(rr.Header().Get("Content-Security-Policy"), ";") {
			fields := strings.Fields(directive)
			if len(fields) == 0 {
				continue
			}
			name := strings.ToLower(fields[0])
			if _, seen := directives[name]; seen {
				t.Errorf("directive %s appears twice (secure=%v); a browser ignores the second, "+
					"so what it says is not what is enforced", name, secure)
				continue
			}
			directives[name] = fields[1:]
		}

		scriptSrc, ok := directives["script-src"]
		if !ok {
			t.Fatalf("the policy has no script-src (secure=%v), so a browser runs any inline "+
				"script, on… attribute or javascript: URL that reaches a page", secure)
		}
		for _, source := range scriptSrc {
			lower := strings.ToLower(source)
			switch {
			case lower == "'unsafe-inline'", lower == "'unsafe-eval'", lower == "'unsafe-hashes'",
				lower == "'wasm-unsafe-eval'":
				t.Errorf("script-src carries %s (secure=%v), which lets the inline code or eval "+
					"the policy exists to refuse run again", source, secure)
			case strings.HasPrefix(lower, "'nonce-"), strings.HasPrefix(lower, "'sha"):
				t.Errorf("script-src carries %s (secure=%v); no page has an inline script to "+
					"mark, so a nonce or a hash only opens a way to run one", source, secure)
			case lower == "'strict-dynamic'":
				t.Errorf("script-src carries 'strict-dynamic' (secure=%v), which makes a browser "+
					"ignore 'self' and trust whatever an allowed script loads", secure)
			case strings.Contains(lower, "*"), strings.HasSuffix(lower, ":"):
				t.Errorf("script-src carries %s (secure=%v), a wildcard or a scheme that allows "+
					"scripts from other origins; every script the servers load is their own "+
					"/static/ file", source, secure)
			}
		}
		if len(scriptSrc) != 1 || scriptSrc[0] != "'self'" {
			t.Errorf("script-src is %q (secure=%v), want exactly 'self': only the script files "+
				"the server itself serves", strings.Join(scriptSrc, " "), secure)
		}

		for _, name := range []string{"object-src", "base-uri", "frame-ancestors"} {
			if got := directives[name]; len(got) != 1 || got[0] != "'none'" {
				t.Errorf("%s is %q (secure=%v), want 'none'", name, strings.Join(got, " "), secure)
			}
		}
	}
}

// TestSetContentSecurityPolicy_WidensScriptSrcForOneResponse is the way a handler admits another
// script origin on its own response (#642 decision 9): script-src gains the origin beside 'self',
// every other directive stays as SecurityHeaders sends it, the policy is still sent once, and the
// next response the same middleware answers carries the policy unwidened.
func TestSetContentSecurityPolicy_WidensScriptSrcForOneResponse(t *testing.T) {
	const widened = "script-src 'self' https://challenges.cloudflare.com; style-src 'self'; img-src 'self' data:; font-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
	const unwidened = "script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"

	handler := SecurityHeaders(true)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/widened" {
			SetContentSecurityPolicy(w.Header(), nil, "https://challenges.cloudflare.com")
		}
		w.WriteHeader(http.StatusOK)
	}))

	for _, tt := range []struct{ path, want string }{
		{"/widened", widened},
		{"/plain", unwidened},
		{"/widened", widened},
		{"/plain", unwidened},
	} {
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, tt.path, nil))

		if got := rr.Header().Values("Content-Security-Policy"); len(got) != 1 || got[0] != tt.want {
			t.Errorf("GET %s: Content-Security-Policy = %q, want once %q", tt.path, got, tt.want)
		}
	}
}

// TestSecurityHeaders_AssetOriginsAreAdmittedToStylesImagesAndFonts is the console's policy (#816
// decision 5): the auth server's origin, which serves the brand's stylesheets, logo, favicon,
// background and font, the client logos and the user pictures the console's pages draw, is admitted
// to style-src, img-src and font-src beside 'self', and to nothing else. script-src stays 'self':
// the console runs no script of the auth server's.
func TestSecurityHeaders_AssetOriginsAreAdmittedToStylesImagesAndFonts(t *testing.T) {
	const want = "script-src 'self'; style-src 'self' https://auth.example:8443; " +
		"img-src 'self' data: https://auth.example:8443; font-src 'self' https://auth.example:8443; " +
		"object-src 'none'; base-uri 'none'; frame-ancestors 'none'"

	handler := SecurityHeaders(true, "https://auth.example:8443")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	for range 2 {
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/account/profile", nil))

		if got := rr.Header().Values("Content-Security-Policy"); len(got) != 1 || got[0] != want {
			t.Errorf("Content-Security-Policy = %q, want once %q", got, want)
		}
	}
}

// TestSetContentSecurityPolicy_KeepsTheAssetOriginsWhenItWidensScriptSrc: a handler that widens
// script-src on a server that admits another origin's assets passes those origins too, and the
// widened policy keeps them where SecurityHeaders puts them.
func TestSetContentSecurityPolicy_KeepsTheAssetOriginsWhenItWidensScriptSrc(t *testing.T) {
	const want = "script-src 'self' https://scripts.example; style-src 'self' https://auth.example; " +
		"img-src 'self' data: https://auth.example; font-src 'self' https://auth.example; " +
		"object-src 'none'; base-uri 'none'; frame-ancestors 'none'"

	h := http.Header{}
	SetContentSecurityPolicy(h, []string{"https://auth.example"}, "https://scripts.example")

	if got := h.Values("Content-Security-Policy"); len(got) != 1 || got[0] != want {
		t.Errorf("Content-Security-Policy = %q, want once %q", got, want)
	}
}
