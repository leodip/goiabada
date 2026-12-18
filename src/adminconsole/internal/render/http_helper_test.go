package render

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/identity"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/leodip/goiabada/core/requestid"
	"github.com/leodip/goiabada/core/routing"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newRequest is httptest.NewRequest with settings on its context, as middleware.SettingsCache puts
// them there for every application route. A row about a render without settings builds its request
// with httptest.NewRequest instead.
func newRequest(method, target string, body io.Reader) *http.Request {
	req := httptest.NewRequest(method, target, body)
	return req.WithContext(reqctx.WithSettings(req.Context(), &api.PublicSettingsResponse{}))
}

// assertNoStore requires the two cache header fields every rendered page carries. Read off
// http.Response.Header, which is the snapshot the client receives, rather than the recorder's
// live map (#247).
func assertNoStore(t *testing.T, header http.Header) {
	t.Helper()

	assert.Equal(t, "no-store", header.Get("Cache-Control"))
	assert.Equal(t, "no-cache", header.Get("Pragma"))
}

func TestVerificationHint_SelectiveEditors(t *testing.T) {
	token := &oauth.JWTToken{Claims: map[string]any{"amr": []string{"pwd", "remembered_browser"}}}
	for _, tc := range []struct{ path, scope string }{
		{"/admin/settings/sign-in-methods", "authserver:manage-settings"},
		{"/admin/resources/4/users-with-permission", "authserver:manage-users"},
		{"/admin/resources/4/users-with-permission/add/7", "authserver:manage-users"},
		{"/admin/resources/4/groups-with-permission", "authserver:manage-users"},
		{"/admin/clients/4/backchannel-logout", "authserver:manage-clients"},
	} {
		req := newRequest(http.MethodGet, tc.path, nil)
		assert.True(t, verificationHint(req, "selective", token, abilities.FromScope(tc.scope), true), tc.path)
		assert.False(t, verificationHint(req, "selective", token, abilities.FromScope("authserver:admin-read"), true), tc.path)
	}
}

func TestVerificationHint_ProfilePages(t *testing.T) {
	recentAuth := float64(time.Now().Add(-time.Minute).Unix())
	expiredAuth := float64(time.Now().Add(-oauth.AdminVerificationWindow - time.Minute).Unix())

	skippedRecent := &oauth.JWTToken{Claims: map[string]any{
		"amr":       []string{"pwd", "remembered_browser"},
		"auth_time": recentAuth,
	}}
	verifiedRecent := &oauth.JWTToken{Claims: map[string]any{
		"amr":       []string{"pwd", "otp", "mfa"},
		"auth_time": recentAuth,
	}}
	verifiedAged := &oauth.JWTToken{Claims: map[string]any{
		"amr":       []string{"pwd", "otp", "mfa"},
		"auth_time": expiredAuth,
	}}
	heldManage := abilities.FromScope("authserver:manage")

	profileReq := func(method, path, mode, collection string) *http.Request {
		req := httptest.NewRequest(method, path, nil)
		return req.WithContext(reqctx.WithSettings(req.Context(), &api.PublicSettingsResponse{
			SignInIdentifier: mode,
			EmailCollection:  collection,
		}))
	}

	for _, tc := range []struct {
		name              string
		method            string
		path              string
		mode              string
		collection        string
		policy            string
		token             *oauth.JWTToken
		verifyCredentials bool
		want              bool
	}{
		{
			name:   "account profile shows banner for skipped session under email_or_username",
			method: http.MethodGet, path: "/account/profile",
			mode: identity.Mixed, collection: identity.Optional,
			policy: "trust", token: skippedRecent, want: true,
		},
		{
			name:   "account profile shows banner for skipped session under username",
			method: http.MethodGet, path: "/account/profile",
			mode: identity.Username, collection: identity.None,
			policy: "trust", token: skippedRecent, want: true,
		},
		{
			name:   "account profile omits banner under email-only mode",
			method: http.MethodGet, path: "/account/profile",
			mode: identity.Email, collection: identity.Required,
			policy: "selective", token: skippedRecent, want: false,
		},
		{
			name:   "account profile omits banner for non-skipped aged session",
			method: http.MethodGet, path: "/account/profile",
			mode: identity.Username, collection: identity.Optional,
			policy: "selective", token: verifiedAged, want: false,
		},
		{
			name:   "account profile omits banner on POST",
			method: http.MethodPost, path: "/account/profile",
			mode: identity.Username, collection: identity.Optional,
			policy: "selective", token: skippedRecent, want: false,
		},
		{
			name:   "admin user profile shows banner for recently skipped session under email_or_username",
			method: http.MethodGet, path: "/admin/users/42/profile",
			mode: identity.Mixed, collection: identity.Optional,
			policy: "selective", token: skippedRecent, verifyCredentials: true, want: true,
		},
		{
			name:   "admin user profile shows banner for recently skipped session under username",
			method: http.MethodGet, path: "/admin/users/42/profile",
			mode: identity.Username, collection: identity.None,
			policy: "selective", token: skippedRecent, verifyCredentials: true, want: true,
		},
		{
			name:   "admin user profile shows banner for aged non-skipped session under selective",
			method: http.MethodGet, path: "/admin/users/42/profile",
			mode: identity.Username, collection: identity.Optional,
			policy: "selective", token: verifiedAged, verifyCredentials: true, want: true,
		},
		{
			name:   "admin user profile omits banner for recent verified session",
			method: http.MethodGet, path: "/admin/users/42/profile",
			mode: identity.Username, collection: identity.Optional,
			policy: "selective", token: verifiedRecent, verifyCredentials: true, want: false,
		},
		{
			name:   "admin user profile omits banner under email-only mode",
			method: http.MethodGet, path: "/admin/users/42/profile",
			mode: identity.Email, collection: identity.Required,
			policy: "selective", token: skippedRecent, verifyCredentials: true, want: false,
		},
		{
			name:   "admin user profile omits banner when credential verification is not required",
			method: http.MethodGet, path: "/admin/users/42/profile",
			mode: identity.Username, collection: identity.Optional,
			policy: "selective", token: skippedRecent, verifyCredentials: false, want: false,
		},
		{
			name:   "admin user profile omits banner under trust policy",
			method: http.MethodGet, path: "/admin/users/42/profile",
			mode: identity.Username, collection: identity.Optional,
			policy: "trust", token: skippedRecent, verifyCredentials: true, want: false,
		},
		{
			name:   "admin user profile omits banner under entry policy",
			method: http.MethodGet, path: "/admin/users/42/profile",
			mode: identity.Username, collection: identity.Optional,
			policy: "entry", token: skippedRecent, verifyCredentials: true, want: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := profileReq(tc.method, tc.path, tc.mode, tc.collection)
			assert.Equal(t, tc.want, verificationHint(req, tc.policy, tc.token, heldManage, tc.verifyCredentials))
		})
	}
}

func TestInternalServerError(t *testing.T) {
	templateFS := fstest.MapFS{
		"layouts/no_menu_layout.html": {Data: []byte("<html>{{template \"content\" .}}</html>")},
		"error.html":                  {Data: []byte("{{define \"content\"}}Error: {{.requestId}}{{end}}")},
	}
	httpHelper := New(templateFS, nil)

	r := routing.New()
	r.Use(requestid.Middleware)
	r.Get("/", func(w http.ResponseWriter, r *http.Request) {
		httpHelper.InternalServerError(w, r, errors.New("test error"))
	})

	req := newRequest("GET", "/", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	// Every header assertion here reads the snapshot taken at WriteHeader, never the recorder's
	// live map. The two disagree in exactly the case this test used to be blind to: a header set
	// after the status is committed is dropped from the wire but still visible in w.Header(), so
	// the Content-Type assertion below was green for a header the 500 page never sent (#247).
	res := w.Result()
	defer func() { _ = res.Body.Close() }()

	assert.Equal(t, http.StatusInternalServerError, res.StatusCode)
	assert.Contains(t, w.Body.String(), "Error:")

	// Check if the response contains a request ID
	assert.Regexp(t, `Error: [a-zA-Z0-9/-]+`, w.Body.String(), "Response should contain a request ID")

	// Check if the content type is set correctly
	assert.Equal(t, "text/html; charset=UTF-8", res.Header.Get("Content-Type"))

	assertNoStore(t, res.Header)

	// Ensure the response body is not empty
	assert.NotEmpty(t, w.Body.String())

	// Check if the response contains expected HTML structure
	assert.True(t, strings.HasPrefix(w.Body.String(), "<html>"))
	assert.True(t, strings.HasSuffix(w.Body.String(), "</html>"))
}

// NotFound owns the answer to a stale or malformed URL, so this row owns the status, the page and
// the headers it carries; its silence is pinned in http_helper_logging_test.go (#279 decision 11).
func TestNotFound(t *testing.T) {
	httpHelper := New(fstest.MapFS{
		"layouts/no_menu_layout.html": {Data: []byte("<html>{{template \"content\" .}}</html>")},
		"not_found.html":              {Data: []byte("{{define \"content\"}}Not found{{end}}")},
	}, nil)

	r := routing.New()
	r.Use(requestid.Middleware)
	r.Get("/admin/clients/{clientId}/settings", func(w http.ResponseWriter, r *http.Request) {
		httpHelper.NotFound(w, r)
	})

	w := httptest.NewRecorder()
	r.ServeHTTP(w, newRequest("GET", "/admin/clients/not-a-number/settings", nil))

	// Read the snapshot the client receives rather than the recorder's live header map, for the
	// reason TestInternalServerError states (#247).
	res := w.Result()
	defer func() { _ = res.Body.Close() }()

	assert.Equal(t, http.StatusNotFound, res.StatusCode)
	assert.Equal(t, "<html>Not found</html>", w.Body.String())
	assert.Equal(t, "text/html; charset=UTF-8", res.Header.Get("Content-Type"))
	assertNoStore(t, res.Header)

	// Nothing of the request survives onto the page: no request id, because there is no log line to
	// join it to, and no echo of the id that was rejected.
	assert.NotContains(t, w.Body.String(), "not-a-number")
}

func TestRenderTemplate(t *testing.T) {
	templateFS := fstest.MapFS{
		"layouts/layout.html": {Data: []byte("<html>{{template \"content\" .}}</html>")},
		"page.html":           {Data: []byte("{{define \"content\"}}Hello, {{.Name}}! Status: {{._httpStatus}}{{end}}")},
	}
	httpHelper := New(templateFS, nil)

	t.Run("Without _httpStatus", func(t *testing.T) {
		req := newRequest("GET", "/", nil)
		w := httptest.NewRecorder()

		data := map[string]interface{}{
			"Name": "John",
		}

		err := httpHelper.RenderTemplate(w, req, "layouts/layout.html", "page.html", data)

		res := w.Result()
		defer func() { _ = res.Body.Close() }()

		require.NoError(t, err)
		assert.Equal(t, "text/html; charset=UTF-8", res.Header.Get("Content-Type"))
		assertNoStore(t, res.Header)
		assert.Contains(t, w.Body.String(), "Hello, John!")
		assert.Contains(t, w.Body.String(), "Status:")
		assert.Equal(t, http.StatusOK, res.StatusCode) // Default status should be 200 OK
	})

	t.Run("With _httpStatus", func(t *testing.T) {
		req := newRequest("GET", "/", nil)
		w := httptest.NewRecorder()

		data := map[string]interface{}{
			"Name":        "Jane",
			"_httpStatus": http.StatusCreated,
		}

		err := httpHelper.RenderTemplate(w, req, "layouts/layout.html", "page.html", data)

		res := w.Result()
		defer func() { _ = res.Body.Close() }()

		require.NoError(t, err)
		assert.Equal(t, "text/html; charset=UTF-8", res.Header.Get("Content-Type"))
		assertNoStore(t, res.Header)
		assert.Contains(t, w.Body.String(), "Hello, Jane!")
		assert.Contains(t, w.Body.String(), "Status: 201")
		assert.Equal(t, http.StatusCreated, res.StatusCode)
	})

	// A failed render must leave the response completely untouched, so the caller's
	// InternalServerError owns every header as well as the status. That is the property the
	// placement of the Cache-Control write depends on: it sits after renderToBuffer has
	// returned successfully, and moving it above the error return would put a directive on a
	// response this function never wrote a body for (#247).
	t.Run("A failed render writes no headers at all", func(t *testing.T) {
		emptyFS := fstest.MapFS{}
		failing := New(emptyFS, nil)

		req := newRequest("GET", "/", nil)
		w := httptest.NewRecorder()

		err := failing.RenderTemplate(w, req, "layouts/layout.html", "page.html", map[string]interface{}{})

		res := w.Result()
		defer func() { _ = res.Body.Close() }()

		require.Error(t, err)
		assert.Empty(t, res.Header.Get("Content-Type"))
		assert.Empty(t, res.Header.Get("Cache-Control"))
		assert.Empty(t, res.Header.Get("Pragma"))
		assert.Empty(t, w.Body.String())
	})
}

// renderPage renders through RenderTemplate, the renderer's one way to a page, and answers what the
// response carries. A render RenderTemplate refuses writes nothing, so the body is empty then.
func renderPage(h *Renderer, r *http.Request, layoutName, templateName string,
	data map[string]interface{}) (string, error) {

	w := httptest.NewRecorder()
	err := h.RenderTemplate(w, r, layoutName, templateName, data)
	return w.Body.String(), err
}

func TestRenderTemplate_Binds(t *testing.T) {
	templateFS := fstest.MapFS{
		"layouts/layout.html": {Data: []byte("<html>{{template \"content\" .}}</html>")},
		"page.html":           {Data: []byte("{{define \"content\"}}Hello, {{if .loggedInUser}}{{.loggedInUser.MenuName}}{{else}}Guest{{end}}!{{end}}")},
	}
	httpHelper := New(templateFS, nil)

	t.Run("Without ID Token", func(t *testing.T) {
		req := newRequest("GET", "/", nil)
		data := map[string]interface{}{}

		body, err := renderPage(httpHelper, req, "layouts/layout.html", "page.html", data)

		require.NoError(t, err)
		assert.Contains(t, body, "Hello, Guest!")
	})

	t.Run("With ID Token", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			mode     string
			claims   map[string]interface{}
			expected string
		}{
			{
				name:     "email mode maps email claim over full name and username",
				mode:     identity.Email,
				claims:   map[string]interface{}{"sub": "user123", "name": "Alice Doe", "email": "alice@example.com", "preferred_username": "alice"},
				expected: "Hello, alice@example.com!",
			},
			{
				name:     "username mode maps preferred_username claim over email and full name",
				mode:     identity.Username,
				claims:   map[string]interface{}{"sub": "user123", "name": "Alice Doe", "email": "alice@example.com", "preferred_username": "alice"},
				expected: "Hello, alice!",
			},
			{
				name:     "falls back to sub claim when email and preferred_username are absent",
				mode:     identity.Email,
				claims:   map[string]interface{}{"sub": "user123", "name": "Alice Doe"},
				expected: "Hello, user123!",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				req := newRequest("GET", "/", nil)
				ctx := reqctx.WithSettings(req.Context(), &api.PublicSettingsResponse{SignInIdentifier: tc.mode})
				jwtInfo := oauthclient.JWTInfo{
					IDToken: &oauth.JWTToken{Claims: tc.claims},
				}
				req = req.WithContext(reqctx.WithJWTInfo(ctx, jwtInfo))

				body, err := renderPage(httpHelper, req, "layouts/layout.html", "page.html", map[string]interface{}{})

				require.NoError(t, err)
				assert.Contains(t, body, tc.expected)
			})
		}
	})

	// canOpenAdmin and adminMenu follow the granted scope through the route declarations on
	// PageAccess, reading the token response's scope rather than decoding the access token (#427).
	// A renderer with no PageAccess fails closed.
	t.Run("canOpenAdmin and adminMenu follow the granted scope and route declarations", func(t *testing.T) {
		withAccessToken := func(scope string) *http.Request {
			req := newRequest("GET", "/", nil)
			jwtInfo := oauthclient.JWTInfo{
				TokenResponse: oauth.TokenResponse{AccessToken: "opaque", Scope: "openid " + scope},
				IDToken:       &oauth.JWTToken{TokenBase64: "i"},
			}
			return req.WithContext(reqctx.WithJWTInfo(req.Context(), jwtInfo))
		}
		pa := NewPageAccess(map[string][]abilities.Ability{
			"/admin/clients": {abilities.FullAdministrator},
			"/admin/users":   {abilities.UsersFind},
		})
		accessHelper := httpHelper.WithPageAccess(pa)

		manageScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManagePermissionIdentifier
		data := map[string]interface{}{}
		_, err := renderPage(accessHelper,
			withAccessToken(manageScope), "layouts/layout.html", "page.html", data)
		require.NoError(t, err)
		assert.Equal(t, true, data["canOpenAdmin"])
		menu, ok := data["adminMenu"].(AdminMenu)
		require.True(t, ok)
		assert.True(t, menu.HasMain)
		assert.True(t, menu.Clients)
		assert.True(t, menu.Users)
		assert.False(t, menu.HasSettings)

		supportData := map[string]interface{}{}
		_, err = renderPage(accessHelper,
			withAccessToken(builtin.AuthServerResourceIdentifier+":"+builtin.SupportUsersPermissionIdentifier),
			"layouts/layout.html", "page.html", supportData)
		require.NoError(t, err)
		assert.Equal(t, true, supportData["canOpenAdmin"])
		supportMenu, ok := supportData["adminMenu"].(AdminMenu)
		require.True(t, ok)
		assert.True(t, supportMenu.HasMain)
		assert.False(t, supportMenu.Clients)
		assert.True(t, supportMenu.Users)
		assert.False(t, supportMenu.HasSettings)

		other := map[string]interface{}{}
		_, err = renderPage(accessHelper,
			withAccessToken(builtin.AuthServerResourceIdentifier+":"+builtin.ManageAccountPermissionIdentifier),
			"layouts/layout.html", "page.html", other)
		require.NoError(t, err)
		assert.Equal(t, false, other["canOpenAdmin"])
		assert.Equal(t, AdminMenu{}, other["adminMenu"])

		noAccessData := map[string]interface{}{}
		_, err = renderPage(httpHelper,
			withAccessToken(manageScope), "layouts/layout.html", "page.html", noAccessData)
		require.NoError(t, err)
		assert.Equal(t, false, noAccessData["canOpenAdmin"])
		assert.Equal(t, AdminMenu{}, noAccessData["adminMenu"])
	})

	t.Run("Layout settings reach the template", func(t *testing.T) {
		layoutFS := fstest.MapFS{
			"layouts/layout.html": {Data: []byte("<html>{{template \"content\" .}}</html>")},
			"page.html": {Data: []byte("{{define \"content\"}}{{.appName}}|{{.brandDataTheme}}|{{.brandStylesheet}}|" +
				"{{.smtpEnabled}}{{end}}")},
		}
		layoutHelper := New(layoutFS, nil)
		req := httptest.NewRequest("GET", "/", nil)
		req = req.WithContext(reqctx.WithSettings(req.Context(), &api.PublicSettingsResponse{
			AppName: "sentinel app",
			Brand: &api.PublicBrandResponse{
				Appearance:    "dark",
				StylesheetURL: "https://auth.example.test/brand/7/stylesheet.css?v=0123456789ab",
			},
			SMTPEnabled: true,
		}))

		body, err := renderPage(layoutHelper, req, "layouts/layout.html", "page.html", map[string]interface{}{})

		require.NoError(t, err)
		assert.Equal(t, "<html>sentinel app|dark|https://auth.example.test/brand/7/stylesheet.css?v=0123456789ab|true</html>", body)
	})

	// Every application route runs under middleware.SettingsCache, so a render without settings is
	// a wiring defect. It is refused with the one sentinel, for the caller's 500 path to answer,
	// writes nothing, and binds nothing into the page data. The page would otherwise render under
	// an invented blank app name and theme (#440 decision 3).
	t.Run("Without settings the render is refused", func(t *testing.T) {
		for name, req := range map[string]*http.Request{
			"nothing written":       httptest.NewRequest("GET", "/", nil),
			"a nil pointer written": httptest.NewRequest("GET", "/", nil).WithContext(reqctx.WithSettings(context.Background(), nil)),
		} {
			t.Run(name, func(t *testing.T) {
				data := map[string]interface{}{}
				w := httptest.NewRecorder()

				err := httpHelper.RenderTemplate(w, req, "layouts/layout.html", "page.html", data)

				require.ErrorIs(t, err, reqctx.ErrNoSettings)
				assert.Empty(t, data)
				assert.Empty(t, w.Body.String())
				assert.Empty(t, w.Result().Header.Get("Content-Type"))
			})
		}
	})
}

// The page named is the page rendered, in every locale. The per-locale lookup copied from the auth
// server tried <name>.<locale>.html first for anything under emails/, which this binary has no
// template under and never sends; the case is a tree that has both files, so a locale variant
// served here could only come from that lookup (#440).
func TestRenderTemplate_RendersTheTemplateNamedWhateverTheLocale(t *testing.T) {
	templateFS := fstest.MapFS{
		"layouts/layout.html":        {Data: []byte("<html>{{template \"content\" .}}</html>")},
		"emails/note.html":           {Data: []byte("{{define \"content\"}}the page named{{end}}")},
		"emails/note.pt-BR.html":     {Data: []byte("{{define \"content\"}}a locale variant{{end}}")},
		"account_profile.html":       {Data: []byte("{{define \"content\"}}the profile{{end}}")},
		"account_profile.pt-BR.html": {Data: []byte("{{define \"content\"}}a locale variant{{end}}")},
	}
	httpHelper := New(templateFS, nil)

	for _, templateName := range []string{"/emails/note.html", "emails/note.html"} {
		t.Run(templateName, func(t *testing.T) {
			req := newRequest("GET", "/", nil)
			req = req.WithContext(i18n.WithLocale(req.Context(), true, "pt-BR"))
			require.Equal(t, "pt-BR", i18n.LocaleTag(req.Context()), "the request is in the variant's locale")

			body, err := renderPage(httpHelper, req, "/layouts/layout.html", templateName, map[string]interface{}{})

			require.NoError(t, err)
			assert.Equal(t, "<html>the page named</html>", body)
		})
	}

	t.Run("a page outside emails/", func(t *testing.T) {
		req := newRequest("GET", "/", nil)
		req = req.WithContext(i18n.WithLocale(req.Context(), true, "pt-BR"))

		body, err := renderPage(httpHelper, req, "/layouts/layout.html", "/account_profile.html", map[string]interface{}{})

		require.NoError(t, err)
		assert.Equal(t, "<html>the profile</html>", body)
	})
}

// A nil bind map is allocated rather than written into, which would panic. The render still binds
// the layout's values, so the page sees the settings as it would through a caller's own map (#435).
func TestRenderTemplate_NilDataMap(t *testing.T) {
	templateFS := fstest.MapFS{
		"layouts/layout.html": {Data: []byte("<html>{{template \"content\" .}}</html>")},
		"page.html":           {Data: []byte("{{define \"content\"}}{{.appName}}|{{.urlPath}}{{end}}")},
	}
	httpHelper := New(templateFS, nil)
	req := httptest.NewRequest("GET", "/some/page", nil)
	req = req.WithContext(reqctx.WithSettings(req.Context(), &api.PublicSettingsResponse{AppName: "sentinel app"}))

	body, err := renderPage(httpHelper, req, "layouts/layout.html", "page.html", nil)

	require.NoError(t, err)
	assert.Equal(t, "<html>sentinel app|/some/page</html>", body)
}

// The menu's full name is written from the ID token's three name claims by core/personname, the rule
// UserFullName applies to a user response, and the rows are TestFullNames_JoinTheSamePartsFromBothShapes'
// own: the ones that would expose a separate join are a missing part, where a hand-written
// concatenation leaves a doubled or a dangling space (#373, #440), and a name in kanji (#662).
func TestRenderTemplate_MenuNameJoinsTheNameClaims(t *testing.T) {
	templateFS := fstest.MapFS{
		"layouts/layout.html": {Data: []byte("<html>{{template \"content\" .}}</html>")},
		"page.html":           {Data: []byte("{{define \"content\"}}[{{.loggedInUser.GetFullName}}]{{end}}")},
	}
	httpHelper := New(templateFS, nil)

	for _, tc := range []struct {
		name                              string
		givenName, middleName, familyName string
		want                              string
	}{
		{"all three", "Jane", "Q", "Doe", "Jane Q Doe"},
		{"no middle name", "Jane", "", "Doe", "Jane Doe"},
		{"given name only", "Jane", "", "", "Jane"},
		{"family name only", "", "", "Doe", "Doe"},
		{"middle name only", "", "Q", "", "Q"},
		{"nothing at all", "", "", "", ""},
		// core/personname writes it: a name in kanji family name first, with no space (#662).
		{"a name in kanji", "太郎", "", "山田", "山田太郎"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := newRequest("GET", "/", nil)
			req = req.WithContext(reqctx.WithJWTInfo(req.Context(), oauthclient.JWTInfo{
				IDToken: &oauth.JWTToken{Claims: map[string]interface{}{
					"sub":         "user123",
					"given_name":  tc.givenName,
					"middle_name": tc.middleName,
					"family_name": tc.familyName,
				}},
			}))

			body, err := renderPage(httpHelper, req, "layouts/layout.html", "page.html", map[string]interface{}{})

			require.NoError(t, err)
			assert.Equal(t, "<html>["+tc.want+"]</html>", body)
		})
	}
}

// Every file under partials/ is parsed beside the layout and the page, which is how a page calls a
// fragment it does not define. The second case is the first one's tree without the fragment, so a
// pass there cannot come from anything but the partials branch (#431).
func TestRenderTemplate_Partials(t *testing.T) {
	layout := []byte(`<html>{{template "content" .}}</html>`)
	page := []byte(`{{define "content"}}[{{template "badge" .}}]{{end}}`)
	render := func(templateFS fstest.MapFS) (string, error) {
		return renderPage(New(templateFS, nil),
			newRequest("GET", "/", nil), "layouts/layout.html", "page.html", map[string]interface{}{})
	}

	t.Run("A template defined under partials is parsed with the page", func(t *testing.T) {
		body, err := render(fstest.MapFS{
			"layouts/layout.html": {Data: layout},
			"page.html":           {Data: page},
			"partials/badge.html": {Data: []byte(`{{define "badge"}}the badge{{end}}`)},
		})

		require.NoError(t, err)
		assert.Equal(t, "<html>[the badge]</html>", body)
	})

	t.Run("Without the partial the page does not render", func(t *testing.T) {
		_, err := render(fstest.MapFS{
			"layouts/layout.html": {Data: layout},
			"page.html":           {Data: page},
		})

		require.Error(t, err)
		assert.ErrorContains(t, err, `no such template "badge"`)
	})

	t.Run("An empty partials directory renders as if absent", func(t *testing.T) {
		body, err := render(fstest.MapFS{
			"layouts/layout.html": {Data: layout},
			"page.html":           {Data: []byte(`{{define "content"}}no fragments{{end}}`)},
			"partials":            {Mode: fs.ModeDir},
		})

		require.NoError(t, err)
		assert.Equal(t, "<html>no fragments</html>", body)
	})
}

func TestJSONError(t *testing.T) {
	templateFS := fstest.MapFS{}
	httpHelper := New(templateFS, nil)

	req := newRequest("GET", "/", nil)
	w := httptest.NewRecorder()

	err := oauth.NewErrorDetail("test_error", "Test error description")
	httpHelper.JSONError(w, req, err)

	assert.Equal(t, "application/json", w.Header().Get("Content-Type"))
	assert.Equal(t, http.StatusInternalServerError, w.Code)

	var response map[string]string
	err2 := json.Unmarshal(w.Body.Bytes(), &response)
	require.NoError(t, err2)

	assert.Equal(t, "test_error", response["error"])
	// The detail names no status, so it defaults to 500 and the description picks up the request
	// id the way every other 500 on this surface does. There is no request id middleware on this
	// bare request, so the id is empty; http_helper_logging_test.go owns the row that pins the
	// correlation itself.
	assert.Contains(t, response["error_description"], "Test error description")
}

func TestEncodeJSON(t *testing.T) {
	templateFS := fstest.MapFS{}
	httpHelper := New(templateFS, nil)

	req := newRequest("GET", "/", nil)
	w := httptest.NewRecorder()

	data := map[string]string{"key": "value"}
	httpHelper.EncodeJSON(w, req, data)

	res := w.Result()
	defer func() { _ = res.Body.Close() }()

	assert.Equal(t, "application/json", res.Header.Get("Content-Type"))
	assertNoStore(t, res.Header)
	assert.Equal(t, http.StatusOK, res.StatusCode)

	var response map[string]string
	err := json.Unmarshal(w.Body.Bytes(), &response)
	require.NoError(t, err)

	assert.Equal(t, "value", response["key"])
}

type exportReadCloser struct {
	data    string
	readErr error
	read    bool
	closed  bool
}

func (e *exportReadCloser) Read(p []byte) (int, error) {
	if !e.read && len(e.data) > 0 {
		e.read = true
		n := copy(p, e.data)
		return n, e.readErr
	}
	if e.readErr != nil {
		return 0, e.readErr
	}
	return 0, io.EOF
}

func (e *exportReadCloser) Close() error {
	e.closed = true
	return nil
}

type deadlineResponseWriter struct {
	*httptest.ResponseRecorder
	deadline time.Time
	err      error
}

func (w *deadlineResponseWriter) SetWriteDeadline(d time.Time) error {
	w.deadline = d
	return w.err
}

func TestServeExport_AndLiftExportWriteDeadline(t *testing.T) {
	t.Run("ServeExport passes headers through under no-store and closes body", func(t *testing.T) {
		logged := logtest.CaptureSlog(t)
		body := &exportReadCloser{data: "gzipped-bytes"}
		w := httptest.NewRecorder()

		ServeExport(w, httptest.NewRequest(http.MethodGet, "/account/data/export", nil), &apiclient.UserExport{
			Body:               body,
			ContentType:        "application/json",
			ContentDisposition: `attachment; filename="export.json"`,
			ContentEncoding:    "gzip",
			ContentLength:      "13",
		})

		assert.True(t, body.closed)
		assert.Equal(t, http.StatusOK, w.Code)
		assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))
		assert.Equal(t, "application/json", w.Header().Get("Content-Type"))
		assert.Equal(t, `attachment; filename="export.json"`, w.Header().Get("Content-Disposition"))
		assert.Equal(t, "gzip", w.Header().Get("Content-Encoding"))
		assert.Equal(t, "13", w.Header().Get("Content-Length"))
		assert.Equal(t, "gzipped-bytes", w.Body.String())
		assert.Empty(t, logged.Records())
	})

	t.Run("ServeExport omits empty optional headers and warns on truncated stream", func(t *testing.T) {
		logged := logtest.CaptureSlog(t)
		body := &exportReadCloser{data: "partial", readErr: errors.New("stream reset")}
		w := httptest.NewRecorder()

		ServeExport(w, httptest.NewRequest(http.MethodGet, "/account/data/export", nil), &apiclient.UserExport{
			Body:               body,
			ContentType:        "application/json",
			ContentDisposition: `attachment; filename="export.json"`,
		})

		assert.True(t, body.closed)
		assert.Equal(t, http.StatusOK, w.Code)
		assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))
		assert.Empty(t, w.Header().Values("Content-Encoding"))
		assert.Empty(t, w.Header().Values("Content-Length"))
		assert.Equal(t, "partial", w.Body.String())
		require.Len(t, logged.Records(), 1)
		assert.Equal(t, "user export copy ended early", logged.Records()[0].Message)
	})

	t.Run("LiftExportWriteDeadline extends deadline, ignores ErrNotSupported, and warns on real errors", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/account/data/export", nil)

		logged := logtest.CaptureSlog(t)
		okWriter := &deadlineResponseWriter{ResponseRecorder: httptest.NewRecorder()}
		LiftExportWriteDeadline(okWriter, req)
		assert.False(t, okWriter.deadline.IsZero(), "supporting writer receives a non-zero write deadline")
		assert.Empty(t, logged.Records())

		// httptest.ResponseRecorder returns http.ErrNotSupported, which stays silent.
		LiftExportWriteDeadline(httptest.NewRecorder(), req)
		assert.Empty(t, logged.Records())

		// Any other error from SetWriteDeadline is logged as a warning.
		failWriter := &deadlineResponseWriter{ResponseRecorder: httptest.NewRecorder(), err: errors.New("conn closed")}
		LiftExportWriteDeadline(failWriter, req)
		require.Len(t, logged.Records(), 1)
		assert.Equal(t, "unable to extend the write deadline", logged.Records()[0].Message)
	})
}
