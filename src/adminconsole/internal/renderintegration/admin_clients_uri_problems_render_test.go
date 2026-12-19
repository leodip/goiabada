package renderintegration

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminclienthandlers"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	web "github.com/leodip/goiabada/adminconsole/web"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// pageBodyAfterNoscript returns the HTML after the layout's <noscript> banner so tests can assert
// that the page itself drew no caution notices.
func pageBodyAfterNoscript(t *testing.T, page string) string {
	t.Helper()
	_, after, ok := strings.Cut(page, "</noscript>")
	require.True(t, ok, "expected menu layout noscript block")
	return after
}

// rowHTML returns the single <tr data-value="...">...</tr> block for the given URI.
func rowHTML(t *testing.T, page, uriAttr string) string {
	t.Helper()
	re := regexp.MustCompile(`(?s)<tr data-value="` + regexp.QuoteMeta(uriAttr) + `">.*?</tr>`)
	row := re.FindString(page)
	require.NotEmpty(t, row, "expected row with data-value=%q", uriAttr)
	return row
}

// Each stored redirect URI that the admin API reports problems on is marked beside the URI in the
// Redirect URIs table, with one sentence as a paragraph and multiple sentences in check order as a
// list, while a clean row carries no problem marker (#712 decision 4).
func TestRender_AdminClientRedirectURIs_MarksRowsWithProblems(t *testing.T) {
	const (
		syntaxMsg   = "Redirect URI must be valid RFC 3986 syntax (percent-encode spaces, non-ASCII characters and brackets outside an IPv6 address): https://app.example.com/cb[bad]"
		userinfoMsg = "An http or https redirect URI must not carry a user name or password."
		reservedMsg = "Redirect URI must not use the reserved query parameter state (code, state, error, error_description and iss are reserved for authorization responses)."
	)

	pages := &clientPagesAPI{client: &api.ClientResponse{
		ID:                       7,
		ClientIdentifier:         "a-web-app",
		AuthorizationCodeEnabled: true,
		RedirectURIs: []api.RedirectURIResponse{
			{
				ID:       3,
				URI:      "https://user:pw@app.example.com/cb?state=1",
				Problems: []api.URIProblemResponse{{Rule: "userinfo", Message: userinfoMsg}, {Rule: "reserved_query_parameter", Message: reservedMsg}},
			},
			{
				ID:       1,
				URI:      "https://app.example.com/callback",
				Problems: []api.URIProblemResponse{},
			},
			{
				ID:       2,
				URI:      "https://app.example.com/cb[bad]",
				Problems: []api.URIProblemResponse{{Rule: "invalid_syntax", Message: syntaxMsg}},
			},
		},
	}}

	out := serveClientTab(t, clientTabs(t, pages)["redirect-uris"], "redirect-uris", "en")

	cleanRow := rowHTML(t, out, "https://app.example.com/callback")
	assert.NotContains(t, cleanRow, `data-list-problems`)
	assert.NotContains(t, cleanRow, `notice-caution`)

	oneProblemRow := rowHTML(t, out, "https://app.example.com/cb[bad]")
	assert.Contains(t, oneProblemRow, `data-list-problems`)
	assert.Contains(t, oneProblemRow, `notice notice-caution`)
	assert.Contains(t, oneProblemRow, `<p>`+syntaxMsg+`</p>`)
	assert.NotContains(t, oneProblemRow, `<ul`)
	assert.Contains(t, oneProblemRow, `<bdi dir="ltr">https://app.example.com/cb[bad]</bdi>`)

	twoProblemsRow := rowHTML(t, out, "https://user:pw@app.example.com/cb?state=1")
	assert.Contains(t, twoProblemsRow, `data-list-problems`)
	assert.Contains(t, twoProblemsRow, `notice notice-caution`)
	firstIdx := strings.Index(twoProblemsRow, `<li>`+userinfoMsg+`</li>`)
	secondIdx := strings.Index(twoProblemsRow, `<li>`+reservedMsg+`</li>`)
	require.NotEqual(t, -1, firstIdx, "the userinfo sentence is rendered in the list")
	require.NotEqual(t, -1, secondIdx, "the reserved query parameter sentence is rendered in the list")
	assert.Less(t, firstIdx, secondIdx, "problems keep the order the admin API returned")
}

// The Sign-out redirect URIs tab marks stored rows with problems in the same way, keeping single
// and multiple problems beside each row and leaving clean rows unmarked (#712 decision 4).
func TestRender_AdminClientSignOutRedirectURIs_MarksRowsWithProblems(t *testing.T) {
	const (
		syntaxMsg        = "Sign-out redirect URI must be valid RFC 3986 syntax (percent-encode spaces, non-ASCII characters and brackets outside an IPv6 address): https://app.example.com/bye[bad]"
		userinfoMsg      = "An http or https sign-out redirect URI must not carry a user name or password."
		syntaxNoURIMsg   = "Sign-out redirect URI must be valid RFC 3986 syntax (percent-encode spaces, non-ASCII characters and brackets outside an IPv6 address)."
		redirectOnlyProb = "Redirect URI problem that belongs to the other tab."
	)

	pages := &clientPagesAPI{client: &api.ClientResponse{
		ID:                       7,
		ClientIdentifier:         "a-web-app",
		AuthorizationCodeEnabled: true,
		RedirectURIs: []api.RedirectURIResponse{
			{ID: 1, URI: "https://app.example.com/cb[bad]", Problems: []api.URIProblemResponse{{Rule: "invalid_syntax", Message: redirectOnlyProb}}},
		},
		PostLogoutRedirectURIs: []api.PostLogoutRedirectURIResponse{
			{ID: 2, URI: "https://app.example.com/signed-out", Problems: []api.URIProblemResponse{}},
			{ID: 3, URI: "https://app.example.com/bye[bad]", Problems: []api.URIProblemResponse{{Rule: "invalid_syntax", Message: syntaxMsg}}},
			{
				ID:  4,
				URI: "https://user:pw@app.example.com/bye[x]",
				Problems: []api.URIProblemResponse{
					{Rule: "userinfo", Message: userinfoMsg},
					{Rule: "invalid_syntax", Message: syntaxNoURIMsg},
				},
			},
		},
	}}

	out := serveClientTab(t, clientTabs(t, pages)["sign-out-redirect-uris"], "sign-out-redirect-uris", "en")

	assert.NotContains(t, out, redirectOnlyProb, "problems from RedirectURIs do not bleed onto Sign-out redirect URIs")

	cleanRow := rowHTML(t, out, "https://app.example.com/signed-out")
	assert.NotContains(t, cleanRow, `data-list-problems`)
	assert.NotContains(t, cleanRow, `notice-caution`)

	oneProblemRow := rowHTML(t, out, "https://app.example.com/bye[bad]")
	assert.Contains(t, oneProblemRow, `data-list-problems`)
	assert.Contains(t, oneProblemRow, `notice notice-caution`)
	assert.Contains(t, oneProblemRow, `<p>`+syntaxMsg+`</p>`)

	twoProblemsRow := rowHTML(t, out, "https://user:pw@app.example.com/bye[x]")
	firstIdx := strings.Index(twoProblemsRow, `<li>`+userinfoMsg+`</li>`)
	secondIdx := strings.Index(twoProblemsRow, `<li>`+syntaxNoURIMsg+`</li>`)
	require.NotEqual(t, -1, firstIdx)
	require.NotEqual(t, -1, secondIdx)
	assert.Less(t, firstIdx, secondIdx)
}

// A server message holding HTML characters is escaped when drawn beside its row.
func TestRender_AdminClientRedirectURIs_EscapesProblemMessages(t *testing.T) {
	pages := &clientPagesAPI{client: &api.ClientResponse{
		ID:                       7,
		ClientIdentifier:         "a-web-app",
		AuthorizationCodeEnabled: true,
		RedirectURIs: []api.RedirectURIResponse{
			{
				ID:       1,
				URI:      "https://app.example.com/cb<x>",
				Problems: []api.URIProblemResponse{{Rule: "invalid_syntax", Message: "Bad syntax: https://app.example.com/cb<script>alert(1)</script>"}},
			},
		},
	}}

	out := serveClientTab(t, clientTabs(t, pages)["redirect-uris"], "redirect-uris", "en")

	assert.NotContains(t, out, `<script>alert(1)</script>`)
	assert.Contains(t, out, `Bad syntax: https://app.example.com/cb&lt;script&gt;alert(1)&lt;/script&gt;`)
}

// A client that uses no redirect flow sees only the "no redirect flow" notice on both tabs, never
// problem markers for stored rows (#712 decision 16).
func TestRender_AdminClientURIProblems_HiddenWhenClientHasNoRedirectFlow(t *testing.T) {
	const (
		redirectProb = "Stored redirect URI problem."
		signOutProb  = "Stored sign-out redirect URI problem."
	)
	pages := &clientPagesAPI{client: &api.ClientResponse{
		ID:                       7,
		ClientIdentifier:         "a-service",
		ClientCredentialsEnabled: true,
		RedirectURIs: []api.RedirectURIResponse{
			{ID: 1, URI: "https://app.example.com/cb[bad]", Problems: []api.URIProblemResponse{{Rule: "invalid_syntax", Message: redirectProb}}},
		},
		PostLogoutRedirectURIs: []api.PostLogoutRedirectURIResponse{
			{ID: 2, URI: "https://app.example.com/bye[bad]", Problems: []api.URIProblemResponse{{Rule: "invalid_syntax", Message: signOutProb}}},
		},
		AccountReturnURIs: []api.AccountReturnURIResponse{
			{ID: 3, URI: "https://app.example.com/settings[bad]", Problems: []api.URIProblemResponse{{Rule: "invalid_syntax", Message: signOutProb}}},
		},
	}}

	tabs := clientTabs(t, pages)
	for _, tc := range []struct {
		tab  string
		prob string
	}{
		{"redirect-uris", redirectProb},
		{"sign-out-redirect-uris", signOutProb},
		{"account-return-uris", signOutProb},
	} {
		t.Run(tc.tab, func(t *testing.T) {
			out := serveClientTab(t, tabs[tc.tab], tc.tab, "en")
			body := pageBodyAfterNoscript(t, out)
			assert.NotContains(t, body, tc.prob)
			assert.NotContains(t, body, `data-list-problems`)
			assert.NotContains(t, body, `notice-caution`)
		})
	}
}

type clientsListStub struct {
	clients []api.ClientResponse
}

func (s *clientsListStub) GetAllClients(_ context.Context, _ string) ([]api.ClientResponse, error) {
	return s.clients, nil
}

// The admin console's list of clients shows nothing about stored URI problems, even though the
// admin API includes problems on every client's entries (#712 decision 16).
func TestRender_AdminClientsList_ShowsNoURIProblems(t *testing.T) {
	const (
		redirectProb    = "Redirect URI must be valid RFC 3986 syntax: https://app.example.com/cb[bad]"
		signOutProb     = "An http or https sign-out redirect URI must not carry a user name or password."
		backchannelProb = "Back-channel logout URI must be valid RFC 3986 syntax."
	)
	h := render.New(web.TemplateFS(), web.StaticFS())
	stub := &clientsListStub{clients: []api.ClientResponse{{
		ID:                           7,
		ClientIdentifier:             "a-web-app",
		Enabled:                      true,
		AuthorizationCodeEnabled:     true,
		BackchannelLogoutURI:         "https://app.example.com/bcl[bad]",
		BackchannelLogoutURIProblems: []api.URIProblemResponse{{Rule: "invalid_syntax", Message: backchannelProb}},
		RedirectURIs: []api.RedirectURIResponse{
			{ID: 1, URI: "https://app.example.com/cb[bad]", Problems: []api.URIProblemResponse{{Rule: "invalid_syntax", Message: redirectProb}}},
		},
		PostLogoutRedirectURIs: []api.PostLogoutRedirectURIResponse{
			{ID: 2, URI: "https://user:pw@app.example.com/bye", Problems: []api.URIProblemResponse{{Rule: "userinfo", Message: signOutProb}}},
		},
	}}}

	req := handlertest.Request(http.MethodGet, "/admin/clients",
		handlertest.WithAccessToken(),
		handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test"}))
	req = req.WithContext(i18n.WithLocale(req.Context(), true, "en"))
	rec := httptest.NewRecorder()
	adminclienthandlers.HandleListGet(h, stub).ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	body := pageBodyAfterNoscript(t, rec.Body.String())
	assert.Contains(t, body, "a-web-app")
	assert.NotContains(t, body, redirectProb)
	assert.NotContains(t, body, signOutProb)
	assert.NotContains(t, body, backchannelProb)
	assert.NotContains(t, body, `data-list-problems`)
	assert.NotContains(t, body, `notice-caution`)
	assert.NotContains(t, body, `tag-caution`)
}

// On a right-to-left page, a marked row still renders its URI left to right in <bdi dir="ltr"> and
// its problem notice in prose outside the monospace element, aligned with the page.
func TestRender_AdminClientURIProblems_DirectionInArabic(t *testing.T) {
	const arabicMsg = "يجب ألا يحتوي عنوان إعادة التوجيه على اسم مستخدم أو كلمة مرور."
	pages := &clientPagesAPI{client: &api.ClientResponse{
		ID:                       7,
		ClientIdentifier:         "a-web-app",
		AuthorizationCodeEnabled: true,
		RedirectURIs: []api.RedirectURIResponse{
			{ID: 1, URI: "https://user:pw@app.example.com/cb", Problems: []api.URIProblemResponse{{Rule: "userinfo", Message: arabicMsg}}},
		},
		PostLogoutRedirectURIs: []api.PostLogoutRedirectURIResponse{
			{ID: 2, URI: "https://user:pw@app.example.com/bye", Problems: []api.URIProblemResponse{{Rule: "userinfo", Message: arabicMsg}}},
		},
		AccountReturnURIs: []api.AccountReturnURIResponse{
			{ID: 3, URI: "https://user:pw@app.example.com/settings", Problems: []api.URIProblemResponse{{Rule: "userinfo", Message: arabicMsg}}},
		},
	}}

	tabs := clientTabs(t, pages)
	for _, tc := range []struct {
		tab string
		uri string
	}{
		{"redirect-uris", "https://user:pw@app.example.com/cb"},
		{"sign-out-redirect-uris", "https://user:pw@app.example.com/bye"},
		{"account-return-uris", "https://user:pw@app.example.com/settings"},
	} {
		t.Run(tc.tab, func(t *testing.T) {
			out := serveClientTab(t, tabs[tc.tab], tc.tab, "ar")
			assert.Contains(t, out, `dir="rtl"`)
			row := rowHTML(t, out, tc.uri)
			assert.Contains(t, row, `<bdi dir="ltr">`+tc.uri+`</bdi>`)
			assert.Contains(t, row, `notice notice-caution`)
			assert.Contains(t, row, `<p>`+arabicMsg+`</p>`)
			// The cell holding the notice must not carry cell-mono, which would force Arabic prose into monospace.
			assert.NotContains(t, row, `<td class="cell-mono`)
		})
	}
}
