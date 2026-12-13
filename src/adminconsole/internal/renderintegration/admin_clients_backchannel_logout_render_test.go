package renderintegration

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminclienthandlers"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const backchannelLogoutTab = `<a class="tab-item" href="/admin/clients/7/backchannel-logout"`

// uriInputRe and sessionRequiredRe match the tab's two controls, whatever order their attributes
// come in.
var (
	uriInputRe        = regexp.MustCompile(`<input [^>]*id="backchannelLogoutUri"[^>]*>`)
	sessionRequiredRe = regexp.MustCompile(`<input [^>]*id="backchannelLogoutSessionRequired"[^>]*>`)
)

// Every tab of a client links to its Back-channel logout tab, right after Sign-out redirect URIs and
// before Web origins, and marks it current on its own page only (#784 decision 9).
func TestRender_AdminClientTabs_BackchannelLogoutFollowsSignOutRedirectURIs(t *testing.T) {
	pages := &clientPagesAPI{client: &api.ClientResponse{ID: 7, ClientIdentifier: "a-web-app", AuthorizationCodeEnabled: true}}
	tabs := clientTabs(t, pages)
	require.Contains(t, tabs, "backchannel-logout", "the tab has a handler of its own")
	for tab, handler := range tabs {
		t.Run(tab, func(t *testing.T) {
			out := serveClientTab(t, handler, tab, "en")

			signOut := strings.Index(out, signOutListTab)
			backchannel := strings.Index(out, backchannelLogoutTab)
			webOrigins := strings.Index(out, `<a class="tab-item" href="/admin/clients/7/web-origins"`)
			require.NotEqual(t, -1, backchannel, "the %s tab links to the Back-channel logout tab", tab)
			assert.Less(t, signOut, backchannel, "Back-channel logout follows Sign-out redirect URIs")
			assert.Less(t, backchannel, webOrigins, "Back-channel logout comes before Web origins")

			current := strings.Contains(out, backchannelLogoutTab+` aria-current="page">Back-channel logout</a>`)
			plain := strings.Contains(out, backchannelLogoutTab+`>Back-channel logout</a>`)
			assert.Equal(t, tab == "backchannel-logout", current, "the tab is current on its own page only")
			assert.Equal(t, tab != "backchannel-logout", plain, "the tab is named Back-channel logout")
		})
	}
}

// A client that signs users in gets a form with the URI and the checkbox, drawn as stored, the line
// saying what the URI is for, and one Save; the form posts to the tab itself.
func TestRender_AdminClientBackchannelLogout_AClientThatSignsUsersIn(t *testing.T) {
	pages := &clientPagesAPI{client: &api.ClientResponse{ID: 7, ClientIdentifier: "a-web-app", AuthorizationCodeEnabled: true,
		BackchannelLogoutURI: "https://app.example.com/backchannel-logout?tenant=a&x=1", BackchannelLogoutSessionRequired: true}}

	out := serveClientTab(t, clientTabs(t, pages)["backchannel-logout"], "backchannel-logout", "en")

	assert.Contains(t, out, `<title>Back-channel logout – a-web-app – Test</title>`)
	assert.Contains(t, out, `<form id="formClientBackchannelLogout" class="panel" method="post" novalidate`)
	assert.Contains(t, out, `When a session this client was on ends, the auth server POSTs a signed token to this address on your app&#39;s server, so your app can sign the user out too. Leave it empty and nothing is sent.`)
	assert.Contains(t, out, `<label class="field-label" for="backchannelLogoutUri">Back-channel logout URI</label>`)

	uri := uriInputRe.FindString(out)
	require.NotEmpty(t, uri, "the URI is an input")
	assert.Contains(t, uri, `name="backchannelLogoutUri"`)
	assert.Contains(t, uri, `type="url"`)
	assert.Contains(t, uri, `value="https://app.example.com/backchannel-logout?tenant=a&amp;x=1"`, "the URI as stored, query included")
	assert.NotContains(t, uri, `aria-invalid`, "nothing is refused on a first draw")

	assertCheckRow(t, out, checkRowWant{
		inputID:   "backchannelLogoutSessionRequired",
		name:      "backchannelLogoutSessionRequired",
		checked:   true,
		labelID:   "backchannelLogoutSessionRequiredLabel",
		labelText: "Require the session identifier",
		describedBy: []checkRowDescription{{
			id:    "backchannelLogoutSessionRequiredHint",
			class: "field-hint",
			text:  "Every token sent to this client names the session (sid). Turn it on when your app finds its sessions by sid alone.",
		}},
	})

	assert.Equal(t, 1, strings.Count(out, `id="btnSave"`))
	assert.NotContains(t, out, `data-confirm-always=`, "an ordinary client's save asks nothing")
	assert.NotContains(t, out, `A back-channel logout URI is for the authorization code flow`)
	assert.NotContains(t, out, `id="backchannel-logout-uri-problems"`)
}

// A stored back-channel logout URI that the admin API reports problems on is marked with a caution
// notice beside the URI field, linked by aria-describedby, with HTML escaped and Arabic prose
// aligned right-to-left outside monospace (#712 decision 10). A client without a sign-in flow
// that still has a stored URI shows its clearing-state caution notice and the URI, and no problem
// marker (#793 decision 1).
func TestRender_AdminClientBackchannelLogout_MarksStoredURIProblems(t *testing.T) {
	const syntaxMsg = "Back-channel logout URI must be valid RFC 3986 syntax (percent-encode spaces, non-ASCII characters and brackets outside an IPv6 address)."

	t.Run("one problem shows caution notice described on URI field", func(t *testing.T) {
		pages := &clientPagesAPI{client: &api.ClientResponse{
			ID:                           7,
			ClientIdentifier:             "a-web-app",
			AuthorizationCodeEnabled:     true,
			BackchannelLogoutURI:         "https://app.example.com/bcl[bad]",
			BackchannelLogoutURIProblems: []api.URIProblemResponse{{Rule: "invalid_syntax", Message: syntaxMsg}},
		}}

		out := serveClientTab(t, clientTabs(t, pages)["backchannel-logout"], "backchannel-logout", "en")

		noticeRe := regexp.MustCompile(`(?s)<div class="notice notice-caution mt-2" id="backchannel-logout-uri-problems">.*?</div>`)
		notice := noticeRe.FindString(out)
		require.NotEmpty(t, notice, "caution notice is rendered")
		assert.Contains(t, notice, `<p>`+syntaxMsg+`</p>`)
		assert.NotContains(t, notice, `<ul`)
		uri := uriInputRe.FindString(out)
		require.NotEmpty(t, uri)
		assert.Contains(t, uri, `value="https://app.example.com/bcl[bad]"`)
		assert.Contains(t, uri, `dir="ltr"`)
		assert.Regexp(t, `aria-describedby="[^"]*\bbackchannel-logout-uri-problems\b[^"]*"`, uri)
		assert.NotContains(t, uri, `aria-invalid`, "a stored problem notice alone does not mark the field invalid before submission")
	})

	t.Run("escapes HTML in problem messages", func(t *testing.T) {
		pages := &clientPagesAPI{client: &api.ClientResponse{
			ID:                           7,
			ClientIdentifier:             "a-web-app",
			AuthorizationCodeEnabled:     true,
			BackchannelLogoutURI:         "https://app.example.com/bcl[bad]",
			BackchannelLogoutURIProblems: []api.URIProblemResponse{{Rule: "invalid_syntax", Message: "Bad <script>alert(1)</script>"}},
		}}

		out := serveClientTab(t, clientTabs(t, pages)["backchannel-logout"], "backchannel-logout", "en")

		assert.NotContains(t, out, `<script>alert(1)</script>`)
		assert.Contains(t, out, `Bad &lt;script&gt;alert(1)&lt;/script&gt;`)
	})

	t.Run("right-to-left Arabic keeps URI input dir=ltr and problem prose outside monospace", func(t *testing.T) {
		const arabicMsg = "يجب أن يتبع الـ back-channel logout URI صياغة RFC 3986 الصالحة."
		pages := &clientPagesAPI{client: &api.ClientResponse{
			ID:                           7,
			ClientIdentifier:             "a-web-app",
			AuthorizationCodeEnabled:     true,
			BackchannelLogoutURI:         "https://app.example.com/bcl[bad]",
			BackchannelLogoutURIProblems: []api.URIProblemResponse{{Rule: "invalid_syntax", Message: arabicMsg}},
		}}

		out := serveClientTab(t, clientTabs(t, pages)["backchannel-logout"], "backchannel-logout", "ar")

		assert.Contains(t, out, `dir="rtl"`)
		uri := uriInputRe.FindString(out)
		require.NotEmpty(t, uri)
		assert.Contains(t, uri, `dir="ltr"`)
		assert.Contains(t, out, `<div class="notice notice-caution mt-2" id="backchannel-logout-uri-problems">`)
		assert.Contains(t, out, `<p>`+arabicMsg+`</p>`)
	})

	t.Run("hidden when client has no sign-in flow", func(t *testing.T) {
		pages := &clientPagesAPI{client: &api.ClientResponse{
			ID:                           7,
			ClientIdentifier:             "a-service",
			ClientCredentialsEnabled:     true,
			BackchannelLogoutURI:         "https://app.example.com/bcl[bad]",
			BackchannelLogoutURIProblems: []api.URIProblemResponse{{Rule: "invalid_syntax", Message: syntaxMsg}},
		}}

		out := serveClientTab(t, clientTabs(t, pages)["backchannel-logout"], "backchannel-logout", "en")
		body := pageBodyAfterNoscript(t, out)
		assert.Contains(t, body, `notice notice-caution`, "the clearing state shows its own caution notice")
		assert.Contains(t, body, `<bdi dir="ltr">https://app.example.com/bcl[bad]</bdi>`)
		assert.NotContains(t, body, syntaxMsg)
		assert.NotContains(t, body, `backchannel-logout-uri-problems`)
	})
}

// A client with neither the authorization code flow nor the implicit flow that still has a stored
// URI gets the clearing state: the caution notice, the URI as read-only left-to-right text, and
// one confirmed "Clear URI" button; no URI input, no checkbox, no Save (#793 decision 1).
func TestRender_AdminClientBackchannelLogout_AClientWithoutASignInFlowAndAStoredURI(t *testing.T) {
	const (
		storedURI   = "https://app.example.com/backchannel-logout?tenant=a&x=1"
		clearNotice = "A back-channel logout URI is for the authorization code flow and the implicit flow, and this client has neither. It still has the URI below, and the auth server can still send back-channel logout tokens to it when a session this client was on ends. Clear the URI and no back-channel logout token is sent for a session that ends after that. To change it instead, turn one of the flows on, on the OAuth2 flows tab."
		dialogTitle = "Clear the back-channel logout URI?"
		dialogBody  = "The URI will be removed, and no back-channel logout token will be sent to this client for a session that ends after that. To set a URI again, the client needs the authorization code flow or the implicit flow."
	)

	t.Run("shows caution notice, read-only URI and confirmed Clear URI button", func(t *testing.T) {
		pages := &clientPagesAPI{client: &api.ClientResponse{
			ID:                       7,
			ClientIdentifier:         "a-service",
			ClientCredentialsEnabled: true,
			BackchannelLogoutURI:     storedURI,
		}}

		out := serveClientTab(t, clientTabs(t, pages)["backchannel-logout"], "backchannel-logout", "en")

		assert.Contains(t, out, `notice notice-caution`)
		assert.Contains(t, out, clearNotice)
		assert.Contains(t, out, `<bdi dir="ltr">https://app.example.com/backchannel-logout?tenant=a&amp;x=1</bdi>`)
		assert.Contains(t, out, `<input type="hidden" name="action" value="clear">`)
		assert.Contains(t, out, `id="btnClearUri"`)
		assert.Contains(t, out, `>Clear URI</button>`)
		assert.Contains(t, out, `data-confirm-dialog="confirmClear"`)
		assert.Contains(t, out, `data-confirm-title="`+dialogTitle+`"`)
		assert.Contains(t, out, `data-confirm-always="`+dialogBody+`"`)
		assert.Contains(t, out, `id="confirmClear_modalDialog"`)
		assert.Contains(t, out, `>Cancel</button>`)
		assert.NotContains(t, out, `id="backchannelLogoutUri"`)
		assert.NotContains(t, out, `id="backchannelLogoutSessionRequired"`)
		assert.NotContains(t, out, `id="btnSave"`)
		assert.NotContains(t, out, `id="backchannel-logout-uri-problems"`)
	})

	t.Run("confirmation dialog is the same on a system-level client", func(t *testing.T) {
		pages := &clientPagesAPI{client: &api.ClientResponse{
			ID:                   7,
			ClientIdentifier:     "admin-console-client",
			IsSystemLevelClient:  true,
			BackchannelLogoutURI: "https://app.example.com/bcl",
		}}

		out := serveClientTab(t, clientTabs(t, pages)["backchannel-logout"], "backchannel-logout", "en")

		assert.Contains(t, out, `data-confirm-always="`+dialogBody+`"`)
		assert.NotContains(t, out, `a wrong change can stop administrators from signing in`)
	})

	t.Run("escapes HTML in the stored URI", func(t *testing.T) {
		pages := &clientPagesAPI{client: &api.ClientResponse{
			ID:                       7,
			ClientIdentifier:         "a-service",
			ClientCredentialsEnabled: true,
			BackchannelLogoutURI:     "https://app.example.com/bcl?<script>alert(1)</script>",
		}}

		out := serveClientTab(t, clientTabs(t, pages)["backchannel-logout"], "backchannel-logout", "en")

		assert.NotContains(t, out, `<script>alert(1)</script>`)
		assert.Contains(t, out, `<bdi dir="ltr">https://app.example.com/bcl?&lt;script&gt;alert(1)&lt;/script&gt;</bdi>`)
	})

	t.Run("in Arabic the page is right-to-left and the stored URI stays left-to-right", func(t *testing.T) {
		pages := &clientPagesAPI{client: &api.ClientResponse{
			ID:                       7,
			ClientIdentifier:         "a-service",
			ClientCredentialsEnabled: true,
			BackchannelLogoutURI:     "https://app.example.com/backchannel-logout",
		}}

		out := serveClientTab(t, clientTabs(t, pages)["backchannel-logout"], "backchannel-logout", "ar")

		assert.Contains(t, out, `dir="rtl"`)
		assert.Contains(t, out, `<bdi dir="ltr">https://app.example.com/backchannel-logout</bdi>`)
		assert.NotContains(t, out, clearNotice)
	})
}

// A client with neither the authorization code flow nor the implicit flow and no stored URI: the
// tab shows the note its neighbour shows instead of the form.
func TestRender_AdminClientBackchannelLogout_AClientWithoutASignInFlow(t *testing.T) {
	pages := &clientPagesAPI{client: &api.ClientResponse{ID: 7, ClientIdentifier: "a-service", ClientCredentialsEnabled: true}}

	out := serveClientTab(t, clientTabs(t, pages)["backchannel-logout"], "backchannel-logout", "en")

	assert.Contains(t, out, `A back-channel logout URI is for the authorization code flow and the implicit flow. Turn one of them on, on the OAuth2 flows tab, to set it here.`)
	assert.Contains(t, out, `notice notice-note`)
	assert.NotContains(t, out, `id="formClientBackchannelLogout"`)
	assert.NotContains(t, out, `id="btnSave"`)
}

// Saving the admin console's own client asks first, with the warning every save of it carries.
func TestRender_AdminClientBackchannelLogout_TheSystemClientAsksBeforeSaving(t *testing.T) {
	pages := &clientPagesAPI{client: &api.ClientResponse{ID: 7, ClientIdentifier: "admin-console-client", AuthorizationCodeEnabled: true, IsSystemLevelClient: true}}

	out := serveClientTab(t, clientTabs(t, pages)["backchannel-logout"], "backchannel-logout", "en")

	assert.Contains(t, out, `data-confirm-dialog="confirmSave"`)
	assert.Contains(t, out, `data-confirm-always="This is the admin console&#39;s own client: a wrong change can stop administrators from signing in to the admin console."`)
}

// renderBackchannelLogout draws the tab from bind, in English, as an administrator holding
// authserver:manage.
func renderBackchannelLogout(t *testing.T, bind map[string]interface{}) string {
	t.Helper()
	return renderBackchannelLogoutWithScope(t, bind, "openid authserver:manage")
}

func renderBackchannelLogoutWithScope(t *testing.T, bind map[string]interface{}, scope string) string {
	t.Helper()
	if _, has := bind["callerCan"]; !has {
		isManage := strings.Contains(scope, "authserver:manage ") || strings.HasSuffix(scope, "authserver:manage")
		bind["callerCan"] = api.ClientCallerCanResponse{
			Change:                  true,
			SetBackchannelLogoutURI: isManage,
		}
	}
	return renderPageWithScope(t, sharedRenderer, "/admin/clients/7/backchannel-logout", "/layouts/menu_layout.html", "/admin_clients_backchannel_logout.html",
		bind, nil, scope, "en", &api.PublicSettingsResponse{AppName: "Test", SMTPEnabled: true})
}

// A refusal about the URI is drawn directly under the input as a field-error, before its help
// and any stored-URI caution, with no top notice; the URI is marked invalid, focused, keeps what
// was typed and names the field-error first in aria-describedby. A refusal naming no field keeps
// #backchannel-logout-error at the top and marks nothing invalid (#845).
func TestRender_AdminClientBackchannelLogout_ARefusalMarksItsField(t *testing.T) {
	t.Run("URI refused", func(t *testing.T) {
		client := adminclienthandlers.ClientBackchannelLogout{ClientID: 7, ClientIdentifier: "a-web-app",
			CanManageBackchannelLogout: true, BackchannelLogoutURI: "ftp://typed.example.com/bcl"}

		out := renderBackchannelLogout(t, map[string]interface{}{"client": client,
			"error": "Back-channel logout URI must use https or http: ftp://typed.example.com/bcl", "errorField": "backchannelLogoutUri"})

		assert.NotContains(t, out, `id="backchannel-logout-error"`)
		assert.NotContains(t, out, `notice-danger`)
		uri := uriInputRe.FindString(out)
		require.NotEmpty(t, uri)
		assert.Contains(t, uri, `aria-invalid="true"`)
		assert.True(t, hasAttr(uri, "autofocus"), "the refused field takes the focus: %s", uri)
		assert.Contains(t, uri, `aria-describedby="backchannelLogoutUri-error backchannelLogoutUriHint"`)
		assert.Contains(t, uri, `value="ftp://typed.example.com/bcl"`)
		assert.Regexp(t, `<input [^>]*id="backchannelLogoutUri"[^>]*>\s*<p class="field-error" id="backchannelLogoutUri-error">Back-channel logout URI must use https or http: ftp://typed\.example\.com/bcl</p>\s*<p class="field-hint" id="backchannelLogoutUriHint">`, out)
		checkbox := sessionRequiredRe.FindString(out)
		assert.NotContains(t, checkbox, `aria-invalid`, "the refusal is not about the checkbox")
	})

	t.Run("URI refused beside stored URI problems caution", func(t *testing.T) {
		client := adminclienthandlers.ClientBackchannelLogout{
			ClientID:                   7,
			ClientIdentifier:           "a-web-app",
			CanManageBackchannelLogout: true,
			BackchannelLogoutURI:       "https://app.example.com/bcl[bad]",
			BackchannelLogoutURIProblems: []api.URIProblemResponse{
				{Rule: "invalid_syntax", Message: "Stored syntax problem."},
			},
		}

		out := renderBackchannelLogout(t, map[string]interface{}{"client": client,
			"error": "Only an administrator holding authserver:manage can set or change it.", "errorField": "backchannelLogoutUri"})

		assert.NotContains(t, out, `id="backchannel-logout-error"`)
		assert.NotContains(t, out, `notice-danger`)
		uri := uriInputRe.FindString(out)
		require.NotEmpty(t, uri)
		assert.Contains(t, uri, `aria-describedby="backchannelLogoutUri-error backchannel-logout-uri-problems backchannelLogoutUriHint"`)
		assert.Contains(t, uri, `aria-invalid="true"`)
		assert.True(t, hasAttr(uri, "autofocus"))
		assert.Regexp(t, `<input [^>]*id="backchannelLogoutUri"[^>]*>\s*<p class="field-error" id="backchannelLogoutUri-error">Only an administrator holding authserver:manage can set or change it\.</p>\s*<p class="field-hint" id="backchannelLogoutUriHint">.*?</p>\s*<div class="notice notice-caution mt-2" id="backchannel-logout-uri-problems">`, out)
	})

	t.Run("no field", func(t *testing.T) {
		client := adminclienthandlers.ClientBackchannelLogout{
			ClientID:                   7,
			ClientIdentifier:           "a-web-app",
			CanManageBackchannelLogout: true,
			BackchannelLogoutURI:       "https://app.example.com/bcl[bad]",
			BackchannelLogoutURIProblems: []api.URIProblemResponse{
				{Rule: "invalid_syntax", Message: "Stored syntax problem."},
			},
		}

		out := renderBackchannelLogout(t, map[string]interface{}{"client": client,
			"error": "General refusal.", "errorField": ""})

		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="backchannel-logout-error">`)
		assert.Contains(t, out, `<p>General refusal.</p>`)
		assert.NotContains(t, out, `class="field-error"`)
		uri := uriInputRe.FindString(out)
		require.NotEmpty(t, uri)
		assert.Contains(t, uri, `aria-describedby="backchannel-logout-uri-problems backchannelLogoutUriHint"`)
		assert.NotContains(t, uri, `aria-invalid`)
		assert.False(t, hasAttr(uri, "autofocus"))
	})
}

// An administrator without authserver:manage sees the stored URI as text (no URI input), is told
// only an administrator holding authserver:manage sets or changes it, and gets a Clear control when
// a URI is stored (#1127 decision 16); one holding authserver:manage gets the URI input without that note.
func TestRender_AdminClientBackchannelLogout_SaysWhoSetsTheURI(t *testing.T) {
	const manageOnly = "Only an administrator holding authserver:manage can set or change it. You can clear it."
	client := adminclienthandlers.ClientBackchannelLogout{
		ClientID:                   7,
		ClientIdentifier:           "a-web-app",
		CanManageBackchannelLogout: true,
		BackchannelLogoutURI:       "https://app.example.com/bcl",
	}

	withManage := renderBackchannelLogout(t, map[string]interface{}{"client": client})
	assert.NotContains(t, withManage, manageOnly)
	assert.NotEmpty(t, uriInputRe.FindString(withManage))

	withoutManage := renderBackchannelLogoutWithScope(t, map[string]interface{}{"client": client}, "openid authserver:manage-clients")
	assert.Contains(t, withoutManage, manageOnly)
	assert.Empty(t, uriInputRe.FindString(withoutManage), "no URI input for a caller who may not set a URI")
	assert.Contains(t, withoutManage, `<bdi dir="ltr">https://app.example.com/bcl</bdi>`)
	assert.Contains(t, withoutManage, `id="btnClearUri"`)
	assert.Contains(t, withoutManage, `id="btnSave"`)
}

// A save drawn back from its redirect says it was saved in whichever state the tab then renders:
// on the form, in the clearing state, or above the note when the client lost its sign-in flows
// meanwhile, and reloading returns to the note alone (#793).
func TestRender_AdminClientBackchannelLogout_Saved(t *testing.T) {
	t.Run("form state shows saved notice", func(t *testing.T) {
		client := adminclienthandlers.ClientBackchannelLogout{ClientID: 7, ClientIdentifier: "a-web-app", CanManageBackchannelLogout: true}

		out := renderBackchannelLogout(t, map[string]interface{}{"client": client, "savedSuccessfully": true})

		assert.Contains(t, out, `<div class="notice notice-positive" role="status">`)
		assert.Contains(t, out, `Back-channel logout settings saved.`)
		assert.NotContains(t, out, `Back-channel logout URI cleared.`)
	})

	t.Run("note state shows saved notice above the note and reload returns to the note alone", func(t *testing.T) {
		apiClient := &backchannelLogoutPostAPI{
			client: &api.ClientResponse{
				ID:                       7,
				ClientIdentifier:         "a-service",
				ClientCredentialsEnabled: true,
				BackchannelLogoutURI:     "https://app.example.com/bcl",
			},
		}
		h := sharedRenderer
		sess := newRenderSessionStore(t)
		postHandler := adminclienthandlers.HandleBackchannelLogoutPost(h, sess, apiClient, nil, "https://console.example")
		getHandler := adminclienthandlers.HandleBackchannelLogoutGet(h, sess, apiClient)

		postReq := handlertest.Request(http.MethodPost, "/admin/clients/7/backchannel-logout",
			withFullAdminJWT(), handlertest.WithPathValue("clientId", "7"),
			handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test"}),
			handlertest.WithForm(url.Values{"backchannelLogoutUri": {""}}))
		postReq = postReq.WithContext(i18n.WithLocale(postReq.Context(), true, "en"))
		postRec := httptest.NewRecorder()
		postHandler.ServeHTTP(postRec, postReq)
		require.Equal(t, http.StatusFound, postRec.Code)
		assert.Empty(t, apiClient.client.BackchannelLogoutURI)

		getTab := func(cookies []*http.Cookie) (string, []*http.Cookie) {
			t.Helper()
			req := handlertest.Request(http.MethodGet, "/admin/clients/7/backchannel-logout",
				withFullAdminJWT(), handlertest.WithPathValue("clientId", "7"),
				handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test"}))
			req = req.WithContext(i18n.WithLocale(req.Context(), true, "en"))
			for _, c := range cookies {
				req.AddCookie(c)
			}
			rec := httptest.NewRecorder()
			getHandler.ServeHTTP(rec, req)
			require.Equal(t, http.StatusOK, rec.Code)
			nextCookies := rec.Result().Cookies()
			if len(nextCookies) == 0 {
				nextCookies = cookies
			}
			return rec.Body.String(), nextCookies
		}

		firstOut, cookies := getTab(postRec.Result().Cookies())
		savedIdx := strings.Index(firstOut, `Back-channel logout settings saved.`)
		noteIdx := strings.Index(firstOut, `A back-channel logout URI is for the authorization code flow and the implicit flow.`)
		require.NotEqual(t, -1, savedIdx, "the ordinary saved notice is shown")
		require.NotEqual(t, -1, noteIdx, "the no-flow note is shown")
		assert.Less(t, savedIdx, noteIdx, "the saved notice sits above the note")
		assert.Equal(t, 1, strings.Count(firstOut, `<div class="notice notice-positive" role="status">`))
		assert.NotContains(t, firstOut, `Back-channel logout URI cleared.`)
		assert.NotContains(t, firstOut, `id="btnSave"`)
		assert.NotContains(t, firstOut, `id="btnClearUri"`)

		reloadOut, _ := getTab(cookies)
		assert.NotContains(t, reloadOut, `Back-channel logout settings saved.`)
		assert.NotContains(t, reloadOut, `Back-channel logout URI cleared.`)
		assert.NotContains(t, reloadOut, `role="status"`)
		assert.Contains(t, reloadOut, `A back-channel logout URI is for the authorization code flow and the implicit flow.`)
		assert.NotContains(t, reloadOut, `id="btnSave"`)
		assert.NotContains(t, reloadOut, `id="btnClearUri"`)
	})

	t.Run("clearing state shows saved notice above the caution notice", func(t *testing.T) {
		client := adminclienthandlers.ClientBackchannelLogout{
			ClientID:                  7,
			ClientIdentifier:          "a-service",
			CanClearBackchannelLogout: true,
			BackchannelLogoutURI:      "https://app.example.com/bcl",
		}

		out := renderBackchannelLogout(t, map[string]interface{}{"client": client, "savedSuccessfully": true})

		body := pageBodyAfterNoscript(t, out)
		savedIdx := strings.Index(body, `Back-channel logout settings saved.`)
		cautionIdx := strings.Index(body, `notice notice-caution`)
		require.NotEqual(t, -1, savedIdx, "the ordinary saved notice is shown")
		require.NotEqual(t, -1, cautionIdx, "the clearing caution notice is shown")
		assert.Less(t, savedIdx, cautionIdx, "the saved notice sits above the caution notice")
		assert.Equal(t, 1, strings.Count(body, `<div class="notice notice-positive" role="status">`))
		assert.NotContains(t, body, `Back-channel logout URI cleared.`)
	})
}

// After a clearing, the tab says "Back-channel logout URI cleared." in whichever state it then
// shows: above the note for a client still without a sign-in flow, and on the form for one that
// got a flow back meanwhile (#793 decision 1).
func TestRender_AdminClientBackchannelLogout_Cleared(t *testing.T) {
	t.Run("note state shows cleared notice above the note", func(t *testing.T) {
		client := adminclienthandlers.ClientBackchannelLogout{ClientID: 7, ClientIdentifier: "a-service"}

		out := renderBackchannelLogout(t, map[string]interface{}{"client": client, "uriCleared": true})

		clearedIdx := strings.Index(out, `Back-channel logout URI cleared.`)
		noteIdx := strings.Index(out, `A back-channel logout URI is for the authorization code flow and the implicit flow.`)
		require.NotEqual(t, -1, clearedIdx, "the cleared notice is shown")
		require.NotEqual(t, -1, noteIdx, "the usual note is shown")
		assert.Less(t, clearedIdx, noteIdx, "the cleared notice sits above the note")
		assert.Contains(t, out, `<div class="notice notice-positive" role="status">`)
		assert.NotContains(t, out, `Back-channel logout settings saved.`)
	})

	t.Run("form state shows cleared notice with empty URI", func(t *testing.T) {
		client := adminclienthandlers.ClientBackchannelLogout{ClientID: 7, ClientIdentifier: "a-web-app", CanManageBackchannelLogout: true}

		out := renderBackchannelLogout(t, map[string]interface{}{"client": client, "uriCleared": true})

		assert.Contains(t, out, `<div class="notice notice-positive" role="status">`)
		assert.Contains(t, out, `Back-channel logout URI cleared.`)
		assert.NotContains(t, out, `Back-channel logout settings saved.`)
		uri := uriInputRe.FindString(out)
		require.NotEmpty(t, uri)
		assert.Contains(t, uri, `value=""`)
	})
}

// backchannelLogoutPostAPI stubs the Back-channel logout tab's port for refused and successful POST
// render tests, applying successful updates to the stored client for subsequent reads.
type backchannelLogoutPostAPI struct {
	client    *api.ClientResponse
	updateErr error
}

func (s *backchannelLogoutPostAPI) GetClient(context.Context, string, int64) (*api.GetClientResponse, error) {
	return &api.GetClientResponse{
		Client: *s.client,
		CallerCan: api.ClientCallerCanResponse{
			Change:                  true,
			SetBackchannelLogoutURI: true,
		},
	}, nil
}

func (s *backchannelLogoutPostAPI) UpdateClientBackchannelLogout(_ context.Context, _ string, _ int64, req *api.UpdateClientBackchannelLogoutRequest) (*api.ClientResponse, error) {
	if s.updateErr != nil {
		return nil, s.updateErr
	}
	if req != nil {
		if req.BackchannelLogoutURI != nil {
			s.client.BackchannelLogoutURI = *req.BackchannelLogoutURI
		}
		if req.BackchannelLogoutSessionRequired != nil {
			s.client.BackchannelLogoutSessionRequired = *req.BackchannelLogoutSessionRequired
		}
	}
	return s.client, nil
}

// postBackchannelLogoutRender runs the real Back-channel logout POST handler with the real renderer
// in locale and returns the rendered page.
func postBackchannelLogoutRender(t *testing.T, apiClient *backchannelLogoutPostAPI, form url.Values, locale string) string {
	t.Helper()
	h := sharedRenderer
	handler := adminclienthandlers.HandleBackchannelLogoutPost(h, newRenderSessionStore(t), apiClient, nil, "https://console.example")
	req := handlertest.Request(http.MethodPost, "/admin/clients/7/backchannel-logout",
		withFullAdminJWT(), handlertest.WithPathValue("clientId", "7"),
		handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test"}),
		handlertest.WithForm(form))
	req = req.WithContext(i18n.WithLocale(req.Context(), true, locale))
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code, "refused POST renders the tab in %s: %s", locale, rec.Body.String())
	return rec.Body.String()
}

// A refused clearing on an administrator client draws the administrator-client sentence in the
// state it came from (the clearing state or the ordinary form), without marking the URI field
// invalid (#793 decision 2).
func TestRender_AdminClientBackchannelLogout_AdminClientRefusalInBothStates(t *testing.T) {
	const refusal = "Only a person who holds authserver:manage can make this change."

	t.Run("clearing state from bind", func(t *testing.T) {
		client := adminclienthandlers.ClientBackchannelLogout{
			ClientID:                  7,
			ClientIdentifier:          "admin-service",
			CanClearBackchannelLogout: true,
			BackchannelLogoutURI:      "https://app.example.com/bcl",
		}

		out := renderBackchannelLogout(t, map[string]interface{}{
			"client":     client,
			"error":      refusal,
			"errorField": "",
		})

		body := pageBodyAfterNoscript(t, out)
		errIdx := strings.Index(body, `<div class="notice notice-danger" role="alert" id="backchannel-logout-error">`)
		cautionIdx := strings.Index(body, `notice notice-caution`)
		require.NotEqual(t, -1, errIdx, "the danger notice is drawn")
		require.NotEqual(t, -1, cautionIdx, "the clearing state's caution notice is still drawn")
		assert.Less(t, errIdx, cautionIdx, "the refusal sits above the caution notice")
		assert.Contains(t, out, `<p>`+refusal+`</p>`)
		assert.Contains(t, out, `<bdi dir="ltr">https://app.example.com/bcl</bdi>`)
		assert.Contains(t, out, `id="btnClearUri"`)
		assert.NotContains(t, out, `id="backchannelLogoutUri"`)
		assert.NotContains(t, out, `id="backchannelLogoutSessionRequired"`)
		assert.NotContains(t, out, `id="btnSave"`)
	})

	t.Run("ordinary form from bind does not mark the URI field invalid", func(t *testing.T) {
		client := adminclienthandlers.ClientBackchannelLogout{
			ClientID:                         7,
			ClientIdentifier:                 "admin-web-app",
			CanManageBackchannelLogout:       true,
			BackchannelLogoutURI:             "",
			BackchannelLogoutSessionRequired: true,
		}

		out := renderBackchannelLogout(t, map[string]interface{}{
			"client":     client,
			"error":      refusal,
			"errorField": "",
		})

		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="backchannel-logout-error">`)
		assert.Contains(t, out, `<p>`+refusal+`</p>`)
		uri := uriInputRe.FindString(out)
		require.NotEmpty(t, uri, "the editable form is drawn")
		assert.Contains(t, uri, `value=""`)
		assert.NotContains(t, uri, `aria-invalid`, "the refusal is not drawn as a fault of the URI field")
		assert.False(t, hasAttr(uri, "autofocus"), "the URI field is not focused as invalid: %s", uri)
		assert.NotContains(t, uri, `backchannel-logout-error`, "the URI field is not described by the administrator-client notice")
		assert.Contains(t, uri, `aria-describedby="backchannelLogoutUriHint"`)
		checkbox := sessionRequiredRe.FindString(out)
		require.NotEmpty(t, checkbox)
		assert.True(t, hasAttr(checkbox, "checked"), "submitted checkbox state is preserved: %s", checkbox)
		assert.Contains(t, out, `id="btnSave"`)
	})

	t.Run("simulated 403 MANAGE_SCOPE_REQUIRED on clearing renders in the clearing state", func(t *testing.T) {
		out := postBackchannelLogoutRender(t, &backchannelLogoutPostAPI{
			client: &api.ClientResponse{
				ID:                       7,
				ClientIdentifier:         "admin-service",
				ClientCredentialsEnabled: true,
				BackchannelLogoutURI:     "https://app.example.com/bcl",
			},
			updateErr: &apiclient.APIError{Code: "MANAGE_SCOPE_REQUIRED", StatusCode: http.StatusForbidden, Message: "API message"},
		}, url.Values{"action": {"clear"}}, "en")

		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="backchannel-logout-error">`)
		assert.Contains(t, out, `<p>`+refusal+`</p>`)
		assert.Contains(t, out, `<bdi dir="ltr">https://app.example.com/bcl</bdi>`)
		assert.Contains(t, out, `id="btnClearUri"`)
		assert.NotContains(t, out, `id="backchannelLogoutUri"`)
	})

	t.Run("simulated 403 MANAGE_SCOPE_REQUIRED on ordinary form empty URI renders without invalid URI", func(t *testing.T) {
		out := postBackchannelLogoutRender(t, &backchannelLogoutPostAPI{
			client: &api.ClientResponse{
				ID:                       7,
				ClientIdentifier:         "admin-web-app",
				AuthorizationCodeEnabled: true,
				BackchannelLogoutURI:     "https://app.example.com/bcl",
			},
			updateErr: &apiclient.APIError{Code: "MANAGE_SCOPE_REQUIRED", StatusCode: http.StatusForbidden, Message: "API message"},
		}, url.Values{"backchannelLogoutUri": {""}}, "en")

		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="backchannel-logout-error">`)
		assert.Contains(t, out, `<p>`+refusal+`</p>`)
		uri := uriInputRe.FindString(out)
		require.NotEmpty(t, uri)
		assert.NotContains(t, uri, `aria-invalid`)
		assert.False(t, hasAttr(uri, "autofocus"))
		assert.NotContains(t, uri, `backchannel-logout-error`)
	})
}

// The tab's strings are in every built-in catalog: a missing key leaks its own name into the page,
// and an untranslated one shows the English sentence.
func TestRender_AdminClientBackchannelLogout_InEveryLocale(t *testing.T) {
	leakedKey := regexp.MustCompile(`adminconsole\.[a-z_.]+`)
	for _, locale := range i18n.CatalogTags() {
		for _, client := range []*api.ClientResponse{
			{ID: 7, ClientIdentifier: "a-web-app", AuthorizationCodeEnabled: true, BackchannelLogoutURI: "https://app.example.com/bcl"},
			{ID: 7, ClientIdentifier: "a-service", ClientCredentialsEnabled: true, BackchannelLogoutURI: "https://app.example.com/bcl"},
			{ID: 7, ClientIdentifier: "a-service", ClientCredentialsEnabled: true},
		} {
			out := serveClientTab(t, clientTabs(t, &clientPagesAPI{client: client})["backchannel-logout"], "backchannel-logout", locale)
			visible := regexp.MustCompile(`(?s)<script.*?</script>`).ReplaceAllString(out, "")
			assert.Empty(t, leakedKey.FindString(visible), "%s: a catalog key leaked into the page", locale)
			if locale != "en" {
				// The field's label is the protocol's name, which a language may keep in English, as
				// Polish does, so the sentences around it show the translation.
				for _, english := range []string{
					"An https address, or plain http on a confidential client an administrator created",
					"Require the session identifier",
					"auth server POSTs",
					"for the authorization code flow and the implicit flow",
					"and this client has neither",
					"Clear URI",
					"Clear the back-channel logout URI?",
					"The URI will be removed",
				} {
					assert.NotContains(t, visible, english, "%s: the tab is translated", locale)
				}
			}
		}
		for _, tc := range []struct {
			bind  map[string]interface{}
			scope string
		}{
			{map[string]interface{}{"savedSuccessfully": true, "callerCan": api.ClientCallerCanResponse{Change: true, SetBackchannelLogoutURI: true}, "client": adminclienthandlers.ClientBackchannelLogout{ClientID: 7, ClientIdentifier: "a-web-app", CanManageBackchannelLogout: true}}, "openid authserver:manage"},
			{map[string]interface{}{"callerCan": api.ClientCallerCanResponse{Change: true}, "client": adminclienthandlers.ClientBackchannelLogout{ClientID: 7, ClientIdentifier: "a-web-app", CanManageBackchannelLogout: true, BackchannelLogoutURI: "https://app.example.com/bcl"}}, "openid authserver:manage-clients"},
			{map[string]interface{}{"uriCleared": true, "callerCan": api.ClientCallerCanResponse{Change: true, SetBackchannelLogoutURI: true}, "client": adminclienthandlers.ClientBackchannelLogout{ClientID: 7, ClientIdentifier: "a-service"}}, "openid authserver:manage"},
		} {
			out := renderPageWithScope(t, sharedRenderer, "/admin/clients/7/backchannel-logout", "/layouts/menu_layout.html", "/admin_clients_backchannel_logout.html",
				tc.bind, nil, tc.scope, locale, &api.PublicSettingsResponse{AppName: "Test", SMTPEnabled: true})
			visible := regexp.MustCompile(`(?s)<script.*?</script>`).ReplaceAllString(out, "")
			assert.Empty(t, leakedKey.FindString(visible), "%s: a catalog key leaked into the page", locale)
			if locale != "en" {
				assert.NotContains(t, out, "settings saved", "%s: the saved notice is translated", locale)
				assert.NotContains(t, out, "can set or change it", "%s: the manage line is translated", locale)
				assert.NotContains(t, out, "URI cleared.", "%s: the cleared notice is translated", locale)
			}
		}
		refused := postBackchannelLogoutRender(t, &backchannelLogoutPostAPI{
			client: &api.ClientResponse{
				ID:                       7,
				ClientIdentifier:         "admin-service",
				ClientCredentialsEnabled: true,
				BackchannelLogoutURI:     "https://app.example.com/bcl",
			},
			updateErr: &apiclient.APIError{Code: "MANAGE_SCOPE_REQUIRED", StatusCode: http.StatusForbidden, Message: "API message"},
		}, url.Values{"action": {"clear"}}, locale)
		visible := regexp.MustCompile(`(?s)<script.*?</script>`).ReplaceAllString(refused, "")
		assert.Empty(t, leakedKey.FindString(visible), "%s: a catalog key leaked into the refused page", locale)
		assert.Contains(t, refused, `<div class="notice notice-danger" role="alert" id="backchannel-logout-error">`)
		assert.Contains(t, refused, "authserver:manage", "%s: the refusal names the scope", locale)
		if locale == "en" {
			assert.Contains(t, refused, "Only a person who holds authserver:manage can make this change.")
		} else {
			assert.NotContains(t, visible, "Only a person who holds authserver:manage can make this change.", "%s: the manage refusal is translated", locale)
		}
	}
}
