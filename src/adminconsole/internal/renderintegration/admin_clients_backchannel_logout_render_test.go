package renderintegration

import (
	"regexp"
	"strings"
	"testing"

	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminclienthandlers"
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

	checkbox := sessionRequiredRe.FindString(out)
	require.NotEmpty(t, checkbox, "the session identifier is a checkbox")
	assert.Contains(t, checkbox, `type="checkbox"`)
	assert.Contains(t, checkbox, `name="backchannelLogoutSessionRequired"`)
	assert.True(t, hasAttr(checkbox, "checked"), "ticked as stored: %s", checkbox)
	assert.Contains(t, out, `Require the session identifier`)

	assert.Equal(t, 1, strings.Count(out, `id="btnSave"`))
	assert.NotContains(t, out, `data-confirm-always=`, "an ordinary client's save asks nothing")
	assert.NotContains(t, out, `A back-channel logout URI is for the authorization code flow`)
	assert.NotContains(t, out, `id="backchannel-logout-uri-problems"`)
}

// A stored back-channel logout URI that the admin API reports problems on is marked with a caution
// notice beside the URI field, linked by aria-describedby, with HTML escaped and Arabic prose
// aligned right-to-left outside monospace (#712 decision 10). A client without a sign-in flow
// shows only its no-sign-in-flow notice and no problem marker.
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
		assert.NotContains(t, body, syntaxMsg)
		assert.NotContains(t, body, `backchannel-logout-uri-problems`)
		assert.NotContains(t, body, `notice-caution`)
	})
}

// A client with neither the authorization code flow nor the implicit flow signs nobody in: the tab
// shows the note its neighbour shows instead of the form.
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
// authserver:manage unless bind says otherwise.
func renderBackchannelLogout(t *testing.T, bind map[string]interface{}) string {
	t.Helper()
	full := map[string]interface{}{"isAdmin": true}
	for k, v := range bind {
		full[k] = v
	}
	return renderMenuPageIn(t, "/admin_clients_backchannel_logout.html", full, "en", true)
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

// An administrator without authserver:manage is told under the URI that only an administrator
// holding it sets or changes the URI, and that they can still clear it; one holding it is not
// (#784 decision 15).
func TestRender_AdminClientBackchannelLogout_SaysWhoSetsTheURI(t *testing.T) {
	const manageOnly = "Only an administrator holding authserver:manage can set or change it. You can clear it."
	client := adminclienthandlers.ClientBackchannelLogout{ClientID: 7, ClientIdentifier: "a-web-app", CanManageBackchannelLogout: true}

	withManage := renderBackchannelLogout(t, map[string]interface{}{"client": client})
	assert.NotContains(t, withManage, manageOnly)

	withoutManage := renderBackchannelLogout(t, map[string]interface{}{"client": client, "isAdmin": false})
	assert.Contains(t, withoutManage, manageOnly)
	uri := uriInputRe.FindString(withoutManage)
	assert.False(t, hasAttr(uri, "disabled"), "the URI stays editable, since clearing it is allowed: %s", uri)
	assert.False(t, hasAttr(uri, "readonly"), "the URI stays editable: %s", uri)
}

// A save drawn back from its redirect says it was saved.
func TestRender_AdminClientBackchannelLogout_Saved(t *testing.T) {
	client := adminclienthandlers.ClientBackchannelLogout{ClientID: 7, ClientIdentifier: "a-web-app", CanManageBackchannelLogout: true}

	out := renderBackchannelLogout(t, map[string]interface{}{"client": client, "savedSuccessfully": true})

	assert.Contains(t, out, `<div class="notice notice-positive" role="status">`)
	assert.Contains(t, out, `Back-channel logout settings saved.`)
}

// The tab's strings are in every built-in catalog: a missing key leaks its own name into the page,
// and an untranslated one shows the English sentence.
func TestRender_AdminClientBackchannelLogout_InEveryLocale(t *testing.T) {
	leakedKey := regexp.MustCompile(`adminconsole\.[a-z_.]+`)
	for _, locale := range i18n.CatalogTags() {
		for _, client := range []*api.ClientResponse{
			{ID: 7, ClientIdentifier: "a-web-app", AuthorizationCodeEnabled: true, BackchannelLogoutURI: "https://app.example.com/bcl"},
			{ID: 7, ClientIdentifier: "a-service", ClientCredentialsEnabled: true},
		} {
			out := serveClientTab(t, clientTabs(t, &clientPagesAPI{client: client})["backchannel-logout"], "backchannel-logout", locale)
			visible := regexp.MustCompile(`(?s)<script.*?</script>`).ReplaceAllString(out, "")
			assert.Empty(t, leakedKey.FindString(visible), "%s: a catalog key leaked into the page", locale)
			if locale != "en" {
				// The field's label is the protocol's name, which a language may keep in English, as
				// Polish does, so the sentences around it show the translation.
				for _, english := range []string{"An https address, or plain http on a confidential client an administrator created",
					"Require the session identifier", "auth server POSTs", "for the authorization code flow and the implicit flow"} {
					assert.NotContains(t, visible, english, "%s: the tab is translated", locale)
				}
			}
		}
		for _, bind := range []map[string]interface{}{
			{"savedSuccessfully": true},
			{"isAdmin": false},
		} {
			bind["client"] = adminclienthandlers.ClientBackchannelLogout{ClientID: 7, ClientIdentifier: "a-web-app", CanManageBackchannelLogout: true}
			if _, ok := bind["isAdmin"]; !ok {
				bind["isAdmin"] = true
			}
			out := renderMenuPageIn(t, "/admin_clients_backchannel_logout.html", bind, locale, true)
			if locale != "en" {
				assert.NotContains(t, out, "settings saved", "%s: the saved notice is translated", locale)
				assert.NotContains(t, out, "can set or change it", "%s: the manage line is translated", locale)
			}
		}
	}
}
