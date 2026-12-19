package renderintegration

import (
	"regexp"
	"strings"
	"testing"

	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const accountReturnListTab = `<a class="tab-item" href="/admin/clients/7/account-return-uris"`

// Every tab of a client links to its Account return URIs tab, right after Sign-out redirect URIs
// and before Back-channel logout, and marks it current on its own page only (#1275).
func TestRender_AdminClientTabs_AccountReturnURIsFollowsSignOutRedirectURIs(t *testing.T) {
	pages := &clientPagesAPI{client: &api.ClientResponse{ID: 7, ClientIdentifier: "a-web-app", AuthorizationCodeEnabled: true}}
	for tab, handler := range clientTabs(t, pages) {
		t.Run(tab, func(t *testing.T) {
			out := serveClientTab(t, handler, tab, "en")

			signOut := strings.Index(out, signOutListTab)
			accountReturn := strings.Index(out, accountReturnListTab)
			backchannel := strings.Index(out, backchannelLogoutTab)
			require.NotEqual(t, -1, accountReturn, "the %s tab links to the Account return URIs tab", tab)
			assert.Less(t, signOut, accountReturn, "Account return URIs follows Sign-out redirect URIs")
			assert.Less(t, accountReturn, backchannel, "Account return URIs comes before Back-channel logout")

			current := strings.Contains(out, accountReturnListTab+` aria-current="page">Account return URIs</a>`)
			plain := strings.Contains(out, accountReturnListTab+`>Account return URIs</a>`)
			assert.Equal(t, tab == "account-return-uris", current, "the tab is current on its own page only")
			assert.Equal(t, tab != "account-return-uris", plain, "the tab is named Account return URIs")
		})
	}
}

func TestRender_AdminClientAccountReturnURIs_AClientThatRedirects(t *testing.T) {
	pages := &clientPagesAPI{client: &api.ClientResponse{
		ID:                       7,
		ClientIdentifier:         "a-web-app",
		AuthorizationCodeEnabled: true,
		RedirectURIs:             []api.RedirectURIResponse{{ID: 1, URI: "https://app.example.com/callback"}},
		PostLogoutRedirectURIs:   []api.PostLogoutRedirectURIResponse{{ID: 2, URI: "https://app.example.com/signed-out"}},
		AccountReturnURIs: []api.AccountReturnURIResponse{
			{ID: 4, URI: "https://app.example.com/settings"},
			{ID: 3, URI: "https://app.example.com/account?tab=profile"},
		},
	}}

	out := serveClientTab(t, clientTabs(t, pages)["account-return-uris"], "account-return-uris", "en")

	assert.Contains(t, out, `<title>Account return URIs – a-web-app – Test</title>`)
	assert.Contains(t, out, `id="uriListForm"`)
	assert.Contains(t, out, `data-save-url="/admin/clients/7/account-return-uris" data-client-id="7" data-list-key="accountReturnURIs" data-expected-key="expectedAccountReturnURIs"`)
	assert.Contains(t, out, `src="/static/pages/client-uri-list.js`)
	assert.Contains(t, out, `<label class="field-label" for="accountReturnURI">Account return URI</label>`)
	assert.Contains(t, out, `After managing their account, the user is sent back only to an address listed here, matched exactly, port included. Redirect URIs aren&#39;t used for account return.`)

	acct := strings.Index(out, `<tr data-value="https://app.example.com/account?tab=profile">`)
	settings := strings.Index(out, `<tr data-value="https://app.example.com/settings">`)
	require.NotEqual(t, -1, acct)
	require.NotEqual(t, -1, settings)
	assert.Less(t, acct, settings, "the rows are sorted")
	assert.NotContains(t, out, `https://app.example.com/callback`)
	assert.NotContains(t, out, `https://app.example.com/signed-out`)
	assert.Contains(t, out, `data-list-empty hidden`)
}

func TestRender_AdminClientAccountReturnURIs_AnEmptyList(t *testing.T) {
	pages := &clientPagesAPI{client: &api.ClientResponse{ID: 7, ClientIdentifier: "a-web-app", AuthorizationCodeEnabled: true}}

	out := serveClientTab(t, clientTabs(t, pages)["account-return-uris"], "account-return-uris", "en")

	assert.NotContains(t, out, `<tr data-value=`)
	assert.Contains(t, out, `<p class="panel empty-state" data-list-empty>No account return URIs yet.</p>`)
}

func TestRender_AdminClientAccountReturnURIs_AClientWithoutARedirectFlow(t *testing.T) {
	pages := &clientPagesAPI{client: &api.ClientResponse{ID: 7, ClientIdentifier: "a-service", ClientCredentialsEnabled: true}}

	out := serveClientTab(t, clientTabs(t, pages)["account-return-uris"], "account-return-uris", "en")

	assert.Contains(t, out, `Account return URIs are for the authorization code flow and the implicit flow. Turn one of them on, on the OAuth2 flows tab, to set them here.`)
	assert.NotContains(t, out, `id="uriListForm"`)
	assert.NotContains(t, out, `id="btnSave"`)
	assert.NotContains(t, out, `client-uri-list.js`)
}

func TestRender_AdminClientAccountReturnURIs_InEveryLocale(t *testing.T) {
	leakedKey := regexp.MustCompile(`adminconsole\.[a-z_.]+`)
	for _, locale := range i18n.CatalogTags() {
		for _, client := range []*api.ClientResponse{
			{ID: 7, ClientIdentifier: "a-web-app", AuthorizationCodeEnabled: true,
				AccountReturnURIs: []api.AccountReturnURIResponse{{ID: 1, URI: "https://app.example.com/settings"}}},
			{ID: 7, ClientIdentifier: "a-web-app", AuthorizationCodeEnabled: true},
			{ID: 7, ClientIdentifier: "a-service", ClientCredentialsEnabled: true},
		} {
			pages := &clientPagesAPI{client: client}
			out := serveClientTab(t, clientTabs(t, pages)["account-return-uris"], "account-return-uris", locale)
			visible := regexp.MustCompile(`(?s)<script.*?</script>`).ReplaceAllString(out, "")
			assert.Empty(t, leakedKey.FindString(visible), "%s: a catalog key leaked into the page", locale)
			if locale != "en" {
				assert.NotContains(t, out, "Account return URI", "%s: the tab is translated", locale)
			}
		}
	}
}
