package renderintegration

import (
	"html"
	"io/fs"
	"regexp"
	"strings"
	"testing"

	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminclienthandlers"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	web "github.com/leodip/goiabada/adminconsole/web"
	"github.com/leodip/goiabada/core/api"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRender_AdminClients is the template hop of the self-registered badge. The pipeline from the
// database to this page is the client row, then apimapping.ToClientResponse, then that value straight into
// the template, since adminclienthandlers.HandleListGet binds "clients" and does no adminconsole-side mapping.
// So rendering the real page over two real api.ClientResponse values is what proves the badge is
// driven by CreatedViaDCR: an ordinary client next to a self-registered one is the case that fails
// if the conditional is dropped and every client gets marked (#108).
func TestRender_AdminClients(t *testing.T) {
	bind := map[string]interface{}{
		"clients": []api.ClientResponse{
			{ID: 1, ClientIdentifier: "admin-console-client", Description: "Admin console client (system-level)", Enabled: true, IsSystemLevelClient: true},
			{ID: 2, ClientIdentifier: "dcr_a3f9e1b2", Description: "Partner onboarding app", Enabled: true, CreatedViaDCR: true},
			{ID: 3, ClientIdentifier: "web-app", Enabled: true, CreatedViaDCR: false},
		},
	}
	out := renderMenuPage(t, "/admin_clients.html", bind)

	// Both clients render, so the count is what carries the claim: one badge, not two and not zero.
	assert.Equal(t, 1, strings.Count(out, "Autorregistrado"),
		"the self-registered badge must appear for the DCR client and only for it")
	assert.Contains(t, out, "admin-console-client")
	assert.Contains(t, out, `<div class="row-description row-description-secondary"><bdi class="whitespace-pre-line">Admin console client (system-level)</bdi></div>`)
	assert.Contains(t, out, "dcr_a3f9e1b2")
	assert.Contains(t, out, `<div class="row-description row-description-secondary"><bdi class="whitespace-pre-line">Partner onboarding app</bdi></div>`)
	assert.Contains(t, out, "web-app")
}

// TestRender_AdminClientRedirectURIs is the template hop of the redirect-flow gate. The handler
// resolves the per-client implicit override against the global setting and binds one boolean, so
// what is left to prove here is that the page shows the form for a client that can redirect and
// the explaining sentence for one that cannot (#250). renderMenuPage's own raw-key check is what proves
// the new catalog key exists in pt-BR: a missing key leaks its own name into the HTML.
func TestRender_AdminClientRedirectURIs(t *testing.T) {

	page := func(canManage bool) string {
		return renderMenuPage(t, "/admin_clients_redirect_uris.html", map[string]interface{}{
			"client": struct {
				ClientID              int64
				ClientIdentifier      string
				CanManageRedirectURIs bool
				RedirectURIs          []adminclienthandlers.RedirectURIRow
				IsSystemLevelClient   bool
				IsPublic              bool
			}{
				ClientID:              7,
				ClientIdentifier:      "an-implicit-app",
				CanManageRedirectURIs: canManage,
				RedirectURIs:          []adminclienthandlers.RedirectURIRow{{URI: "https://example.com/cb"}},
			},
			"callerCan":         api.ClientCallerCanResponse{Change: true},
			"savedSuccessfully": false,
		})
	}

	manageable := page(true)
	assert.Contains(t, manageable, `id="uriListForm"`)
	assert.Contains(t, manageable, `id="btnSave"`)
	assert.NotContains(t, manageable, "Redirect URIs servem ao authorization code flow")

	blocked := page(false)
	assert.NotContains(t, blocked, `id="uriListForm"`)
	assert.NotContains(t, blocked, `id="btnSave"`)
	// The sentence names both redirect-based flows, which is the whole point of the change:
	// an implicit-only administrator used to be told to enable a flow their client never uses.
	assert.Contains(t, blocked, "Redirect URIs servem ao authorization code flow e ao implicit flow.")
}

// The redirect URIs page keeps the list as it loaded it and sends that copy with every save, so the
// auth server can refuse a save from a page another administrator's save has outdated rather than
// undo their change (#428). The page draws the stored list as rows, and its script reads them once
// as it loads and never edits that copy.
func TestRender_AdminClientRedirectURIs_SendsTheLoadedList(t *testing.T) {

	out := renderMenuPage(t, "/admin_clients_redirect_uris.html", map[string]interface{}{
		"client": struct {
			ClientID              int64
			ClientIdentifier      string
			CanManageRedirectURIs bool
			RedirectURIs          []adminclienthandlers.RedirectURIRow
			IsSystemLevelClient   bool
			IsPublic              bool
		}{
			ClientID:              7,
			ClientIdentifier:      "an-app",
			CanManageRedirectURIs: true,
			RedirectURIs: []adminclienthandlers.RedirectURIRow{
				{URI: "https://example.com/a"},
				{URI: "https://example.com/b?x=1&y=2"},
			},
		},
		"callerCan":         api.ClientCallerCanResponse{Change: true},
		"savedSuccessfully": false,
	})

	assert.Contains(t, out, `<tr data-value="https://example.com/a">`)
	assert.Contains(t, out, `<tr data-value="https://example.com/b?x=1&amp;y=2">`,
		"a value is drawn escaped for its attribute, which the browser reads back as the value")
	assert.Contains(t, out, `data-list-key="redirectURIs" data-expected-key="expectedRedirectURIs"`)
	assert.Contains(t, out, `src="/static/pages/client-uri-list.js`)
	assertListScriptSendsTheLoadedList(t, "pages/client-uri-list.js", "loadedEntries", "entries()")
}

// The Web Origins page has no gate left and shows two lists: this client's editable rows, and the
// effective server-wide list every client's origins land in. This case proves the template can
// display what it is handed; that the handler assembles the server-wide list at all is proved in
// handler_admin_client_web_origins_test.go, because a bind written by the test cannot see a fetch
// that was deleted (#250).
func TestRender_AdminClientWebOrigins(t *testing.T) {

	type effectiveWebOrigin struct {
		Origin           string
		ClientIdentifier string
	}

	out := renderMenuPage(t, "/admin_clients_web_origins.html", map[string]interface{}{
		"client": struct {
			ClientID            int64
			ClientIdentifier    string
			WebOrigins          []string
			EffectiveWebOrigins []effectiveWebOrigin
			IsSystemLevelClient bool
			IsPublic            bool
		}{
			ClientID:         7,
			ClientIdentifier: "a-javascript-app",
			WebOrigins:       []string{"https://mine.example.com"},
			EffectiveWebOrigins: []effectiveWebOrigin{
				{Origin: "https://mine.example.com", ClientIdentifier: "a-javascript-app"},
				{Origin: "https://theirs.example.com", ClientIdentifier: "another-app"},
			},
		},
		"callerCan":         api.ClientCallerCanResponse{Change: true},
		"savedSuccessfully": false,
	})

	// The form renders unconditionally now. This client has the authorization code flow off,
	// which the bind no longer even carries, and it still gets the form and the save button:
	// needing a web origin is about the app being JavaScript in a browser, not about any flow.
	assert.Contains(t, out, `id="uriListForm"`)
	assert.Contains(t, out, `id="btnSave"`)

	// Another client's origin is visible here, and the sentence above the list says why an
	// origin registered anywhere is honoured everywhere. Without both, the page still implies
	// a per-client scoping the server does not honour.
	assert.Contains(t, out, "https://theirs.example.com")
	assert.Contains(t, out, "another-app")
	assert.Contains(t, out, "Origens permitidas em todo o servidor")
	assert.Contains(t, out, "é permitida para todos os clientes") //nolint:misspell // the pt-BR catalog's text: "clientes" is Portuguese, not a misspelling of "clients"

	// The lead says the value is a bare origin rather than a URL, which is where the trailing
	// slash that CORS can never match used to come from, and the form keeps only an entry's
	// origin.
	assert.Contains(t, out, "uma porta opcional, sem nada depois")
	assert.Contains(t, out, `data-expected-key="expectedWebOrigins" data-origins`)
}

// The web origins page keeps the list as it loaded it and sends that copy with every save, as the
// redirect URIs page does, through the same script (#428).
func TestRender_AdminClientWebOrigins_SendsTheLoadedList(t *testing.T) {

	out := renderMenuPage(t, "/admin_clients_web_origins.html", map[string]interface{}{
		"client": struct {
			ClientID            int64
			ClientIdentifier    string
			WebOrigins          []string
			EffectiveWebOrigins []struct{ Origin, ClientIdentifier string }
			IsSystemLevelClient bool
			IsPublic            bool
		}{
			ClientID:         7,
			ClientIdentifier: "a-javascript-app",
			WebOrigins:       []string{"https://a.example.com", "https://b.example.com"},
		},
		"callerCan":         api.ClientCallerCanResponse{Change: true},
		"savedSuccessfully": false,
	})

	assert.Contains(t, out, `<tr data-value="https://a.example.com">`)
	assert.Contains(t, out, `<tr data-value="https://b.example.com">`)
	assert.Contains(t, out, `data-list-key="webOrigins" data-expected-key="expectedWebOrigins"`)
	assert.Contains(t, out, `src="/static/pages/client-uri-list.js`)
	assertListScriptSendsTheLoadedList(t, "pages/client-uri-list.js", "loadedEntries", "entries()")
}

// The client permissions page does the same, through its own script (#428).
func TestRender_AdminClientsPermissions_SendsTheLoadedList(t *testing.T) {
	out := renderMenuPage(t, "/admin_clients_permissions.html", map[string]interface{}{
		"client": adminclienthandlers.ClientPermissions{
			ClientID:                 7,
			ClientIdentifier:         "a-service",
			Enabled:                  true,
			ClientCredentialsEnabled: true,
			Permissions: []adminclienthandlers.GrantedPermission{
				{ID: 3, Scope: "some-resource:read"},
				{ID: 4, Scope: "some-resource:write"},
			},
		},
		"resources":         []api.ResourceResponse{},
		"callerCan":         api.ClientCallerCanResponse{Change: true},
		"savedSuccessfully": false,
	})

	assert.Contains(t, out, `<tr data-id="3">`)
	assert.Contains(t, out, `<tr data-id="4">`)
	assert.Contains(t, out, `data-list-key="assignedPermissionsIds" data-expected-key="expectedPermissionIds"`)
	assert.Contains(t, out, `src="/static/pages/permission-list.js`)
	assertListScriptSendsTheLoadedList(t, "pages/permission-list.js", "loadedIds", "grantedIds()")
}

// The client Permissions tab draws the list, its form and permission-list.js in every state, with
// the note that fits the client: no flow-state note while Client credentials is on, a flow-off note
// linking to OAuth2 flows for a confidential client with the flow off, and a public-client note
// linking to Authentication for a public client whatever its stored switch says (#1024).
func TestRender_AdminClientsPermissions_FlowStates(t *testing.T) {
	const (
		leadText    = "A confidential client can request these permissions as scopes when its client credentials flow is on."
		flowOffNote = "These count only while this client's Client credentials flow is on. It is off."
		publicNote  = "A public client can't use the client credentials flow, so its permissions give it nothing. Make the client confidential to turn the flow on."
	)
	perms := []api.PermissionResponse{
		{
			ID:                   9,
			PermissionIdentifier: "read",
			Resource:             api.ResourceResponse{ResourceIdentifier: "orders-api"},
		},
	}
	assertListFormAndScript := func(t *testing.T, out string) {
		t.Helper()
		assert.Contains(t, out, `id="permissionListForm"`)
		assert.Contains(t, out, `id="btnSave"`)
		assert.Contains(t, out, `src="/static/pages/permission-list.js`)
		assert.Contains(t, out, `<tr data-id="9">`)
		assert.Contains(t, out, `<bdi dir="ltr">orders-api:read</bdi>`)
		assert.Contains(t, html.UnescapeString(out), leadText)
	}

	t.Run("confidential client with client credentials on has no flow-state note", func(t *testing.T) {
		client := ordinaryConfidentialClient()
		out := serveClientTab(t, clientTabs(t, &clientPagesAPI{client: client, permissions: perms})["permissions"], "permissions", "en")

		assertListFormAndScript(t, out)
		assert.NotContains(t, out, `id="clientCredentialsOffNotice"`)
		assert.NotContains(t, out, `id="publicClientPermissionsNotice"`)
		assert.NotContains(t, out, `id="clientCredentialsRecoverNotice"`)
		unescaped := html.UnescapeString(out)
		assert.NotContains(t, unescaped, flowOffNote)
		assert.NotContains(t, unescaped, publicNote)
	})

	t.Run("confidential client with client credentials off shows flow-off note and OAuth2 flows link", func(t *testing.T) {
		client := ordinaryConfidentialClient()
		client.ClientCredentialsEnabled = false
		out := serveClientTab(t, clientTabs(t, &clientPagesAPI{client: client, permissions: perms})["permissions"], "permissions", "en")

		assertListFormAndScript(t, out)
		notice := regexp.MustCompile(`(?s)<div class="notice notice-note" id="clientCredentialsOffNotice">.*?</div>`).FindString(out)
		require.NotEmpty(t, notice)
		assert.Contains(t, html.UnescapeString(notice), flowOffNote)
		assert.Contains(t, notice, `<a class="text-link" href="/admin/clients/7/oauth2-flows">OAuth2 flows</a>`)
		assert.NotContains(t, out, `id="publicClientPermissionsNotice"`)
		assert.NotContains(t, out, `id="clientCredentialsRecoverNotice"`)
	})

	for _, tc := range []struct {
		name                     string
		clientCredentialsEnabled bool
	}{
		{"public client with flow off", false},
		{"public client with stored flow switch on", true},
	} {
		t.Run(tc.name+" shows public note and Authentication link", func(t *testing.T) {
			client := ordinaryConfidentialClient()
			client.IsPublic = true
			client.ClientCredentialsEnabled = tc.clientCredentialsEnabled
			out := serveClientTab(t, clientTabs(t, &clientPagesAPI{client: client, permissions: perms})["permissions"], "permissions", "en")

			assertListFormAndScript(t, out)
			notice := regexp.MustCompile(`(?s)<div class="notice notice-note" id="publicClientPermissionsNotice">.*?</div>`).FindString(out)
			require.NotEmpty(t, notice)
			assert.Contains(t, html.UnescapeString(notice), publicNote)
			assert.Contains(t, notice, `<a class="text-link" href="/admin/clients/7/authentication">Authentication</a>`)
			assert.NotContains(t, out, `id="clientCredentialsOffNotice"`)
			assert.NotContains(t, out, `id="clientCredentialsRecoverNotice"`)
		})
	}

	t.Run("Italian public-client notice and lead match the Authentication tab's Riservato option", func(t *testing.T) {
		client := ordinaryConfidentialClient()
		client.IsPublic = true
		client.ClientCredentialsEnabled = false
		tabs := clientTabs(t, &clientPagesAPI{client: client, permissions: perms})

		authOut := serveClientTab(t, tabs["authentication"], "authentication", "it")
		assert.Contains(t, authOut, "Riservato")

		permsOut := serveClientTab(t, tabs["permissions"], "permissions", "it")
		notice := regexp.MustCompile(`(?s)<div class="notice notice-note" id="publicClientPermissionsNotice">.*?</div>`).FindString(permsOut)
		require.NotEmpty(t, notice)
		assert.Contains(t, html.UnescapeString(notice), "Rendi il client riservato")
		assert.NotContains(t, html.UnescapeString(permsOut), "confidenziale")
	})
}

// The client Permissions picker draws its script's field-error inside the Permission field,
// directly under the control row and before the help, names the error first in aria-describedby,
// and keeps focusing Resource while Permission is disabled (#845 decision 4).
func TestRender_AdminClientsPermissions_ErrorDirectlyUnderControlBeforeHint(t *testing.T) {
	out := renderMenuPage(t, "/admin_clients_permissions.html", map[string]interface{}{
		"client": adminclienthandlers.ClientPermissions{
			ClientID:                 7,
			ClientIdentifier:         "a-service",
			Enabled:                  true,
			ClientCredentialsEnabled: true,
		},
		"resources":         []api.ResourceResponse{},
		"callerCan":         api.ClientCallerCanResponse{Change: true},
		"savedSuccessfully": false,
	})

	assert.Regexp(t, `<select class="control" id="permissionsSelect" disabled data-permission-select aria-describedby="permissionsSelect-error permissionsSelect-description">`, out)
	assert.Regexp(t, `<button class="button" type="button" id="grantPermissionBtn"[^>]*>[^<]*</button>\s*</div>\s*<p class="field-error" id="permissionsSelect-error" data-permission-error hidden></p>\s*<p class="field-hint" id="permissionsSelect-description" data-choice-description-for="permissionsSelect" aria-live="polite"></p>\s*</div>`, out)
	assert.NotContains(t, out, `class="field-error -mt-3"`, "the error sits inside the Permission field, not outside the grid")
	assertBuiltInPermissionHelpBlock(t, out, "pt-BR")

	script, err := fs.ReadFile(web.StaticFS(), "pages/permission-list.js")
	require.NoError(t, err)
	assert.Contains(t, string(script), "if (permissionSelect.disabled) {\n    resourceSelect.focus();",
		"the Permissions picker keeps focusing Resource while Permission is disabled")
}

// The Remove buttons of the lists edited in the page, a client's redirect URIs, web origins and
// permissions and introspection resources, a user's permissions and groups, and a group's permissions, are named for what they do and to which row: the
// visible "Remove" and the row's value beside it for a screen reader, in the administrator's
// language, as the page draws the stored rows, and as the scripts build the row of an entry added
// in the page, from the form's data-remove-label.
func TestRender_ListRemoveButtonsAreNamedForTheirRow(t *testing.T) {
	type permission struct {
		ID               int64
		Scope            string
		IsAdministrative bool
	}
	cases := []struct {
		page   string
		bind   map[string]interface{}
		row    string
		script string
	}{
		{"/admin_clients_redirect_uris.html", map[string]interface{}{"client": struct {
			ClientID              int64
			ClientIdentifier      string
			CanManageRedirectURIs bool
			RedirectURIs          []adminclienthandlers.RedirectURIRow
			IsSystemLevelClient   bool
			IsPublic              bool
		}{ClientID: 7, ClientIdentifier: "an-app", CanManageRedirectURIs: true, RedirectURIs: []adminclienthandlers.RedirectURIRow{{URI: "https://example.com/cb"}}},
			"callerCan": api.ClientCallerCanResponse{Change: true}},
			"https://example.com/cb", "pages/client-uri-list.js"},
		{"/admin_clients_web_origins.html", map[string]interface{}{"client": struct {
			ClientID            int64
			ClientIdentifier    string
			WebOrigins          []string
			EffectiveWebOrigins []struct{ Origin, ClientIdentifier string }
			IsSystemLevelClient bool
			IsPublic            bool
		}{ClientID: 7, ClientIdentifier: "a-javascript-app", WebOrigins: []string{"https://a.example.com"}},
			"callerCan": api.ClientCallerCanResponse{Change: true}},
			"https://a.example.com", "pages/client-uri-list.js"},
		{"/admin_clients_permissions.html", map[string]interface{}{"client": adminclienthandlers.ClientPermissions{
			ClientID:                 7,
			ClientIdentifier:         "a-service",
			Enabled:                  true,
			ClientCredentialsEnabled: true,
			Permissions:              []adminclienthandlers.GrantedPermission{{ID: 3, Scope: "some-resource:read"}},
		},
			"callerCan": api.ClientCallerCanResponse{Change: true},
			"resources": []api.ResourceResponse{}},
			"some-resource:read", "pages/permission-list.js"},
		{"/admin_clients_introspection.html", map[string]interface{}{"client": struct {
			ClientID            int64
			ClientIdentifier    string
			IsPublic            bool
			IsSystemLevelClient bool
			Resources           []struct {
				ID         int64
				Identifier string
			}
		}{ClientID: 7, ClientIdentifier: "orders-backend", Resources: []struct {
			ID         int64
			Identifier string
		}{{3, "orders-api"}}},
			"callerCan": api.ClientCallerCanResponse{Change: true},
			"resources": []render.Choice{}},
			"orders-api", "pages/introspection-resources.js"},
		{"/admin_users_permissions.html", map[string]interface{}{
			"user":      &api.UserResponse{ID: 5, Email: "someone@example.com"},
			"callerCan": api.UserCallerCanResponse{Change: true},
			"granted":   []permission{{ID: 3, Scope: "some-resource:read"}},
			"resources": []render.Choice{}},
			"some-resource:read", "pages/permission-list.js"},
		{"/admin_users_groups.html", map[string]interface{}{
			"user":      &api.UserResponse{ID: 5, Email: "someone@example.com"},
			"callerCan": api.UserCallerCanResponse{Change: true},
			"memberships": []struct {
				ID              int64
				GroupIdentifier string
			}{{3, "admins"}},
			"groupChoices": []render.Choice{}},
			"admins", "pages/user-groups.js"},
		{"/admin_groups_permissions.html", map[string]interface{}{
			"group": struct {
				GroupID         int64
				GroupIdentifier string
			}{GroupID: 5, GroupIdentifier: "admins"},
			"callerCan": api.GroupCallerCanResponse{Change: true, ChangeHoldings: true},
			"granted":   []permission{{ID: 3, Scope: "some-resource:read"}},
			"resources": []render.Choice{}},
			"some-resource:read", "pages/permission-list.js"},
		{"/admin_users_roles.html", map[string]interface{}{
			"user":      &api.UserResponse{ID: 5, Email: "someone@example.com"},
			"callerCan": api.UserCallerCanResponse{Change: true},
			"roles": []struct {
				ID             int64
				RoleIdentifier string
			}{{9, "order-manager"}},
			"roleChoices": []render.Choice{}},
			"order-manager", "pages/holder-roles.js"},
		{"/admin_groups_roles.html", map[string]interface{}{
			"group": struct {
				GroupID         int64
				GroupIdentifier string
			}{GroupID: 5, GroupIdentifier: "admins"},
			"callerCan": api.GroupCallerCanResponse{Change: true, ChangeHoldings: true},
			"roles": []struct {
				ID             int64
				RoleIdentifier string
			}{{9, "order-manager"}},
			"roleChoices": []render.Choice{}},
			"order-manager", "pages/holder-roles.js"},
		{"/admin_clients_roles.html", map[string]interface{}{
			"client": adminclienthandlers.ClientRoles{
				ClientID:                 7,
				ClientIdentifier:         "a-service",
				ClientCredentialsEnabled: true,
				Roles:                    []adminclienthandlers.AssignedRole{{ID: 9, RoleIdentifier: "order-manager"}},
			},
			"callerCan":   api.ClientCallerCanResponse{Change: true},
			"roleChoices": []render.Choice{}},
			"order-manager", "pages/holder-roles.js"},
		{"/admin_clients_groups.html", map[string]interface{}{
			"client": adminclienthandlers.ClientGroups{
				ClientID:                 7,
				ClientIdentifier:         "a-service",
				ClientCredentialsEnabled: true,
				Groups: []adminclienthandlers.ClientGroupMembership{
					{ID: 5, GroupIdentifier: "ops-team", CanRemove: true},
				},
			},
			"callerCan":    api.ClientCallerCanResponse{Change: true},
			"groupChoices": []render.Choice{}},
			"ops-team", "pages/client-groups.js"},
	}
	for _, tc := range cases {
		t.Run(tc.page, func(t *testing.T) {
			for lang, remove := range map[string]string{"en": "Remove", "pt-BR": "Remover"} {
				out := renderMenuPageIn(t, tc.page, tc.bind, lang, true)
				assert.Contains(t, out, `type="button" data-list-remove>`+remove+`<span class="sr-only"> `+tc.row+`</span></button>`)
				assert.Contains(t, out, `data-remove-label="`+remove+`"`)
			}
			script, err := fs.ReadFile(web.StaticFS(), tc.script)
			require.NoError(t, err)
			assert.Contains(t, string(script), `remove.type = "button";`, "a script-built Remove is a plain button")
			assert.Contains(t, string(script), `.dataset.removeLabel;`)
			assert.Contains(t, string(script), `name.className = "sr-only";`)
		})
	}
}

// A client's Groups tab follows Roles (including for public clients), draws its form, preview box,
// list with holdings and client-groups.js, and shows at most one flow-state notice in the same
// precedence as Roles without claiming a group gives nothing (#1120 decision 12).
func TestRender_ClientGroupsTab_NoticesPrecedenceAndLoadedList(t *testing.T) {
	groups := []api.LookupGroupResponse{{ID: 5, GroupIdentifier: "ops-team", Description: "Operations"}}
	holdings := map[int64]*api.GetGroupHoldingsResponse{
		5: {
			Group:       api.LookupGroupResponse{ID: 5, GroupIdentifier: "ops-team", Description: "Operations"},
			Permissions: []api.PermissionResponse{{ID: 11, PermissionIdentifier: "read", Resource: api.ResourceResponse{ResourceIdentifier: "orders-api"}}},
			Roles:       []api.RoleResponse{{ID: 9, RoleIdentifier: "order-manager"}},
			CallerCan:   api.GroupHoldingsCallerCanResponse{ChangeClientMembers: true},
		},
	}

	assertCommon := func(t *testing.T, out string) {
		t.Helper()
		rolesIdx := strings.Index(out, `href="/admin/clients/7/roles"`)
		groupsIdx := strings.Index(out, `href="/admin/clients/7/groups" aria-current="page"`)
		require.Positive(t, rolesIdx)
		require.Greater(t, groupsIdx, rolesIdx, "Groups tab must follow Roles")
		assert.Contains(t, out, `id="clientGroupListForm"`)
		assert.Contains(t, out, `id="groupPreview"`)
		assert.Contains(t, out, `id="btnSave"`)
		assert.Contains(t, out, `data-list-key="groupIds" data-expected-key="expectedGroupIds"`)
		assert.Contains(t, out, `src="/static/pages/client-groups.js`)
		assert.Contains(t, out, `<tr data-id="5">`)
		assert.Contains(t, out, `<bdi dir="ltr">ops-team</bdi>`)
		assert.Contains(t, out, `<bdi dir="ltr">orders-api:read</bdi>`)
		assert.Contains(t, out, `<bdi dir="ltr">order-manager</bdi>`)
		unescaped := html.UnescapeString(out)
		assert.Contains(t, unescaped, "own tokens")
		assert.NotContains(t, strings.ToLower(unescaped), "give it nothing")
	}

	assertListScriptSendsTheLoadedList(t, "pages/client-groups.js", "loadedGroupIds", "memberOf()")

	t.Run("confidential client with flow on shows no notice", func(t *testing.T) {
		client := ordinaryConfidentialClient()
		out := serveClientTab(t, clientTabs(t, &clientPagesAPI{client: client, groups: groups, groupHoldings: holdings})["groups"], "groups", "en")

		assertCommon(t, out)
		assert.NotContains(t, out, `id="clientCredentialsRecoverNotice"`)
		assert.NotContains(t, out, `id="publicClientGroupsNotice"`)
		assert.NotContains(t, out, `id="clientCredentialsOffNotice"`)
		assert.NotContains(t, out, `data-confirm-always=`)
	})

	t.Run("confidential client with flow off shows flow-off notice linking to OAuth2 flows", func(t *testing.T) {
		client := ordinaryConfidentialClient()
		client.ClientCredentialsEnabled = false
		out := serveClientTab(t, clientTabs(t, &clientPagesAPI{client: client, groups: groups, groupHoldings: holdings})["groups"], "groups", "en")

		assertCommon(t, out)
		notice := regexp.MustCompile(`(?s)<div class="notice notice-note" id="clientCredentialsOffNotice">.*?</div>`).FindString(out)
		require.NotEmpty(t, notice)
		assert.Contains(t, html.UnescapeString(notice), "own tokens")
		assert.Contains(t, notice, `<a class="text-link" href="/admin/clients/7/oauth2-flows">OAuth2 flows</a>`)
		assert.NotContains(t, out, `id="publicClientGroupsNotice"`)
		assert.NotContains(t, out, `id="clientCredentialsRecoverNotice"`)
	})

	for _, flowOn := range []bool{false, true} {
		name := "public client with flow off"
		if flowOn {
			name = "public client with flow on"
		}
		t.Run(name+" shows public notice linking to Authentication", func(t *testing.T) {
			client := ordinaryConfidentialClient()
			client.IsPublic = true
			client.ClientCredentialsEnabled = flowOn
			out := serveClientTab(t, clientTabs(t, &clientPagesAPI{client: client, groups: groups, groupHoldings: holdings})["groups"], "groups", "en")

			assertCommon(t, out)
			notice := regexp.MustCompile(`(?s)<div class="notice notice-note" id="publicClientGroupsNotice">.*?</div>`).FindString(out)
			require.NotEmpty(t, notice)
			assert.Contains(t, html.UnescapeString(notice), "own tokens")
			assert.Contains(t, notice, `<a class="text-link" href="/admin/clients/7/authentication">Authentication</a>`)
			assert.NotContains(t, out, `id="clientCredentialsOffNotice"`)
			assert.NotContains(t, out, `id="clientCredentialsRecoverNotice"`)
		})
	}

	t.Run("admin console client with flow off shows recovery caution and confirms every save", func(t *testing.T) {
		client := healthyAdminConsoleClient()
		client.ClientCredentialsEnabled = false
		client.IsPublic = true
		out := serveClientTab(t, clientTabs(t, &clientPagesAPI{client: client, groups: groups, groupHoldings: holdings})["groups"], "groups", "en")

		assertCommon(t, out)
		assert.Contains(t, out, `id="clientCredentialsRecoverNotice"`)
		assert.Contains(t, out, `data-confirm-always=`)
		assert.NotContains(t, out, `id="publicClientGroupsNotice"`)
		assert.NotContains(t, out, `id="clientCredentialsOffNotice"`)
	})
}
