package renderintegration

import (
	"testing"

	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminclienthandlers"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/core/api"
	"github.com/stretchr/testify/assert"
)

func TestRender_AdminClients_AbilitiesAndCallerCan(t *testing.T) {
	settings := &api.PublicSettingsResponse{AppName: "Test", SMTPEnabled: true}
	renderer := partialAccessRenderer()
	const manageOnlySentence = "Only a person who holds authserver:manage can change this."

	t.Run("clients list gates New client and per-row Delete on clients.write", func(t *testing.T) {
		bind := func() map[string]interface{} {
			return map[string]interface{}{
				"clients": []api.ClientResponse{
					{ID: 7, ClientIdentifier: "orders-app", Description: "Orders", Enabled: true},
				},
			}
		}

		reader := renderPageWithScope(t, renderer, "/admin/clients", "/layouts/menu_layout.html", "/admin_clients.html",
			bind(), nil, "openid authserver:read-clients", "en", settings)
		assert.NotContains(t, reader, `/admin/clients/new`)
		assert.NotContains(t, reader, `/admin/clients/7/delete`)
		assert.Contains(t, reader, `/admin/clients/7/settings`)

		writer := renderPageWithScope(t, renderer, "/admin/clients", "/layouts/menu_layout.html", "/admin_clients.html",
			bind(), nil, "openid authserver:manage-clients", "en", settings)
		assert.Contains(t, writer, `/admin/clients/new`)
		assert.Contains(t, writer, `/admin/clients/7/delete`)
	})

	t.Run("Settings draws read-only for reader, manage-only notice when callerCan.change is false, and admin-scopes switch only for full-administrator", func(t *testing.T) {
		client := adminclienthandlers.ClientSettings{
			ClientID:                 7,
			ClientIdentifier:         "orders-app",
			Description:              "Orders",
			Enabled:                  true,
			AuthorizationCodeEnabled: true,
			DefaultACRLevel:          "urn:goiabada:level2_optional",
		}
		bind := func(cc api.ClientCallerCanResponse) map[string]interface{} {
			return map[string]interface{}{
				"client":           client,
				"storedClient":     client,
				"callerCan":        cc,
				"brands":           []adminclienthandlers.BrandOption{{ID: 1, Name: "Default"}},
				"defaultBrandName": "Default",
			}
		}

		reader := renderPageWithScope(t, renderer, "/admin/clients/7/settings", "/layouts/menu_layout.html", "/admin_clients_settings.html",
			bind(api.ClientCallerCanResponse{Change: true}), nil, "openid authserver:read-clients", "en", settings)
		assert.NotContains(t, reader, `id="btnSave"`)
		assert.NotContains(t, reader, `<form `)
		assert.NotContains(t, reader, manageOnlySentence)

		blocked := renderPageWithScope(t, renderer, "/admin/clients/7/settings", "/layouts/menu_layout.html", "/admin_clients_settings.html",
			bind(api.ClientCallerCanResponse{Change: false}), nil, "openid authserver:manage-clients", "en", settings)
		assert.Contains(t, blocked, manageOnlySentence)
		assert.NotContains(t, blocked, `id="btnSave"`)
		assert.NotContains(t, blocked, `<form `)

		manageClients := renderPageWithScope(t, renderer, "/admin/clients/7/settings", "/layouts/menu_layout.html", "/admin_clients_settings.html",
			bind(api.ClientCallerCanResponse{Change: true, SwitchAdministrativeScopes: false}), nil, "openid authserver:manage-clients", "en", settings)
		assert.Contains(t, manageClients, `id="btnSave"`)
		assert.Contains(t, manageClients, `id="administrativeScopesAllowed"`)
		assert.Contains(t, manageClients, "Only an administrator holding authserver:manage can change this.")
		assert.NotContains(t, manageClients, manageOnlySentence)
	})

	t.Run("Authentication hides secret controls for reader and for manage-clients when secret is reserved", func(t *testing.T) {
		client := adminclienthandlers.ClientAuthentication{
			ClientID:         7,
			ClientIdentifier: "orders-app",
			IsPublic:         false,
			ClientSecret:     "",
		}
		bind := func(cc api.ClientCallerCanResponse) map[string]interface{} {
			return map[string]interface{}{
				"client":       client,
				"storedClient": client,
				"callerCan":    cc,
			}
		}

		reader := renderPageWithScope(t, renderer, "/admin/clients/7/authentication", "/layouts/menu_layout.html", "/admin_clients_authentication.html",
			bind(api.ClientCallerCanResponse{Change: true, ReadOrReplaceSecret: false}), nil, "openid authserver:read-clients", "en", settings)
		assert.NotContains(t, reader, `id="clientSecret"`)
		assert.NotContains(t, reader, `id="showSecretBtn"`)
		assert.NotContains(t, reader, `id="copySecretBtn"`)
		assert.NotContains(t, reader, `id="generateSecretBtn"`)
		assert.NotContains(t, reader, `id="btnSave"`)
		assert.NotContains(t, reader, manageOnlySentence)

		reserved := renderPageWithScope(t, renderer, "/admin/clients/7/authentication", "/layouts/menu_layout.html", "/admin_clients_authentication.html",
			bind(api.ClientCallerCanResponse{Change: true, ReadOrReplaceSecret: false}), nil, "openid authserver:manage-clients", "en", settings)
		assert.Contains(t, reserved, `id="publicClientRadio"`, "switch to public remains offered")
		assert.Contains(t, reserved, `id="btnSave"`)
		assert.NotContains(t, reserved, `id="clientSecret"`)
		assert.NotContains(t, reserved, `id="showSecretBtn"`)
		assert.NotContains(t, reserved, `id="copySecretBtn"`)
		assert.NotContains(t, reserved, `id="generateSecretBtn"`)

		blocked := renderPageWithScope(t, renderer, "/admin/clients/7/authentication", "/layouts/menu_layout.html", "/admin_clients_authentication.html",
			bind(api.ClientCallerCanResponse{Change: false, ReadOrReplaceSecret: false}), nil, "openid authserver:manage-clients", "en", settings)
		assert.Contains(t, blocked, manageOnlySentence)
		assert.NotContains(t, blocked, `id="btnSave"`)
		assert.NotContains(t, blocked, `id="clientSecret"`)
	})

	t.Run("Back-channel logout draws stored address as text with Clear for manage-clients and read-only for reader", func(t *testing.T) {
		client := adminclienthandlers.ClientBackchannelLogout{
			ClientID:                         7,
			ClientIdentifier:                 "orders-app",
			CanManageBackchannelLogout:       true,
			BackchannelLogoutURI:             "https://orders.example.com/bcl",
			BackchannelLogoutSessionRequired: false,
		}
		bind := func(cc api.ClientCallerCanResponse) map[string]interface{} {
			return map[string]interface{}{
				"client":    client,
				"callerCan": cc,
			}
		}

		manageClients := renderPageWithScope(t, renderer, "/admin/clients/7/backchannel-logout", "/layouts/menu_layout.html", "/admin_clients_backchannel_logout.html",
			bind(api.ClientCallerCanResponse{Change: true, SetBackchannelLogoutURI: false}), nil, "openid authserver:manage-clients", "en", settings)
		assert.Contains(t, manageClients, "https://orders.example.com/bcl")
		assert.NotContains(t, manageClients, `id="backchannelLogoutUri"`)
		assert.Contains(t, manageClients, `id="backchannelLogoutSessionRequired"`)
		assert.Contains(t, manageClients, `id="btnSave"`)
		assert.Contains(t, manageClients, `id="btnClearUri"`)
		assert.Contains(t, manageClients, `id="formClearBackchannelLogout"`)

		reader := renderPageWithScope(t, renderer, "/admin/clients/7/backchannel-logout", "/layouts/menu_layout.html", "/admin_clients_backchannel_logout.html",
			bind(api.ClientCallerCanResponse{Change: true, SetBackchannelLogoutURI: false}), nil, "openid authserver:read-clients", "en", settings)
		assert.Contains(t, reader, "https://orders.example.com/bcl")
		assert.NotContains(t, reader, `id="backchannelLogoutUri"`)
		assert.NotContains(t, reader, `id="btnSave"`)
		assert.NotContains(t, reader, `id="btnClearUri"`)
	})

	t.Run("Sessions gates owner link on users.find and End on users.support + owner callerCan.change", func(t *testing.T) {
		bind := func() map[string]interface{} {
			return map[string]interface{}{
				"client": &api.ClientResponse{ID: 7, ClientIdentifier: "orders-app"},
				"sessions": []adminclienthandlers.SessionInfo{
					{UserSessionID: 101, UserID: 10, UserEmail: "plain@example.com", DeviceName: "Chrome", OwnerCanChange: true},
					{UserSessionID: 102, UserID: 20, UserEmail: "admin@example.com", DeviceName: "Firefox", OwnerCanChange: false},
				},
			}
		}

		// manage-clients has neither users.find nor users.support: plain text owners, no End button.
		manageClients := renderPageWithScope(t, renderer, "/admin/clients/7/user-sessions", "/layouts/menu_layout.html", "/admin_clients_usersessions.html",
			bind(), nil, "openid authserver:manage-clients", "en", settings)
		assert.Contains(t, manageClients, "plain@example.com")
		assert.NotContains(t, manageClients, `/admin/users/10/details`)
		assert.NotContains(t, manageClients, `data-end-session`)

		// read-clients + support-users has users.find and users.support: links shown, End only for OwnerCanChange=true.
		support := renderPageWithScope(t, renderer, "/admin/clients/7/user-sessions", "/layouts/menu_layout.html", "/admin_clients_usersessions.html",
			bind(), nil, "openid authserver:read-clients authserver:support-users", "en", settings)
		assert.Contains(t, support, `/admin/users/10/details`)
		assert.Contains(t, support, `/admin/users/20/details`)
		assert.Contains(t, support, `data-end-session="101"`)
		assert.NotContains(t, support, `data-end-session="102"`)
	})

	t.Run("Permissions hides Remove on administrative permissions for non-full-administrator and draws read-only when blocked", func(t *testing.T) {
		bind := func(cc api.ClientCallerCanResponse) map[string]interface{} {
			return map[string]interface{}{
				"client": adminclienthandlers.ClientPermissions{
					ClientID:                 7,
					ClientIdentifier:         "orders-app",
					ClientCredentialsEnabled: true,
					Permissions: []adminclienthandlers.GrantedPermission{
						{ID: 1, Scope: "authserver:read-users", IsAdministrative: true},
						{ID: 2, Scope: "orders:read", IsAdministrative: false},
					},
				},
				"callerCan": cc,
				"resources": []render.Choice{{ID: 2, Identifier: "orders", Label: "orders"}},
			}
		}

		manageClients := renderPageWithScope(t, renderer, "/admin/clients/7/permissions", "/layouts/menu_layout.html", "/admin_clients_permissions.html",
			bind(api.ClientCallerCanResponse{Change: true}), nil, "openid authserver:manage-clients", "en", settings)
		assert.Contains(t, manageClients, "authserver:read-users")
		assert.NotContains(t, manageClients, `<span class="sr-only"> authserver:read-users</span>`)
		assert.Contains(t, manageClients, `<span class="sr-only"> orders:read</span>`)

		fullAdmin := renderPageWithScope(t, renderer, "/admin/clients/7/permissions", "/layouts/menu_layout.html", "/admin_clients_permissions.html",
			bind(api.ClientCallerCanResponse{Change: true}), nil, "openid authserver:manage", "en", settings)
		assert.Contains(t, fullAdmin, `<span class="sr-only"> authserver:read-users</span>`)

		blocked := renderPageWithScope(t, renderer, "/admin/clients/7/permissions", "/layouts/menu_layout.html", "/admin_clients_permissions.html",
			bind(api.ClientCallerCanResponse{Change: false}), nil, "openid authserver:manage-clients", "en", settings)
		assert.Contains(t, blocked, manageOnlySentence)
		assert.NotContains(t, blocked, `id="btnSave"`)
	})

	t.Run("Groups shows holdings read-only for reader, picker and Remove per changeClientMembers for manage-clients, and manage-only notice when blocked", func(t *testing.T) {
		bind := func(cc api.ClientCallerCanResponse) map[string]interface{} {
			return map[string]interface{}{
				"client": adminclienthandlers.ClientGroups{
					ClientID:                 7,
					ClientIdentifier:         "orders-app",
					ClientCredentialsEnabled: true,
					Groups: []adminclienthandlers.ClientGroupMembership{
						{
							ID:              5,
							GroupIdentifier: "ops-team",
							Description:     "Operations",
							Permissions:     []adminclienthandlers.GroupPermission{{Scope: "orders:read"}},
							Roles:           []adminclienthandlers.AssignedRole{{ID: 9, RoleIdentifier: "order-manager"}},
							CanRemove:       true,
						},
						{
							ID:              6,
							GroupIdentifier: "sec-admins",
							Description:     "Security admins",
							Permissions:     []adminclienthandlers.GroupPermission{{Scope: "authserver:manage"}},
							CanRemove:       false,
						},
					},
				},
				"callerCan":    cc,
				"groupChoices": []render.Choice{{ID: 8, Identifier: "billing-team", Label: "billing-team", Description: "Billing"}},
			}
		}

		reader := renderPageWithScope(t, renderer, "/admin/clients/7/groups", "/layouts/menu_layout.html", "/admin_clients_groups.html",
			bind(api.ClientCallerCanResponse{Change: true}), nil, "openid authserver:read-clients", "en", settings)
		assert.Contains(t, reader, `href="/admin/clients/7/groups" aria-current="page"`)
		assert.Contains(t, reader, "ops-team")
		assert.Contains(t, reader, "orders:read")
		assert.Contains(t, reader, "order-manager")
		assert.Contains(t, reader, `href="/admin/roles/9/details"`)
		assert.NotContains(t, reader, `/admin/groups/5/settings`, "read-clients has no groups.read and must not link to group pages")
		assert.NotContains(t, reader, `id="groupsSelect"`)
		assert.NotContains(t, reader, `id="btnSave"`)
		assert.NotContains(t, reader, manageOnlySentence)

		manageClients := renderPageWithScope(t, renderer, "/admin/clients/7/groups", "/layouts/menu_layout.html", "/admin_clients_groups.html",
			bind(api.ClientCallerCanResponse{Change: true}), nil, "openid authserver:manage-clients", "en", settings)
		assert.Contains(t, manageClients, `id="groupsSelect"`)
		assert.Contains(t, manageClients, `id="groupPreview"`)
		assert.Contains(t, manageClients, `id="btnSave"`)
		assert.Contains(t, manageClients, `<span class="sr-only"> ops-team</span>`, "removable group offers Remove")
		assert.NotContains(t, manageClients, `<span class="sr-only"> sec-admins</span>`, "group with changeClientMembers=false omits Remove")
		assert.NotContains(t, manageClients, `/admin/groups/5/settings`)

		blocked := renderPageWithScope(t, renderer, "/admin/clients/7/groups", "/layouts/menu_layout.html", "/admin_clients_groups.html",
			bind(api.ClientCallerCanResponse{Change: false}), nil, "openid authserver:manage-clients", "en", settings)
		assert.Contains(t, blocked, manageOnlySentence)
		assert.Contains(t, blocked, "ops-team")
		assert.Contains(t, blocked, "orders:read")
		assert.NotContains(t, blocked, `id="groupsSelect"`)
		assert.NotContains(t, blocked, `id="btnSave"`)
	})

	t.Run("cross-section links on Tokens, OAuth2 flows, Introspection and Legal documents are gated on destination abilities", func(t *testing.T) {
		tokensOut := renderPageWithScope(t, renderer, "/admin/clients/7/tokens", "/layouts/menu_layout.html", "/admin_clients_tokens.html",
			map[string]interface{}{
				"client": &api.ClientResponse{ID: 7, ClientIdentifier: "orders-app"},
				"settings": struct {
					TokenExpirationInSeconds                string
					RefreshTokenOfflineIdleTimeoutInSeconds string
					RefreshTokenOfflineMaxLifetimeInSeconds string
					IncludeOpenIDConnectClaimsInAccessToken string
					IncludeOpenIDConnectClaimsInIDToken     string
					DPoPBoundAccessTokens                   bool
				}{"0", "0", "0", "default", "default", false},
				"global":    api.ClientGlobalSettingsResponse{TokenExpirationInSeconds: 300},
				"callerCan": api.ClientCallerCanResponse{Change: true},
			}, nil, "openid authserver:read-clients", "en", settings)
		assert.NotContains(t, tokensOut, `/admin/settings/tokens`)
		assert.NotContains(t, tokensOut, `id="btnSave"`)

		flowsOut := renderPageWithScope(t, renderer, "/admin/clients/7/oauth2-flows", "/layouts/menu_layout.html", "/admin_clients_oauth2_flows.html",
			map[string]interface{}{
				"client":    adminclienthandlers.ClientOAuth2Flows{ClientID: 7, ClientIdentifier: "orders-app", AuthorizationCodeEnabled: true},
				"callerCan": api.ClientCallerCanResponse{Change: true},
			}, nil, "openid authserver:read-clients", "en", settings)
		assert.NotContains(t, flowsOut, `/admin/settings/general`)
		assert.NotContains(t, flowsOut, `id="btnSave"`)

		introspectionOut := renderPageWithScope(t, renderer, "/admin/clients/7/introspection", "/layouts/menu_layout.html", "/admin_clients_introspection.html",
			map[string]interface{}{
				"client": struct {
					ClientID            int64
					ClientIdentifier    string
					IsPublic            bool
					IsSystemLevelClient bool
					Resources           []struct {
						ID         int64
						Identifier string
					}
				}{
					ClientID: 7, ClientIdentifier: "orders-app",
					Resources: []struct {
						ID         int64
						Identifier string
					}{{ID: 2, Identifier: "orders"}},
				},
				"resources": []render.Choice{},
				"callerCan": api.ClientCallerCanResponse{Change: true},
			}, nil, "openid authserver:read-clients", "en", settings)
		assert.Contains(t, introspectionOut, "orders")
		assert.NotContains(t, introspectionOut, `/admin/resources/2/settings`)
		assert.NotContains(t, introspectionOut, `id="btnSave"`)

		legalOut := renderPageWithScope(t, renderer, "/admin/clients/7/legal-documents", "/layouts/menu_layout.html", "/admin_clients_legal_documents.html",
			map[string]interface{}{
				"client":         &api.ClientResponse{ID: 7, ClientIdentifier: "orders-app"},
				"legalDocuments": []api.LegalDocumentResponse{{ID: 3, Title: "Privacy Policy", ShortName: "privacy"}},
			}, nil, "openid authserver:read-clients", "en", settings)
		assert.Contains(t, legalOut, "Privacy Policy")
		assert.NotContains(t, legalOut, `/admin/legal-documents/3/draft`)
	})

	t.Run("Delete page shows manage-only notice and hides Delete when callerCan.change is false", func(t *testing.T) {
		bind := map[string]interface{}{
			"client": struct {
				ID                       int64
				ClientIdentifier         string
				Description              string
				Enabled                  bool
				ConsentRequired          bool
				IsPublic                 bool
				IsSystemLevelClient      bool
				AuthorizationCodeEnabled bool
				ClientCredentialsEnabled bool
				Permissions              []api.PermissionResponse
			}{ID: 7, ClientIdentifier: "orders-app", Enabled: true},
			"callerCan": api.ClientCallerCanResponse{Change: false},
		}
		out := renderPageWithScope(t, renderer, "/admin/clients/7/delete", "/layouts/menu_layout.html", "/admin_clients_delete.html",
			bind, nil, "openid authserver:manage-clients", "en", settings)
		assert.Contains(t, out, manageOnlySentence)
		assert.NotContains(t, out, `id="btnDelete"`)
		assert.NotContains(t, out, `id="clientIdentifier"`)
	})
}
