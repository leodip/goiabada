package renderintegration

import (
	"html"
	"regexp"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminrolehandlers"
	"github.com/leodip/goiabada/adminconsole/internal/pagination"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRender_AdminRoles_AbilitiesAndCallerCan(t *testing.T) {
	settings := &api.PublicSettingsResponse{AppName: "Test", SMTPEnabled: true}
	renderer := partialAccessRenderer()
	const manageOnlySentence = "Only a person who holds authserver:manage can change this."
	const nextSignInNote = "If they are signed in, they get this the next time they sign in."

	t.Run("roles list gates New role and per-row Delete on roles.write", func(t *testing.T) {
		bind := func() map[string]interface{} {
			return map[string]interface{}{
				"pageResult": adminrolehandlers.PageResult{
					Page:     1,
					PageSize: 10,
					Total:    1,
					Roles: []api.RoleResponse{
						{ID: 4, RoleIdentifier: "editors", Description: "Edit content"},
					},
				},
				"paginator":     pagination.New(1, 10, 1, 5),
				"paginatorLink": "/admin/roles",
			}
		}

		reader := renderPageWithScope(t, renderer, "/admin/roles", "/layouts/menu_layout.html", "/admin_roles.html",
			bind(), nil, "openid authserver:read-users", "en", settings)
		assert.NotContains(t, reader, `/admin/roles/new`)
		assert.NotContains(t, reader, `/admin/roles/4/delete`)
		assert.Contains(t, reader, `/admin/roles/4/details`)

		writer := renderPageWithScope(t, renderer, "/admin/roles", "/layouts/menu_layout.html", "/admin_roles.html",
			bind(), nil, "openid authserver:manage-roles", "en", settings)
		assert.Contains(t, writer, `/admin/roles/new`)
		assert.Contains(t, writer, `/admin/roles/4/delete`)
	})

	t.Run("new role shows Start from presets only to full-administrator and keeps localized descriptions within role bounds", func(t *testing.T) {
		fullAdmin := renderPageWithScope(t, renderer, "/admin/roles/new", "/layouts/menu_layout.html", "/admin_roles_new.html",
			map[string]interface{}{}, nil, "openid authserver:manage", "en", settings)
		assert.Contains(t, fullAdmin, "Start from")
		assert.Contains(t, fullAdmin, `/static/pages/role-new.js`)

		// Fresh full-administrator form starts at the top with no autofocus so Start from stays in view on phones.
		assert.NotContains(t, fullAdmin, " autofocus", "fresh full-administrator form must not autofocus past Start from")

		// Both non-credential text controls allow browser history restoration on Back.
		roleIdentTag := regexp.MustCompile(`<input [^>]*id="roleIdentifier"[^>]*>`).FindString(fullAdmin)
		require.NotEmpty(t, roleIdentTag)
		assert.NotContains(t, roleIdentTag, `autocomplete="off"`)
		descTag := regexp.MustCompile(`<textarea [^>]*id="description"[^>]*>`).FindString(fullAdmin)
		require.NotEmpty(t, descTag)
		assert.NotContains(t, descTag, `autocomplete="off"`)

		// Compare each rendered preset card's exact data-preset-permissions tokens and visible
		// permission names against literal expectations, including Empty role.
		presetCardRe := regexp.MustCompile(`(?s)<label\b[^>]*>.*?name="preset".*?</label>`)
		inputTagRe := regexp.MustCompile(`<input\b[^>]*name="preset"[^>]*>`)
		attrRe := func(name string) *regexp.Regexp {
			return regexp.MustCompile(name + `="([^"]*)"`)
		}
		valueRe := attrRe("value")
		identAttrRe := attrRe("data-preset-identifier")
		permsAttrRe := attrRe("data-preset-permissions")
		bdiRe := regexp.MustCompile(`<bdi\b([^>]*)>([^<]*)</bdi>`)
		scopeTokenRe := regexp.MustCompile(`\bauthserver:[a-z0-9-]+\b`)

		cards := presetCardRe.FindAllString(fullAdmin, -1)
		require.Len(t, cards, 3, "expected exactly Empty, User support and Access manager cards")

		type wantCard struct {
			value      string
			checked    bool
			identifier string
			perms      []string
		}
		wantCards := []wantCard{
			{value: "", checked: true, identifier: "", perms: []string{}},
			{value: "user-support", checked: false, identifier: "user-support", perms: []string{"authserver:support-users"}},
			{value: "access-manager", checked: false, identifier: "access-manager", perms: []string{"authserver:grant-permissions", "authserver:read-users"}},
		}
		for i, want := range wantCards {
			card := cards[i]
			inputTag := inputTagRe.FindString(card)
			require.NotEmptyf(t, inputTag, "card %d missing preset radio input", i)

			valMatch := valueRe.FindStringSubmatch(inputTag)
			require.Len(t, valMatch, 2)
			assert.Equal(t, want.value, valMatch[1], "card %d value", i)

			assert.Equal(t, want.checked, strings.Contains(inputTag, " checked"), "card %d checked", i)

			identMatch := identAttrRe.FindStringSubmatch(inputTag)
			require.Len(t, identMatch, 2)
			assert.Equal(t, want.identifier, identMatch[1], "card %d data-preset-identifier", i)

			permsMatch := permsAttrRe.FindStringSubmatch(inputTag)
			require.Len(t, permsMatch, 2)
			assert.Equal(t, want.perms, strings.Fields(permsMatch[1]), "card %d data-preset-permissions", i)

			cardBody := strings.Replace(card, inputTag, "", 1)
			bdiMatches := bdiRe.FindAllStringSubmatch(cardBody, -1)
			visiblePerms := make([]string, 0, len(bdiMatches))
			for _, m := range bdiMatches {
				assert.Contains(t, m[1], `dir="ltr"`, "card %d permission bdi must isolate LTR", i)
				visiblePerms = append(visiblePerms, m[2])
			}
			assert.Equal(t, want.perms, visiblePerms, "card %d visible permission names", i)
			bodyTokens := scopeTokenRe.FindAllString(cardBody, -1)
			if bodyTokens == nil {
				bodyTokens = []string{}
			}
			assert.Equal(t, want.perms, bodyTokens, "card %d authserver permission tokens in body", i)
		}

		// Selected permissions summary starts hidden and empty beside Empty role.
		assert.Contains(t, fullAdmin, `id="presetPermissions" aria-live="polite" hidden`)
		permListRe := regexp.MustCompile(`(?s)<ul\b[^>]*id="presetPermissionsList"[^>]*>(.*?)</ul>`)
		permListMatch := permListRe.FindStringSubmatch(fullAdmin)
		require.Len(t, permListMatch, 2)
		assert.NotContains(t, permListMatch[1], "<li")

		// Narrower role writers, even with lookup.permissions, receive no preset control, script or data,
		// and keep initial autofocus on the identifier.
		for _, scope := range []string{
			"openid authserver:manage-roles",
			"openid authserver:manage-users authserver:manage-clients",
		} {
			narrower := renderPageWithScope(t, renderer, "/admin/roles/new", "/layouts/menu_layout.html", "/admin_roles_new.html",
				map[string]interface{}{}, nil, scope, "en", settings)
			narrowerIdentTag := regexp.MustCompile(`<input [^>]*id="roleIdentifier"[^>]*>`).FindString(narrower)
			require.NotEmpty(t, narrowerIdentTag)
			assert.Contains(t, narrowerIdentTag, " autofocus")
			assert.Contains(t, narrower, `id="description"`)
			assert.NotContains(t, narrower, `name="preset"`)
			assert.NotContains(t, narrower, "Start from")
			assert.NotContains(t, narrower, `data-preset-`)
			assert.NotContains(t, narrower, "authserver:support-users")
			assert.NotContains(t, narrower, "authserver:grant-permissions")
			assert.NotContains(t, narrower, "authserver:read-users")
			assert.NotContains(t, narrower, "role-new.js")
		}

		// Every built-in language's suggested descriptions must fit the role description limit
		// (100 UTF-16 code units) and contain neither angle bracket.
		presetDescRe := regexp.MustCompile(`name="preset" value="(user-support|access-manager)"[^>]*data-preset-description="([^"]*)"`)
		tags := i18n.CatalogTags()
		require.Len(t, tags, 15)
		for _, tag := range tags {
			out := renderPageWithScope(t, renderer, "/admin/roles/new", "/layouts/menu_layout.html", "/admin_roles_new.html",
				map[string]interface{}{}, nil, "openid authserver:manage", tag, settings)
			matches := presetDescRe.FindAllStringSubmatch(out, -1)
			require.Lenf(t, matches, 2, "expected both preset descriptions in %s", tag)
			for _, m := range matches {
				desc := html.UnescapeString(m[2])
				assert.NotEmptyf(t, desc, "preset %s description in %s must not be empty", m[1], tag)
				assert.LessOrEqualf(t, len(utf16.Encode([]rune(desc))), 100,
					"preset %s description in %s exceeds 100 UTF-16 code units: %q", m[1], tag, desc)
				assert.NotContainsf(t, desc, "<", "preset %s description in %s must not contain '<'", m[1], tag)
				assert.NotContainsf(t, desc, ">", "preset %s description in %s must not contain '>'", m[1], tag)
			}
		}
	})

	t.Run("role tabs show only open tabs and Details gates Save/Delete on roles.write and callerCan.change", func(t *testing.T) {
		const visibilityHint = "This hides the role&#39;s name. Users keep the permissions the role gives them with every client."
		const rawRoleDesc = "Edit content\n\nPrimary & <cms>\r\nReview\rPublish"
		const parsedRoleDesc = "Edit content\n\nPrimary & <cms>\nReview\nPublish"
		role := &api.RoleResponse{
			ID:                   4,
			RoleIdentifier:       "editors",
			Description:          rawRoleDesc,
			IncludeInAccessToken: true,
			IncludeInIDToken:     false,
			VisibleToAllClients:  false,
			ClientIDs:            []int64{1, 6},
		}
		visible := []api.RoleVisibleClientResponse{
			{ID: 1, ClientIdentifier: "admin-console-client"},
			{ID: 6, ClientIdentifier: "payroll"},
		}
		bind := func(change bool) map[string]interface{} {
			return map[string]interface{}{
				"roleId":                 role.ID,
				"storedRole":             role,
				"callerCan":              api.RoleCallerCanResponse{Change: change},
				"roleIdentifier":         role.RoleIdentifier,
				"expectedRoleIdentifier": role.RoleIdentifier,
				"description":            role.Description,
				"expectedDescription":    "RWRpdCBjb250ZW50",
				"includeInAccessToken":   role.IncludeInAccessToken,
				"includeInIdToken":       role.IncludeInIDToken,
				"visibleToAllClients":    role.VisibleToAllClients,
				"visibleClients":         visible,
				"expectedClientIds":      role.ClientIDs,
				"noVisibleClients":       false,
			}
		}

		// manage-roles sees Details and Permissions only (not Users, Groups, Clients, Everyone with this role), and can edit.
		rolesWriter := renderPageWithScope(t, renderer, "/admin/roles/4/details", "/layouts/menu_layout.html", "/admin_roles_details.html",
			bind(true), nil, "openid authserver:manage-roles", "en", settings)
		assert.Contains(t, rolesWriter, `/admin/roles/4/details`)
		assert.Contains(t, rolesWriter, `/admin/roles/4/permissions`)
		assert.NotContains(t, rolesWriter, `/admin/roles/4/users`)
		assert.NotContains(t, rolesWriter, `/admin/roles/4/groups`)
		assert.NotContains(t, rolesWriter, `/admin/roles/4/clients`)
		assert.NotContains(t, rolesWriter, `/admin/roles/4/holders`)
		assert.Contains(t, rolesWriter, `id="btnSave"`)
		assert.Contains(t, rolesWriter, `data-confirm-dialog="confirmSave"`)
		assert.Contains(t, rolesWriter, `data-confirm-title="Save these changes?"`)
		assert.Contains(t, rolesWriter, `data-stored-value="editors"`)
		assert.Contains(t, rolesWriter, `<input type="hidden" name="expectedRoleIdentifier" value="editors">`)
		assert.Contains(t, rolesWriter, `<input type="hidden" name="expectedDescription" value="RWRpdCBjb250ZW50">`)
		assert.Contains(t, rolesWriter, `id="confirmSave_modalDialog"`)
		assert.Contains(t, rolesWriter, `/admin/roles/4/delete`)
		assert.Contains(t, rolesWriter, `id="includeInAccessToken"`)
		assert.Contains(t, rolesWriter, `id="includeInIdToken"`)
		assert.Contains(t, rolesWriter, `id="visibilityAllClients"`)
		assert.Contains(t, rolesWriter, `id="visibilitySelectedClients"`)
		assert.Contains(t, rolesWriter, `name="expectedClientId" value="1"`)
		assert.Contains(t, rolesWriter, `name="expectedClientId" value="6"`)
		assert.Contains(t, rolesWriter, `/static/pages/role-details.js`)
		assert.Contains(t, rolesWriter, visibilityHint)
		assert.NotContains(t, rolesWriter, manageOnlySentence)

		// manage-roles on an administrative role (callerCan.change false) sees manage-only notice,
		// read-only switches and stored visible client identifiers, and no Save/Delete, inputs or rename dialog.
		rolesBlocked := renderPageWithScope(t, renderer, "/admin/roles/4/details", "/layouts/menu_layout.html", "/admin_roles_details.html",
			bind(false), nil, "openid authserver:manage-roles", "en", settings)
		assert.Contains(t, rolesBlocked, manageOnlySentence)
		assert.NotContains(t, rolesBlocked, `id="btnSave"`)
		assert.NotContains(t, rolesBlocked, `/admin/roles/4/delete`)
		assert.NotContains(t, rolesBlocked, `<input `)
		assert.NotContains(t, rolesBlocked, `role-details.js`)
		assert.NotContains(t, rolesBlocked, `data-confirm-dialog`)
		assert.NotContains(t, rolesBlocked, `data-confirm=`)
		assert.NotContains(t, rolesBlocked, `data-stored-value=`)
		assert.NotContains(t, rolesBlocked, `expectedRoleIdentifier`)
		assert.NotContains(t, rolesBlocked, `expectedDescription`)
		assert.NotContains(t, rolesBlocked, `confirmSave_modalDialog`)
		assert.Contains(t, rolesBlocked, `<bdi dir="ltr">admin-console-client</bdi>`)
		assert.Contains(t, rolesBlocked, `<bdi dir="ltr">payroll</bdi>`)
		assertDetailListMultilineDescriptionBDI(t, rolesBlocked, "Description", parsedRoleDesc)
		assert.Contains(t, rolesBlocked, visibilityHint)

		// read-users sees Details, Permissions, Users, Groups (not Clients) and read-only details
		// with stored visible client identifiers even without lookup.clients, and no rename dialog.
		userReader := renderPageWithScope(t, renderer, "/admin/roles/4/details", "/layouts/menu_layout.html", "/admin_roles_details.html",
			bind(true), nil, "openid authserver:read-users", "en", settings)
		assert.Contains(t, userReader, `/admin/roles/4/users`)
		assert.Contains(t, userReader, `/admin/roles/4/groups`)
		assert.NotContains(t, userReader, `/admin/roles/4/clients`)
		assert.Contains(t, userReader, `/admin/roles/4/holders`)
		assert.NotContains(t, userReader, `id="btnSave"`)
		assert.NotContains(t, userReader, `/admin/roles/4/delete`)
		assert.NotContains(t, userReader, `<input `)
		assert.NotContains(t, userReader, `role-details.js`)
		assert.NotContains(t, userReader, `data-confirm-dialog`)
		assert.NotContains(t, userReader, `data-confirm=`)
		assert.NotContains(t, userReader, `data-stored-value=`)
		assert.NotContains(t, userReader, `expectedRoleIdentifier`)
		assert.NotContains(t, userReader, `confirmSave_modalDialog`)
		assert.NotContains(t, userReader, manageOnlySentence)
		assert.Contains(t, userReader, `<bdi dir="ltr">admin-console-client</bdi>`)
		assert.Contains(t, userReader, `<bdi dir="ltr">payroll</bdi>`)
		assertDetailListMultilineDescriptionBDI(t, userReader, "Description", parsedRoleDesc)
		assert.Contains(t, userReader, visibilityHint)

		// read-users on a restricted role with no selected clients sees the empty-visibility notice and omits empty Description.
		emptyRole := &api.RoleResponse{ID: 4, RoleIdentifier: "editors", VisibleToAllClients: false, ClientIDs: []int64{}}
		emptyBind := map[string]interface{}{
			"roleId":              emptyRole.ID,
			"storedRole":          emptyRole,
			"callerCan":           api.RoleCallerCanResponse{Change: true},
			"roleIdentifier":      emptyRole.RoleIdentifier,
			"visibleToAllClients": false,
			"visibleClients":      []api.RoleVisibleClientResponse{},
			"noVisibleClients":    true,
		}
		emptyReader := renderPageWithScope(t, renderer, "/admin/roles/4/details", "/layouts/menu_layout.html", "/admin_roles_details.html",
			emptyBind, nil, "openid authserver:read-users", "en", settings)
		assertDetailListOmitsTerm(t, emptyReader, "Description")
		assert.Contains(t, emptyReader, `id="noVisibleClientsNotice"`)
		assert.Contains(t, emptyReader, html.EscapeString(i18n.T(i18n.WithLocale(t.Context(), false, "en"), "adminconsole.admin_roles.details.visibility_no_clients_value")))

		// read-clients sees Details, Permissions, Clients (not Users, Groups) and no rename dialog.
		clientReader := renderPageWithScope(t, renderer, "/admin/roles/4/details", "/layouts/menu_layout.html", "/admin_roles_details.html",
			bind(true), nil, "openid authserver:read-clients", "en", settings)
		assert.NotContains(t, clientReader, `/admin/roles/4/users`)
		assert.NotContains(t, clientReader, `/admin/roles/4/groups`)
		assert.Contains(t, clientReader, `/admin/roles/4/clients`)
		assert.Contains(t, clientReader, `/admin/roles/4/holders`)
		assert.NotContains(t, clientReader, `data-confirm-dialog`)
		assert.NotContains(t, clientReader, `data-confirm=`)
		assert.NotContains(t, clientReader, `data-stored-value=`)
		assert.NotContains(t, clientReader, `expectedRoleIdentifier`)
		assert.NotContains(t, clientReader, `confirmSave_modalDialog`)

		// Read-only Details in pt-BR shows a standard administrator role's stored description verbatim.
		stdRole := &api.RoleResponse{
			ID:                  3,
			RoleIdentifier:      "authserver-user-administrator",
			Description:         "Holds authserver:manage-users",
			VisibleToAllClients: true,
			ClientIDs:           []int64{},
		}
		stdBlocked := renderPageWithScope(t, renderer, "/admin/roles/3/details", "/layouts/menu_layout.html", "/admin_roles_details.html",
			map[string]interface{}{
				"roleId":              stdRole.ID,
				"storedRole":          stdRole,
				"callerCan":           api.RoleCallerCanResponse{Change: false},
				"roleIdentifier":      stdRole.RoleIdentifier,
				"description":         stdRole.Description,
				"visibleToAllClients": true,
			}, nil, "openid authserver:manage-roles", "pt-BR", settings)
		assert.Contains(t, stdBlocked, `<bdi dir="ltr">authserver-user-administrator</bdi>`)
		assertDetailListMultilineDescriptionBDI(t, stdBlocked, "Descrição", "Holds authserver:manage-users")
	})

	t.Run("delete page shows manage-only sentence and no Delete button when callerCan.change is false", func(t *testing.T) {
		const rawDelDesc = "Holds authserver:manage-users\n\nPrimary & <ops>\r\nOn-call\rBackup"
		const parsedDelDesc = "Holds authserver:manage-users\n\nPrimary & <ops>\nOn-call\nBackup"
		blocked := renderPageWithScope(t, renderer, "/admin/roles/4/delete", "/layouts/menu_layout.html", "/admin_roles_delete.html",
			map[string]interface{}{
				"role":        &api.RoleResponse{ID: 4, RoleIdentifier: "authserver-user-administrator", Description: rawDelDesc},
				"callerCan":   api.RoleCallerCanResponse{Change: false},
				"userCount":   1,
				"groupCount":  0,
				"clientCount": 0,
			}, nil, "openid authserver:manage-roles", "en", settings)
		assert.Contains(t, blocked, manageOnlySentence)
		assertDetailListMultilineDescriptionBDI(t, blocked, "Description", parsedDelDesc)
		assert.NotContains(t, blocked, `id="btnDelete"`)
		assert.NotContains(t, blocked, `id="roleIdentifier"`)

		emptyBlocked := renderPageWithScope(t, renderer, "/admin/roles/4/delete", "/layouts/menu_layout.html", "/admin_roles_delete.html",
			map[string]interface{}{
				"role":        &api.RoleResponse{ID: 4, RoleIdentifier: "authserver-user-administrator", Description: ""},
				"callerCan":   api.RoleCallerCanResponse{Change: false},
				"userCount":   1,
				"groupCount":  0,
				"clientCount": 0,
			}, nil, "openid authserver:manage-roles", "en", settings)
		assertDetailListOmitsTerm(t, emptyBlocked, "Description")
		assert.Contains(t, emptyBlocked, manageOnlySentence)
	})

	t.Run("permissions tab hides Remove on administrative permissions for non-full-admin, omits Save for readers, and respects callerCan.change", func(t *testing.T) {
		bind := func(change bool) map[string]interface{} {
			return map[string]interface{}{
				"role": adminrolehandlers.RolePermissionsDisplay{
					RoleID:         4,
					RoleIdentifier: "editors",
				},
				"callerCan": api.RoleCallerCanResponse{Change: change},
				"granted": []struct {
					ID               int64
					Scope            string
					IsAdministrative bool
				}{
					{ID: 1, Scope: "authserver:manage", IsAdministrative: true},
					{ID: 2, Scope: "orders-api:read", IsAdministrative: false},
				},
				"resources": []render.Choice{{ID: 2, Identifier: "orders-api", Label: "orders-api"}},
			}
		}

		rolesWriter := renderPageWithScope(t, renderer, "/admin/roles/4/permissions", "/layouts/menu_layout.html", "/admin_roles_permissions.html",
			bind(true), nil, "openid authserver:manage-roles", "en", settings)
		assert.Contains(t, rolesWriter, "authserver:manage")
		assert.NotContains(t, rolesWriter, `Remove<span class="sr-only"> authserver:manage</span>`)
		assert.Contains(t, rolesWriter, `Remove<span class="sr-only"> orders-api:read</span>`)
		assert.Contains(t, rolesWriter, `id="resourcesSelect"`)
		assert.Contains(t, rolesWriter, `id="btnSave"`)

		fullAdmin := renderPageWithScope(t, renderer, "/admin/roles/4/permissions", "/layouts/menu_layout.html", "/admin_roles_permissions.html",
			bind(true), nil, "openid authserver:manage", "en", settings)
		assert.Contains(t, fullAdmin, `Remove<span class="sr-only"> authserver:manage</span>`)
		assert.Contains(t, fullAdmin, `Remove<span class="sr-only"> orders-api:read</span>`)

		blocked := renderPageWithScope(t, renderer, "/admin/roles/4/permissions", "/layouts/menu_layout.html", "/admin_roles_permissions.html",
			bind(false), nil, "openid authserver:manage-roles", "en", settings)
		assert.Contains(t, blocked, manageOnlySentence)
		assert.NotContains(t, blocked, `id="btnSave"`)
		assert.NotContains(t, blocked, `id="resourcesSelect"`)
		assert.NotContains(t, blocked, `id="builtInPermissionHelp"`)
		assert.NotContains(t, blocked, `Save opens a confirmation page`)

		reader := renderPageWithScope(t, renderer, "/admin/roles/4/permissions", "/layouts/menu_layout.html", "/admin_roles_permissions.html",
			bind(true), nil, "openid authserver:read-users", "en", settings)
		assert.NotContains(t, reader, `id="btnSave"`)
		assert.NotContains(t, reader, `id="resourcesSelect"`)
		assert.NotContains(t, reader, `id="builtInPermissionHelp"`)
		assert.NotContains(t, reader, `data-list-remove`)
		assert.NotContains(t, reader, manageOnlySentence)
		assert.NotContains(t, reader, `Save opens a confirmation page`)
	})

	t.Run("permissions confirm hides Confirm and shows manage-only notice when callerCan.change is false or non-full-admin adds admin permission", func(t *testing.T) {
		role := &api.RoleResponse{ID: 4, RoleIdentifier: "editors"}

		blockedByRole := renderPageWithScope(t, renderer, "/admin/roles/4/permissions/confirm", "/layouts/menu_layout.html", "/admin_roles_permissions_confirm.html",
			map[string]interface{}{
				"role":                         role,
				"callerCan":                    api.RoleCallerCanResponse{Change: false},
				"draftId":                      "draft-1",
				"confirmLink":                  "/admin/roles/4/permissions/confirm?draft=draft-1",
				"addedPermissions":             []adminrolehandlers.GrantedPermission{{ID: 202, Scope: "orders-api:write"}},
				"userCount":                    1,
				"groupCount":                   0,
				"clientCount":                  0,
				"addsAdministrativePermission": false,
			}, nil, "openid authserver:manage-roles", "en", settings)
		assert.Contains(t, blockedByRole, manageOnlySentence)
		assert.NotContains(t, blockedByRole, `id="btnConfirm"`)

		blockedByAdminPerm := renderPageWithScope(t, renderer, "/admin/roles/4/permissions/confirm", "/layouts/menu_layout.html", "/admin_roles_permissions_confirm.html",
			map[string]interface{}{
				"role":                         role,
				"callerCan":                    api.RoleCallerCanResponse{Change: true},
				"draftId":                      "draft-2",
				"confirmLink":                  "/admin/roles/4/permissions/confirm?draft=draft-2",
				"addedPermissions":             []adminrolehandlers.GrantedPermission{{ID: 101, Scope: "authserver:manage"}},
				"userCount":                    1,
				"groupCount":                   0,
				"clientCount":                  0,
				"addsAdministrativePermission": true,
			}, nil, "openid authserver:manage-roles", "en", settings)
		assert.Contains(t, blockedByAdminPerm, manageOnlySentence)
		assert.NotContains(t, blockedByAdminPerm, `id="btnConfirm"`)
		assert.NotContains(t, blockedByAdminPerm, `id="newAdminsNotice"`)
	})

	t.Run("users tab shows next-sign-in note and gates Add and Remove on users.access.write and callerCan.change", func(t *testing.T) {
		bind := func(change bool) map[string]interface{} {
			return map[string]interface{}{
				"roleId":          int64(4),
				"roleIdentifier":  "editors",
				"callerCan":       api.RoleCallerCanResponse{Change: change},
				"holderCanChange": map[int64]bool{7: true, 8: false},
				"pageResult": adminrolehandlers.UsersPageResult{
					Page:     1,
					PageSize: 10,
					Total:    2,
					Users: []api.UserResponse{
						{ID: 7, Email: "ana@example.com", Subject: "sub-7"},
						{ID: 8, Email: "admin@example.com", Subject: "sub-8"},
					},
				},
				"paginator": pagination.New(2, 10, 1, 5),
			}
		}

		reader := renderPageWithScope(t, renderer, "/admin/roles/4/users", "/layouts/menu_layout.html", "/admin_roles_users.html",
			bind(true), nil, "openid authserver:read-users", "en", settings)
		assert.Contains(t, reader, nextSignInNote)
		assert.Contains(t, reader, `/admin/users/7/details`)
		assert.Contains(t, reader, `/admin/users/8/details`)
		assert.NotContains(t, reader, `/admin/roles/4/users/add`)
		assert.NotContains(t, reader, `/admin/roles/4/users/remove/7`)
		assert.NotContains(t, reader, `/admin/roles/4/users/remove/8`)
		assert.NotContains(t, reader, manageOnlySentence)

		writerAllowed := renderPageWithScope(t, renderer, "/admin/roles/4/users", "/layouts/menu_layout.html", "/admin_roles_users.html",
			bind(true), nil, "openid authserver:grant-permissions", "en", settings)
		assert.Contains(t, writerAllowed, nextSignInNote)
		assert.Contains(t, writerAllowed, `/admin/roles/4/users/add`)
		assert.Contains(t, writerAllowed, `/admin/roles/4/users/remove/7`)
		assert.Contains(t, writerAllowed, `admin@example.com`)
		assert.NotContains(t, writerAllowed, `/admin/roles/4/users/remove/8`)
		assert.NotContains(t, writerAllowed, manageOnlySentence)

		writerBlocked := renderPageWithScope(t, renderer, "/admin/roles/4/users", "/layouts/menu_layout.html", "/admin_roles_users.html",
			bind(false), nil, "openid authserver:grant-permissions", "en", settings)
		assert.Contains(t, writerBlocked, manageOnlySentence)
		assert.Contains(t, writerBlocked, nextSignInNote)
		assert.NotContains(t, writerBlocked, `/admin/roles/4/users/add`)
		assert.NotContains(t, writerBlocked, `/admin/roles/4/users/remove/7`)
		assert.NotContains(t, writerBlocked, `/admin/roles/4/users/remove/8`)
	})

	t.Run("groups tab shows next-sign-in note and gates Add and Remove on groups.access.write and callerCan.change", func(t *testing.T) {
		bind := func(change bool) map[string]interface{} {
			return map[string]interface{}{
				"roleId":          int64(4),
				"roleIdentifier":  "editors",
				"callerCan":       api.RoleCallerCanResponse{Change: change},
				"holderCanChange": map[int64]bool{11: true, 12: false},
				"pageResult": adminrolehandlers.GroupsPageResult{
					Page:     1,
					PageSize: 10,
					Total:    2,
					Groups: []api.GroupResponse{
						{ID: 11, GroupIdentifier: "staff", MemberCount: 3},
						{ID: 12, GroupIdentifier: "admins", MemberCount: 1},
					},
				},
				"paginator": pagination.New(2, 10, 1, 5),
			}
		}

		reader := renderPageWithScope(t, renderer, "/admin/roles/4/groups", "/layouts/menu_layout.html", "/admin_roles_groups.html",
			bind(true), nil, "openid authserver:read-users", "en", settings)
		assert.Contains(t, reader, nextSignInNote)
		assert.Contains(t, reader, `/admin/groups/11/settings`)
		assert.Contains(t, reader, `/admin/groups/12/settings`)
		assert.NotContains(t, reader, `/admin/roles/4/groups/add`)
		assert.NotContains(t, reader, `/admin/roles/4/groups/remove/11`)
		assert.NotContains(t, reader, `/admin/roles/4/groups/remove/12`)
		assert.NotContains(t, reader, manageOnlySentence)

		writerAllowed := renderPageWithScope(t, renderer, "/admin/roles/4/groups", "/layouts/menu_layout.html", "/admin_roles_groups.html",
			bind(true), nil, "openid authserver:grant-permissions", "en", settings)
		assert.Contains(t, writerAllowed, nextSignInNote)
		assert.Contains(t, writerAllowed, `/admin/roles/4/groups/add`)
		assert.Contains(t, writerAllowed, `/admin/roles/4/groups/remove/11`)
		assert.Contains(t, writerAllowed, `admins`)
		assert.NotContains(t, writerAllowed, `/admin/roles/4/groups/remove/12`)
		assert.NotContains(t, writerAllowed, "authserver:manage-clients")

		withClientBlocked := bind(true)
		withClientBlocked["hasClientBlockedGroups"] = true
		writerWithClientBlocked := renderPageWithScope(t, renderer, "/admin/roles/4/groups", "/layouts/menu_layout.html", "/admin_roles_groups.html",
			withClientBlocked, nil, "openid authserver:grant-permissions", "en", settings)
		assert.Contains(t, writerWithClientBlocked, "authserver:manage-clients")
		assert.NotContains(t, writerWithClientBlocked, manageOnlySentence)

		writerBlocked := renderPageWithScope(t, renderer, "/admin/roles/4/groups", "/layouts/menu_layout.html", "/admin_roles_groups.html",
			bind(false), nil, "openid authserver:grant-permissions", "en", settings)
		assert.Contains(t, writerBlocked, manageOnlySentence)
		assert.Contains(t, writerBlocked, nextSignInNote)
		assert.NotContains(t, writerBlocked, `/admin/roles/4/groups/add`)
		assert.NotContains(t, writerBlocked, `/admin/roles/4/groups/remove/11`)
		assert.NotContains(t, writerBlocked, `/admin/roles/4/groups/remove/12`)
	})

	t.Run("clients tab gates Add and Remove on clients.write and callerCan.change without next-sign-in note", func(t *testing.T) {
		bind := func(change bool) map[string]interface{} {
			return map[string]interface{}{
				"roleId":          int64(4),
				"roleIdentifier":  "editors",
				"callerCan":       api.RoleCallerCanResponse{Change: change},
				"holderCanChange": map[int64]bool{21: true, 22: false},
				"pageResult": adminrolehandlers.ClientsPageResult{
					Page:     1,
					PageSize: 10,
					Total:    2,
					Clients: []api.ClientResponse{
						{ID: 21, ClientIdentifier: "orders-api", Enabled: true},
						{ID: 22, ClientIdentifier: "admin-cli", Enabled: true},
					},
				},
				"paginator": pagination.New(2, 10, 1, 5),
			}
		}

		reader := renderPageWithScope(t, renderer, "/admin/roles/4/clients", "/layouts/menu_layout.html", "/admin_roles_clients.html",
			bind(true), nil, "openid authserver:read-clients", "en", settings)
		assert.NotContains(t, reader, nextSignInNote)
		assert.Contains(t, reader, `/admin/clients/21/settings`)
		assert.Contains(t, reader, `/admin/clients/22/settings`)
		assert.NotContains(t, reader, `/admin/roles/4/clients/add`)
		assert.NotContains(t, reader, `/admin/roles/4/clients/remove/21`)
		assert.NotContains(t, reader, `/admin/roles/4/clients/remove/22`)
		assert.NotContains(t, reader, manageOnlySentence)

		writerAllowed := renderPageWithScope(t, renderer, "/admin/roles/4/clients", "/layouts/menu_layout.html", "/admin_roles_clients.html",
			bind(true), nil, "openid authserver:manage-clients", "en", settings)
		assert.NotContains(t, writerAllowed, nextSignInNote)
		assert.Contains(t, writerAllowed, `/admin/roles/4/clients/add`)
		assert.Contains(t, writerAllowed, `/admin/roles/4/clients/remove/21`)
		assert.Contains(t, writerAllowed, `admin-cli`)
		assert.NotContains(t, writerAllowed, `/admin/roles/4/clients/remove/22`)

		writerBlocked := renderPageWithScope(t, renderer, "/admin/roles/4/clients", "/layouts/menu_layout.html", "/admin_roles_clients.html",
			bind(false), nil, "openid authserver:manage-clients", "en", settings)
		assert.Contains(t, writerBlocked, manageOnlySentence)
		assert.NotContains(t, writerBlocked, `/admin/roles/4/clients/add`)
		assert.NotContains(t, writerBlocked, `/admin/roles/4/clients/remove/21`)
		assert.NotContains(t, writerBlocked, `/admin/roles/4/clients/remove/22`)
	})

	t.Run("users, groups and clients add pages show manage-only notice when callerCan.change is false", func(t *testing.T) {
		usersAdd := renderPageWithScope(t, renderer, "/admin/roles/4/users/add", "/layouts/menu_layout.html", "/admin_roles_users_add.html",
			map[string]interface{}{
				"roleId":         int64(4),
				"roleIdentifier": "admins",
				"callerCan":      api.RoleCallerCanResponse{Change: false},
			}, nil, "openid authserver:grant-permissions", "en", settings)
		assert.Contains(t, usersAdd, manageOnlySentence)
		assert.NotContains(t, usersAdd, `id="userSearchForm"`)
		assert.NotContains(t, usersAdd, `user-search.js`)

		groupsAdd := renderPageWithScope(t, renderer, "/admin/roles/4/groups/add", "/layouts/menu_layout.html", "/admin_roles_groups_add.html",
			map[string]interface{}{
				"roleId":         int64(4),
				"roleIdentifier": "admins",
				"callerCan":      api.RoleCallerCanResponse{Change: false},
			}, nil, "openid authserver:grant-permissions", "en", settings)
		assert.Contains(t, groupsAdd, manageOnlySentence)
		assert.NotContains(t, groupsAdd, `id="holderSearchForm"`)
		assert.NotContains(t, groupsAdd, `role-holder-search.js`)

		clientsAdd := renderPageWithScope(t, renderer, "/admin/roles/4/clients/add", "/layouts/menu_layout.html", "/admin_roles_clients_add.html",
			map[string]interface{}{
				"roleId":         int64(4),
				"roleIdentifier": "admins",
				"callerCan":      api.RoleCallerCanResponse{Change: false},
			}, nil, "openid authserver:manage-clients", "en", settings)
		assert.Contains(t, clientsAdd, manageOnlySentence)
		assert.NotContains(t, clientsAdd, `id="holderSearchForm"`)
		assert.NotContains(t, clientsAdd, `role-holder-search.js`)
	})

	t.Run("Everyone with this role shows authorized parts, destination-gated links, status reasons, independent pagers, and notices without hidden counts", func(t *testing.T) {
		bTrue := true
		bFalse := false
		fullResp := &api.GetHoldersResponse{
			UsersAndGroups: &api.HolderPartResponse{
				Holders: []api.HolderResponse{
					{
						Kind:       api.HolderKindUser,
						ID:         7,
						Email:      "ana@example.com",
						Username:   "ana",
						GivenName:  "Ana",
						FamilyName: "Silva",
						Enabled:    &bFalse,
						Routes: []api.PermissionRouteResponse{
							{Kind: api.PermissionRouteKindDirect},
							{Kind: api.PermissionRouteKindGroup, GroupID: 40, GroupIdentifier: "fulfilment"},
						},
					},
					{
						Kind:            api.HolderKindGroup,
						ID:              40,
						GroupIdentifier: "fulfilment",
						Description:     "Fulfilment team",
						Routes:          []api.PermissionRouteResponse{{Kind: api.PermissionRouteKindDirect}},
					},
				},
				Total: 15, Page: 1, Size: 10,
			},
			Clients: &api.HolderPartResponse{
				Holders: []api.HolderResponse{
					{
						Kind:                     api.HolderKindClient,
						ID:                       21,
						ClientIdentifier:         "disabled-public-spa",
						Enabled:                  &bFalse,
						IsPublic:                 &bTrue,
						ClientCredentialsEnabled: &bFalse,
						Routes:                   []api.PermissionRouteResponse{{Kind: api.PermissionRouteKindDirect}},
					},
					{
						Kind:                     api.HolderKindClient,
						ID:                       22,
						ClientIdentifier:         "disabled-flow-off-worker",
						Enabled:                  &bFalse,
						IsPublic:                 &bFalse,
						ClientCredentialsEnabled: &bFalse,
						Routes:                   []api.PermissionRouteResponse{{Kind: api.PermissionRouteKindGroup, GroupID: 40, GroupIdentifier: "fulfilment"}},
					},
					{
						Kind:                     api.HolderKindClient,
						ID:                       23,
						ClientIdentifier:         "warehouse-sync",
						Description:              "Sync worker",
						Enabled:                  &bTrue,
						IsPublic:                 &bFalse,
						ClientCredentialsEnabled: &bTrue,
						Routes:                   []api.PermissionRouteResponse{{Kind: api.PermissionRouteKindGroup, GroupID: 40, GroupIdentifier: "fulfilment"}},
					},
				},
				Total: 14, Page: 1, Size: 10,
			},
		}

		// Both parts visible (admin-read): all links open, all status reasons present, explicit pager params even for page 1.
		bothState := render.BuildHoldersPageState(true, true, "/admin/roles/4/holders", 1, 1, fullResp)
		bothOut := renderPageWithScope(t, renderer, "/admin/roles/4/holders", "/layouts/menu_layout.html", "/admin_roles_holders.html",
			map[string]interface{}{
				"roleId":         int64(4),
				"roleIdentifier": "order-manager",
				"holdersState":   bothState,
			}, nil, "openid authserver:admin-read", "en", settings)
		assert.Contains(t, bothOut, `href="/admin/roles/4/holders" aria-current="page"`)
		assert.Contains(t, bothOut, `id="usersAndGroupsTotal">15</span>`)
		assert.Contains(t, bothOut, `id="clientsTotal">14</span>`)
		assert.Contains(t, bothOut, `href="/admin/users/7/roles"`)
		assert.Contains(t, bothOut, `href="/admin/groups/40/roles"`)
		assert.Contains(t, bothOut, `href="/admin/clients/21/roles"`)
		userRow := tableRowContaining(t, bothOut, `href="/admin/users/7/roles"`)
		assert.Contains(t, userRow, enEscapedText(t, "adminconsole.holders.reason.user_disabled"))
		disabledPublicRow := tableRowContaining(t, bothOut, `href="/admin/clients/21/roles"`)
		assert.Contains(t, disabledPublicRow, enEscapedText(t, "adminconsole.holders.reason.client_disabled"))
		assert.Contains(t, disabledPublicRow, enEscapedText(t, "adminconsole.holders.reason.client_public"))
		assert.NotContains(t, disabledPublicRow, enEscapedText(t, "adminconsole.holders.reason.client_creds_off"), "public client must not also get the confidential flow-off reason")
		disabledFlowOffRow := tableRowContaining(t, bothOut, `href="/admin/clients/22/roles"`)
		assert.Contains(t, disabledFlowOffRow, enEscapedText(t, "adminconsole.holders.reason.client_disabled"))
		assert.Contains(t, disabledFlowOffRow, enEscapedText(t, "adminconsole.holders.reason.client_creds_off"))
		assert.NotContains(t, disabledFlowOffRow, enEscapedText(t, "adminconsole.holders.reason.client_public"))
		activeClientRow := tableRowContaining(t, bothOut, `href="/admin/clients/23/roles"`)
		assert.NotContains(t, activeClientRow, enEscapedText(t, "adminconsole.holders.reason.client_disabled"))
		assert.NotContains(t, activeClientRow, enEscapedText(t, "adminconsole.holders.reason.client_public"))
		assert.NotContains(t, activeClientRow, enEscapedText(t, "adminconsole.holders.reason.client_creds_off"))
		assertDistinctPagerLabels(t, bothOut,
			`href="/admin/roles/4/holders?clientsPage=1&amp;page=2"`,
			`href="/admin/roles/4/holders?clientsPage=2&amp;page=1"`,
		)
		assert.NotContains(t, bothOut, `id="usersAndGroupsRestrictedNotice"`)
		assert.NotContains(t, bothOut, `id="clientsRestrictedNotice"`)

		// Users-only reader: sees users and groups, sees clients restricted notice with no count or client link.
		usersOnlyState := render.BuildHoldersPageState(true, false, "/admin/roles/4/holders", 1, 1, &api.GetHoldersResponse{
			UsersAndGroups: fullResp.UsersAndGroups,
		})
		usersOnlyOut := renderPageWithScope(t, renderer, "/admin/roles/4/holders", "/layouts/menu_layout.html", "/admin_roles_holders.html",
			map[string]interface{}{
				"roleId":         int64(4),
				"roleIdentifier": "order-manager",
				"holdersState":   usersOnlyState,
			}, nil, "openid authserver:read-users", "en", settings)
		assert.Contains(t, usersOnlyOut, `id="usersAndGroupsTable"`)
		assert.Contains(t, usersOnlyOut, `id="clientsRestrictedNotice"`)
		assert.NotContains(t, usersOnlyOut, `id="clientsTable"`)
		assert.NotContains(t, usersOnlyOut, `id="clientsTotal"`)
		assert.NotContains(t, usersOnlyOut, `/admin/clients/`)

		// Clients-only reader: sees clients with named group identifier as plain text (NO group link!),
		// and sees users-and-groups restricted notice with no count or user/group link.
		clientsOnlyState := render.BuildHoldersPageState(false, true, "/admin/roles/4/holders", 1, 1, &api.GetHoldersResponse{
			Clients: fullResp.Clients,
		})
		clientsOnlyOut := renderPageWithScope(t, renderer, "/admin/roles/4/holders", "/layouts/menu_layout.html", "/admin_roles_holders.html",
			map[string]interface{}{
				"roleId":         int64(4),
				"roleIdentifier": "order-manager",
				"holdersState":   clientsOnlyState,
			}, nil, "openid authserver:read-clients", "en", settings)
		assert.Contains(t, clientsOnlyOut, `id="usersAndGroupsRestrictedNotice"`)
		assert.NotContains(t, clientsOnlyOut, `id="usersAndGroupsTable"`)
		assert.NotContains(t, clientsOnlyOut, `id="usersAndGroupsTotal"`)
		assert.NotContains(t, clientsOnlyOut, `/admin/users/`)
		assert.NotContains(t, clientsOnlyOut, `/admin/groups/`)
		assert.Contains(t, clientsOnlyOut, `id="clientsTable"`)
		assert.Contains(t, clientsOnlyOut, `href="/admin/clients/23/roles"`)
		assert.Contains(t, clientsOnlyOut, `><bdi dir="ltr">fulfilment</bdi></span>`)

		// Empty permitted parts show zero total and empty-state text.
		emptyState := render.BuildHoldersPageState(true, true, "/admin/roles/4/holders", 1, 1, &api.GetHoldersResponse{
			UsersAndGroups: &api.HolderPartResponse{Holders: []api.HolderResponse{}, Total: 0, Page: 1, Size: 10},
			Clients:        &api.HolderPartResponse{Holders: []api.HolderResponse{}, Total: 0, Page: 1, Size: 10},
		})
		emptyOut := renderPageWithScope(t, renderer, "/admin/roles/4/holders", "/layouts/menu_layout.html", "/admin_roles_holders.html",
			map[string]interface{}{
				"roleId":         int64(4),
				"roleIdentifier": "order-manager",
				"holdersState":   emptyState,
			}, nil, "openid authserver:admin-read", "en", settings)
		assert.Contains(t, emptyOut, `id="usersAndGroupsTotal">0</span>`)
		assert.Contains(t, emptyOut, `id="clientsTotal">0</span>`)
		assert.NotContains(t, emptyOut, `id="usersAndGroupsTable"`)
		assert.NotContains(t, emptyOut, `id="clientsTable"`)
		assert.Contains(t, emptyOut, enEscapedText(t, "adminconsole.admin_roles.holders.users_and_groups_empty"))
		assert.Contains(t, emptyOut, enEscapedText(t, "adminconsole.admin_roles.holders.clients_empty"))
	})
}

var (
	renderTableRowRe = regexp.MustCompile(`(?s)<tr\b[^>]*>.*?</tr>`)
	renderNavRe      = regexp.MustCompile(`(?s)<nav\b[^>]*aria-label="([^"]*)"[^>]*>.*?</nav>`)
)

func enEscapedText(t *testing.T, key string) string {
	t.Helper()
	return html.EscapeString(i18n.T(i18n.WithLocale(t.Context(), false, "en"), key))
}

func tableRowContaining(t *testing.T, htmlDoc, needle string) string {
	t.Helper()
	for _, row := range renderTableRowRe.FindAllString(htmlDoc, -1) {
		if strings.Contains(row, needle) {
			return row
		}
	}
	t.Fatalf("no <tr> containing %q", needle)
	return ""
}

func assertDistinctPagerLabels(t *testing.T, htmlDoc, firstHref, secondHref string) {
	t.Helper()
	var firstLabel, secondLabel string
	for _, m := range renderNavRe.FindAllStringSubmatch(htmlDoc, -1) {
		if strings.Contains(m[0], firstHref) {
			firstLabel = m[1]
		}
		if strings.Contains(m[0], secondHref) {
			secondLabel = m[1]
		}
	}
	require.NotEmpty(t, firstLabel, "expected pager <nav> with non-empty aria-label containing %s", firstHref)
	require.NotEmpty(t, secondLabel, "expected pager <nav> with non-empty aria-label containing %s", secondHref)
	assert.NotEqual(t, firstLabel, secondLabel, "each pager must carry a distinct accessible label")
}
