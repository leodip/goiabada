package renderintegration

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminresourcehandlers"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/sessionkeys"
	web "github.com/leodip/goiabada/adminconsole/web"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/sessionstore"
	"github.com/leodip/goiabada/core/sessionstore/sessiontest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The group permissions page draws the grants it loaded as rows, which permission-list.js reads
// once, as it loads, and sends with every save, beside the group the route's body names (#428).
func TestRender_AdminGroupsPermissions_SendsTheLoadedList(t *testing.T) {
	out := renderMenuPage(t, "/admin_groups_permissions.html", map[string]interface{}{
		"group": struct {
			GroupID         int64
			GroupIdentifier string
		}{GroupID: 5, GroupIdentifier: "admins"},
		"callerCan": api.GroupCallerCanResponse{Change: true, ChangeHoldings: true},
		"granted": []struct {
			ID               int64
			Scope            string
			IsAdministrative bool
		}{{ID: 3, Scope: "some-resource:read"}, {ID: 4, Scope: "some-resource:write"}},
		"resources":         []render.Choice{},
		"savedSuccessfully": false,
	})

	assert.Contains(t, out, `<tr data-id="3">`)
	assert.Contains(t, out, `<tr data-id="4">`)
	assert.Contains(t, out, `data-save-url="/admin/groups/5/permissions" data-owner-key="groupId" data-owner-id="5"`)
	assert.Contains(t, out, `data-list-key="assignedPermissionsIds" data-expected-key="expectedPermissionIds"`)
	assert.Contains(t, out, `src="/static/pages/permission-list.js`)
	assertListScriptSendsTheLoadedList(t, "pages/permission-list.js", "loadedIds", "grantedIds()")
}

// Seam 4 for the group family (#350): the three group pages whose templates read the fields the
// apiclient used to rebuild into a record.Group. This is the only seam that catches a template
// naming a field the DTO does not carry, because it runs the real template FS, funcmap and layout.
//
// The list is the page that reads the most of the response: the identifier and description, the
// member count, and the two booleans that decide which token a membership reaches, drawn as tags.
func TestRender_AdminGroups(t *testing.T) {
	out := renderMenuPage(t, "/admin_groups.html", map[string]interface{}{
		"groups": []api.GroupListItemResponse{
			{
				GroupResponse: api.GroupResponse{ID: 2, GroupIdentifier: "admins", Description: "Administradores",
					IncludeInIDToken: true, IncludeInAccessToken: false, MemberCount: 17},
				CallerCan: api.GroupCallerCanResponse{Change: true, ChangeHoldings: true, Delete: true},
			},
			{
				GroupResponse: api.GroupResponse{ID: 3, GroupIdentifier: "site-viewers", MemberCount: 0},
				CallerCan:     api.GroupCallerCanResponse{Change: true, ChangeHoldings: true, Delete: true},
			},
		},
	})

	assert.Contains(t, out, "admins")
	assert.Contains(t, out, "Administradores")
	assert.Contains(t, out, "site-viewers")
	assert.Regexp(t, `data-label="Usuários">17</td>`, out,
		"the user count column is what GetGroupByID's second return used to carry")

	// The token cell, both arms: the first row's ID token tag and no access token tag, and the
	// second row's word for neither. A row that rendered neither arm would still leave the other
	// row's text, so the counts are what tell them apart.
	assert.Equal(t, 1, strings.Count(out, `<span class="tag">ID token</span>`))
	assert.Equal(t, 0, strings.Count(out, `<span class="tag">Access token</span>`))
	assert.Equal(t, 1, strings.Count(out, `<span class="text-ink-muted">Nenhum</span>`))
}

// The delete confirmation, whose member count comes off the response now rather than from a second
// return value the apiclient answered beside the group.
func TestRender_AdminGroupDelete(t *testing.T) {
	t.Run("multiline description preserved in delete facts", func(t *testing.T) {
		const rawDesc = "Administradores\n\nEquipe & <ops>\r\nSuporte\rPlantão"
		const parsedDesc = "Administradores\n\nEquipe & <ops>\nSuporte\nPlantão"
		out := renderMenuPage(t, "/admin_groups_delete.html", map[string]interface{}{
			"group":          &api.GroupResponse{ID: 2, GroupIdentifier: "admins", Description: rawDesc},
			"callerCan":      api.GroupCallerCanResponse{Change: true, ChangeHoldings: true, Delete: true},
			"countOfUsers":   17,
			"countOfClients": 3,
		})

		assert.Contains(t, out, "admins")
		assertDetailListMultilineDescriptionBDI(t, out, "Descrição", parsedDesc)
		assert.Contains(t, out, "<dt>Usuários</dt>")
		assert.Regexp(t, `<dd>17 <a`, out,
			"the user count the administrator is about to orphan has to be on the page")
		assert.Contains(t, out, "<dt>Clientes</dt>") //nolint:misspell // the pt-BR catalog's text: "Clientes" is Portuguese, not a misspelling of "Clients"
		assert.Contains(t, out, "<dd>3</dd>")
		assert.Contains(t, out, `id="groupIdentifier"`)
		assert.Contains(t, out, `id="btnDelete"`)
	})

	t.Run("empty description omitted from delete facts", func(t *testing.T) {
		out := renderMenuPage(t, "/admin_groups_delete.html", map[string]interface{}{
			"group":          &api.GroupResponse{ID: 2, GroupIdentifier: "admins", Description: ""},
			"callerCan":      api.GroupCallerCanResponse{Change: true, ChangeHoldings: true, Delete: true},
			"countOfUsers":   17,
			"countOfClients": 3,
		})

		assert.Contains(t, out, "admins")
		assertDetailListOmitsTerm(t, out, "Descrição")
		assert.Contains(t, out, `id="groupIdentifier"`)
		assert.Contains(t, out, `id="btnDelete"`)
	})
}

// The attributes page, both arms: a group with attributes and a group with none. The empty arm is
// the one a decode that answered an empty slice for a populated group would land on silently.
func TestRender_AdminGroupAttributes(t *testing.T) {
	t.Run("with attributes", func(t *testing.T) {
		out := renderMenuPage(t, "/admin_groups_attributes.html", map[string]interface{}{
			"groupId":         int64(2),
			"groupIdentifier": "admins",
			"description":     "Administradores",
			"attributes": []api.GroupAttributeResponse{
				{ID: 7, Key: "tier", Value: "gold", GroupID: 2, IncludeInIDToken: true},
				{ID: 8, Key: "region", Value: "br", GroupID: 2, IncludeInAccessToken: true},
			},
		})

		assert.Contains(t, out, "admins")
		assert.Contains(t, out, "tier")
		assert.Contains(t, out, "gold")
		assert.Contains(t, out, "region")
		assert.NotContains(t, out, "Nenhum atributo ainda.",
			"with two attributes listed, the empty arm must not also render")
	})

	t.Run("with none", func(t *testing.T) {
		out := renderMenuPage(t, "/admin_groups_attributes.html", map[string]interface{}{
			"groupId":         int64(2),
			"groupIdentifier": "admins",
			"description":     "Administradores",
			"attributes":      []api.GroupAttributeResponse{},
		})

		assert.Contains(t, out, "Nenhum atributo ainda.")
	})
}

func TestRender_AdminGroupsCheckboxRowsNameOnlyTheirVisibleLabels(t *testing.T) {
	for _, tc := range []struct {
		name         string
		access, idOK bool
	}{
		{name: "access only", access: true, idOK: false},
		{name: "id only", access: false, idOK: true},
	} {
		t.Run("new group/"+tc.name, func(t *testing.T) {
			out := renderMenuPageIn(t, "/admin_groups_new.html", map[string]interface{}{
				"includeInAccessToken": tc.access,
				"includeInIdToken":     tc.idOK,
			}, "en", true)

			assertCheckRow(t, out, checkRowWant{
				inputID:   "includeInAccessToken",
				name:      "includeInAccessToken",
				checked:   tc.access,
				labelID:   "includeInAccessTokenLabel",
				labelText: "Include in the access token",
				describedBy: []checkRowDescription{{
					id:    "includeInAccessTokenHint",
					class: "field-hint",
					text:  "In the groups claim of its users' access tokens, when a client asks for the groups scope.",
				}},
			})
			assertCheckRow(t, out, checkRowWant{
				inputID:   "includeInIdToken",
				name:      "includeInIdToken",
				checked:   tc.idOK,
				labelID:   "includeInIdTokenLabel",
				labelText: "Include in the ID token",
				describedBy: []checkRowDescription{{
					id:    "includeInIdTokenHint",
					class: "field-hint",
					text:  "In the groups claim of its users' ID tokens and of /userinfo, when a client asks for the groups scope.",
				}},
			})
		})

		t.Run("group settings/"+tc.name, func(t *testing.T) {
			out := renderMenuPageIn(t, "/admin_groups_settings.html", map[string]interface{}{
				"groupId":              int64(2),
				"storedGroup":          api.GroupResponse{ID: 2, GroupIdentifier: "admins"},
				"callerCan":            api.GroupCallerCanResponse{Change: true},
				"groupIdentifier":      "admins",
				"includeInAccessToken": tc.access,
				"includeInIdToken":     tc.idOK,
			}, "en", true)

			assertCheckRow(t, out, checkRowWant{
				inputID:   "includeInAccessToken",
				name:      "includeInAccessToken",
				checked:   tc.access,
				labelID:   "includeInAccessTokenLabel",
				labelText: "Include in the access token",
				describedBy: []checkRowDescription{{
					id:    "includeInAccessTokenHint",
					class: "field-hint",
					text:  "In the groups claim of its users' access tokens, when a client asks for the groups scope.",
				}},
			})
			assertCheckRow(t, out, checkRowWant{
				inputID:   "includeInIdToken",
				name:      "includeInIdToken",
				checked:   tc.idOK,
				labelID:   "includeInIdTokenLabel",
				labelText: "Include in the ID token",
				describedBy: []checkRowDescription{{
					id:    "includeInIdTokenHint",
					class: "field-hint",
					text:  "In the groups claim of its users' ID tokens and of /userinfo, when a client asks for the groups scope.",
				}},
			})
		})

		t.Run("group attribute add/"+tc.name, func(t *testing.T) {
			out := renderMenuPageIn(t, "/admin_groups_attributes_add.html", map[string]interface{}{
				"groupId":              int64(2),
				"groupIdentifier":      "admins",
				"callerCan":            api.GroupCallerCanResponse{Change: true},
				"includeInAccessToken": tc.access,
				"includeInIdToken":     tc.idOK,
			}, "en", true)

			assertCheckRow(t, out, checkRowWant{
				inputID:   "includeInAccessToken",
				name:      "includeInAccessToken",
				checked:   tc.access,
				labelID:   "includeInAccessTokenLabel",
				labelText: "Include in the access token",
				describedBy: []checkRowDescription{{
					id:    "includeInAccessTokenHint",
					class: "field-hint",
					text:  "In the attributes claim of its users' access tokens, when a client asks for the attributes scope.",
				}},
			})
			assertCheckRow(t, out, checkRowWant{
				inputID:   "includeInIdToken",
				name:      "includeInIdToken",
				checked:   tc.idOK,
				labelID:   "includeInIdTokenLabel",
				labelText: "Include in the ID token",
				describedBy: []checkRowDescription{{
					id:    "includeInIdTokenHint",
					class: "field-hint",
					text:  "In the attributes claim of its users' ID tokens and of /userinfo, when a client asks for the attributes scope.",
				}},
			})
		})

		t.Run("group attribute edit/"+tc.name, func(t *testing.T) {
			attr := api.GroupAttributeResponse{
				ID:                   7,
				Key:                  "tier",
				Value:                "gold",
				GroupID:              2,
				IncludeInAccessToken: tc.access,
				IncludeInIDToken:     tc.idOK,
			}
			out := renderMenuPageIn(t, "/admin_groups_attributes_edit.html", map[string]interface{}{
				"group":           api.GroupResponse{ID: 2, GroupIdentifier: "admins"},
				"callerCan":       api.GroupCallerCanResponse{Change: true},
				"storedAttribute": attr,
				"attribute":       attr,
			}, "en", true)

			assertCheckRow(t, out, checkRowWant{
				inputID:   "includeInAccessToken",
				name:      "includeInAccessToken",
				checked:   tc.access,
				labelID:   "includeInAccessTokenLabel",
				labelText: "Include in the access token",
				describedBy: []checkRowDescription{{
					id:    "includeInAccessTokenHint",
					class: "field-hint",
					text:  "In the attributes claim of its users' access tokens, when a client asks for the attributes scope.",
				}},
			})
			assertCheckRow(t, out, checkRowWant{
				inputID:   "includeInIdToken",
				name:      "includeInIdToken",
				checked:   tc.idOK,
				labelID:   "includeInIdTokenLabel",
				labelText: "Include in the ID token",
				describedBy: []checkRowDescription{{
					id:    "includeInIdTokenHint",
					class: "field-hint",
					text:  "In the attributes claim of its users' ID tokens and of /userinfo, when a client asks for the attributes scope.",
				}},
			})
		})
	}
}

// The two resource pages, which hold this change's last two families: admin_resources.html ranges
// over the resource DTOs the API client now hands back untouched, and admin_resources_permissions
// pushes each permission DTO into a JavaScript array by field. Both used to read a record.Resource
// and a record.Permission that the API client rebuilt column by column. This is the only seam that
// catches a template naming a field the DTO does not carry, which is the whole reason the package
// exists (#350).
func TestRender_AdminResourcesList(t *testing.T) {
	bind := map[string]interface{}{
		"resources": []api.ResourceResponse{
			{ID: 1, ResourceIdentifier: "authserver", Description: "Servidor de autenticação",
				IsSystemLevelResource: true},
			{ID: 2, ResourceIdentifier: "faturamento", Description: ""},
		},
	}

	out := renderMenuPage(t, "/admin_resources.html", bind)

	assert.Contains(t, out, "authserver")
	assert.Contains(t, out, "Servidor de autenticação")
	assert.Contains(t, out, "/admin/resources/2/settings",
		"the row's links are built from the DTO's ID")
}

func TestRender_AdminResourcePermissions(t *testing.T) {
	out := renderMenuPage(t, "/admin_resources_permissions.html", map[string]interface{}{
		"resourceId":            2,
		"resourceIdentifier":    "faturamento",
		"isSystemLevelResource": false,
		"savedSuccessfully":     false,
		"entries": []struct {
			ID          int64
			Identifier  string
			Description string
			BuiltIn     bool
		}{{ID: 9, Identifier: "ler", Description: "Ler faturas"}},
	})

	// The rows are drawn from the entries' fields, which the editor reads back out of the row, so a
	// renamed or missing field arrives as an empty attribute rather than as a template error.
	assert.Contains(t, out, `<tr data-id="9" data-identifier="ler" data-description="Ler faturas">`)
	assert.Contains(t, out, `type="button" data-entry-edit>Editar<span class="sr-only"> ler</span></button>`)
	assert.Contains(t, out, `type="button" data-entry-remove>Remover<span class="sr-only"> ler</span></button>`)
}

// The auth server's own resource draws its built-in permissions with no Edit or Remove, omits the
// add form and identifier editing, and draws an operator's own permission with an inline editable
// description and Remove, asking before every save.
func TestRender_AdminResourcePermissions_BuiltInsHaveNoEditOrRemove(t *testing.T) {
	out := renderMenuPage(t, "/admin_resources_permissions.html", map[string]interface{}{
		"resourceId":            1,
		"resourceIdentifier":    "authserver",
		"isSystemLevelResource": true,
		"savedSuccessfully":     false,
		"entries": []struct {
			ID          int64
			Identifier  string
			Description string
			BuiltIn     bool
			RenamedFrom string
			RenamedAt   *time.Time
		}{{ID: 1, Identifier: "manage", Description: "Manage", BuiltIn: true}, {ID: 9, Identifier: "custom", Description: "Custom"}},
	})

	assert.Equal(t, 0, strings.Count(out, "data-entry-edit>"), "no permission on authserver can change its identifier")
	assert.Equal(t, 1, strings.Count(out, "data-entry-description"), "the operator's own permission keeps an editable description")
	assert.Equal(t, 1, strings.Count(out, "data-entry-remove>"))
	assert.Contains(t, out, `<span class="tag">Embutida</span>`)
	assert.Contains(t, out, `data-confirm-always="`)
	assert.Contains(t, out, `id="btnSave"`)
}

type resourcePermissionsRenderAPI struct {
	resource    *api.ResourceResponse
	permissions []api.ResourcePermissionResponse
}

func (a *resourcePermissionsRenderAPI) GetResourceByID(_ context.Context, _ string, _ int64) (*api.ResourceResponse, error) {
	return a.resource, nil
}

func (a *resourcePermissionsRenderAPI) GetPermissionsByResource(_ context.Context, _ string, _ int64) ([]api.ResourcePermissionResponse, error) {
	return a.permissions, nil
}

func (a *resourcePermissionsRenderAPI) UpdateResourcePermissions(_ context.Context, _ string, _ int64, _ *api.UpdateResourcePermissionsRequest) error {
	panic("unexpected call to UpdateResourcePermissions")
}

func testPermissionsSessionStore(t *testing.T) *sessionstore.ServerSideStore {
	t.Helper()
	store, err := sessionstore.NewServerSideStore(
		sessiontest.NewMemoryBackend(),
		sessionkeys.JWT,
		false,
		sessionstore.BrowserSessionCookie,
		sessionstore.KeyPair{
			AuthenticationKey: []byte("12345678901234567890123456789012"),
			EncryptionKey:     []byte("abcdefghijklmnopqrstuvwxyz123456"),
		},
		nil,
	)
	require.NoError(t, err)
	return store
}

// The Permissions page through its real HandlePermissionsGet handler and renderer (#1126 decision 21,
// #1197 decision 2): authserver has no add form and no identifier change; with only built-ins it
// shows no Save button; with an operator's own permission it shows the identifier as text, an inline
// editable description and Remove, plus the localized "Renamed from" note when renamed by an upgrade;
// and a custom resource keeps the shared Add/Edit form with a multiline description textarea, Edit
// and Remove row actions, and Save.
func TestRender_AdminResourcePermissions_AuthServerAndCustom(t *testing.T) {
	serve := func(apiClient *resourcePermissionsRenderAPI, resourceID, locale string) string {
		t.Helper()
		handler := adminresourcehandlers.HandlePermissionsGet(
			render.New(web.TemplateFS(), web.StaticFS()),
			testPermissionsSessionStore(t),
			apiClient,
		)
		req := handlertest.Request(http.MethodGet, "/admin/resources/"+resourceID+"/permissions",
			withFullAdminJWT(),
			handlertest.WithPathValue("resourceId", resourceID),
			handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test"}),
			handlertest.WithLocale(locale))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		require.Equal(t, http.StatusOK, rec.Code)
		return rec.Body.String()
	}

	authserver := &api.ResourceResponse{
		ID:                    1,
		ResourceIdentifier:    "authserver",
		Description:           "Auth server",
		IsSystemLevelResource: true,
	}
	renamedAt := time.Date(2026, time.December, 10, 12, 0, 0, 0, time.UTC)

	t.Run("authserver with only built-ins", func(t *testing.T) {
		out := serve(&resourcePermissionsRenderAPI{
			resource: authserver,
			permissions: []api.ResourcePermissionResponse{
				{PermissionResponse: api.PermissionResponse{ID: 1, PermissionIdentifier: "manage", Description: "Full administration"}},
				{PermissionResponse: api.PermissionResponse{ID: 2, PermissionIdentifier: "read-users", Description: "Read users"}},
			},
		}, "1", "en")

		assert.Contains(t, out, "This is the auth server&#39;s own resource. Permissions can&#39;t be added or renamed here, its built-in permissions can&#39;t be deleted, and a wrong change can stop administrators from managing Goiabada.")
		assert.NotContains(t, out, `id="permissionIdentifier"`, "authserver must not offer an add form")
		assert.NotContains(t, out, `id="permissionDescription"`)
		assert.NotContains(t, out, `id="addPermissionBtn"`)
		assert.NotContains(t, out, `data-entry-edit`)
		assert.NotContains(t, out, `data-entry-remove`)
		assert.NotContains(t, out, `data-entry-description`)
		assert.NotContains(t, out, `id="btnSave"`, "no Save button when all permissions are read-only built-ins")
		assert.Equal(t, 2, strings.Count(out, `<span class="tag">Built-in</span>`))
	})

	t.Run("authserver with operator-owned and renamed permissions", func(t *testing.T) {
		out := serve(&resourcePermissionsRenderAPI{
			resource: authserver,
			permissions: []api.ResourcePermissionResponse{
				{PermissionResponse: api.PermissionResponse{ID: 1, PermissionIdentifier: "manage", Description: "Full administration"}},
				{PermissionResponse: api.PermissionResponse{ID: 20, PermissionIdentifier: "custom-ops", Description: "First line\r\nSecond line"}},
				{
					PermissionResponse: api.PermissionResponse{ID: 21, PermissionIdentifier: "read-users-custom", Description: "Legacy read users"},
					RenamedFrom:        "read-users",
					RenamedAt:          &renamedAt,
				},
			},
		}, "1", "en")

		assert.NotContains(t, out, `id="permissionIdentifier"`, "no add form or identifier input on authserver")
		assert.NotContains(t, out, `id="addPermissionBtn"`)
		assert.NotContains(t, out, `data-entry-edit`, "no Edit button that would rename an identifier")
		assert.Contains(t, out, `<td class="cell-mono cell-wrap"><bdi dir="ltr">custom-ops</bdi></td>`)
		assert.Contains(t, out, `<td class="cell-mono cell-wrap"><bdi dir="ltr">read-users-custom</bdi></td>`)
		assert.Contains(t, out, `<textarea class="control min-h-10 mt-1 sm:mt-0" rows="1" autocomplete="off" data-entry-description aria-label="Description for custom-ops">First line`+"\r\n"+`Second line</textarea>`)
		assert.Contains(t, out, `<textarea class="control min-h-10 mt-1 sm:mt-0" rows="1" autocomplete="off" data-entry-description aria-label="Description for read-users-custom">Legacy read users</textarea>`)
		assert.Equal(t, 2, strings.Count(out, `data-entry-description`))
		assert.Equal(t, 2, strings.Count(out, `data-entry-remove>`))
		assert.Contains(t, out, `data-entry-remove>Remove<span class="sr-only"> custom-ops</span></button>`)
		assert.Contains(t, out, `data-entry-remove>Remove<span class="sr-only"> read-users-custom</span></button>`)
		assert.Equal(t, 1, strings.Count(out, `data-renamed-note`), "only the renamed permission carries the note")
		assert.Contains(t, out, "Renamed from read-users by the upgrade on 10 December 2026. Applications that ask for authserver:read-users must ask for authserver:read-users-custom.")
		assert.Contains(t, out, `id="btnSave"`)
		assert.Contains(t, out, `data-confirm-always="`)

		// The JSON data block preserves stored line endings losslessly for expectedPermissions.
		const startTag = `<script type="application/json" id="resourcePermissionsLoaded">`
		start := strings.Index(out, startTag)
		require.NotEqual(t, -1, start, "page must embed the lossless loaded-entries JSON block")
		rest := out[start+len(startTag):]
		end := strings.Index(rest, `</script>`)
		require.NotEqual(t, -1, end)
		var loaded []api.ResourcePermissionUpsert
		require.NoError(t, json.Unmarshal([]byte(rest[:end]), &loaded))
		assert.Equal(t, []api.ResourcePermissionUpsert{
			{ID: 1, PermissionIdentifier: "manage", Description: "Full administration"},
			{ID: 20, PermissionIdentifier: "custom-ops", Description: "First line\r\nSecond line"},
			{ID: 21, PermissionIdentifier: "read-users-custom", Description: "Legacy read users"},
		}, loaded)
	})

	t.Run("authserver renamed note localized in pt-BR and ar", func(t *testing.T) {
		apiClient := &resourcePermissionsRenderAPI{
			resource: authserver,
			permissions: []api.ResourcePermissionResponse{
				{
					PermissionResponse: api.PermissionResponse{ID: 21, PermissionIdentifier: "read-users-custom", Description: "Legacy read users"},
					RenamedFrom:        "read-users",
					RenamedAt:          &renamedAt,
				},
			},
		}

		ptOut := serve(apiClient, "1", "pt-BR")
		assert.Contains(t, ptOut, "10 de dezembro de 2026")
		assert.Contains(t, ptOut, "authserver:read-users")
		assert.Contains(t, ptOut, "authserver:read-users-custom")

		arOut := serve(apiClient, "1", "ar")
		assert.Contains(t, arOut, "ديسمبر")
		assert.Contains(t, arOut, "authserver:read-users")
		assert.Contains(t, arOut, "authserver:read-users-custom")
	})

	t.Run("custom resource page uses multiline description textarea and edit actions", func(t *testing.T) {
		out := serve(&resourcePermissionsRenderAPI{
			resource: &api.ResourceResponse{
				ID:                    2,
				ResourceIdentifier:    "billing",
				Description:           "Billing API",
				IsSystemLevelResource: false,
			},
			permissions: []api.ResourcePermissionResponse{
				{PermissionResponse: api.PermissionResponse{ID: 9, PermissionIdentifier: "read", Description: "Read invoices"}},
			},
		}, "2", "en")

		assert.Contains(t, out, `id="permissionIdentifier"`)
		assert.Contains(t, out, `<label class="field-label" for="permissionDescription">Permission description</label>`)
		assert.Contains(t, out, `<textarea class="control min-h-10" id="permissionDescription" rows="1" autocomplete="off" aria-describedby="permissionDescription-error permissionDescriptionHint"></textarea>`)
		assert.NotContains(t, out, `<input class="control" id="permissionDescription"`)
		assert.Contains(t, out, `<p class="field-error" id="permissionDescription-error" hidden></p>`)
		assert.Contains(t, out, `<p class="field-hint" id="permissionDescriptionHint">`)
		assert.Contains(t, out, `data-reload-required="`)
		assert.Contains(t, out, `id="addPermissionBtn"`)
		assert.Contains(t, out, `data-entry-edit>Edit<span class="sr-only"> read</span></button>`)
		assert.Contains(t, out, `data-entry-remove>Remove<span class="sr-only"> read</span></button>`)
		assert.NotContains(t, out, `data-entry-description`)
		assert.NotContains(t, out, `data-renamed-note`)
		assert.NotContains(t, out, `data-confirm-always=`)
		assert.Contains(t, out, `id="btnSave"`)
	})
}

// The resource permissions page draws the entries it loaded as rows, which resource-permissions.js
// reads once, as it loads, and sends with every save, so the auth server can refuse a save from an
// outdated page rather than undo another administrator's rename or new permission (#428).
func TestRender_AdminResourcePermissions_SendsTheLoadedList(t *testing.T) {
	out := renderMenuPage(t, "/admin_resources_permissions.html", map[string]interface{}{
		"resourceId":            2,
		"resourceIdentifier":    "faturamento",
		"isSystemLevelResource": false,
		"savedSuccessfully":     false,
		"entries": []struct {
			ID          int64
			Identifier  string
			Description string
			BuiltIn     bool
		}{{ID: 9, Identifier: "ler", Description: "Ler faturas"}, {ID: 10, Identifier: "escrever", Description: "Escrever faturas"}},
	})

	assert.Contains(t, out, `data-list-key="permissions" data-expected-key="expectedPermissions"`)
	assert.Contains(t, out, `src="/static/pages/resource-permissions.js`)
	assertListScriptSendsTheLoadedList(t, "pages/resource-permissions.js", "loadedEntries", "storedEntries()")
}

type resourceGroupsWithPermissionRenderAPI struct {
	resource        *api.ResourceResponse
	permissions     []api.PermissionResponse
	annotatedGroups []api.GroupWithPermissionResponse
	allGroups       []api.GroupResponse
}

func (a *resourceGroupsWithPermissionRenderAPI) GetAllGroups(_ context.Context, _ string) ([]api.GroupResponse, error) {
	return a.allGroups, nil
}

func (a *resourceGroupsWithPermissionRenderAPI) GetGroupPermissions(_ context.Context, _ string, _ int64) (*api.GroupResponse, []api.PermissionResponse, error) {
	return nil, nil, nil
}

func (a *resourceGroupsWithPermissionRenderAPI) GetPermissionsByResource(_ context.Context, _ string, _ int64) ([]api.ResourcePermissionResponse, error) {
	out := make([]api.ResourcePermissionResponse, len(a.permissions))
	for i, p := range a.permissions {
		out[i] = api.ResourcePermissionResponse{PermissionResponse: p}
	}
	return out, nil
}

func (a *resourceGroupsWithPermissionRenderAPI) GetResourceByID(_ context.Context, _ string, _ int64) (*api.ResourceResponse, error) {
	return a.resource, nil
}

func (a *resourceGroupsWithPermissionRenderAPI) GetGroup(_ context.Context, _ string, groupID int64) (*api.GetGroupResponse, error) {
	return &api.GetGroupResponse{Group: api.GroupResponse{ID: groupID}, CallerCan: api.GroupCallerCanResponse{Change: true, ChangeHoldings: true}}, nil
}

func (a *resourceGroupsWithPermissionRenderAPI) SearchGroupsWithPermissionAnnotation(_ context.Context, _ string, _ int64, _, _ int) ([]api.GroupWithPermissionResponse, int, error) {
	return a.annotatedGroups, len(a.annotatedGroups), nil
}

func (a *resourceGroupsWithPermissionRenderAPI) UpdateGroupPermissions(_ context.Context, _ string, _ int64, _ *api.UpdateGroupPermissionsRequest) error {
	return nil
}

// The resource groups-with-permission page through its real handler and renderer: granted rows show
// Granted and Remove (with escaped confirmation and description) while hiding Grant, ungranted rows
// invert that state, and the empty-groups and no-permissions arms render cleanly.
func TestRender_AdminResourceGroupsWithPermission(t *testing.T) {
	serve := func(apiClient *resourceGroupsWithPermissionRenderAPI, target string) string {
		t.Helper()
		handler := adminresourcehandlers.HandleGroupsWithPermissionGet(
			render.New(web.TemplateFS(), web.StaticFS()),
			apiClient,
		)
		req := handlertest.Request(http.MethodGet, target,
			withFullAdminJWT(),
			handlertest.WithPathValue("resourceId", "2"),
			handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test"}),
			handlertest.WithLocale("en"))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		require.Equal(t, http.StatusOK, rec.Code)
		return rec.Body.String()
	}

	resource := &api.ResourceResponse{ID: 2, ResourceIdentifier: "billing"}
	perms := []api.PermissionResponse{
		{ID: 10, PermissionIdentifier: "read", Description: "Read invoices"},
		{ID: 11, PermissionIdentifier: "write", Description: "Write invoices"},
	}

	t.Run("granted and ungranted rows", func(t *testing.T) {
		out := serve(&resourceGroupsWithPermissionRenderAPI{
			resource:    resource,
			permissions: perms,
			annotatedGroups: []api.GroupWithPermissionResponse{
				{ID: 3, GroupIdentifier: "ops", Description: "<b>Ops</b>", HasPermission: true},
				{ID: 4, GroupIdentifier: "viewers", HasPermission: false},
			},
		}, "/admin/resources/2/groups-with-permission?permission=11")

		assert.Contains(t, out, `<option value="11" selected>`)
		assert.Contains(t, out, `<div class="row-description row-description-secondary"><bdi class="whitespace-pre-line">&lt;b&gt;Ops&lt;/b&gt;</bdi></div>`)
		assert.NotContains(t, out, "<b>Ops</b>", "stored group description must be HTML-escaped")
		assert.Contains(t, out, `<span class="tag tag-positive" data-row-state>Granted</span>`)
		assert.Contains(t, out, `<span class="tag tag-positive" data-row-state hidden>Granted</span>`)
		assert.Regexp(t, `<button [^>]*id="grant-3"[^>]*data-action-url="/admin/resources/2/groups-with-permission/add/3/11"[^>]* hidden>`, out)
		assert.Regexp(t, `<button [^>]*id="remove-3"[^>]*data-action-url="/admin/resources/2/groups-with-permission/remove/3/11"[^>]*data-confirm="Remove billing:write from ops\?[^"]*" data-done="Permission removed from the group\.">Remove<span class="sr-only"> ops</span></button>`, out)
		assert.Regexp(t, `<button [^>]*id="grant-4"[^>]*data-action-url="/admin/resources/2/groups-with-permission/add/4/11"[^>]*data-done="Permission granted to the group\.">Grant<span class="sr-only"> viewers</span></button>`, out)
		assert.Regexp(t, `<button [^>]*id="remove-4"[^>]*data-action-url="/admin/resources/2/groups-with-permission/remove/4/11"[^>]* hidden>`, out)
		assert.NotContains(t, out, "No groups yet.")
	})

	t.Run("no groups", func(t *testing.T) {
		out := serve(&resourceGroupsWithPermissionRenderAPI{
			resource:        resource,
			permissions:     perms,
			annotatedGroups: []api.GroupWithPermissionResponse{},
		}, "/admin/resources/2/groups-with-permission?permission=11")

		assert.Contains(t, out, "No groups yet.")
		assert.NotContains(t, out, `id="groupsTable"`)
	})

	t.Run("no permissions", func(t *testing.T) {
		out := serve(&resourceGroupsWithPermissionRenderAPI{
			resource:    resource,
			permissions: []api.PermissionResponse{},
		}, "/admin/resources/2/groups-with-permission")

		assert.Contains(t, out, "This resource has no permissions yet.")
		assert.NotContains(t, out, `id="permissionSelect"`)
		assert.NotContains(t, out, `id="groupsTable"`)
	})
}

type resourceRolesWithPermissionRenderAPI struct {
	resource    *api.ResourceResponse
	permissions []api.PermissionResponse
	roles       []api.RoleResponse
	total       int
}

func (a *resourceRolesWithPermissionRenderAPI) GetPermissionsByResource(_ context.Context, _ string, _ int64) ([]api.ResourcePermissionResponse, error) {
	out := make([]api.ResourcePermissionResponse, len(a.permissions))
	for i, p := range a.permissions {
		out[i] = api.ResourcePermissionResponse{PermissionResponse: p}
	}
	return out, nil
}

func (a *resourceRolesWithPermissionRenderAPI) GetResourceByID(_ context.Context, _ string, _ int64) (*api.ResourceResponse, error) {
	return a.resource, nil
}

func (a *resourceRolesWithPermissionRenderAPI) GetRolesByPermission(_ context.Context, _ string, _ int64, _, _ int) ([]api.RoleResponse, int, error) {
	total := a.total
	if total == 0 {
		total = len(a.roles)
	}
	return a.roles, total, nil
}

// The resource roles-with-permission page through its real handler and renderer: listed roles link
// to their role details page with escaped descriptions, the Roles with permission tab sits after
// Users with permission, pagination links keep the chosen permission, and the empty-roles and
// no-permissions arms render cleanly.
func TestRender_AdminResourceRolesWithPermission(t *testing.T) {
	serve := func(apiClient *resourceRolesWithPermissionRenderAPI, target string) string {
		t.Helper()
		handler := adminresourcehandlers.HandleRolesWithPermissionGet(
			render.New(web.TemplateFS(), web.StaticFS()),
			apiClient,
		)
		req := handlertest.Request(http.MethodGet, target,
			withFullAdminJWT(),
			handlertest.WithPathValue("resourceId", "2"),
			handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test"}),
			handlertest.WithLocale("en"))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		require.Equal(t, http.StatusOK, rec.Code)
		return rec.Body.String()
	}

	resource := &api.ResourceResponse{ID: 2, ResourceIdentifier: "billing"}
	perms := []api.PermissionResponse{
		{ID: 10, PermissionIdentifier: "read", Description: "Read invoices"},
		{ID: 11, PermissionIdentifier: "write", Description: "Write invoices"},
	}

	t.Run("listed roles with pagination", func(t *testing.T) {
		out := serve(&resourceRolesWithPermissionRenderAPI{
			resource:    resource,
			permissions: perms,
			roles: []api.RoleResponse{
				{ID: 5, RoleIdentifier: "billing-editors", Description: "<b>Editors</b>"},
				{ID: 6, RoleIdentifier: "auditors"},
			},
			total: 15,
		}, "/admin/resources/2/roles-with-permission?permission=11")

		usersIdx := strings.Index(out, `href="/admin/resources/2/users-with-permission"`)
		rolesIdx := strings.Index(out, `href="/admin/resources/2/roles-with-permission" aria-current="page"`)
		assert.Positive(t, usersIdx, "Users with permission tab must be rendered")
		assert.Greater(t, rolesIdx, usersIdx, "Roles with permission tab must follow Users with permission")

		assert.Contains(t, out, `<option value="11" selected>`)
		assert.Contains(t, out, `href="/admin/roles/5/details"><bdi dir="ltr">billing-editors</bdi></a>`)
		assert.Contains(t, out, `<div class="row-description row-description-secondary"><bdi class="whitespace-pre-line">&lt;b&gt;Editors&lt;/b&gt;</bdi></div>`)
		assert.NotContains(t, out, "<b>Editors</b>", "stored role description must be HTML-escaped")
		assert.Contains(t, out, `href="/admin/roles/6/details"><bdi dir="ltr">auditors</bdi></a>`)
		assert.Contains(t, out, `/admin/resources/2/roles-with-permission?page=2&amp;permission=11`)
		assert.NotContains(t, out, "No role contains this permission.")
	})

	t.Run("no roles", func(t *testing.T) {
		out := serve(&resourceRolesWithPermissionRenderAPI{
			resource:    resource,
			permissions: perms,
			roles:       []api.RoleResponse{},
		}, "/admin/resources/2/roles-with-permission?permission=11")

		assert.Contains(t, out, "No role contains this permission.")
		assert.NotContains(t, out, `id="rolesTable"`)
	})

	t.Run("no permissions", func(t *testing.T) {
		out := serve(&resourceRolesWithPermissionRenderAPI{
			resource:    resource,
			permissions: []api.PermissionResponse{},
		}, "/admin/resources/2/roles-with-permission")

		assert.Contains(t, out, "This resource has no permissions yet.")
		assert.NotContains(t, out, `id="permissionSelect"`)
		assert.NotContains(t, out, `id="rolesTable"`)
	})
}

func TestRender_AdminResourcesFoldedSentencesNameRoles(t *testing.T) {
	t.Run("permissions tab lead names roles", func(t *testing.T) {
		out := renderMenuPageIn(t, "/admin_resources_permissions.html", map[string]interface{}{
			"resourceId":            2,
			"resourceIdentifier":    "billing",
			"isSystemLevelResource": false,
			"savedSuccessfully":     false,
			"entries":               []struct{}{},
		}, "en", false)
		assert.Contains(t, out, "roles can contain")
	})

	t.Run("delete page lead names roles", func(t *testing.T) {
		out := renderMenuPageIn(t, "/admin_resources_delete.html", map[string]interface{}{
			"resource":              &api.ResourceResponse{ID: 2, ResourceIdentifier: "billing"},
			"isSystemLevelResource": false,
			"permissions":           []api.PermissionResponse{},
		}, "en", false)
		assert.Contains(t, out, "every role, client, group and user")
	})

	t.Run("users with permission removal question names roles", func(t *testing.T) {
		out := renderMenuPageIn(t, "/admin_resources_users_with_permission.html", map[string]interface{}{
			"resourceId":                   2,
			"resourceIdentifier":           "billing",
			"isSystemLevelResource":        false,
			"permissions":                  []api.PermissionResponse{{ID: 10, PermissionIdentifier: "read"}},
			"permissionChoices":            []render.Choice{{ID: 10, Label: "read"}},
			"selectedPermission":           int64(10),
			"selectedPermissionIdentifier": "read",
			"holderCanChange":              map[int64]bool{3: true},
			"pageResult": adminresourcehandlers.UsersWithPermissionPageResult{
				Page:     1,
				PageSize: 10,
				Total:    1,
				Users:    []api.UserResponse{{ID: 3, Email: "ana@example.com", Subject: "sub-3"}},
			},
			"paginator": &struct{ HasPrevious, HasNext bool }{},
		}, "en", false)
		assert.Contains(t, out, "unless a group or role gives it to them")
	})
}
