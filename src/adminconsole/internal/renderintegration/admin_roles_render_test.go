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
	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminrolehandlers"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/adminconsole/internal/pagination"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	web "github.com/leodip/goiabada/adminconsole/web"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/oauth"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	nethtml "golang.org/x/net/html"
)

func TestRender_AdminMenu_IncludesRolesRightAfterGroups(t *testing.T) {
	out := renderMenuPageAt(t, "/admin/roles", "/admin_roles.html", map[string]interface{}{
		"pageResult":    adminrolehandlers.PageResult{Page: 1, PageSize: 10, Total: 0},
		"paginator":     pagination.New(0, 10, 1, 5),
		"paginatorLink": "/admin/roles",
	})

	groupsIdx := strings.Index(out, `href="/admin/groups"`)
	rolesIdx := strings.Index(out, `href="/admin/roles"`)
	usersIdx := strings.Index(out, `href="/admin/users"`)
	require.Positive(t, groupsIdx, "Groups menu link must exist")
	require.Greater(t, rolesIdx, groupsIdx, "Roles menu link must come after Groups")
	require.Greater(t, usersIdx, rolesIdx, "Roles menu link must come before Users")
	assert.Contains(t, out, `href="/admin/roles" aria-current="page"`)
}

func TestRender_AdminRoles_ListAndEmptyStates(t *testing.T) {
	t.Run("lists roles with identifier, description and delete link", func(t *testing.T) {
		out := renderMenuPageIn(t, "/admin_roles.html", map[string]interface{}{
			"pageResult": adminrolehandlers.PageResult{
				Page:     1,
				PageSize: 10,
				Total:    2,
				Roles: []api.RoleResponse{
					{ID: 4, RoleIdentifier: "order-managers", Description: "Manage customer orders"},
					{ID: 5, RoleIdentifier: "billing-viewers"},
				},
			},
			"paginator":     pagination.New(2, 10, 1, 5),
			"paginatorLink": "/admin/roles",
		}, "en", true)

		assert.Contains(t, out, `href="/admin/roles/new"`)
		assert.Contains(t, out, `href="/admin/roles/4/details"`)
		assert.Contains(t, out, `<bdi dir="ltr">order-managers</bdi>`)
		assert.Contains(t, out, `<div class="row-description row-description-secondary"><bdi class="whitespace-pre-line">Manage customer orders</bdi></div>`)
		assert.Contains(t, out, `href="/admin/roles/4/delete"`)
		assert.Contains(t, out, `href="/admin/roles/5/delete"`)
		assert.NotContains(t, out, "No roles yet.")
	})

	t.Run("empty list reads true with no query", func(t *testing.T) {
		out := renderMenuPageIn(t, "/admin_roles.html", map[string]interface{}{
			"pageResult":    adminrolehandlers.PageResult{Page: 1, PageSize: 10, Total: 0},
			"paginator":     pagination.New(0, 10, 1, 5),
			"paginatorLink": "/admin/roles",
		}, "en", true)

		assert.Contains(t, out, "No roles yet.")
		assert.NotContains(t, out, "No roles found.")
	})

	t.Run("empty search result shows no-results message and clear link", func(t *testing.T) {
		out := renderMenuPageIn(t, "/admin_roles.html", map[string]interface{}{
			"pageResult":    adminrolehandlers.PageResult{Page: 1, PageSize: 10, Total: 0, Query: "missing"},
			"paginator":     pagination.New(0, 10, 1, 5),
			"paginatorLink": "/admin/roles?query=missing",
		}, "en", true)

		assert.Contains(t, out, "No roles found.")
		assert.Contains(t, out, `href="/admin/roles"`)
	})

	t.Run("lists original, edited and copied role descriptions verbatim in pt-BR", func(t *testing.T) {
		out := renderMenuPageIn(t, "/admin_roles.html", map[string]interface{}{
			"pageResult": adminrolehandlers.PageResult{
				Page:     1,
				PageSize: 10,
				Total:    3,
				Roles: []api.RoleResponse{
					{ID: 3, RoleIdentifier: "authserver-user-administrator", Description: "Holds authserver:manage-users"},
					{ID: 4, RoleIdentifier: "authserver-client-administrator", Description: "Support desk triage"},
					{ID: 10, RoleIdentifier: "custom-support", Description: "Holds authserver:manage-users"},
				},
			},
			"paginator":     pagination.New(3, 10, 1, 5),
			"paginatorLink": "/admin/roles",
		}, "pt-BR", true)

		assert.Contains(t, out, `<bdi dir="ltr">authserver-user-administrator</bdi>`)
		assert.Contains(t, out, `<div class="row-description row-description-secondary"><bdi class="whitespace-pre-line">Holds authserver:manage-users</bdi></div>`)
		assert.Contains(t, out, `<bdi dir="ltr">authserver-client-administrator</bdi>`)
		assert.Contains(t, out, `<div class="row-description row-description-secondary"><bdi class="whitespace-pre-line">Support desk triage</bdi></div>`)
		assert.Contains(t, out, `<bdi dir="ltr">custom-support</bdi>`)
		assert.NotContains(t, out, `authserver-user-administrator (authserver:manage-users)`)
	})
}

type roleNewRefusalAPI struct {
	lookupResources  []api.LookupResourceResponse
	lookupPermsByRes map[int64][]api.LookupPermissionResponse
	err              error
}

func (a *roleNewRefusalAPI) GetLookupResources(context.Context, string) ([]api.LookupResourceResponse, error) {
	return a.lookupResources, nil
}

func (a *roleNewRefusalAPI) GetLookupResourcePermissions(_ context.Context, _ string, resourceID int64) ([]api.LookupPermissionResponse, error) {
	return a.lookupPermsByRes[resourceID], nil
}

func (a *roleNewRefusalAPI) CreateRole(context.Context, string, *api.CreateRoleRequest) (*api.RoleResponse, error) {
	return nil, a.err
}

func TestRender_AdminRoleNew_RefusedFieldsKeepTypedValues(t *testing.T) {
	post := func(apiClient *roleNewRefusalAPI, form url.Values, options ...handlertest.Option) string {
		t.Helper()
		return serveRefusal(t,
			adminrolehandlers.HandleNewPost(render.New(web.TemplateFS(), web.StaticFS()), nil, apiClient, nil, "https://console.example"),
			"/admin/roles/new", form, options...)
	}

	t.Run("identifier refused under its field", func(t *testing.T) {
		out := post(&roleNewRefusalAPI{err: &apiclient.APIError{
			Code: i18n.ErrCodeRoleIdentifierInUse, Message: "The role identifier is already in use.", StatusCode: http.StatusBadRequest,
		}}, url.Values{"roleIdentifier": {"editors"}, "description": {"Edit content"}})

		assert.NotContains(t, out, `id="role-error"`)
		assert.Regexp(t, `<input [^>]*id="roleIdentifier"[^>]* value="editors"[^>]* aria-describedby="roleIdentifier-error roleIdentifierHint" aria-invalid="true" autofocus>\s*<p class="field-error" id="roleIdentifier-error">The role identifier is already in use\.</p>`, out)
		assert.Regexp(t, `<textarea class="control" id="description" name="description" rows="3"[^>]*>\nEdit content</textarea>`, out)
		assert.NotRegexp(t, `<input [^>]*id="description"`, out)
	})

	t.Run("description refused under its field", func(t *testing.T) {
		out := post(&roleNewRefusalAPI{err: &apiclient.APIError{
			Code: i18n.ErrCodeRoleDescriptionTooLong, Message: "The description is too long.", StatusCode: http.StatusBadRequest,
		}}, url.Values{"roleIdentifier": {"editors"}, "description": {"\r\n  Too long\r\nLine 2  "}})

		assert.NotContains(t, out, `id="role-error"`)
		assert.Regexp(t, `<textarea class="control" id="description" name="description" rows="3"[^>]* aria-describedby="description-error descriptionHint" aria-invalid="true" autofocus>\n\n  Too long\nLine 2  </textarea>\s*<p class="field-error" id="description-error">The description is too long\.</p>`, out)
		assert.NotRegexp(t, `<input [^>]*id="description"`, out)
		assert.Contains(t, out, `name="roleIdentifier" value="editors"`)
	})

	t.Run("duplicate identifier with preset keeps selected preset, visible permissions and edited fields", func(t *testing.T) {
		apiClient := &roleNewRefusalAPI{
			lookupResources: []api.LookupResourceResponse{{ID: 11, ResourceIdentifier: "authserver"}},
			lookupPermsByRes: map[int64][]api.LookupPermissionResponse{
				11: {
					{ID: 21, PermissionIdentifier: "grant-permissions"},
					{ID: 22, PermissionIdentifier: "read-users"},
				},
			},
			err: &apiclient.APIError{
				Code: i18n.ErrCodeRoleIdentifierInUse, Message: "The role identifier is already in use.", StatusCode: http.StatusBadRequest,
			},
		}
		out := post(apiClient, url.Values{
			"preset":         {"access-manager"},
			"roleIdentifier": {"access-manager-emea"},
			"description":    {"Custom EMEA description"},
		})

		assert.NotContains(t, out, `id="role-error"`)
		assert.Regexp(t, `<input [^>]*id="roleIdentifier"[^>]* value="access-manager-emea"[^>]* aria-describedby="roleIdentifier-error roleIdentifierHint" aria-invalid="true" autofocus>\s*<p class="field-error" id="roleIdentifier-error">The role identifier is already in use\.</p>`, out)
		assert.Regexp(t, `<textarea class="control" id="description" name="description" rows="3"[^>]*>\nCustom EMEA description</textarea>`, out)
		assert.NotRegexp(t, `<input [^>]*id="description"`, out)
		assert.Contains(t, out, `name="preset" value="access-manager" checked`)
		assert.NotContains(t, out, `name="preset" value="" checked`)
		assert.NotContains(t, out, `id="presetPermissions" aria-live="polite" hidden`)
		permListMatch := regexp.MustCompile(`(?s)<ul\b[^>]*id="presetPermissionsList"[^>]*>(.*?)</ul>`).FindStringSubmatch(out)
		require.Len(t, permListMatch, 2)
		permItemMatches := regexp.MustCompile(`<li\b[^>]*><bdi dir="ltr">([^<]+)</bdi></li>`).FindAllStringSubmatch(permListMatch[1], -1)
		gotPerms := make([]string, 0, len(permItemMatches))
		for _, m := range permItemMatches {
			gotPerms = append(gotPerms, m[1])
		}
		assert.Equal(t, []string{"authserver:grant-permissions", "authserver:read-users"}, gotPerms)
		assert.Equal(t, len(gotPerms), strings.Count(permListMatch[1], "<li"))
	})

	t.Run("form-level refusal on full-administrator form keeps top notice in view without autofocusing identifier", func(t *testing.T) {
		out := post(&roleNewRefusalAPI{
			lookupResources: []api.LookupResourceResponse{},
		}, url.Values{
			"preset":         {"access-manager"},
			"roleIdentifier": {"access-manager-emea"},
			"description":    {"Custom EMEA description"},
		})

		assert.Contains(t, out, `id="role-error"`)
		assert.NotContains(t, out, " autofocus", "form-level refusal on full-administrator form must not autofocus past #role-error")
		assert.Contains(t, out, `name="preset" value="access-manager" checked`)
		assert.Contains(t, out, `name="roleIdentifier" value="access-manager-emea"`)
		assert.Regexp(t, `<textarea class="control" id="description" name="description" rows="3"[^>]*>\nCustom EMEA description</textarea>`, out)
		assert.NotRegexp(t, `<input [^>]*id="description"`, out)
	})

	t.Run("unknown preset refusal focuses the first preset option and marks the group invalid", func(t *testing.T) {
		out := post(&roleNewRefusalAPI{}, url.Values{
			"preset":         {"unknown-preset"},
			"roleIdentifier": {"editors"},
			"description":    {"Edit content"},
		})

		assert.NotContains(t, out, `id="role-error"`)
		assert.Contains(t, out, `<fieldset aria-describedby="preset-error">`)
		assert.Contains(t, out, `id="preset-error"`)
		assert.Regexp(t, `<input [^>]*id="presetEmpty"[^>]*aria-invalid="true" autofocus>`, out)
		assert.NotRegexp(t, `<input [^>]*id="roleIdentifier"[^>]*autofocus`, out)
	})

	t.Run("narrower writer forging a preset renders top refusal without preset controls and focuses identifier", func(t *testing.T) {
		out := post(&roleNewRefusalAPI{}, url.Values{
			"preset":         {"user-support"},
			"roleIdentifier": {"editors"},
			"description":    {"Edit content"},
		}, handlertest.WithJWTInfo(oauthclient.JWTInfo{
			TokenResponse: oauth.TokenResponse{
				AccessToken: handlertest.AccessToken,
				Scope:       "openid authserver:manage-roles",
			},
		}))

		assert.Contains(t, out, `id="role-error"`)
		assert.Regexp(t, `<input [^>]*id="roleIdentifier"[^>]* value="editors"[^>]* autofocus>`, out)
		assert.Regexp(t, `<textarea class="control" id="description" name="description" rows="3"[^>]*>\nEdit content</textarea>`, out)
		assert.NotRegexp(t, `<input [^>]*id="description"`, out)
		assert.NotContains(t, out, `name="preset"`)
		assert.NotContains(t, out, `role-new.js`)
	})
}

type roleDetailsRefusalAPI struct {
	stored        *api.RoleResponse
	storedSeq     []*api.GetRoleResponse
	getRoleCalls  int
	lookupClients []api.LookupClientResponse
	gotUpdate     *api.UpdateRoleRequest
	err           error
}

func (a *roleDetailsRefusalAPI) GetRole(context.Context, string, int64) (*api.GetRoleResponse, error) {
	idx := a.getRoleCalls
	a.getRoleCalls++
	if len(a.storedSeq) > 0 {
		if idx < len(a.storedSeq) {
			return a.storedSeq[idx], nil
		}
		return a.storedSeq[len(a.storedSeq)-1], nil
	}
	stored := *a.stored
	return &api.GetRoleResponse{Role: stored, CallerCan: api.RoleCallerCanResponse{Change: true}}, nil
}

func (a *roleDetailsRefusalAPI) GetLookupClients(context.Context, string) ([]api.LookupClientResponse, error) {
	return a.lookupClients, nil
}

func (a *roleDetailsRefusalAPI) UpdateRole(_ context.Context, _ string, _ int64, req *api.UpdateRoleRequest) (*api.RoleResponse, error) {
	a.gotUpdate = req
	if a.err != nil {
		return nil, a.err
	}
	return a.stored, nil
}

type roleDetailsCheckRowWant struct {
	inputID      string
	name         string
	value        string
	checked      bool
	labelID      string
	labelContent string
	hintID       string
	hintContent  string
}

func assertRoleDetailsCheckRow(t *testing.T, out string, want roleDetailsCheckRowWant) {
	t.Helper()

	rowRe := regexp.MustCompile(`(?s)(<label\b[^>]*\bfor="` + regexp.QuoteMeta(want.inputID) + `"[^>]*>)(.*?)</label>`)
	rows := rowRe.FindAllStringSubmatch(out, -1)
	require.Len(t, rows, 1, "expected one row label targeting %s", want.inputID)
	assert.Regexp(t, `\bcheck-row\b`, rows[0][1])
	row := rows[0][2]

	assert.Equal(t, 1, strings.Count(out, `id="`+want.inputID+`"`), "checkbox id %s must be unique", want.inputID)
	inputTag := inputRe(want.inputID).FindString(row)
	require.NotEmpty(t, inputTag, "checkbox %s must sit inside its check-row label", want.inputID)
	assert.Contains(t, inputTag, `type="checkbox"`)
	assert.Contains(t, inputTag, `name="`+want.name+`"`)
	if want.value != "" {
		assert.Contains(t, inputTag, `value="`+want.value+`"`)
	}
	assert.Equal(t, want.checked, hasAttr(inputTag, "checked"), "checked state for %s: %s", want.inputID, inputTag)
	assert.Contains(t, inputTag, `aria-labelledby="`+want.labelID+`"`)

	assert.Equal(t, 1, strings.Count(out, `id="`+want.labelID+`"`), "label id %s must be unique", want.labelID)
	labelRe := regexp.MustCompile(`(?s)(<span\b[^>]*\bid="` + regexp.QuoteMeta(want.labelID) + `"[^>]*>)(.*?)</span>`)
	labelMatches := labelRe.FindAllStringSubmatch(row, -1)
	require.Len(t, labelMatches, 1, "label target %s must sit inside the check-row label for %s", want.labelID, want.inputID)
	assert.Regexp(t, `\bchoice-label\b`, labelMatches[0][1])
	assert.Equal(t, want.labelContent, labelMatches[0][2])

	if want.hintContent != "" {
		assert.Contains(t, inputTag, `aria-describedby="`+want.hintID+`"`)
		assert.Equal(t, 1, strings.Count(out, `id="`+want.hintID+`"`), "hint id %s must be unique", want.hintID)
		hintRe := regexp.MustCompile(`(?s)(<span\b[^>]*\bid="` + regexp.QuoteMeta(want.hintID) + `"[^>]*>)(.*?)</span>`)
		hintMatches := hintRe.FindAllStringSubmatch(row, -1)
		require.Len(t, hintMatches, 1, "hint target %s must sit inside the check-row label for %s", want.hintID, want.inputID)
		assert.Regexp(t, `\bfield-hint\b`, hintMatches[0][1])
		assert.Equal(t, want.hintContent, hintMatches[0][2])
	} else {
		assert.NotContains(t, inputTag, `aria-describedby=`, "checkbox %s without hint must not carry aria-describedby", want.inputID)
		assert.NotContains(t, out, `id="`+want.hintID+`"`, "checkbox %s without hint must not render hint target", want.inputID)
		assert.NotContains(t, row, `field-hint`, "checkbox %s without hint must not render hint element", want.inputID)
	}
}

func TestRender_AdminRoleDetails_ConfirmsRenameHasDeleteLinkAndRefusalsUnderFields(t *testing.T) {
	editors := &api.RoleResponse{
		ID:                   4,
		RoleIdentifier:       "editors",
		Description:          "Edit content",
		IncludeInAccessToken: true,
		IncludeInIDToken:     true,
		VisibleToAllClients:  true,
		ClientIDs:            []int64{},
	}
	lookupClients := []api.LookupClientResponse{
		{ID: 1, ClientIdentifier: "admin-console-client", Description: "Admin console", IsSystemLevelClient: true},
		{ID: 4, ClientIdentifier: "blog", Description: "Blog app"},
		{ID: 6, ClientIdentifier: "payroll", Description: "Payroll app"},
		{ID: 8, ClientIdentifier: "mobile"},
		{ID: 9, ClientIdentifier: "worker"},
	}

	const wantRenameWarning = "You&#39;re changing the role identifier. Clients that rely on the old name in the roles claim may not recognize the new one in new tokens or UserInfo responses. Tokens already issued may still contain the old name."

	t.Run("fresh page has saved notice, delete link, disclosure controls, exact hint, and rename confirmation", func(t *testing.T) {
		out := renderMenuPageIn(t, "/admin_roles_details.html", map[string]interface{}{
			"roleId":                 int64(4),
			"storedRole":             editors,
			"callerCan":              api.RoleCallerCanResponse{Change: true},
			"roleIdentifier":         "editors",
			"expectedRoleIdentifier": "editors",
			"description":            "Edit content",
			"expectedDescription":    "RWRpdCBjb250ZW50",
			"includeInAccessToken":   true,
			"includeInIdToken":       true,
			"visibleToAllClients":    true,
			"clients": []adminrolehandlers.RoleVisibleClientChoice{
				{ID: 4, Identifier: "blog", Description: "Blog app\n\nPublic & <rss>\r\nEditorial\rArchive", Selected: false},
				{ID: 8, Identifier: "mobile", Selected: false},
			},
			"expectedClientIds": []int64{},
			"savedSuccessfully": true,
		}, "en", true)

		assert.Contains(t, out, `<form class="panel" method="post" novalidate data-confirm-dialog="confirmSave" data-confirm-title="Save these changes?">`)
		assert.NotContains(t, out, "data-confirm-always")
		assert.Contains(t, out, `<dialog id="confirmSave_modalDialog"`)
		assert.Contains(t, out, `<h2 class="dialog-title" id="confirmSave_modalDialogTitle">Save these changes?</h2>`)
		assert.Contains(t, out, `<button id="confirmSave_btnModal1" class="button">Cancel</button>`)
		assert.Contains(t, out, `<button id="confirmSave_btnModal2" class="button button-primary">Save</button>`)

		roleIdentInput := inputRe("roleIdentifier").FindString(out)
		require.NotEmpty(t, roleIdentInput)
		assert.Regexp(t, `\svalue="editors"`, roleIdentInput)
		assert.Contains(t, roleIdentInput, `data-stored-value="editors"`)
		assert.Contains(t, out, `<input type="hidden" name="expectedRoleIdentifier" value="editors">`)
		assert.Contains(t, out, `<input type="hidden" name="expectedDescription" value="RWRpdCBjb250ZW50">`)
		assert.Contains(t, roleIdentInput, `data-confirm="`+wantRenameWarning+`"`)
		assert.Equal(t, 1, strings.Count(out, `data-confirm="`), "role identifier must be the only confirmation warning source")
		assert.Equal(t, 1, strings.Count(out, `data-stored-value="`))
		assert.NotContains(t, out, `data-stored-checked="`)

		assert.Contains(t, out, `href="/admin/roles/4/permissions"`)
		assert.Contains(t, out, `href="/admin/roles/4/delete"`)
		assert.Contains(t, out, `notice-positive`)
		assert.Contains(t, out, `<h1 class="page-title" id="page-title"><bdi dir="ltr">editors</bdi></h1>`)
		assertRoleDetailsCheckRow(t, out, roleDetailsCheckRowWant{
			inputID:      "includeInAccessToken",
			name:         "includeInAccessToken",
			checked:      true,
			labelID:      "includeInAccessTokenLabel",
			labelContent: "Include in the access token",
			hintID:       "includeInAccessTokenHint",
			hintContent:  "In the roles claim of a user&#39;s access token, when the client asks for the roles scope and can see this role.",
		})
		assertRoleDetailsCheckRow(t, out, roleDetailsCheckRowWant{
			inputID:      "includeInIdToken",
			name:         "includeInIdToken",
			checked:      true,
			labelID:      "includeInIdTokenLabel",
			labelContent: "Include in the ID token",
			hintID:       "includeInIdTokenHint",
			hintContent:  "In the roles claim of a user&#39;s ID token and of /userinfo, when the client asks for the roles scope and can see this role.",
		})
		assertRoleDetailsCheckRow(t, out, roleDetailsCheckRowWant{
			inputID:      "visible-client-4",
			name:         "clientId",
			value:        "4",
			checked:      false,
			labelID:      "visible-client-4-label",
			labelContent: `<bdi dir="ltr">blog</bdi>`,
			hintID:       "visible-client-4-hint",
			hintContent:  `<bdi class="whitespace-pre-line">Blog app` + "\n\n" + `Public &amp; &lt;rss&gt;` + "\r\n" + `Editorial` + "\r" + `Archive</bdi>`,
		})
		assertHintMultilineDescriptionBDI(t, out, "visible-client-4-hint", "Blog app\n\nPublic & <rss>\nEditorial\nArchive")
		assertRoleDetailsCheckRow(t, out, roleDetailsCheckRowWant{
			inputID:      "visible-client-8",
			name:         "clientId",
			value:        "8",
			checked:      false,
			labelID:      "visible-client-8-label",
			labelContent: `<bdi dir="ltr">mobile</bdi>`,
			hintID:       "visible-client-8-hint",
		})
		assert.Contains(t, out, `id="visibilityAllClients"`)
		assert.Contains(t, out, `id="visibilitySelectedClients"`)
		assert.Contains(t, out, `id="visibleClientsSection" hidden`)
		assert.Contains(t, out, "This hides the role&#39;s name. Users keep the permissions the role gives them with every client.")
	})

	t.Run("refusal draws under field and keeps stored heading, baseline, typed values, switches and chosen clients", func(t *testing.T) {
		restricted := &api.RoleResponse{
			ID:                   4,
			RoleIdentifier:       "editors",
			Description:          "Edit content",
			IncludeInAccessToken: true,
			IncludeInIDToken:     true,
			VisibleToAllClients:  false,
			ClientIDs:            []int64{4},
		}
		out := serveRefusal(t,
			adminrolehandlers.HandleDetailsPost(render.New(web.TemplateFS(), web.StaticFS()), nil,
				&roleDetailsRefusalAPI{
					stored:        restricted,
					lookupClients: lookupClients,
					err: &apiclient.APIError{
						Code: i18n.ErrCodeRoleIdentifierInUse, Message: "The role identifier is already in use.", StatusCode: http.StatusBadRequest,
					},
				}, nil, "https://console.example"),
			"/admin/roles/4/details",
			url.Values{
				"roleIdentifier":               {"admins"},
				"expectedRoleIdentifier":       {"editors"},
				"description":                  {"Updated"},
				"expectedDescription":          {"YQpi"},
				"includeInAccessToken":         {"on"},
				"visibility":                   {"selected_clients"},
				"clientId":                     {"6", "9"},
				"expectedIncludeInAccessToken": {"false"},
				"expectedIncludeInIdToken":     {"true"},
				"expectedVisibility":           {"selected_clients"},
				"expectedClientId":             {"4"},
			},
			handlertest.WithPathValue("roleId", "4"),
		)

		assert.Contains(t, out, `<h1 class="page-title" id="page-title"><bdi dir="ltr">editors</bdi></h1>`)
		assert.Contains(t, out, `data-confirm-dialog="confirmSave"`)
		assert.Contains(t, out, `id="confirmSave_modalDialog"`)
		roleIdentInput := inputRe("roleIdentifier").FindString(out)
		require.NotEmpty(t, roleIdentInput)
		assert.Regexp(t, `\svalue="admins"`, roleIdentInput)
		assert.Contains(t, roleIdentInput, `data-stored-value="editors"`, "rename confirmation must keep comparing against the stored identifier after a refusal")
		assert.Contains(t, roleIdentInput, `data-confirm="`)
		assert.NotContains(t, roleIdentInput, `adminconsole.admin_roles.details.identifier_change`)
		assert.Regexp(t, `<input [^>]*id="roleIdentifier"[^>]* value="admins"[^>]* aria-describedby="roleIdentifier-error roleIdentifierHint"[^>]* aria-invalid="true" autofocus>\s*<p class="field-error" id="roleIdentifier-error">The role identifier is already in use\.</p>`, out)
		assert.Regexp(t, `<textarea class="control" id="description" name="description"[^>]* aria-describedby="descriptionHint">\nUpdated</textarea>`, out)
		assert.NotRegexp(t, `<input [^>]*id="description"`, out)
		assertRoleDetailsCheckRow(t, out, roleDetailsCheckRowWant{
			inputID:      "includeInAccessToken",
			name:         "includeInAccessToken",
			checked:      true,
			labelID:      "includeInAccessTokenLabel",
			labelContent: "Incluir no access token",
			hintID:       "includeInAccessTokenHint",
			hintContent:  "Na claim roles do access token de um usuário, quando o cliente pede o scope roles e pode ver esta função.",
		})
		assertRoleDetailsCheckRow(t, out, roleDetailsCheckRowWant{
			inputID:      "includeInIdToken",
			name:         "includeInIdToken",
			checked:      false,
			labelID:      "includeInIdTokenLabel",
			labelContent: "Incluir no ID token",
			hintID:       "includeInIdTokenHint",
			hintContent:  "Na claim roles do ID token de um usuário e do /userinfo, quando o cliente pede o scope roles e pode ver esta função.",
		})
		visAll := inputRe("visibilityAllClients").FindString(out)
		require.NotEmpty(t, visAll)
		assert.False(t, hasAttr(visAll, "checked"))
		visSelected := inputRe("visibilitySelectedClients").FindString(out)
		require.NotEmpty(t, visSelected)
		assert.Contains(t, visSelected, `name="visibility"`)
		assert.Contains(t, visSelected, `value="selected_clients"`)
		assert.True(t, hasAttr(visSelected, "checked"))
		assertRoleDetailsCheckRow(t, out, roleDetailsCheckRowWant{
			inputID:      "visible-client-4",
			name:         "clientId",
			value:        "4",
			checked:      false,
			labelID:      "visible-client-4-label",
			labelContent: `<bdi dir="ltr">blog</bdi>`,
			hintID:       "visible-client-4-hint",
			hintContent:  `<bdi class="whitespace-pre-line">Blog app</bdi>`,
		})
		assertRoleDetailsCheckRow(t, out, roleDetailsCheckRowWant{
			inputID:      "visible-client-6",
			name:         "clientId",
			value:        "6",
			checked:      true,
			labelID:      "visible-client-6-label",
			labelContent: `<bdi dir="ltr">payroll</bdi>`,
			hintID:       "visible-client-6-hint",
			hintContent:  `<bdi class="whitespace-pre-line">Payroll app</bdi>`,
		})
		assertRoleDetailsCheckRow(t, out, roleDetailsCheckRowWant{
			inputID:      "visible-client-8",
			name:         "clientId",
			value:        "8",
			checked:      false,
			labelID:      "visible-client-8-label",
			labelContent: `<bdi dir="ltr">mobile</bdi>`,
			hintID:       "visible-client-8-hint",
		})
		assertRoleDetailsCheckRow(t, out, roleDetailsCheckRowWant{
			inputID:      "visible-client-9",
			name:         "clientId",
			value:        "9",
			checked:      true,
			labelID:      "visible-client-9-label",
			labelContent: `<bdi dir="ltr">worker</bdi>`,
			hintID:       "visible-client-9-hint",
		})
		assert.Contains(t, out, `<input type="hidden" name="expectedRoleIdentifier" value="editors">`)
		assert.Contains(t, out, `<input type="hidden" name="expectedDescription" value="YQpi">`)
		assert.Contains(t, out, `<input type="hidden" name="expectedIncludeInAccessToken" value="false">`)
		assert.Contains(t, out, `<input type="hidden" name="expectedIncludeInIdToken" value="true">`)
		assert.Contains(t, out, `<input type="hidden" name="expectedVisibility" value="selected_clients">`)
		assert.Contains(t, out, `<input type="hidden" name="expectedClientId" value="4">`)
	})

	t.Run("409 CONCURRENT_UPDATE redraws top error and fresh stored state", func(t *testing.T) {
		initial := &api.GetRoleResponse{
			Role: api.RoleResponse{
				ID:                   4,
				RoleIdentifier:       "editors",
				Description:          "Edit content",
				IncludeInAccessToken: true,
				IncludeInIDToken:     true,
				VisibleToAllClients:  false,
				ClientIDs:            []int64{4},
			},
			CallerCan: api.RoleCallerCanResponse{Change: true},
		}
		fresh := &api.GetRoleResponse{
			Role: api.RoleResponse{
				ID:                   4,
				RoleIdentifier:       "editors-fresh",
				Description:          "Fresh description",
				IncludeInAccessToken: false,
				IncludeInIDToken:     true,
				VisibleToAllClients:  false,
				ClientIDs:            []int64{1},
			},
			CallerCan:      api.RoleCallerCanResponse{Change: true},
			VisibleClients: []api.RoleVisibleClientResponse{{ID: 1, ClientIdentifier: "admin-console-client"}},
		}
		out := serveRefusal(t,
			adminrolehandlers.HandleDetailsPost(render.New(web.TemplateFS(), web.StaticFS()), nil,
				&roleDetailsRefusalAPI{
					storedSeq:     []*api.GetRoleResponse{initial, fresh},
					lookupClients: lookupClients,
					err: &apiclient.APIError{
						Code: "CONCURRENT_UPDATE", Message: "The list was changed by another save after it was loaded.", StatusCode: http.StatusConflict,
					},
				}, nil, "https://console.example"),
			"/admin/roles/4/details",
			url.Values{
				"roleIdentifier":               {"typed-name"},
				"expectedRoleIdentifier":       {"editors"},
				"description":                  {"Typed"},
				"expectedDescription":          {"RWRpdCBjb250ZW50"},
				"visibility":                   {"all_clients"},
				"expectedIncludeInAccessToken": {"true"},
				"expectedIncludeInIdToken":     {"true"},
				"expectedVisibility":           {"selected_clients"},
				"expectedClientId":             {"4"},
			},
			handlertest.WithPathValue("roleId", "4"),
		)

		assert.Contains(t, out, `id="role-error"`)
		assert.Contains(t, out, "The list was changed by another save after it was loaded.")
		assert.Contains(t, out, `<h1 class="page-title" id="page-title"><bdi dir="ltr">editors-fresh</bdi></h1>`)
		roleIdentInput := inputRe("roleIdentifier").FindString(out)
		require.NotEmpty(t, roleIdentInput)
		assert.Regexp(t, `\svalue="editors-fresh"`, roleIdentInput)
		assert.Contains(t, roleIdentInput, `data-stored-value="editors-fresh"`, "conflict redraw must update the rename baseline to the fresh stored identifier")
		assert.Regexp(t, `<textarea class="control" id="description" name="description" rows="3"[^>]*>\nFresh description</textarea>`, out)
		assert.NotRegexp(t, `<input [^>]*id="description"`, out)
		assert.False(t, hasAttr(inputRe("includeInAccessToken").FindString(out), "checked"))
		assert.True(t, hasAttr(inputRe("includeInIdToken").FindString(out), "checked"))
		client1 := inputRe("visible-client-1").FindString(out)
		require.NotEmpty(t, client1)
		assert.Contains(t, client1, `name="clientId"`)
		assert.Contains(t, client1, `value="1"`)
		assert.True(t, hasAttr(client1, "checked"))
		assert.False(t, hasAttr(inputRe("visible-client-4").FindString(out), "checked"))
		assert.Contains(t, out, `<input type="hidden" name="expectedRoleIdentifier" value="editors-fresh">`)
		assert.NotContains(t, out, `<input type="hidden" name="expectedRoleIdentifier" value="editors">`)
		assert.Contains(t, out, `<input type="hidden" name="expectedDescription" value="RnJlc2ggZGVzY3JpcHRpb24">`)
		assert.NotContains(t, out, `<input type="hidden" name="expectedDescription" value="RWRpdCBjb250ZW50">`)
		assert.Contains(t, out, `<input type="hidden" name="expectedIncludeInAccessToken" value="false">`)
		assert.Contains(t, out, `<input type="hidden" name="expectedIncludeInIdToken" value="true">`)
		assert.Contains(t, out, `<input type="hidden" name="expectedVisibility" value="selected_clients">`)
		assert.Contains(t, out, `<input type="hidden" name="expectedClientId" value="1">`)
		assert.NotContains(t, out, `<input type="hidden" name="expectedClientId" value="4">`)
	})

	t.Run("409 CONCURRENT_UPDATE redraws read-only view when role became administrative", func(t *testing.T) {
		initial := &api.GetRoleResponse{
			Role:      api.RoleResponse{ID: 4, RoleIdentifier: "editors", Description: "Edit content", VisibleToAllClients: true, ClientIDs: []int64{}},
			CallerCan: api.RoleCallerCanResponse{Change: true},
		}
		fresh := &api.GetRoleResponse{
			Role:           api.RoleResponse{ID: 4, RoleIdentifier: "editors-fresh", Description: "Now admin", VisibleToAllClients: false, ClientIDs: []int64{6}},
			CallerCan:      api.RoleCallerCanResponse{Change: false},
			VisibleClients: []api.RoleVisibleClientResponse{{ID: 6, ClientIdentifier: "payroll"}},
		}
		out := serveRefusal(t,
			adminrolehandlers.HandleDetailsPost(render.New(web.TemplateFS(), web.StaticFS()), nil,
				&roleDetailsRefusalAPI{
					storedSeq:     []*api.GetRoleResponse{initial, fresh},
					lookupClients: lookupClients,
					err: &apiclient.APIError{
						Code: "CONCURRENT_UPDATE", Message: "This role's identifier changed after it was loaded.", StatusCode: http.StatusConflict,
					},
				}, nil, "https://console.example"),
			"/admin/roles/4/details",
			url.Values{
				"roleIdentifier":               {"editors"},
				"expectedRoleIdentifier":       {"editors"},
				"description":                  {"Typed"},
				"expectedDescription":          {"RWRpdCBjb250ZW50"},
				"visibility":                   {"all_clients"},
				"expectedIncludeInAccessToken": {"false"},
				"expectedIncludeInIdToken":     {"false"},
				"expectedVisibility":           {"all_clients"},
			},
			handlertest.WithPathValue("roleId", "4"),
		)

		assert.Contains(t, out, `id="role-error"`)
		assert.Contains(t, out, `role="alert"`)
		assert.Contains(t, out, "This role&#39;s identifier changed after it was loaded.")
		assert.Contains(t, out, `<h1 class="page-title" id="page-title"><bdi dir="ltr">editors-fresh</bdi></h1>`)
		assert.Contains(t, out, `<bdi dir="ltr">payroll</bdi>`)
		assert.NotContains(t, out, `<form `)
		assert.NotContains(t, out, `expectedRoleIdentifier`)
		assert.NotContains(t, out, `expectedDescription`)
		assert.NotContains(t, out, `data-stored-value=`)
	})

	t.Run("bare LF stored description renders textarea with literal YQpi and round-trips through unchanged CRLF, real edit, clear and refusals", func(t *testing.T) {
		bareLFRole := &api.RoleResponse{
			ID:                   4,
			RoleIdentifier:       "editors",
			Description:          "a\nb",
			IncludeInAccessToken: false,
			IncludeInIDToken:     false,
			VisibleToAllClients:  true,
			ClientIDs:            []int64{},
		}
		renderer := render.New(web.TemplateFS(), web.StaticFS())
		store := newRenderSessionStore(t)

		getAPI := &roleDetailsRefusalAPI{stored: bareLFRole, lookupClients: lookupClients}
		rendered := servePage(t,
			adminrolehandlers.HandleDetailsGet(renderer, store, getAPI),
			http.MethodGet, "/admin/roles/4/details",
			handlertest.WithPathValue("roleId", "4"),
		)

		assert.Regexp(t, `<textarea class="control" id="description" name="description"[^>]* aria-describedby="descriptionHint">\na\nb</textarea>`, rendered)
		assert.NotRegexp(t, `<input [^>]*id="description"`, rendered)

		hiddenMatch := regexp.MustCompile(`<input type="hidden" name="expectedDescription" value="([^"]*)">`).FindStringSubmatch(rendered)
		require.Len(t, hiddenMatch, 2, "rendered editable form must contain hidden expectedDescription")
		encodedFromForm := hiddenMatch[1]
		assert.Equal(t, "YQpi", encodedFromForm)

		postWithRenderedOriginal := func(postedDesc string) *api.UpdateRoleRequest {
			t.Helper()
			postAPI := &roleDetailsRefusalAPI{stored: bareLFRole, lookupClients: lookupClients}
			req := handlertest.Request(http.MethodPost, "/admin/roles/4/details",
				handlertest.WithJWTInfo(oauthclient.JWTInfo{
					TokenResponse: oauth.TokenResponse{
						AccessToken: handlertest.AccessToken,
						Scope:       "openid authserver:manage",
					},
				}),
				handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test"}),
				handlertest.WithPathValue("roleId", "4"),
				handlertest.WithForm(url.Values{
					"roleIdentifier":               {"editors"},
					"expectedRoleIdentifier":       {"editors"},
					"description":                  {postedDesc},
					"expectedDescription":          {encodedFromForm},
					"visibility":                   {"all_clients"},
					"expectedIncludeInAccessToken": {"false"},
					"expectedIncludeInIdToken":     {"false"},
					"expectedVisibility":           {"all_clients"},
				}),
			)
			rec := httptest.NewRecorder()
			adminrolehandlers.HandleDetailsPost(renderer, store, postAPI, nil, "https://console.example").ServeHTTP(rec, req)
			require.Equal(t, http.StatusFound, rec.Code, rec.Body.String())
			require.NotNil(t, postAPI.gotUpdate)
			return postAPI.gotUpdate
		}

		// Unchanged browser textarea submission "a\r\nb" omits both fields.
		unchanged := postWithRenderedOriginal("a\r\nb")
		assert.Nil(t, unchanged.Description)
		assert.Nil(t, unchanged.ExpectedDescription)

		// Removing the line break ("ab") is now a real edit carrying the exact lone LF in expectedDescription.
		removedBreak := postWithRenderedOriginal("ab")
		require.NotNil(t, removedBreak.Description)
		assert.Equal(t, "ab", *removedBreak.Description)
		require.NotNil(t, removedBreak.ExpectedDescription)
		assert.Equal(t, "a\nb", *removedBreak.ExpectedDescription)

		// Genuine multiline edit normalizes CRLF to LF and carries the exact lone LF in expectedDescription.
		edited := postWithRenderedOriginal("  Line 1\r\nLine 2  ")
		require.NotNil(t, edited.Description)
		assert.Equal(t, "Line 1\nLine 2", *edited.Description)
		require.NotNil(t, edited.ExpectedDescription)
		assert.Equal(t, "a\nb", *edited.ExpectedDescription)

		// Cleared description carries "" and the exact lone LF in expectedDescription.
		cleared := postWithRenderedOriginal("")
		require.NotNil(t, cleared.Description)
		assert.Empty(t, *cleared.Description)
		require.NotNil(t, cleared.ExpectedDescription)
		assert.Equal(t, "a\nb", *cleared.ExpectedDescription)

		// Refused edit (including angle brackets reduced to one line and over-limit multiline) keeps textarea and draft.
		overLimitCRLF := strings.Repeat("a", 99) + "\r\nb"
		overLimitLF := strings.Repeat("a", 99) + "\nb"
		overLimitOut := serveRefusal(t,
			adminrolehandlers.HandleDetailsPost(renderer, nil,
				&roleDetailsRefusalAPI{
					stored:        bareLFRole,
					lookupClients: lookupClients,
					err: &apiclient.APIError{
						Code: i18n.ErrCodeRoleDescriptionTooLong, Message: "The description cannot exceed a maximum length of 100 characters.", StatusCode: http.StatusBadRequest,
					},
				}, nil, "https://console.example"),
			"/admin/roles/4/details",
			url.Values{
				"roleIdentifier":               {"editors"},
				"expectedRoleIdentifier":       {"editors"},
				"description":                  {overLimitCRLF},
				"expectedDescription":          {encodedFromForm},
				"visibility":                   {"all_clients"},
				"expectedIncludeInAccessToken": {"false"},
				"expectedIncludeInIdToken":     {"false"},
				"expectedVisibility":           {"all_clients"},
			},
			handlertest.WithPathValue("roleId", "4"),
		)
		assert.Regexp(t, `<textarea class="control" id="description" name="description"[^>]* aria-describedby="description-error descriptionHint" aria-invalid="true" autofocus>\n`+regexp.QuoteMeta(overLimitLF)+`</textarea>\s*<p class="field-error" id="description-error">The description cannot exceed a maximum length of 100 characters\.</p>\s*<p class="field-hint" id="descriptionHint">`, overLimitOut)
		assert.NotContains(t, inputRe("roleIdentifier").FindString(overLimitOut), `autofocus`)
		assert.Contains(t, overLimitOut, `<input type="hidden" name="expectedDescription" value="YQpi">`)

		angleOut := serveRefusal(t,
			adminrolehandlers.HandleDetailsPost(renderer, nil,
				&roleDetailsRefusalAPI{
					stored:        bareLFRole,
					lookupClients: lookupClients,
					err: &apiclient.APIError{
						Code: i18n.ErrCodeDescriptionAngleBrackets, Message: "The description cannot contain the characters < or >.", StatusCode: http.StatusBadRequest,
					},
				}, nil, "https://console.example"),
			"/admin/roles/4/details",
			url.Values{
				"roleIdentifier":               {"editors"},
				"expectedRoleIdentifier":       {"editors"},
				"description":                  {"<b>One line</b>"},
				"expectedDescription":          {encodedFromForm},
				"visibility":                   {"all_clients"},
				"expectedIncludeInAccessToken": {"false"},
				"expectedIncludeInIdToken":     {"false"},
				"expectedVisibility":           {"all_clients"},
			},
			handlertest.WithPathValue("roleId", "4"),
		)
		assert.Regexp(t, `<textarea class="control" id="description" name="description"[^>]* aria-describedby="description-error descriptionHint" aria-invalid="true" autofocus>\n&lt;b&gt;One line&lt;/b&gt;</textarea>\s*<p class="field-error" id="description-error">The description cannot contain the characters &lt; or &gt;\.</p>\s*<p class="field-hint" id="descriptionHint">`, angleOut)
		assert.NotRegexp(t, `<input [^>]*id="description"`, angleOut)

		// Ordinary single-line and empty roles also render the three-row textarea.
		for _, storedDesc := range []string{"", "Edit content"} {
			role := &api.RoleResponse{ID: 4, RoleIdentifier: "editors", Description: storedDesc, VisibleToAllClients: true, ClientIDs: []int64{}}
			singleGet := servePage(t,
				adminrolehandlers.HandleDetailsGet(renderer, store, &roleDetailsRefusalAPI{stored: role, lookupClients: lookupClients}),
				http.MethodGet, "/admin/roles/4/details",
				handlertest.WithPathValue("roleId", "4"),
			)
			assert.Regexp(t, `<textarea class="control" id="description" name="description" rows="3"[^>]* aria-describedby="descriptionHint">\n`+regexp.QuoteMeta(storedDesc)+`</textarea>`, singleGet)
			assert.NotRegexp(t, `<input [^>]*id="description"`, singleGet)
		}
	})

	t.Run("editable Details in pt-BR displays stored copied description in textarea and hidden expectation", func(t *testing.T) {
		copiedRole := &api.RoleResponse{
			ID:                  10,
			RoleIdentifier:      "custom-support",
			Description:         "Holds authserver:manage-users",
			VisibleToAllClients: true,
			ClientIDs:           []int64{},
		}
		out := renderMenuPageIn(t, "/admin_roles_details.html", map[string]interface{}{
			"roleId":                 copiedRole.ID,
			"storedRole":             copiedRole,
			"callerCan":              api.RoleCallerCanResponse{Change: true},
			"roleIdentifier":         copiedRole.RoleIdentifier,
			"expectedRoleIdentifier": copiedRole.RoleIdentifier,
			"description":            copiedRole.Description,
			"expectedDescription":    "SG9sZHMgYXV0aHNlcnZlcjptYW5hZ2UtdXNlcnM",
			"visibleToAllClients":    true,
			"expectedClientIds":      []int64{},
		}, "pt-BR", true)

		assert.Regexp(t, `<textarea class="control" id="description" name="description" rows="3"[^>]*>\nHolds authserver:manage-users</textarea>`, out)
		assert.NotRegexp(t, `<input [^>]*id="description"`, out)
		assert.Contains(t, out, `<input type="hidden" name="expectedDescription" value="SG9sZHMgYXV0aHNlcnZlcjptYW5hZ2UtdXNlcnM">`)
	})
}

type roleDeleteRefusalRenderAPI struct {
	stored *api.RoleResponse
	err    error
}

func (a *roleDeleteRefusalRenderAPI) GetRole(context.Context, string, int64) (*api.GetRoleResponse, error) {
	stored := *a.stored
	return &api.GetRoleResponse{Role: stored, CallerCan: api.RoleCallerCanResponse{Change: true}}, nil
}

func (a *roleDeleteRefusalRenderAPI) DeleteRole(context.Context, string, int64, int, int, int) error {
	return a.err
}

func TestRender_AdminRoleDelete_DrawsCountsHiddenInputsAndRedrawsOnHoldersChanged(t *testing.T) {
	editors := &api.RoleResponse{ID: 4, RoleIdentifier: "editors", Description: "Edit content", UserCount: 3, GroupCount: 2, ClientCount: 1}
	zero := 0
	five := 5

	t.Run("ROLE_HOLDERS_CHANGED redraws new counts in page and hidden inputs and keeps typed identifier", func(t *testing.T) {
		out := serveRefusal(t,
			adminrolehandlers.HandleDeletePost(render.New(web.TemplateFS(), web.StaticFS()),
				&roleDeleteRefusalRenderAPI{
					stored: editors,
					err: &apiclient.APIError{
						Code:        "ROLE_HOLDERS_CHANGED",
						Message:     "Holders changed.",
						StatusCode:  http.StatusConflict,
						UserCount:   &zero,
						GroupCount:  &five,
						ClientCount: &zero,
					},
				}, nil, "https://console.example"),
			"/admin/roles/4/delete",
			url.Values{
				"roleIdentifier":      {"editors"},
				"expectedUserCount":   {"3"},
				"expectedGroupCount":  {"2"},
				"expectedClientCount": {"1"},
			},
			handlertest.WithPathValue("roleId", "4"),
		)

		assert.Contains(t, out, `id="delete-error"`)
		assertDetailListMultilineDescriptionBDI(t, out, "Descrição", "Edit content")
		assert.Contains(t, out, `<input type="hidden" name="expectedUserCount" value="0">`)
		assert.Contains(t, out, `<input type="hidden" name="expectedGroupCount" value="5">`)
		assert.Contains(t, out, `<input type="hidden" name="expectedClientCount" value="0">`)
		assert.Contains(t, out, `id="roleIdentifier"`)
		assert.Contains(t, out, `value="editors"`)
	})

	t.Run("LAST_ADMINISTRATOR is shown on the page", func(t *testing.T) {
		out := serveRefusal(t,
			adminrolehandlers.HandleDeletePost(render.New(web.TemplateFS(), web.StaticFS()),
				&roleDeleteRefusalRenderAPI{
					stored: editors,
					err: &apiclient.APIError{
						Code:       "LAST_ADMINISTRATOR",
						Message:    "Cannot delete last administrator.",
						StatusCode: http.StatusConflict,
					},
				}, nil, "https://console.example"),
			"/admin/roles/4/delete",
			url.Values{
				"roleIdentifier":      {"editors"},
				"expectedUserCount":   {"3"},
				"expectedGroupCount":  {"2"},
				"expectedClientCount": {"1"},
			},
			handlertest.WithPathValue("roleId", "4"),
		)

		assert.Contains(t, out, `id="delete-error"`)
		assert.Contains(t, out, "Cannot delete last administrator.")
		assert.Contains(t, out, `value="editors"`)
	})
}

func TestRender_AdminRoleUsers_TabListsDirectHoldersAndEmptyState(t *testing.T) {
	t.Run("lists direct holders with remove confirmation and paginator", func(t *testing.T) {
		out := renderPageAt(t, "/admin/roles/4/users", "/layouts/menu_layout.html", "/admin_roles_users.html", map[string]interface{}{
			"roleId":          int64(4),
			"roleIdentifier":  "order-managers",
			"callerCan":       api.RoleCallerCanResponse{Change: true},
			"holderCanChange": map[int64]bool{7: true},
			"pageResult": adminrolehandlers.UsersPageResult{
				Page:     1,
				PageSize: 10,
				Total:    12,
				Users: []api.UserResponse{
					{
						ID:         7,
						Email:      "ana@example.com",
						Username:   "ana",
						GivenName:  "Ana",
						FamilyName: "Silva",
						Subject:    "5e0b1c9a-sub",
					},
				},
			},
			"paginator": pagination.New(12, 10, 1, 5),
		}, nil, "en", true)

		assert.Contains(t, out, `href="/admin/roles" aria-current="page"`)
		assert.Contains(t, out, `href="/admin/roles/4/details"`)
		assert.Contains(t, out, `href="/admin/roles/4/users" aria-current="page"`)
		assert.Contains(t, out, `href="/admin/roles/4/users/add"`)
		assert.Contains(t, out, "hold this role directly")
		assert.Contains(t, out, `<a class="text-link" href="/admin/users/7/details"><bdi dir="ltr">ana@example.com</bdi></a>`)
		assert.Contains(t, out, `<bdi>Ana Silva</bdi>`)
		assert.Contains(t, out, `<bdi dir="ltr">ana</bdi>`)
		assert.Contains(t, out, `<bdi dir="ltr">5e0b1c9a-sub</bdi>`)
		assert.Contains(t, out, `data-action-url="/admin/roles/4/users/remove/7"`)
		assert.Contains(t, out, `data-dialog="removeRoleUser"`)
		assert.Contains(t, out, `id="removeRoleUser_modalDialog"`)
		assert.Contains(t, out, `href="/admin/roles/4/users?page=2"`)
	})

	t.Run("empty state says no users hold this role directly yet", func(t *testing.T) {
		out := renderPageAt(t, "/admin/roles/4/users", "/layouts/menu_layout.html", "/admin_roles_users.html", map[string]interface{}{
			"roleId":         int64(4),
			"roleIdentifier": "order-managers",
			"callerCan":      api.RoleCallerCanResponse{Change: true},
			"pageResult":     adminrolehandlers.UsersPageResult{Page: 1, PageSize: 10, Total: 0},
			"paginator":      pagination.New(0, 10, 1, 5),
		}, nil, "en", true)

		assert.Contains(t, out, "No users hold this role directly yet.")
		assert.NotContains(t, out, `id="usersTable"`)
	})
}

func TestRender_AdminRoleUsersAdd_DrawsUserSearchFormAndBackLink(t *testing.T) {
	out := renderPageAt(t, "/admin/roles/4/users/add", "/layouts/menu_layout.html", "/admin_roles_users_add.html", map[string]interface{}{
		"roleId":         int64(4),
		"roleIdentifier": "order-managers",
		"callerCan":      api.RoleCallerCanResponse{Change: true},
		"description":    "Manage orders",
	}, nil, "en", true)

	assert.Contains(t, out, `href="/admin/roles" aria-current="page"`)
	assert.Contains(t, out, `href="/admin/roles/4/users" aria-current="page"`)
	assert.Contains(t, out, `/static/pages/row-actions.js`)
	assert.Contains(t, out, `/static/pages/user-search.js`)
	assert.Contains(t, out, `id="userSearchForm"`)
	assert.Contains(t, out, `data-script-submit`)
	assert.Contains(t, out, `data-search-url="/admin/roles/4/users/search"`)
	assert.Contains(t, out, `data-add-url="/admin/roles/4/users/add?userId={userId}"`)
	assert.Contains(t, out, `data-member-key="HoldsRole"`)
	assert.Contains(t, out, `data-max-rows="10"`)
	assert.Contains(t, out, `href="/admin/roles/4/users"`)
}

func TestRender_AdminRoleGroups_TabListsDirectHoldersAndEmptyState(t *testing.T) {
	t.Run("lists direct group holders with remove confirmation and paginator", func(t *testing.T) {
		out := renderPageAt(t, "/admin/roles/4/groups", "/layouts/menu_layout.html", "/admin_roles_groups.html", map[string]interface{}{
			"roleId":          int64(4),
			"roleIdentifier":  "order-managers",
			"callerCan":       api.RoleCallerCanResponse{Change: true},
			"holderCanChange": map[int64]bool{11: true},
			"pageResult": adminrolehandlers.GroupsPageResult{
				Page:     1,
				PageSize: 10,
				Total:    12,
				Groups: []api.GroupResponse{
					{
						ID:              11,
						GroupIdentifier: "editors",
						Description:     "Content editors",
						MemberCount:     6,
					},
				},
			},
			"paginator": pagination.New(12, 10, 1, 5),
		}, nil, "en", true)

		assert.Contains(t, out, `href="/admin/roles" aria-current="page"`)
		assert.Contains(t, out, `href="/admin/roles/4/details"`)
		assert.Contains(t, out, `href="/admin/roles/4/users"`)
		assert.Contains(t, out, `href="/admin/roles/4/groups" aria-current="page"`)
		assert.Contains(t, out, `href="/admin/roles/4/clients"`)
		assert.Contains(t, out, `href="/admin/roles/4/groups/add"`)
		assert.Contains(t, out, "hold this role directly")
		assert.Contains(t, out, `<a class="text-link font-mono text-sm" href="/admin/groups/11/settings"><bdi dir="ltr">editors</bdi></a>`)
		assert.Contains(t, out, `<div class="row-description row-description-secondary"><bdi class="whitespace-pre-line">Content editors</bdi></div>`)
		assert.Contains(t, out, `data-action-url="/admin/roles/4/groups/remove/11"`)
		assert.Contains(t, out, `data-dialog="removeRoleGroup"`)
		assert.Contains(t, out, `id="removeRoleGroup_modalDialog"`)
		assert.Contains(t, out, `href="/admin/roles/4/groups?page=2"`)
	})

	t.Run("empty state says no groups hold this role directly yet", func(t *testing.T) {
		out := renderPageAt(t, "/admin/roles/4/groups", "/layouts/menu_layout.html", "/admin_roles_groups.html", map[string]interface{}{
			"roleId":         int64(4),
			"roleIdentifier": "order-managers",
			"callerCan":      api.RoleCallerCanResponse{Change: true},
			"pageResult":     adminrolehandlers.GroupsPageResult{Page: 1, PageSize: 10, Total: 0},
			"paginator":      pagination.New(0, 10, 1, 5),
		}, nil, "en", true)

		assert.Contains(t, out, "No groups hold this role directly yet.")
		assert.NotContains(t, out, `id="groupsTable"`)
	})
}

func TestRender_AdminRoleGroupsAdd_DrawsHolderSearchFormAndBackLink(t *testing.T) {
	out := renderPageAt(t, "/admin/roles/4/groups/add", "/layouts/menu_layout.html", "/admin_roles_groups_add.html", map[string]interface{}{
		"roleId":         int64(4),
		"roleIdentifier": "order-managers",
		"callerCan":      api.RoleCallerCanResponse{Change: true},
		"description":    "Manage orders",
	}, nil, "en", true)

	assert.Contains(t, out, `href="/admin/roles" aria-current="page"`)
	assert.Contains(t, out, `href="/admin/roles/4/groups" aria-current="page"`)
	assert.Contains(t, out, `/static/pages/row-actions.js`)
	assert.Contains(t, out, `/static/pages/role-holder-search.js`)
	assert.Contains(t, out, `id="holderSearchForm"`)
	assert.Contains(t, out, `data-script-submit`)
	assert.Contains(t, out, `data-search-url="/admin/roles/4/groups/search"`)
	assert.Contains(t, out, `data-add-url="/admin/roles/4/groups/add?groupId={id}"`)
	assert.Contains(t, out, `data-detail-url="/admin/groups/{id}/settings"`)
	assert.Contains(t, out, `data-member-key="HoldsRole"`)
	assert.Contains(t, out, `data-max-rows="10"`)
	assert.Contains(t, out, `href="/admin/roles/4/groups"`)
}

func TestRender_AdminRoleClients_TabListsDirectHoldersAndEmptyState(t *testing.T) {
	t.Run("lists direct client holders with remove confirmation and paginator", func(t *testing.T) {
		out := renderPageAt(t, "/admin/roles/4/clients", "/layouts/menu_layout.html", "/admin_roles_clients.html", map[string]interface{}{
			"roleId":          int64(4),
			"roleIdentifier":  "order-managers",
			"callerCan":       api.RoleCallerCanResponse{Change: true},
			"holderCanChange": map[int64]bool{21: true},
			"pageResult": adminrolehandlers.ClientsPageResult{
				Page:     1,
				PageSize: 10,
				Total:    12,
				Clients: []api.ClientResponse{
					{
						ID:               21,
						ClientIdentifier: "orders-api",
						Description:      "Orders service",
						Enabled:          true,
						IsPublic:         false,
					},
				},
			},
			"paginator": pagination.New(12, 10, 1, 5),
		}, nil, "en", true)

		assert.Contains(t, out, `href="/admin/roles" aria-current="page"`)
		assert.Contains(t, out, `href="/admin/roles/4/details"`)
		assert.Contains(t, out, `href="/admin/roles/4/users"`)
		assert.Contains(t, out, `href="/admin/roles/4/groups"`)
		assert.Contains(t, out, `href="/admin/roles/4/clients" aria-current="page"`)
		assert.Contains(t, out, `href="/admin/roles/4/clients/add"`)
		assert.Contains(t, out, "hold this role directly")
		assert.Contains(t, out, `<a class="text-link font-mono text-sm" href="/admin/clients/21/settings"><bdi dir="ltr">orders-api</bdi></a>`)
		assert.Contains(t, out, `<div class="row-description row-description-secondary"><bdi class="whitespace-pre-line">Orders service</bdi></div>`)
		assert.Contains(t, out, `data-action-url="/admin/roles/4/clients/remove/21"`)
		assert.Contains(t, out, `data-dialog="removeRoleClient"`)
		assert.Contains(t, out, `id="removeRoleClient_modalDialog"`)
		assert.Contains(t, out, `href="/admin/roles/4/clients?page=2"`)
	})

	t.Run("empty state says no clients hold this role directly yet", func(t *testing.T) {
		out := renderPageAt(t, "/admin/roles/4/clients", "/layouts/menu_layout.html", "/admin_roles_clients.html", map[string]interface{}{
			"roleId":         int64(4),
			"roleIdentifier": "order-managers",
			"callerCan":      api.RoleCallerCanResponse{Change: true},
			"pageResult":     adminrolehandlers.ClientsPageResult{Page: 1, PageSize: 10, Total: 0},
			"paginator":      pagination.New(0, 10, 1, 5),
		}, nil, "en", true)

		assert.Contains(t, out, "No clients hold this role directly yet.")
		assert.NotContains(t, out, `id="clientsTable"`)
	})
}

func TestRender_AdminRoleClientsAdd_DrawsHolderSearchFormAndBackLink(t *testing.T) {
	out := renderPageAt(t, "/admin/roles/4/clients/add", "/layouts/menu_layout.html", "/admin_roles_clients_add.html", map[string]interface{}{
		"roleId":         int64(4),
		"roleIdentifier": "order-managers",
		"callerCan":      api.RoleCallerCanResponse{Change: true},
		"description":    "Manage orders",
	}, nil, "en", true)

	assert.Contains(t, out, `href="/admin/roles" aria-current="page"`)
	assert.Contains(t, out, `href="/admin/roles/4/clients" aria-current="page"`)
	assert.Contains(t, out, `/static/pages/row-actions.js`)
	assert.Contains(t, out, `/static/pages/role-holder-search.js`)
	assert.Contains(t, out, `id="holderSearchForm"`)
	assert.Contains(t, out, `data-script-submit`)
	assert.Contains(t, out, `data-search-url="/admin/roles/4/clients/search"`)
	assert.Contains(t, out, `data-add-url="/admin/roles/4/clients/add?clientId={id}"`)
	assert.Contains(t, out, `data-detail-url="/admin/clients/{id}/settings"`)
	assert.Contains(t, out, `data-member-key="HoldsRole"`)
	assert.Contains(t, out, `data-max-rows="10"`)
	assert.Contains(t, out, `href="/admin/roles/4/clients"`)
}

func TestRender_AdminRolePermissions_TabDrawsPickersNoticesAndScript(t *testing.T) {
	out := renderPageAt(t, "/admin/roles/4/permissions", "/layouts/menu_layout.html", "/admin_roles_permissions.html", map[string]interface{}{
		"role": adminrolehandlers.RolePermissionsDisplay{
			RoleID:         4,
			RoleIdentifier: "order-managers",
		},
		"callerCan": api.RoleCallerCanResponse{Change: true},
		"granted": []adminrolehandlers.GrantedPermission{
			{ID: 3, Scope: "orders-api:read"},
			{ID: 4, Scope: "orders-api:write"},
		},
		"resources": []render.Choice{
			{ID: 2, Identifier: "orders-api", Description: "Orders API", Label: "orders-api – Orders API"},
		},
		"roleCreated":       true,
		"savedSuccessfully": false,
		"draftExpired":      true,
	}, nil, "en", true)

	assert.Contains(t, out, `href="/admin/roles" aria-current="page"`)
	assert.Contains(t, out, `href="/admin/roles/4/permissions" aria-current="page"`)
	assert.Contains(t, out, `Role created.`)
	assert.Contains(t, out, `notice-caution`)
	assert.Contains(t, out, `data-save-url="/admin/roles/4/permissions"`)
	assert.Contains(t, out, `data-list-key="permissionIds" data-expected-key="expectedPermissionIds" data-scopes-key="permissionScopes"`)
	assert.Contains(t, out, `<tr data-id="3" data-scope="orders-api:read">`)
	assert.Contains(t, out, `<tr data-id="4" data-scope="orders-api:write">`)
	assert.Contains(t, out, `src="/static/pages/permission-list.js`)
	assert.Regexp(t, `<select class="control" id="permissionsSelect" disabled data-permission-select aria-describedby="permissionsSelect-error permissionsSelect-description">`, out)
	assert.Regexp(t, `<button class="button" type="button" id="grantPermissionBtn"[^>]*>[^<]*</button>\s*</div>\s*<p class="field-error" id="permissionsSelect-error" data-permission-error hidden></p>\s*<p class="field-hint" id="permissionsSelect-description" data-choice-description-for="permissionsSelect" aria-live="polite"></p>\s*</div>`, out)
	assertBuiltInPermissionHelpBlock(t, out, "en")
	assertListScriptSendsTheLoadedList(t, "pages/permission-list.js", "loadedIds", "grantedIds()")
}

func TestRender_AdminRolePermissionsConfirm_DrawsChangesHoldersAdminListAndHiddenInputs(t *testing.T) {
	role := &api.RoleResponse{ID: 4, RoleIdentifier: "order-managers"}

	t.Run("non-admin change omits administrators section and draws counts and diff", func(t *testing.T) {
		out := renderPageAt(t, "/admin/roles/4/permissions/confirm", "/layouts/menu_layout.html", "/admin_roles_permissions_confirm.html", map[string]interface{}{
			"role":                         role,
			"callerCan":                    api.RoleCallerCanResponse{Change: true},
			"draftId":                      "draft-123",
			"confirmLink":                  "/admin/roles/4/permissions/confirm?draft=draft-123",
			"addedPermissions":             []adminrolehandlers.GrantedPermission{{ID: 202, Scope: "orders-api:write"}},
			"removedPermissions":           []adminrolehandlers.GrantedPermission{{ID: 201, Scope: "orders-api:read"}},
			"userCount":                    2,
			"groupCount":                   1,
			"clientCount":                  0,
			"addsAdministrativePermission": false,
			"reachFingerprint":             "",
		}, nil, "en", true)

		assert.Contains(t, out, `action="/admin/roles/4/permissions/confirm"`)
		assert.Contains(t, out, `<input type="hidden" name="draft" value="draft-123">`)
		assert.Contains(t, out, `<input type="hidden" name="expectedUserCount" value="2">`)
		assert.Contains(t, out, `<input type="hidden" name="expectedGroupCount" value="1">`)
		assert.Contains(t, out, `<input type="hidden" name="expectedClientCount" value="0">`)
		assert.Contains(t, out, `<input type="hidden" name="expectedReachFingerprint" value="">`)
		assert.Contains(t, out, `<bdi dir="ltr">orders-api:write</bdi>`)
		assert.Contains(t, out, `<bdi dir="ltr">orders-api:read</bdi>`)
		assert.Contains(t, out, "Every member of those groups is reached too.")
		assert.Contains(t, out, `href="/admin/roles/4/permissions"`)
		assert.Contains(t, out, `<button id="btnConfirm" class="button button-primary" type="submit">`)
		assert.NotContains(t, out, `button-danger`)
		assert.NotContains(t, out, `id="newAdminsNotice"`)
	})

	t.Run("no changes says save changes nothing", func(t *testing.T) {
		out := renderPageAt(t, "/admin/roles/4/permissions/confirm", "/layouts/menu_layout.html", "/admin_roles_permissions_confirm.html", map[string]interface{}{
			"role":                         role,
			"callerCan":                    api.RoleCallerCanResponse{Change: true},
			"draftId":                      "draft-empty",
			"confirmLink":                  "/admin/roles/4/permissions/confirm?draft=draft-empty",
			"userCount":                    0,
			"groupCount":                   0,
			"clientCount":                  0,
			"addsAdministrativePermission": false,
		}, nil, "en", true)

		assert.Contains(t, out, "This save adds and removes no permissions.")
	})

	t.Run("admin change draws sentence, names, and-more link, paginator and error notice", func(t *testing.T) {
		out := renderPageAt(t, "/admin/roles/4/permissions/confirm", "/layouts/menu_layout.html", "/admin_roles_permissions_confirm.html", map[string]interface{}{
			"role":                         role,
			"callerCan":                    api.RoleCallerCanResponse{Change: true},
			"draftId":                      "draft-admin",
			"confirmLink":                  "/admin/roles/4/permissions/confirm?draft=draft-admin",
			"error":                        "This role changed while you were editing. It is now held by 1 user, 2 groups and 0 clients. Check and save again.",
			"addedPermissions":             []adminrolehandlers.GrantedPermission{{ID: 101, Scope: "authserver:manage"}},
			"userCount":                    1,
			"groupCount":                   2,
			"clientCount":                  0,
			"addsAdministrativePermission": true,
			"reachFingerprint":             "fp-abc123",
			"newAdministratorsSentence":    "These 12 users and 1 client will become administrators.",
			"newAdmins": []adminrolehandlers.NewAdminEntry{
				{Kind: "user", Primary: "ana@example.com", FullName: "Ana Silva", Username: "ana"},
				{Kind: "client", Primary: "orders-bot", Description: "Orders bot\n\nSync & <jobs>\r\nBilling\rAudit"},
				{Kind: "client", Primary: "bare-bot", Description: ""},
			},
			"remainingNewAdmins": 3,
			"nextNewAdminsPage":  2,
			"newAdminsPaginator": pagination.New(13, 10, 1, 5),
		}, nil, "en", true)

		assert.Contains(t, out, `id="confirm-error"`)
		assert.Contains(t, out, "This role changed while you were editing. It is now held by 1 user, 2 groups and 0 clients. Check and save again.")
		assert.Contains(t, out, `<input type="hidden" name="expectedReachFingerprint" value="fp-abc123">`)
		assert.Contains(t, out, "These 12 users and 1 client will become administrators.")
		assert.Contains(t, out, `<bdi dir="ltr">ana@example.com</bdi>`)
		assert.Contains(t, out, `<bdi>Ana Silva</bdi>`)
		assert.Contains(t, out, `<bdi dir="ltr">orders-bot</bdi>`)
		ordersRow := findTableRowByText(t, out, "newAdminsTable", "orders-bot")
		secSpans := elementsUnder(ordersRow, func(n *nethtml.Node) bool { return hasClassToken(n, "cell-secondary") })
		require.Len(t, secSpans, 1)
		bdis := elementsUnder(secSpans[0], func(n *nethtml.Node) bool { return n.Data == "bdi" })
		require.Len(t, bdis, 1)
		assert.Equal(t, "Orders bot\n\nSync & <jobs>\nBilling\nAudit", rawNodeText(bdis[0]))
		assert.True(t, hasClassToken(bdis[0], "whitespace-pre-line"))
		assert.False(t, nodeHasAttr(bdis[0], "dir"))
		assert.False(t, hasClassToken(secSpans[0], "whitespace-pre-line"))
		assert.Empty(t, elementsUnder(ordersRow, func(n *nethtml.Node) bool { return n.Data == "details" }))
		bareRow := findTableRowByText(t, out, "newAdminsTable", "bare-bot")
		assert.Empty(t, elementsUnder(bareRow, func(n *nethtml.Node) bool { return hasClassToken(n, "cell-secondary") }))
		assert.Contains(t, out, `href="/admin/roles/4/permissions/confirm?draft=draft-admin&amp;page=2">and 3 more</a>`)
	})
}
