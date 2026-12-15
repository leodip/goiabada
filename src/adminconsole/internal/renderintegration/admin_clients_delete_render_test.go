package renderintegration

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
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

// deletePageAPI is the auth server as the client delete page reaches it: the client as stored, with
// the permissions the page warns about, and a delete it records.
type deletePageAPI struct {
	stored  *api.ClientResponse
	perms   []api.PermissionResponse
	deleted bool
}

func (d *deletePageAPI) GetClient(_ context.Context, _ string, _ int64) (*api.GetClientResponse, error) {
	return &api.GetClientResponse{
		Client:    *d.stored,
		CallerCan: api.ClientCallerCanResponse{Change: true},
	}, nil
}

func (d *deletePageAPI) GetClientPermissions(_ context.Context, _ string, _ int64) (*api.ClientResponse, []api.PermissionResponse, error) {
	return d.stored, d.perms, nil
}

func (d *deletePageAPI) DeleteClient(_ context.Context, _ string, _ int64) error {
	d.deleted = true
	return nil
}

// serveClientDelete drives one of the delete page's handlers through the real renderer, in pt-BR,
// and returns the status and the page it answers with.
func serveClientDelete(t *testing.T, handler http.HandlerFunc, method string, form url.Values) (int, string) {
	t.Helper()
	opts := []handlertest.Option{withFullAdminJWT(), handlertest.WithPathValue("clientId", "7"),
		handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test"})}
	if form != nil {
		opts = append(opts, handlertest.WithForm(form))
	}
	req := handlertest.Request(method, "/admin/clients/7/delete", opts...)
	req = req.WithContext(i18n.WithLocale(req.Context(), true, "pt-BR"))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

// A wrong or empty identifier draws the delete page again with its message, never the 500 page, and
// draws it from the same view as the page's first draw: the client as stored and the permissions
// the page warns about. The refusal used to bind the API's client alone, which has no Permissions
// for the template to read, so the render failed and the administrator saw "Server error" (#562).
func TestRender_AdminClientDelete_ARefusalDrawsTheDeletePageAgain(t *testing.T) {
	testCases := []struct {
		name       string
		identifier string
		message    string
	}{
		{name: "an empty identifier", identifier: "", message: "O identificador do cliente é obrigatório."},
		{name: "a wrong identifier", identifier: "portal-typo",
			message: "Esse não é o identificador deste cliente. Digite-o como aparece acima."},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			const rawDesc = "The customer portal\n\nWeb & <mobile>\r\nBilling\rSupport"
			const parsedDesc = "The customer portal\n\nWeb & <mobile>\nBilling\nSupport"
			apiClient := &deletePageAPI{
				stored: &api.ClientResponse{ID: 7, ClientIdentifier: "portal", Description: rawDesc,
					Enabled: true, AuthorizationCodeEnabled: true},
				perms: []api.PermissionResponse{{ID: 3, PermissionIdentifier: "read",
					Resource: api.ResourceResponse{ID: 2, ResourceIdentifier: "orders"}}},
			}
			renderer := render.New(web.TemplateFS(), web.StaticFS())

			status, out := serveClientDelete(t,
				adminclienthandlers.HandleDeletePost(renderer, apiClient, nil, "https://console.example"),
				http.MethodPost, url.Values{"clientIdentifier": {tc.identifier}})

			require.Equal(t, http.StatusOK, status, "the refusal is drawn on the delete page: %s", out)
			assert.False(t, apiClient.deleted, "a refused delete deletes nothing")

			assert.NotContains(t, out, `id="delete-error"`)
			assert.NotContains(t, out, `notice-danger`)
			assert.Contains(t, out, `<title>Excluir cliente – portal – Test</title>`, "the page title names the client")
			assert.Contains(t, out, `<dd class="font-mono text-sm"><bdi dir="ltr">portal</bdi></dd>`)
			assertDetailListMultilineDescriptionBDI(t, out, "Descrição", parsedDesc)
			assert.Contains(t, out, `<li class="font-mono text-sm"><bdi dir="ltr">orders:read</bdi></li>`, "the permissions the page warns about")
			assert.Contains(t, out, `id="btnDelete"`, "and the button to try again")
			assert.Contains(t, out, `autofocus aria-invalid="true" aria-describedby="clientIdentifier-error">`,
				"the field is marked invalid, described by its field-error, and focused")
			assert.Contains(t, out, `autofocus aria-invalid="true" aria-describedby="clientIdentifier-error">`+"\n"+`      <p class="field-error" id="clientIdentifier-error">`+tc.message+`</p>`)

			// Beyond the message and the field's marking, the refusal is the first draw itself.
			firstStatus, firstDraw := serveClientDelete(t, adminclienthandlers.HandleDeleteGet(renderer, apiClient),
				http.MethodGet, nil)
			require.Equal(t, http.StatusOK, firstStatus)
			messageLine := "\n      <p class=\"field-error\" id=\"clientIdentifier-error\">" + tc.message + "</p>"
			require.Contains(t, out, messageLine)
			withoutRefusal := strings.Replace(strings.Replace(out, messageLine, "", 1),
				` aria-invalid="true" aria-describedby="clientIdentifier-error"`, "", 1)
			assert.Equal(t, firstDraw, withoutRefusal)
		})
	}
}

// A hand-made POST trying to delete the admin console's own client has no confirmation input on
// the page, so its refusal stays in #delete-error at the top beside the caution (#845).
func TestRender_AdminClientDelete_SystemClientRefusalStaysInTopNotice(t *testing.T) {
	apiClient := &deletePageAPI{
		stored: &api.ClientResponse{ID: 1, ClientIdentifier: "admin-console-client",
			Description: "Console\r\nSystem", Enabled: true, AuthorizationCodeEnabled: true, IsSystemLevelClient: true},
	}
	renderer := render.New(web.TemplateFS(), web.StaticFS())

	status, out := serveClientDelete(t,
		adminclienthandlers.HandleDeletePost(renderer, apiClient, nil, "https://console.example"),
		http.MethodPost, url.Values{"clientIdentifier": {"admin-console-client"}})

	require.Equal(t, http.StatusOK, status)
	assert.False(t, apiClient.deleted)
	assert.Contains(t, out, `<div class="notice notice-caution">`)
	assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="delete-error">`)
	assert.Contains(t, out, `Este é o cliente do próprio console de administração`)
	assertDetailListMultilineDescriptionBDI(t, out, "Descrição", "Console\nSystem")
	assert.NotContains(t, out, `id="clientIdentifier"`)
	assert.NotContains(t, out, `class="field-error"`)

	emptyAPI := &deletePageAPI{
		stored: &api.ClientResponse{ID: 7, ClientIdentifier: "portal", Description: "",
			Enabled: true, AuthorizationCodeEnabled: true},
	}
	emptyStatus, emptyOut := serveClientDelete(t, adminclienthandlers.HandleDeleteGet(renderer, emptyAPI),
		http.MethodGet, nil)
	require.Equal(t, http.StatusOK, emptyStatus)
	assertDetailListOmitsTerm(t, emptyOut, "Descrição")
}
