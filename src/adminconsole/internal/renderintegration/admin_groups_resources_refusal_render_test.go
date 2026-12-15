package renderintegration

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/admingrouphandlers"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminresourcehandlers"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	web "github.com/leodip/goiabada/adminconsole/web"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ---- Resources > New ----

type resourceNewRefusalAPI struct{ err error }

func (a *resourceNewRefusalAPI) CreateResource(_ context.Context, _ string, _ *api.CreateResourceRequest) (*api.ResourceResponse, error) {
	return nil, a.err
}

// A refusal about a field on New resource draws its message directly under that field and before
// its help, names the message first in aria-describedby, marks the field invalid and focuses it,
// with no top notice; a refusal naming no field keeps #resource-error at the top, marks nothing
// invalid and leaves focus on the identifier (#845).
func TestRender_AdminResourceNew_RefusedFieldsAndNoField(t *testing.T) {
	post := func(err error, form url.Values) string {
		t.Helper()
		return serveRefusal(t,
			adminresourcehandlers.HandleNewPost(render.New(web.TemplateFS(), web.StaticFS()), &resourceNewRefusalAPI{err: err}, nil, "https://console.example"),
			"/admin/resources/new", form)
	}

	t.Run("identifier refused", func(t *testing.T) {
		out := post(&apiclient.APIError{
			Code: i18n.ErrCodeResourceIdentifierInUse, Message: "The resource identifier is already in use.", StatusCode: http.StatusBadRequest,
		}, url.Values{"resourceIdentifier": {"billing"}, "description": {"Billing API"}})

		assert.NotContains(t, out, `id="resource-error"`)
		assert.NotContains(t, out, `notice-danger`)
		assert.Regexp(t, `<input [^>]*id="resourceIdentifier"[^>]* aria-describedby="resourceIdentifier-error resourceIdentifierHint" aria-invalid="true" autofocus>\s*<p class="field-error" id="resourceIdentifier-error">The resource identifier is already in use\.</p>\s*<p class="field-hint" id="resourceIdentifierHint">`, out)
		assert.Equal(t, 1, strings.Count(out, "The resource identifier is already in use."))
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	t.Run("description refused", func(t *testing.T) {
		out := post(&apiclient.APIError{
			Code: i18n.ErrCodeDescriptionAngleBrackets, Message: "The description cannot contain the characters < or >.", StatusCode: http.StatusBadRequest,
		}, url.Values{"resourceIdentifier": {"billing"}, "description": {"\r\n  <b>Billing</b>  \r\n"}})

		assert.NotContains(t, out, `id="resource-error"`)
		assert.NotContains(t, out, `notice-danger`)
		assert.Regexp(t, `<textarea class="control" id="description" name="description" rows="3"[^>]* aria-describedby="description-error descriptionHint" aria-invalid="true" autofocus>\n\n  &lt;b&gt;Billing&lt;/b&gt;  \n</textarea>\s*<p class="field-error" id="description-error">The description cannot contain the characters &lt; or &gt;\.</p>\s*<p class="field-hint" id="descriptionHint">`, out)
		assert.NotRegexp(t, `<input [^>]*id="description"`, out)
		assert.NotContains(t, inputRe("resourceIdentifier").FindString(out), `autofocus`)
		assert.Equal(t, 1, strings.Count(out, "The description cannot contain the characters &lt; or &gt;."))
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	t.Run("no field", func(t *testing.T) {
		out := post(refusedSave("Erro geral."), url.Values{"resourceIdentifier": {"billing"}, "description": {"Billing"}})

		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="resource-error">`)
		assert.Contains(t, out, `<p>Erro geral.</p>`)
		assert.NotContains(t, out, `class="field-error"`)
		assert.NotContains(t, out, `aria-invalid="true"`)
		assert.Contains(t, inputRe("resourceIdentifier").FindString(out), `autofocus`)
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})
}

// ---- Resources > Settings ----

type resourceSettingsRefusalAPI struct {
	stored      *api.ResourceResponse
	reload      *api.ResourceResponse
	getCalls    int
	updateCalls int
	err         error
	gotReq      *api.UpdateResourceRequest
}

func (a *resourceSettingsRefusalAPI) GetResourceByID(_ context.Context, _ string, _ int64) (*api.ResourceResponse, error) {
	a.getCalls++
	if a.getCalls > 1 && a.reload != nil {
		reloaded := *a.reload
		return &reloaded, nil
	}
	stored := *a.stored
	return &stored, nil
}

func (a *resourceSettingsRefusalAPI) UpdateResource(_ context.Context, _ string, _ int64, req *api.UpdateResourceRequest) (*api.ResourceResponse, error) {
	a.updateCalls++
	a.gotReq = req
	return nil, a.err
}

func encodedExpectedResourceSettings(t *testing.T, r *api.ResourceResponse) string {
	t.Helper()
	encoded, err := render.EncodeExpectedSettings(api.ExpectedResourceSettings{
		ResourceIdentifier: r.ResourceIdentifier,
		Description:        r.Description,
	})
	require.NoError(t, err)
	return encoded
}

// A refusal about a field on Resource settings draws its message directly under that field and
// before its help, with no top notice; a refusal naming no field stays in #resource-error (#845).
func TestRender_AdminResourceSettings_RefusedFieldsAndNoField(t *testing.T) {
	post := func(stored *api.ResourceResponse, err error, form url.Values) string {
		t.Helper()
		if _, ok := form["expectedSettings"]; !ok {
			form.Set("expectedSettings", encodedExpectedResourceSettings(t, stored))
		}
		return serveRefusal(t,
			adminresourcehandlers.HandleSettingsPost(render.New(web.TemplateFS(), web.StaticFS()), nil,
				&resourceSettingsRefusalAPI{stored: stored, err: err}, nil, "https://console.example"),
			"/admin/resources/7/settings", form, handlertest.WithPathValue("resourceId", "7"))
	}

	billing := &api.ResourceResponse{ID: 7, ResourceIdentifier: "billing", Description: "Billing"}
	expectedBilling := encodedExpectedResourceSettings(t, billing)

	t.Run("identifier refused", func(t *testing.T) {
		out := post(billing, &apiclient.APIError{
			Code: i18n.ErrCodeResourceIdentifierInUse, Message: "The resource identifier is already in use.", StatusCode: http.StatusBadRequest,
		}, url.Values{"resourceIdentifier": {"orders"}, "description": {"Billing"}})

		assert.NotContains(t, out, `id="resource-error"`)
		assert.NotContains(t, out, `notice-danger`)
		assert.Regexp(t, `<input [^>]*id="resourceIdentifier"[^>]* aria-describedby="resourceIdentifier-error resourceIdentifierHint"[^>]* aria-invalid="true" autofocus>\s*<p class="field-error" id="resourceIdentifier-error">The resource identifier is already in use\.</p>\s*<p class="field-hint" id="resourceIdentifierHint">`, out)
		assert.Equal(t, 1, strings.Count(out, "The resource identifier is already in use."))
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	t.Run("system resource identifier fixed", func(t *testing.T) {
		sys := &api.ResourceResponse{ID: 1, ResourceIdentifier: "authserver", IsSystemLevelResource: true}
		out := post(sys, &apiclient.APIError{
			Code: i18n.ErrCodeResourceSystemLevelIdentifierFixed, Message: "The identifier of a system-level resource cannot be changed.", StatusCode: http.StatusBadRequest,
		}, url.Values{"resourceIdentifier": {"authserver-renamed"}, "description": {""}})

		assert.NotContains(t, out, `id="resource-error"`)
		assert.NotContains(t, out, `notice-danger`)
		assert.Regexp(t, `<input [^>]*id="resourceIdentifier"[^>]* aria-describedby="resourceIdentifier-error resourceIdentifierHint"[^>]* readonly aria-invalid="true" autofocus>\s*<p class="field-error" id="resourceIdentifier-error">The identifier of a system-level resource cannot be changed\.</p>\s*<p class="field-hint" id="resourceIdentifierHint">`, out)
		assert.Equal(t, 1, strings.Count(out, "The identifier of a system-level resource cannot be changed."))
	})

	t.Run("description refused", func(t *testing.T) {
		out := post(billing, &apiclient.APIError{
			Code: i18n.ErrCodeDescriptionAngleBrackets, Message: "The description cannot contain the characters < or >.", StatusCode: http.StatusBadRequest,
		}, url.Values{"resourceIdentifier": {"billing"}, "description": {"<b>bad</b>"}})

		assert.NotContains(t, out, `id="resource-error"`)
		assert.NotContains(t, out, `notice-danger`)
		assert.Regexp(t, `<textarea class="control" id="description" name="description" rows="3"[^>]* aria-describedby="description-error descriptionHint" aria-invalid="true" autofocus>\n&lt;b&gt;bad&lt;/b&gt;</textarea>\s*<p class="field-error" id="description-error">The description cannot contain the characters &lt; or &gt;\.</p>\s*<p class="field-hint" id="descriptionHint">`, out)
		assert.NotRegexp(t, `<input [^>]*id="description"`, out)
		assert.NotContains(t, inputRe("resourceIdentifier").FindString(out), `autofocus`)
		assert.Equal(t, 1, strings.Count(out, "The description cannot contain the characters &lt; or &gt;."))
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	t.Run("no field", func(t *testing.T) {
		out := post(billing, refusedSave("Erro geral."), url.Values{"resourceIdentifier": {"billing"}, "description": {"Billing"}})

		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="resource-error">`)
		assert.Contains(t, out, `<p>Erro geral.</p>`)
		assert.Contains(t, out, `<input type="hidden" name="expectedSettings" value="`+expectedBilling+`">`)
		assert.NotContains(t, out, `class="field-error"`)
		assert.NotContains(t, out, `aria-invalid="true"`)
		assert.Contains(t, inputRe("resourceIdentifier").FindString(out), `autofocus`)
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	t.Run("409 CONCURRENT_UPDATE discards stale draft and renders fresh editable settings and baseline", func(t *testing.T) {
		fresh := &api.ResourceResponse{ID: 7, ResourceIdentifier: "invoices", Description: "Invoices\nAPI"}
		expectedFresh := encodedExpectedResourceSettings(t, fresh)
		apiClient := &resourceSettingsRefusalAPI{
			stored: billing,
			reload: fresh,
			err: &apiclient.APIError{
				Code:       "CONCURRENT_UPDATE",
				Message:    "As configurações deste recurso mudaram depois de serem carregadas. Nada foi salvo: leia o recurso novamente, revise e tente novamente.",
				StatusCode: http.StatusConflict,
			},
		}
		out := serveRefusal(t,
			adminresourcehandlers.HandleSettingsPost(render.New(web.TemplateFS(), web.StaticFS()), nil, apiClient, nil, "https://console.example"),
			"/admin/resources/7/settings",
			url.Values{"resourceIdentifier": {"stale-draft"}, "description": {"Stale draft"}, "expectedSettings": {expectedBilling}},
			handlertest.WithPathValue("resourceId", "7"))

		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="resource-error">`)
		assert.Contains(t, out, `As configurações deste recurso mudaram depois de serem carregadas.`)
		assert.Contains(t, out, `<input type="hidden" name="expectedSettings" value="`+expectedFresh+`">`)
		assert.Contains(t, out, `value="invoices"`)
		assert.NotContains(t, out, `stale-draft`)
		assert.NotContains(t, out, `Stale draft`)
		assert.NotContains(t, out, `notice-positive`)
		assert.Regexp(t, `<textarea class="control" id="description" name="description" rows="3"[^>]*>\nInvoices\nAPI</textarea>`, out)
	})

	t.Run("malformed expectedSettings refuses locally without calling UpdateResource and renders fresh baseline", func(t *testing.T) {
		apiClient := &resourceSettingsRefusalAPI{stored: billing}
		out := serveRefusal(t,
			adminresourcehandlers.HandleSettingsPost(render.New(web.TemplateFS(), web.StaticFS()), nil, apiClient, nil, "https://console.example"),
			"/admin/resources/7/settings",
			url.Values{"resourceIdentifier": {"stale-draft"}, "description": {"Stale draft"}, "expectedSettings": {"not-valid-base64!"}},
			handlertest.WithPathValue("resourceId", "7"))

		assert.Zero(t, apiClient.updateCalls)
		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="resource-error">`)
		assert.Contains(t, out, `Esta página está desatualizada ou incompleta.`)
		assert.Contains(t, out, `<input type="hidden" name="expectedSettings" value="`+expectedBilling+`">`)
		assert.NotContains(t, out, `stale-draft`)
		assert.NotContains(t, out, `Stale draft`)
	})
}

func TestRender_AdminResourceSettings_MultilineDescription(t *testing.T) {
	renderer := render.New(web.TemplateFS(), web.StaticFS())
	store := newRenderSessionStore(t)

	t.Run("GET always uses three-row textarea for empty, single-line and multiline descriptions", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			storedDesc string
		}{
			{"empty", ""},
			{"single line", "Billing API"},
			{"internal LF", "Line 1\nLine 2"},
			{"internal CRLF", "Line 1\r\nLine 2"},
			{"internal lone CR", "Line 1\rLine 2"},
			{"leading blank line", "\nLine 1\nLine 2"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				stored := &api.ResourceResponse{ID: 7, ResourceIdentifier: "billing", Description: tc.storedDesc}
				apiClient := &resourceSettingsRefusalAPI{stored: stored}
				out := servePage(t,
					adminresourcehandlers.HandleSettingsGet(renderer, store, apiClient),
					http.MethodGet, "/admin/resources/7/settings",
					handlertest.WithPathValue("resourceId", "7"),
				)
				assert.Contains(t, out, `<input type="hidden" name="expectedSettings" value="`+encodedExpectedResourceSettings(t, stored)+`">`)
				assert.Contains(t, out, `<label class="field-label" for="description">`)
				assert.Contains(t, out, `id="descriptionHint"`)
				assert.Equal(t, 1, strings.Count(out, `id="description"`))
				assert.Regexp(t, `<textarea class="control" id="description" name="description" rows="3"[^>]* aria-describedby="descriptionHint">\n`+regexp.QuoteMeta(tc.storedDesc)+`</textarea>`, out)
				assert.NotRegexp(t, `<input [^>]*id="description"`, out)
			})
		}
	})

	t.Run("refused edit always keeps textarea and untrimmed LF draft including leading blank line, reduced to one line or cleared", func(t *testing.T) {
		overLimitCRLF := strings.Repeat("a", 99) + "\r\nb"
		overLimitLF := strings.Repeat("a", 99) + "\nb"

		t.Run("over-limit multiline edit", func(t *testing.T) {
			stored := &api.ResourceResponse{ID: 7, ResourceIdentifier: "billing", Description: "Line 1\nLine 2"}
			apiClient := &resourceSettingsRefusalAPI{
				stored: stored,
				err: &apiclient.APIError{
					Code: i18n.ErrCodeResourceDescriptionTooLong, Message: "The description cannot exceed a maximum length of 100 characters.", StatusCode: http.StatusBadRequest,
				},
			}
			out := serveRefusal(t,
				adminresourcehandlers.HandleSettingsPost(renderer, nil, apiClient, nil, "https://console.example"),
				"/admin/resources/7/settings",
				url.Values{"resourceIdentifier": {"billing"}, "description": {overLimitCRLF}, "expectedSettings": {encodedExpectedResourceSettings(t, stored)}},
				handlertest.WithPathValue("resourceId", "7"),
			)
			require.NotNil(t, apiClient.gotReq)
			assert.Equal(t, overLimitLF, apiClient.gotReq.Description)
			assert.Regexp(t, `<textarea class="control" id="description" name="description" rows="3"[^>]* aria-describedby="description-error descriptionHint" aria-invalid="true" autofocus>\n`+regexp.QuoteMeta(overLimitLF)+`</textarea>\s*<p class="field-error" id="description-error">The description cannot exceed a maximum length of 100 characters\.</p>\s*<p class="field-hint" id="descriptionHint">`, out)
			assert.NotContains(t, inputRe("resourceIdentifier").FindString(out), `autofocus`)
			assert.NotRegexp(t, `<input [^>]*id="description"`, out)
		})

		t.Run("angle brackets draft with leading blank line keeps textarea and escapes markup", func(t *testing.T) {
			stored := &api.ResourceResponse{ID: 7, ResourceIdentifier: "billing", Description: "Line 1\r\nLine 2"}
			apiClient := &resourceSettingsRefusalAPI{
				stored: stored,
				err: &apiclient.APIError{
					Code: i18n.ErrCodeDescriptionAngleBrackets, Message: "The description cannot contain the characters < or >.", StatusCode: http.StatusBadRequest,
				},
			}
			out := serveRefusal(t,
				adminresourcehandlers.HandleSettingsPost(renderer, nil, apiClient, nil, "https://console.example"),
				"/admin/resources/7/settings",
				url.Values{"resourceIdentifier": {"billing"}, "description": {"\r\n  <b>Reduced</b>  "}, "expectedSettings": {encodedExpectedResourceSettings(t, stored)}},
				handlertest.WithPathValue("resourceId", "7"),
			)
			require.NotNil(t, apiClient.gotReq)
			assert.Equal(t, "<b>Reduced</b>", apiClient.gotReq.Description)
			assert.Regexp(t, `<textarea class="control" id="description" name="description" rows="3"[^>]* aria-describedby="description-error descriptionHint" aria-invalid="true" autofocus>\n\n  &lt;b&gt;Reduced&lt;/b&gt;  </textarea>\s*<p class="field-error" id="description-error">The description cannot contain the characters &lt; or &gt;\.</p>\s*<p class="field-hint" id="descriptionHint">`, out)
			assert.NotRegexp(t, `<input [^>]*id="description"`, out)
		})

		t.Run("unrelated refusal keeps cleared draft in textarea", func(t *testing.T) {
			stored := &api.ResourceResponse{ID: 7, ResourceIdentifier: "billing", Description: "Line 1\nLine 2"}
			apiClient := &resourceSettingsRefusalAPI{
				stored: stored,
				err: &apiclient.APIError{
					Code: i18n.ErrCodeResourceIdentifierInUse, Message: "The resource identifier is already in use.", StatusCode: http.StatusBadRequest,
				},
			}
			out := serveRefusal(t,
				adminresourcehandlers.HandleSettingsPost(renderer, nil, apiClient, nil, "https://console.example"),
				"/admin/resources/7/settings",
				url.Values{"resourceIdentifier": {"orders"}, "description": {""}, "expectedSettings": {encodedExpectedResourceSettings(t, stored)}},
				handlertest.WithPathValue("resourceId", "7"),
			)
			assert.Regexp(t, `<textarea class="control" id="description" name="description" rows="3"[^>]* aria-describedby="descriptionHint">\n</textarea>`, out)
			assert.NotRegexp(t, `<input [^>]*id="description"`, out)
		})
	})
}

// ---- Resources > Delete ----

type resourceDeleteRefusalAPI struct {
	stored  *api.ResourceResponse
	perms   []api.PermissionResponse
	deleted bool
}

func (a *resourceDeleteRefusalAPI) GetResourceByID(_ context.Context, _ string, _ int64) (*api.ResourceResponse, error) {
	return a.stored, nil
}

func (a *resourceDeleteRefusalAPI) GetPermissionsByResource(_ context.Context, _ string, _ int64) ([]api.ResourcePermissionResponse, error) {
	out := make([]api.ResourcePermissionResponse, len(a.perms))
	for i, p := range a.perms {
		out[i] = api.ResourcePermissionResponse{PermissionResponse: p}
	}
	return out, nil
}

func (a *resourceDeleteRefusalAPI) DeleteResource(_ context.Context, _ string, _ int64) error {
	a.deleted = true
	return nil
}

// Deleting a resource attributes every refusal on the confirmation form to #resourceIdentifier
// directly under the field with no top notice; a hand-made POST against the system-level resource
// has no confirmation input, so its refusal stays in #delete-error at the top beside the caution
// (#845).
func TestRender_AdminResourceDelete_Refusals(t *testing.T) {
	billing := &api.ResourceResponse{ID: 7, ResourceIdentifier: "billing", Description: "Billing"}

	for _, tc := range []struct {
		name  string
		typed string
		want  string
	}{
		{"empty identifier", "", "Digite o identificador do recurso para confirmar."},
		{"wrong identifier", "shipping", "Este não é o identificador deste recurso. Digite-o como aparece acima."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			apiClient := &resourceDeleteRefusalAPI{stored: billing}
			out := serveRefusal(t,
				adminresourcehandlers.HandleDeletePost(render.New(web.TemplateFS(), web.StaticFS()), apiClient, nil, "https://console.example"),
				"/admin/resources/7/delete", url.Values{"resourceIdentifier": {tc.typed}}, handlertest.WithPathValue("resourceId", "7"))

			assert.False(t, apiClient.deleted)
			assert.NotContains(t, out, `id="delete-error"`)
			assert.NotContains(t, out, `notice-danger`)
			assert.Regexp(t, `<input [^>]*id="resourceIdentifier"[^>]* autofocus aria-invalid="true" aria-describedby="resourceIdentifier-error">\s*<p class="field-error" id="resourceIdentifier-error">`+tc.want+`</p>`, out)
			assert.Equal(t, 1, strings.Count(out, tc.want))
			assert.Equal(t, 1, strings.Count(out, `autofocus`))
		})
	}

	t.Run("system resource stays in top notice", func(t *testing.T) {
		apiClient := &resourceDeleteRefusalAPI{
			stored: &api.ResourceResponse{ID: 1, ResourceIdentifier: "authserver", IsSystemLevelResource: true},
		}
		out := serveRefusal(t,
			adminresourcehandlers.HandleDeletePost(render.New(web.TemplateFS(), web.StaticFS()), apiClient, nil, "https://console.example"),
			"/admin/resources/1/delete", url.Values{"resourceIdentifier": {"authserver"}}, handlertest.WithPathValue("resourceId", "1"))

		assert.False(t, apiClient.deleted)
		assert.Contains(t, out, `<div class="notice notice-caution">`)
		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="delete-error">`)
		assert.NotContains(t, out, `id="resourceIdentifier"`)
		assert.NotContains(t, out, `class="field-error"`)
	})
}

// ---- Resources > Permissions ----

// Both permission fields draw their script's message directly under the control and before the
// help, naming the message first in aria-describedby (#845 decision 4). Permission description is
// a native textarea starting at one row (#1197).
func TestRender_AdminResourcePermissions_ErrorBeforeHelp(t *testing.T) {
	out := renderMenuPage(t, "/admin_resources_permissions.html", map[string]interface{}{
		"resourceId":            2,
		"resourceIdentifier":    "faturamento",
		"isSystemLevelResource": false,
		"savedSuccessfully":     false,
		"entries":               nil,
	})

	assert.Contains(t, out, `<label class="field-label" for="permissionDescription">`)
	assert.Regexp(t, `<input [^>]*id="permissionIdentifier"[^>]* aria-describedby="permissionIdentifier-error permissionIdentifierHint">\s*<p class="field-error" id="permissionIdentifier-error" hidden></p>\s*<p class="field-hint" id="permissionIdentifierHint">`, out)
	assert.Regexp(t, `<textarea class="control min-h-10" id="permissionDescription" rows="1" autocomplete="off" aria-describedby="permissionDescription-error permissionDescriptionHint"></textarea>\s*<p class="field-error" id="permissionDescription-error" hidden></p>\s*<p class="field-hint" id="permissionDescriptionHint">`, out)
}

// ---- Groups > New ----

type groupNewRefusalAPI struct{ err error }

func (a *groupNewRefusalAPI) CreateGroup(_ context.Context, _ string, _ *api.CreateGroupRequest) (*api.GroupResponse, error) {
	return nil, a.err
}

// A refusal about a field on New group draws its message directly under that field and before its
// help, with no top notice; a refusal naming no field keeps #group-error at the top and leaves
// focus on the identifier (#845).
func TestRender_AdminGroupNew_RefusedFieldsAndNoField(t *testing.T) {
	post := func(err error, form url.Values) string {
		t.Helper()
		return serveRefusal(t,
			admingrouphandlers.HandleNewPost(render.New(web.TemplateFS(), web.StaticFS()), &groupNewRefusalAPI{err: err}, nil, "https://console.example"),
			"/admin/groups/new", form)
	}

	t.Run("identifier refused", func(t *testing.T) {
		out := post(&apiclient.APIError{
			Code: i18n.ErrCodeGroupIdentifierInUse, Message: "The group identifier is already in use.", StatusCode: http.StatusBadRequest,
		}, url.Values{"groupIdentifier": {"sales"}, "description": {"Sales"}})

		assert.NotContains(t, out, `id="group-error"`)
		assert.NotContains(t, out, `notice-danger`)
		assert.Regexp(t, `<input [^>]*id="groupIdentifier"[^>]* aria-describedby="groupIdentifier-error groupIdentifierHint" aria-invalid="true" autofocus>\s*<p class="field-error" id="groupIdentifier-error">The group identifier is already in use\.</p>\s*<p class="field-hint" id="groupIdentifierHint">`, out)
		assert.Equal(t, 1, strings.Count(out, "The group identifier is already in use."))
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	t.Run("description refused", func(t *testing.T) {
		out := post(&apiclient.APIError{
			Code: i18n.ErrCodeGroupDescriptionTooLong, Message: "The description is too long.", StatusCode: http.StatusBadRequest,
		}, url.Values{"groupIdentifier": {"sales"}, "description": {"\r\n  Too long\r\nLine 2  "}})

		assert.NotContains(t, out, `id="group-error"`)
		assert.NotContains(t, out, `notice-danger`)
		assert.Regexp(t, `<textarea class="control" id="description" name="description" rows="3"[^>]* aria-describedby="description-error descriptionHint" aria-invalid="true" autofocus>\n\n  Too long\nLine 2  </textarea>\s*<p class="field-error" id="description-error">The description is too long\.</p>\s*<p class="field-hint" id="descriptionHint">`, out)
		assert.NotRegexp(t, `<input [^>]*id="description"`, out)
		assert.NotContains(t, inputRe("groupIdentifier").FindString(out), `autofocus`)
		assert.Equal(t, 1, strings.Count(out, "The description is too long."))
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	t.Run("no field", func(t *testing.T) {
		out := post(refusedSave("Erro geral."), url.Values{"groupIdentifier": {"sales"}, "description": {"Sales"}})

		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="group-error">`)
		assert.Contains(t, out, `<p>Erro geral.</p>`)
		assert.NotContains(t, out, `class="field-error"`)
		assert.NotContains(t, out, `aria-invalid="true"`)
		assert.Contains(t, inputRe("groupIdentifier").FindString(out), `autofocus`)
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})
}

// ---- Groups > Settings ----

type groupSettingsRefusalAPI struct {
	stored      *api.GroupResponse
	reload      *api.GroupResponse
	reloadCan   *api.GroupCallerCanResponse
	getCalls    int
	updateCalls int
	err         error
	gotReq      *api.UpdateGroupRequest
}

func (a *groupSettingsRefusalAPI) GetGroup(_ context.Context, _ string, _ int64) (*api.GetGroupResponse, error) {
	a.getCalls++
	if a.getCalls > 1 && a.reload != nil {
		can := api.GroupCallerCanResponse{Change: true}
		if a.reloadCan != nil {
			can = *a.reloadCan
		}
		reloaded := *a.reload
		return &api.GetGroupResponse{Group: reloaded, CallerCan: can}, nil
	}
	stored := *a.stored
	return &api.GetGroupResponse{Group: stored, CallerCan: api.GroupCallerCanResponse{Change: true}}, nil
}

func (a *groupSettingsRefusalAPI) UpdateGroup(_ context.Context, _ string, _ int64, req *api.UpdateGroupRequest) (*api.GroupResponse, error) {
	a.updateCalls++
	a.gotReq = req
	return nil, a.err
}

func encodedExpectedGroupSettings(t *testing.T, g *api.GroupResponse) string {
	t.Helper()
	encoded, err := render.EncodeExpectedSettings(api.ExpectedGroupSettings{
		GroupIdentifier:      g.GroupIdentifier,
		Description:          g.Description,
		IncludeInIDToken:     g.IncludeInIDToken,
		IncludeInAccessToken: g.IncludeInAccessToken,
	})
	require.NoError(t, err)
	return encoded
}

// A refusal about a field on Group settings draws its message directly under that field and before
// its help, with no top notice; a refusal naming no field stays in #group-error (#845).
func TestRender_AdminGroupSettings_RefusedFieldsAndNoField(t *testing.T) {
	sales := &api.GroupResponse{ID: 4, GroupIdentifier: "sales", Description: "Sales\nSupport"}
	expectedSales := encodedExpectedGroupSettings(t, sales)
	post := func(err error, form url.Values) string {
		t.Helper()
		if _, ok := form["expectedSettings"]; !ok {
			form.Set("expectedSettings", expectedSales)
		}
		return serveRefusal(t,
			admingrouphandlers.HandleSettingsPost(render.New(web.TemplateFS(), web.StaticFS()), nil,
				&groupSettingsRefusalAPI{stored: sales, err: err}, nil, "https://console.example"),
			"/admin/groups/4/settings", form, handlertest.WithPathValue("groupId", "4"))
	}

	t.Run("identifier refused keeps untrimmed multiline draft in textarea and original expectedSettings", func(t *testing.T) {
		out := post(&apiclient.APIError{
			Code: i18n.ErrCodeGroupIdentifierInUse, Message: "The group identifier is already in use.", StatusCode: http.StatusBadRequest,
		}, url.Values{"groupIdentifier": {"admins"}, "description": {"\r\n  Sales\r\nSupport  "}})

		assert.NotContains(t, out, `id="group-error"`)
		assert.NotContains(t, out, `notice-danger`)
		assert.Contains(t, out, `<input type="hidden" name="expectedSettings" value="`+expectedSales+`">`)
		assert.Regexp(t, `<input [^>]*id="groupIdentifier"[^>]* aria-describedby="groupIdentifier-error groupIdentifierHint"[^>]* aria-invalid="true" autofocus>\s*<p class="field-error" id="groupIdentifier-error">The group identifier is already in use\.</p>\s*<p class="field-hint" id="groupIdentifierHint">`, out)
		assert.Regexp(t, `<textarea class="control" id="description" name="description" rows="3"[^>]* aria-describedby="descriptionHint">\n\n  Sales\nSupport  </textarea>`, out)
		assert.NotRegexp(t, `<input [^>]*id="description"`, out)
		assert.Equal(t, 1, strings.Count(out, "The group identifier is already in use."))
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	t.Run("description refused escapes angle brackets and keeps leading blank line", func(t *testing.T) {
		out := post(&apiclient.APIError{
			Code: i18n.ErrCodeDescriptionAngleBrackets, Message: "The description cannot contain the characters < or >.", StatusCode: http.StatusBadRequest,
		}, url.Values{"groupIdentifier": {"sales"}, "description": {"\r\n<b>bad</b>"}})

		assert.NotContains(t, out, `id="group-error"`)
		assert.NotContains(t, out, `notice-danger`)
		assert.Contains(t, out, `<input type="hidden" name="expectedSettings" value="`+expectedSales+`">`)
		assert.Regexp(t, `<textarea class="control" id="description" name="description" rows="3"[^>]* aria-describedby="description-error descriptionHint" aria-invalid="true" autofocus>\n\n&lt;b&gt;bad&lt;/b&gt;</textarea>\s*<p class="field-error" id="description-error">The description cannot contain the characters &lt; or &gt;\.</p>\s*<p class="field-hint" id="descriptionHint">`, out)
		assert.NotRegexp(t, `<input [^>]*id="description"`, out)
		assert.NotContains(t, inputRe("groupIdentifier").FindString(out), `autofocus`)
		assert.Equal(t, 1, strings.Count(out, "The description cannot contain the characters &lt; or &gt;."))
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	t.Run("no field", func(t *testing.T) {
		out := post(refusedSave("Erro geral."), url.Values{"groupIdentifier": {"sales"}, "description": {"Sales\r\nSupport"}})

		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="group-error">`)
		assert.Contains(t, out, `<p>Erro geral.</p>`)
		assert.Contains(t, out, `<input type="hidden" name="expectedSettings" value="`+expectedSales+`">`)
		assert.NotContains(t, out, `class="field-error"`)
		assert.NotContains(t, out, `aria-invalid="true"`)
		assert.Contains(t, inputRe("groupIdentifier").FindString(out), `autofocus`)
		assert.Regexp(t, `<textarea class="control" id="description" name="description" rows="3"[^>]* aria-describedby="descriptionHint">\nSales\nSupport</textarea>`, out)
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	t.Run("409 CONCURRENT_UPDATE discards stale draft and renders fresh editable settings and baseline", func(t *testing.T) {
		fresh := &api.GroupResponse{ID: 4, GroupIdentifier: "revenue", Description: "Revenue\nTeam", IncludeInIDToken: true, IncludeInAccessToken: false}
		expectedFresh := encodedExpectedGroupSettings(t, fresh)
		apiClient := &groupSettingsRefusalAPI{
			stored: sales,
			reload: fresh,
			err: &apiclient.APIError{
				Code:       "CONCURRENT_UPDATE",
				Message:    "As configurações deste grupo mudaram depois de serem carregadas. Nada foi salvo: leia o grupo novamente, revise e tente novamente.",
				StatusCode: http.StatusConflict,
			},
		}
		out := serveRefusal(t,
			admingrouphandlers.HandleSettingsPost(render.New(web.TemplateFS(), web.StaticFS()), nil, apiClient, nil, "https://console.example"),
			"/admin/groups/4/settings",
			url.Values{"groupIdentifier": {"stale-draft"}, "description": {"Stale draft"}, "expectedSettings": {expectedSales}},
			handlertest.WithPathValue("groupId", "4"))

		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="group-error">`)
		assert.Contains(t, out, `As configurações deste grupo mudaram depois de serem carregadas.`)
		assert.Contains(t, out, `<input type="hidden" name="expectedSettings" value="`+expectedFresh+`">`)
		assert.Contains(t, out, `value="revenue"`)
		assert.NotContains(t, out, `stale-draft`)
		assert.NotContains(t, out, `Stale draft`)
		assert.NotContains(t, out, `notice-positive`)
		assert.Regexp(t, `<textarea class="control" id="description" name="description" rows="3"[^>]*>\nRevenue\nTeam</textarea>`, out)
	})

	t.Run("409 CONCURRENT_UPDATE with lost edit permission renders read-only panel and alert without form", func(t *testing.T) {
		fresh := &api.GroupResponse{ID: 4, GroupIdentifier: "admins-only", Description: "Restricted"}
		readOnly := api.GroupCallerCanResponse{Change: false}
		apiClient := &groupSettingsRefusalAPI{
			stored:    sales,
			reload:    fresh,
			reloadCan: &readOnly,
			err: &apiclient.APIError{
				Code:       "CONCURRENT_UPDATE",
				Message:    "As configurações deste grupo mudaram depois de serem carregadas.",
				StatusCode: http.StatusConflict,
			},
		}
		out := serveRefusal(t,
			admingrouphandlers.HandleSettingsPost(render.New(web.TemplateFS(), web.StaticFS()), nil, apiClient, nil, "https://console.example"),
			"/admin/groups/4/settings",
			url.Values{"groupIdentifier": {"stale-draft"}, "description": {"Stale draft"}, "expectedSettings": {expectedSales}},
			handlertest.WithPathValue("groupId", "4"))

		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="group-error">`)
		assert.Contains(t, out, `As configurações deste grupo mudaram depois de serem carregadas.`)
		assert.Contains(t, out, `admins-only`)
		assert.NotContains(t, out, `name="expectedSettings"`)
		assert.NotContains(t, out, `<form`)
		assert.NotContains(t, out, `stale-draft`)
	})

	t.Run("malformed expectedSettings refuses locally without calling UpdateGroup and renders fresh baseline", func(t *testing.T) {
		apiClient := &groupSettingsRefusalAPI{stored: sales}
		out := serveRefusal(t,
			admingrouphandlers.HandleSettingsPost(render.New(web.TemplateFS(), web.StaticFS()), nil, apiClient, nil, "https://console.example"),
			"/admin/groups/4/settings",
			url.Values{"groupIdentifier": {"stale-draft"}, "description": {"Stale draft"}, "expectedSettings": {"not-valid-base64!"}},
			handlertest.WithPathValue("groupId", "4"))

		assert.Zero(t, apiClient.updateCalls)
		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="group-error">`)
		assert.Contains(t, out, `Esta página está desatualizada ou incompleta.`)
		assert.Contains(t, out, `<input type="hidden" name="expectedSettings" value="`+expectedSales+`">`)
		assert.NotContains(t, out, `stale-draft`)
		assert.NotContains(t, out, `Stale draft`)
	})
}

func TestRender_AdminGroupSettings_MultilineDescription(t *testing.T) {
	renderer := render.New(web.TemplateFS(), web.StaticFS())
	store := newRenderSessionStore(t)

	t.Run("GET always uses three-row textarea for empty, single-line and multiline descriptions", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			storedDesc string
		}{
			{"empty", ""},
			{"single line", "Sales"},
			{"internal LF", "Sales\nSupport"},
			{"internal CRLF", "Sales\r\nSupport"},
			{"internal lone CR", "Sales\rSupport"},
			{"leading blank line", "\nSales\nSupport"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				stored := &api.GroupResponse{ID: 4, GroupIdentifier: "sales", Description: tc.storedDesc}
				apiClient := &groupSettingsRefusalAPI{stored: stored}
				out := servePage(t,
					admingrouphandlers.HandleSettingsGet(renderer, store, apiClient),
					http.MethodGet, "/admin/groups/4/settings",
					handlertest.WithPathValue("groupId", "4"),
				)
				assert.Contains(t, out, `<input type="hidden" name="expectedSettings" value="`+encodedExpectedGroupSettings(t, stored)+`">`)
				assert.Contains(t, out, `<label class="field-label" for="description">`)
				assert.Contains(t, out, `id="descriptionHint"`)
				assert.Equal(t, 1, strings.Count(out, `id="description"`))
				assert.Regexp(t, `<textarea class="control" id="description" name="description" rows="3"[^>]* aria-describedby="descriptionHint">\n`+regexp.QuoteMeta(tc.storedDesc)+`</textarea>`, out)
				assert.NotRegexp(t, `<input [^>]*id="description"`, out)
			})
		}
	})

	t.Run("over-limit refusal normalizes sent and rendered draft to LF", func(t *testing.T) {
		overLimitCRLF := strings.Repeat("a", 99) + "\r\nb"
		overLimitLF := strings.Repeat("a", 99) + "\nb"
		stored := &api.GroupResponse{ID: 4, GroupIdentifier: "sales", Description: "Sales\nSupport"}
		apiClient := &groupSettingsRefusalAPI{
			stored: stored,
			err: &apiclient.APIError{
				Code: i18n.ErrCodeGroupDescriptionTooLong, Message: "The description cannot exceed a maximum length of 100 characters.", StatusCode: http.StatusBadRequest,
			},
		}
		out := serveRefusal(t,
			admingrouphandlers.HandleSettingsPost(renderer, nil, apiClient, nil, "https://console.example"),
			"/admin/groups/4/settings",
			url.Values{"groupIdentifier": {"sales"}, "description": {overLimitCRLF}, "expectedSettings": {encodedExpectedGroupSettings(t, stored)}},
			handlertest.WithPathValue("groupId", "4"),
		)
		require.NotNil(t, apiClient.gotReq)
		assert.Equal(t, overLimitLF, apiClient.gotReq.Description)
		assert.Regexp(t, `<textarea class="control" id="description" name="description" rows="3"[^>]* aria-describedby="description-error descriptionHint" aria-invalid="true" autofocus>\n`+regexp.QuoteMeta(overLimitLF)+`</textarea>\s*<p class="field-error" id="description-error">The description cannot exceed a maximum length of 100 characters\.</p>\s*<p class="field-hint" id="descriptionHint">`, out)
		assert.NotRegexp(t, `<input [^>]*id="description"`, out)
	})
}

// ---- Groups > Delete ----

type groupDeleteRefusalAPI struct {
	stored  *api.GroupResponse
	err     error
	deleted bool
}

func (a *groupDeleteRefusalAPI) GetGroup(_ context.Context, _ string, _ int64) (*api.GetGroupResponse, error) {
	return &api.GetGroupResponse{Group: *a.stored, CallerCan: api.GroupCallerCanResponse{Change: true, ChangeHoldings: true, Delete: true}}, nil
}

func (a *groupDeleteRefusalAPI) DeleteGroup(_ context.Context, _ string, _ int64) error {
	if a.err != nil {
		return a.err
	}
	a.deleted = true
	return nil
}

// Deleting a group is a one-field confirmation form that attributes every refusal, including an API
// 409 LAST_ADMINISTRATOR refusal, to #groupIdentifier directly under the field with no top notice
// (#845).
func TestRender_AdminGroupDelete_Refusals(t *testing.T) {
	const rawDesc = "Admins\n\nPrimary & <ops>\r\nBackup\rAudit"
	const parsedDesc = "Admins\n\nPrimary & <ops>\nBackup\nAudit"
	admins := &api.GroupResponse{ID: 2, GroupIdentifier: "admins", Description: rawDesc, MemberCount: 1}

	for _, tc := range []struct {
		name  string
		typed string
		err   error
		want  string
	}{
		{"empty identifier", "", nil, "Digite o identificador do grupo para confirmar."},
		{"wrong identifier", "other", nil, "Este não é o identificador deste grupo. Digite-o como aparece acima."},
		{"API refusal attributed to the one field", "admins", &apiclient.APIError{
			Code: "LAST_ADMINISTRATOR", Message: "Não é possível excluir o último administrador.", StatusCode: http.StatusConflict,
		}, "Não é possível excluir o último administrador."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			apiClient := &groupDeleteRefusalAPI{stored: admins, err: tc.err}
			out := serveRefusal(t,
				admingrouphandlers.HandleDeletePost(render.New(web.TemplateFS(), web.StaticFS()), apiClient, nil, "https://console.example"),
				"/admin/groups/2/delete", url.Values{"groupIdentifier": {tc.typed}}, handlertest.WithPathValue("groupId", "2"))

			assert.False(t, apiClient.deleted)
			assertDetailListMultilineDescriptionBDI(t, out, "Descrição", parsedDesc)
			assert.NotContains(t, out, `id="delete-error"`)
			assert.NotContains(t, out, `notice-danger`)
			assert.Regexp(t, `<input [^>]*id="groupIdentifier"[^>]* autofocus aria-invalid="true" aria-describedby="groupIdentifier-error">\s*<p class="field-error" id="groupIdentifier-error">`+tc.want+`</p>`, out)
			assert.Equal(t, 1, strings.Count(out, tc.want))
			assert.Equal(t, 1, strings.Count(out, `autofocus`))
		})
	}
}

// ---- Groups > Attributes Add & Edit ----

type groupAttributesAddRefusalAPI struct {
	group *api.GroupResponse
	err   error
}

func (a *groupAttributesAddRefusalAPI) GetGroup(_ context.Context, _ string, _ int64) (*api.GetGroupResponse, error) {
	return &api.GetGroupResponse{Group: *a.group, CallerCan: api.GroupCallerCanResponse{Change: true}}, nil
}

func (a *groupAttributesAddRefusalAPI) CreateGroupAttribute(_ context.Context, _ string, _ *api.CreateGroupAttributeRequest) (*api.GroupAttributeResponse, error) {
	return nil, a.err
}

type groupAttributesEditRefusalAPI struct {
	group *api.GroupResponse
	attr  *api.GroupAttributeResponse
	err   error
}

func (a *groupAttributesEditRefusalAPI) GetGroup(_ context.Context, _ string, _ int64) (*api.GetGroupResponse, error) {
	return &api.GetGroupResponse{Group: *a.group, CallerCan: api.GroupCallerCanResponse{Change: true}}, nil
}

func (a *groupAttributesEditRefusalAPI) GetGroupAttributeByID(_ context.Context, _ string, _ int64) (*api.GroupAttributeResponse, error) {
	attr := *a.attr
	return &attr, nil
}

func (a *groupAttributesEditRefusalAPI) UpdateGroupAttribute(_ context.Context, _ string, _ int64, _ *api.UpdateGroupAttributeRequest) (*api.GroupAttributeResponse, error) {
	return nil, a.err
}

// Both group attribute forms (add and edit) draw a refusal about attributeKey or attributeValue
// directly under that field before its help, with no top notice; a refusal naming no field stays in
// #attribute-error and leaves focus on attributeKey (#845).
func TestRender_AdminGroupAttributes_RefusedFieldsAndNoField(t *testing.T) {
	group := &api.GroupResponse{ID: 4, GroupIdentifier: "sales"}
	storedAttr := &api.GroupAttributeResponse{ID: 9, Key: "department", Value: "Sales", GroupID: 4}

	forms := []struct {
		name string
		post func(t *testing.T, err error, form url.Values) string
	}{
		{
			name: "add",
			post: func(t *testing.T, err error, form url.Values) string {
				t.Helper()
				return serveRefusal(t,
					admingrouphandlers.HandleAttributesAddPost(render.New(web.TemplateFS(), web.StaticFS()),
						&groupAttributesAddRefusalAPI{group: group, err: err}, nil, ""),
					"/admin/groups/4/attributes/add", form, handlertest.WithPathValue("groupId", "4"))
			},
		},
		{
			name: "edit",
			post: func(t *testing.T, err error, form url.Values) string {
				t.Helper()
				return serveRefusal(t,
					admingrouphandlers.HandleAttributesEditPost(render.New(web.TemplateFS(), web.StaticFS()),
						&groupAttributesEditRefusalAPI{group: group, attr: storedAttr, err: err}, nil, ""),
					"/admin/groups/4/attributes/9/edit", form,
					handlertest.WithPathValue("groupId", "4"), handlertest.WithPathValue("attributeId", "9"))
			},
		},
	}

	for _, f := range forms {
		t.Run(f.name+"/key refused", func(t *testing.T) {
			out := f.post(t, &apiclient.APIError{
				Code: i18n.ErrCodeIdentifierInvalidFormat, Message: "Invalid identifier format.", StatusCode: http.StatusBadRequest,
			}, url.Values{"attributeKey": {"not valid"}, "attributeValue": {"Sales"}})

			assert.NotContains(t, out, `id="attribute-error"`)
			assert.NotContains(t, out, `notice-danger`)
			assert.Regexp(t, `<input [^>]*id="attributeKey"[^>]* aria-describedby="attributeKey-error attributeKeyHint" aria-invalid="true" autofocus>\s*<p class="field-error" id="attributeKey-error">Invalid identifier format\.</p>\s*<p class="field-hint" id="attributeKeyHint">`, out)
			assert.Equal(t, 1, strings.Count(out, "Invalid identifier format."))
			assert.Equal(t, 1, strings.Count(out, `autofocus`))
		})

		t.Run(f.name+"/value refused", func(t *testing.T) {
			out := f.post(t, &apiclient.APIError{
				Code: i18n.ErrCodeAttributeValueAngleBrackets, Message: "The attribute value cannot contain the characters < or >.", StatusCode: http.StatusBadRequest,
			}, url.Values{"attributeKey": {"department"}, "attributeValue": {"<b>x</b>"}})

			assert.NotContains(t, out, `id="attribute-error"`)
			assert.NotContains(t, out, `notice-danger`)
			assert.Regexp(t, `<input [^>]*id="attributeValue"[^>]* aria-describedby="attributeValue-error attributeValueHint" aria-invalid="true" autofocus>\s*<p class="field-error" id="attributeValue-error">The attribute value cannot contain the characters &lt; or &gt;\.</p>\s*<p class="field-hint" id="attributeValueHint">`, out)
			assert.NotContains(t, inputRe("attributeKey").FindString(out), `autofocus`)
			assert.Equal(t, 1, strings.Count(out, "The attribute value cannot contain the characters &lt; or &gt;."))
			assert.Equal(t, 1, strings.Count(out, `autofocus`))
		})

		t.Run(f.name+"/no field", func(t *testing.T) {
			out := f.post(t, refusedSave("Erro geral."), url.Values{"attributeKey": {"department"}, "attributeValue": {"Sales"}})

			assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="attribute-error">`)
			assert.Contains(t, out, `<p>Erro geral.</p>`)
			assert.NotContains(t, out, `class="field-error"`)
			assert.NotContains(t, out, `aria-invalid="true"`)
			assert.Contains(t, inputRe("attributeKey").FindString(out), `autofocus`)
			assert.Equal(t, 1, strings.Count(out, `autofocus`))
		})
	}
}

// ---- Groups > Permissions ----

// The group permissions picker draws its script's message directly under the control row inside
// the Permission .field, before the description hint, and names the message first in
// aria-describedby (#845 decision 4).
func TestRender_AdminGroupsPermissions_ErrorUnderControlRowBeforeHelp(t *testing.T) {
	out := renderMenuPage(t, "/admin_groups_permissions.html", map[string]interface{}{
		"group": struct {
			GroupID         int64
			GroupIdentifier string
		}{GroupID: 5, GroupIdentifier: "admins"},
		"callerCan":         api.GroupCallerCanResponse{Change: true, ChangeHoldings: true},
		"granted":           nil,
		"resources":         []render.Choice{},
		"savedSuccessfully": false,
	})

	assert.Regexp(t, `<select class="control" id="permissionsSelect" disabled data-permission-select aria-describedby="permissionsSelect-error permissionsSelect-description">`, out)
	assert.Regexp(t, `<button class="button" type="button" id="grantPermissionBtn"[^>]*>[^<]*</button>\s*</div>\s*<p class="field-error" id="permissionsSelect-error" data-permission-error hidden></p>\s*<p class="field-hint" id="permissionsSelect-description" data-choice-description-for="permissionsSelect" aria-live="polite"></p>\s*</div>`, out)
	assert.NotContains(t, out, `field-error -mt-3`)
	require.Contains(t, out, `id="permissionsSelect-error"`)
	assertBuiltInPermissionHelpBlock(t, out, "pt-BR")
}
