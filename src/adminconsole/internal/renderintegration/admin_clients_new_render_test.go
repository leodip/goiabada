package renderintegration

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminclienthandlers"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	web "github.com/leodip/goiabada/adminconsole/web"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type newClientTabAPI struct {
	err error
}

func (a *newClientTabAPI) CreateClient(_ context.Context, _ string, _ *api.CreateClientRequest) (*api.ClientResponse, error) {
	return nil, a.err
}

func postNewClient(t *testing.T, apiClient *newClientTabAPI, form url.Values) string {
	t.Helper()
	req := handlertest.Request(http.MethodPost, "/admin/clients/new",
		handlertest.WithAccessToken(),
		handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test"}),
		handlertest.WithForm(form))
	req = req.WithContext(i18n.WithLocale(req.Context(), true, "pt-BR"))
	rec := httptest.NewRecorder()

	adminclienthandlers.HandleNewPost(render.New(web.TemplateFS(), web.StaticFS()), apiClient, nil, "https://console.example").
		ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code, "the refused form is drawn again, not redirected: %s", rec.Body.String())
	return rec.Body.String()
}

// A refusal about a field on New client draws its message directly under that field and before its
// help, names the message first in aria-describedby, marks the field invalid and focuses it, with
// no top notice; a refusal naming no field keeps #client-error at the top, marks nothing invalid
// and leaves focus on the identifier (#845).
func TestRender_AdminClientNew_RefusedFieldsAndNoField(t *testing.T) {
	t.Run("blank identifier", func(t *testing.T) {
		out := postNewClient(t, &newClientTabAPI{}, url.Values{
			"clientIdentifier": {""},
			"displayName":      {"Portal"},
		})

		assert.NotContains(t, out, `id="client-error"`)
		assert.NotContains(t, out, `notice-danger`)
		assert.Regexp(t, `<input [^>]*id="clientIdentifier"[^>]* aria-describedby="clientIdentifier-error clientIdentifierHint" aria-invalid="true" autofocus>\s*<p class="field-error" id="clientIdentifier-error">O identificador do cliente é obrigatório\.</p>\s*<p class="field-hint" id="clientIdentifierHint">`, out)
		assert.Equal(t, 1, strings.Count(out, "O identificador do cliente é obrigatório."))
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	t.Run("identifier in use", func(t *testing.T) {
		apiClient := &newClientTabAPI{
			err: &apiclient.APIError{Code: i18n.ErrCodeClientIdentifierInUse, Message: "The client identifier is already in use.", StatusCode: http.StatusBadRequest},
		}
		out := postNewClient(t, apiClient, url.Values{
			"clientIdentifier": {"portal"},
			"displayName":      {"Portal"},
		})

		assert.NotContains(t, out, `id="client-error"`)
		assert.NotContains(t, out, `notice-danger`)
		assert.Regexp(t, `<input [^>]*id="clientIdentifier"[^>]* aria-describedby="clientIdentifier-error clientIdentifierHint" aria-invalid="true" autofocus>\s*<p class="field-error" id="clientIdentifier-error">The client identifier is already in use\.</p>\s*<p class="field-hint" id="clientIdentifierHint">`, out)
		assert.Equal(t, 1, strings.Count(out, "The client identifier is already in use."))
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	t.Run("displayName refused", func(t *testing.T) {
		apiClient := &newClientTabAPI{
			err: &apiclient.APIError{Code: i18n.ErrCodeClientDisplayNameTooLong, Message: "The display name is too long.", StatusCode: http.StatusBadRequest},
		}
		out := postNewClient(t, apiClient, url.Values{
			"clientIdentifier": {"portal"},
			"displayName":      {"Too long"},
		})

		assert.NotContains(t, out, `id="client-error"`)
		assert.NotContains(t, out, `notice-danger`)
		assert.Regexp(t, `<input [^>]*id="displayName"[^>]* aria-describedby="displayName-error displayNameHint" aria-invalid="true" autofocus>\s*<p class="field-error" id="displayName-error">The display name is too long\.</p>\s*<p class="field-hint" id="displayNameHint">`, out)
		assert.NotContains(t, identifierInputRe.FindString(out), `autofocus`, "focus moves to the refused displayName")
		assert.Equal(t, 1, strings.Count(out, "The display name is too long."))
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	t.Run("no field", func(t *testing.T) {
		apiClient := &newClientTabAPI{
			err: &apiclient.APIError{Code: "VALIDATION_ERROR", Message: "Erro geral.", StatusCode: http.StatusBadRequest},
		}
		out := postNewClient(t, apiClient, url.Values{
			"clientIdentifier": {"portal"},
			"displayName":      {"Portal"},
		})

		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="client-error">`)
		assert.Contains(t, out, `<p>Erro geral.</p>`)
		assert.NotContains(t, out, `class="field-error"`)
		assert.NotContains(t, out, `aria-invalid="true"`)
		assert.True(t, hasAttr(identifierInputRe.FindString(out), "autofocus"), "focus stays on clientIdentifier when no field is named")
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})
}

func TestRender_AdminClientNew_CheckboxRowsNameOnlyTheirVisibleLabels(t *testing.T) {
	t.Run("initial form", func(t *testing.T) {
		req := handlertest.Request(http.MethodGet, "/admin/clients/new",
			handlertest.WithAccessToken(),
			handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test"}))
		req = req.WithContext(i18n.WithLocale(req.Context(), true, "en"))
		rec := httptest.NewRecorder()

		adminclienthandlers.HandleNewGet(render.New(web.TemplateFS(), web.StaticFS())).ServeHTTP(rec, req)
		require.Equal(t, http.StatusOK, rec.Code)
		out := rec.Body.String()

		assertCheckRow(t, out, checkRowWant{
			inputID:   "authorizationCodeEnabled",
			name:      "authorizationCodeEnabled",
			checked:   true,
			labelID:   "authorizationCodeEnabledLabel",
			labelText: "Authorization code with PKCE",
			describedBy: []checkRowDescription{{
				id:    "authorizationCodeHint",
				class: "field-hint",
				text:  "Signs users in, from a web, single-page or mobile app.",
			}},
		})
		assertCheckRow(t, out, checkRowWant{
			inputID:   "clientCredentialsEnabled",
			name:      "clientCredentialsEnabled",
			checked:   false,
			labelID:   "clientCredentialsEnabledLabel",
			labelText: "Client credentials",
			describedBy: []checkRowDescription{{
				id:    "clientCredentialsHint",
				class: "field-hint",
				text:  "For machine-to-machine calls, such as a backend service calling an API as itself with no user signed in.",
			}},
		})
		assert.Contains(t, out, `<input type="hidden" name="allowRememberedBrowserPresent" value="1">`)
		assertCheckRow(t, out, checkRowWant{
			inputID:   "allowRememberedBrowser",
			name:      "allowRememberedBrowser",
			checked:   true,
			labelID:   "allowRememberedBrowserLabel",
			labelText: "Allow remembering a browser",
			describedBy: []checkRowDescription{
				{
					id:    "allowRememberedBrowserHint",
					class: "field-hint",
					text:  "If remembered browsers are enabled in global settings, and this client uses the authorization code flow with Level 2 optional two-factor authentication, eligible users can choose to remember their browser over HTTPS. You can change this later on the client's Settings tab.",
				},
				{
					id:    "allowRememberedBrowserSecurityWarning",
					class: "field-hint",
					text:  "A password plus a copied cookie can skip the one-time code in participating clients, so an enrolled user can get a token without entering a new code. An external API that checks only optional ACR and authentication age will accept it. Turn off client participation to prevent this exception for a client, or choose Level 3 to require two-factor authentication.",
				},
			},
		})
	})

	t.Run("refused submission preserves submitted checkbox state", func(t *testing.T) {
		req := handlertest.Request(http.MethodPost, "/admin/clients/new",
			handlertest.WithAccessToken(),
			handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test"}),
			handlertest.WithForm(url.Values{
				"clientIdentifier":              {""},
				"clientCredentialsEnabled":      {"on"},
				"allowRememberedBrowserPresent": {"1"},
			}))
		req = req.WithContext(i18n.WithLocale(req.Context(), true, "en"))
		rec := httptest.NewRecorder()

		adminclienthandlers.HandleNewPost(render.New(web.TemplateFS(), web.StaticFS()), &newClientTabAPI{}, nil, "https://console.example").
			ServeHTTP(rec, req)
		require.Equal(t, http.StatusOK, rec.Code)
		out := rec.Body.String()

		assertCheckRow(t, out, checkRowWant{
			inputID:   "authorizationCodeEnabled",
			name:      "authorizationCodeEnabled",
			checked:   false,
			labelID:   "authorizationCodeEnabledLabel",
			labelText: "Authorization code with PKCE",
			describedBy: []checkRowDescription{{
				id:    "authorizationCodeHint",
				class: "field-hint",
				text:  "Signs users in, from a web, single-page or mobile app.",
			}},
		})
		assertCheckRow(t, out, checkRowWant{
			inputID:   "clientCredentialsEnabled",
			name:      "clientCredentialsEnabled",
			checked:   true,
			labelID:   "clientCredentialsEnabledLabel",
			labelText: "Client credentials",
			describedBy: []checkRowDescription{{
				id:    "clientCredentialsHint",
				class: "field-hint",
				text:  "For machine-to-machine calls, such as a backend service calling an API as itself with no user signed in.",
			}},
		})
		assertCheckRow(t, out, checkRowWant{
			inputID:   "allowRememberedBrowser",
			name:      "allowRememberedBrowser",
			checked:   false,
			labelID:   "allowRememberedBrowserLabel",
			labelText: "Allow remembering a browser",
			describedBy: []checkRowDescription{
				{
					id:    "allowRememberedBrowserHint",
					class: "field-hint",
					text:  "If remembered browsers are enabled in global settings, and this client uses the authorization code flow with Level 2 optional two-factor authentication, eligible users can choose to remember their browser over HTTPS. You can change this later on the client's Settings tab.",
				},
				{
					id:    "allowRememberedBrowserSecurityWarning",
					class: "field-hint",
					text:  "A password plus a copied cookie can skip the one-time code in participating clients, so an enrolled user can get a token without entering a new code. An external API that checks only optional ACR and authentication age will accept it. Turn off client participation to prevent this exception for a client, or choose Level 3 to require two-factor authentication.",
				},
			},
		})
	})
}
