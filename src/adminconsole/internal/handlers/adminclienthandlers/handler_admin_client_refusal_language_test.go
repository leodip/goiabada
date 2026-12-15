package adminclienthandlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"

	"github.com/leodip/goiabada/adminconsole/internal/handlers/mocks"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/core/api"
)

// refusingClientAPIClient answers the reads the client pages make before they refuse a form, and
// panics on every write: each refusal below happens before the console calls the API to change
// anything.
type refusingClientAPIClient struct {
	// isSystemLevel answers the client as the admin console's own.
	isSystemLevel bool
}

func (c *refusingClientAPIClient) GetClientPermissions(_ context.Context, _ string, clientID int64) (*api.ClientResponse, []api.PermissionResponse, error) {
	return &api.ClientResponse{ID: clientID, ClientIdentifier: "billing-app", IsSystemLevelClient: c.isSystemLevel}, nil, nil
}

func (c *refusingClientAPIClient) GetClient(_ context.Context, _ string, clientID int64) (*api.GetClientResponse, error) {
	return &api.GetClientResponse{
		Client:         api.ClientResponse{ID: clientID, ClientIdentifier: "billing-app", IsSystemLevelClient: c.isSystemLevel},
		GlobalSettings: api.ClientGlobalSettingsResponse{TokenExpirationInSeconds: 300},
		CallerCan: api.ClientCallerCanResponse{
			Change:              true,
			ReadOrReplaceSecret: true,
		},
	}, nil
}

// GetClientSecret answers the stored secret, which a refused Authentication tab is drawn with.
func (*refusingClientAPIClient) GetClientSecret(context.Context, string, int64) (string, error) {
	return "the-stored-secret", nil
}

func (*refusingClientAPIClient) UpdateClientAuthentication(context.Context, string, int64, *api.UpdateClientAuthenticationRequest) (*api.ClientResponse, error) {
	panic("unexpected call to UpdateClientAuthentication")
}

func (*refusingClientAPIClient) DeleteClient(context.Context, string, int64) error {
	panic("unexpected call to DeleteClient")
}

func (*refusingClientAPIClient) CreateClient(context.Context, string, *api.CreateClientRequest) (*api.ClientResponse, error) {
	panic("unexpected call to CreateClient")
}

// GetSettingsTokens answers the global token settings, which the refused tokens tab names.
func (*refusingClientAPIClient) GetSettingsTokens(context.Context, string) (*api.SettingsTokensResponse, error) {
	return &api.SettingsTokensResponse{TokenExpirationInSeconds: 300}, nil
}

func (*refusingClientAPIClient) UpdateClientTokens(context.Context, string, int64, *api.UpdateClientTokensRequest) (*api.ClientResponse, error) {
	panic("unexpected call to UpdateClientTokens")
}

func (*refusingClientAPIClient) UpdateClientDPoP(context.Context, string, int64, *api.UpdateClientDPoPRequest) (*api.ClientResponse, error) {
	panic("unexpected call to UpdateClientDPoP")
}

// The client pages' refusals are the console's own sentences, and they come from the catalog in the
// language the page is rendered in: English with no language on the request, word for word what
// they said before, and Portuguese under pt-BR (#559 decision 4).
func TestAdminClientPages_RefuseInThePagesLanguage(t *testing.T) {
	routed := handlertest.WithPathValue("clientId", "3")
	validTokens := url.Values{
		"tokenExpirationInSeconds":                {"300"},
		"refreshTokenOfflineIdleTimeoutInSeconds": {"3600"},
		"refreshTokenOfflineMaxLifetimeInSeconds": {"86400"},
	}
	tokensWith := func(field, value string) url.Values {
		form := url.Values{}
		for k, v := range validTokens {
			form[k] = v
		}
		form.Set(field, value)
		return form
	}

	testCases := []struct {
		name       string
		template   string
		handler    func(httpHelper *handlersmocks.HTTPHelper) http.HandlerFunc
		target     string
		form       url.Values
		english    string
		portuguese string
	}{
		{
			name:     "a new client with no identifier",
			template: "/admin_clients_new.html",
			handler: func(h *handlersmocks.HTTPHelper) http.HandlerFunc {
				return HandleNewPost(h, &refusingClientAPIClient{}, nil, consoleBaseURL)
			},
			target:     "/admin/clients/new",
			form:       url.Values{"clientIdentifier": {"  "}},
			english:    "Client identifier is required.",
			portuguese: "O identificador do cliente é obrigatório.",
		},
		{
			name:     "a delete of the admin console's own client",
			template: "/admin_clients_delete.html",
			handler: func(h *handlersmocks.HTTPHelper) http.HandlerFunc {
				return HandleDeletePost(h, &refusingClientAPIClient{isSystemLevel: true}, nil, consoleBaseURL)
			},
			target:     "/admin/clients/3/delete",
			form:       url.Values{"clientIdentifier": {"billing-app"}},
			english:    "This is the admin console's own client, so it can't be deleted.",
			portuguese: "Este é o cliente do próprio console de administração, então não pode ser excluído.",
		},
		{
			name:     "a delete with no identifier",
			template: "/admin_clients_delete.html",
			handler: func(h *handlersmocks.HTTPHelper) http.HandlerFunc {
				return HandleDeletePost(h, &refusingClientAPIClient{}, nil, consoleBaseURL)
			},
			target:     "/admin/clients/3/delete",
			form:       url.Values{"clientIdentifier": {""}},
			english:    "Client identifier is required.",
			portuguese: "O identificador do cliente é obrigatório.",
		},
		{
			name:     "a delete naming another client",
			template: "/admin_clients_delete.html",
			handler: func(h *handlersmocks.HTTPHelper) http.HandlerFunc {
				return HandleDeletePost(h, &refusingClientAPIClient{}, nil, consoleBaseURL)
			},
			target:     "/admin/clients/3/delete",
			form:       url.Values{"clientIdentifier": {"shipping-app"}},
			english:    "That isn't this client's identifier. Type it as shown above.",
			portuguese: "Esse não é o identificador deste cliente. Digite-o como aparece acima.",
		},
		{
			name:     "an authentication save with no client type",
			template: "/admin_clients_authentication.html",
			handler: func(h *handlersmocks.HTTPHelper) http.HandlerFunc {
				return HandleAuthenticationPost(h, newTestSessionStore(), &refusingClientAPIClient{}, nil, consoleBaseURL)
			},
			target:     "/admin/clients/3/authentication",
			form:       url.Values{"clientSecret": {"a-new-secret"}},
			english:    "Choose the client type: public or confidential.",
			portuguese: "Escolha o tipo de cliente: público ou confidencial.", //nolint:misspell // the pt-BR catalog's text: "confidencial" is Portuguese, not a misspelling of "confidential"
		},
		{
			name:     "an authentication save with a client type that is neither",
			template: "/admin_clients_authentication.html",
			handler: func(h *handlersmocks.HTTPHelper) http.HandlerFunc {
				return HandleAuthenticationPost(h, newTestSessionStore(), &refusingClientAPIClient{}, nil, consoleBaseURL)
			},
			target:     "/admin/clients/3/authentication",
			form:       url.Values{"publicConfidential": {"Public"}, "clientSecret": {"a-new-secret"}},
			english:    "Choose the client type: public or confidential.",
			portuguese: "Escolha o tipo de cliente: público ou confidencial.", //nolint:misspell // the pt-BR catalog's text: "confidencial" is Portuguese, not a misspelling of "confidential"
		},
		{
			name:     "a token expiration that is not a number",
			template: "/admin_clients_tokens.html",
			handler: func(h *handlersmocks.HTTPHelper) http.HandlerFunc {
				return HandleTokensPost(h, nil, &refusingClientAPIClient{}, nil, consoleBaseURL)
			},
			target:     "/admin/clients/3/tokens",
			form:       tokensWith("tokenExpirationInSeconds", "soon"),
			english:    "Enter the token lifetime as a whole number of seconds using digits 0 to 9.",
			portuguese: "Informe a duração do token como um número inteiro de segundos usando os dígitos de 0 a 9.",
		},
		{
			name:     "an offline idle timeout that is not a number",
			template: "/admin_clients_tokens.html",
			handler: func(h *handlersmocks.HTTPHelper) http.HandlerFunc {
				return HandleTokensPost(h, nil, &refusingClientAPIClient{}, nil, consoleBaseURL)
			},
			target:     "/admin/clients/3/tokens",
			form:       tokensWith("refreshTokenOfflineIdleTimeoutInSeconds", "soon"),
			english:    "Enter the offline idle timeout as a whole number of seconds using digits 0 to 9.",
			portuguese: "Informe o tempo ocioso offline como um número inteiro de segundos usando os dígitos de 0 a 9.",
		},
		{
			name:     "an offline max lifetime that is not a number",
			template: "/admin_clients_tokens.html",
			handler: func(h *handlersmocks.HTTPHelper) http.HandlerFunc {
				return HandleTokensPost(h, nil, &refusingClientAPIClient{}, nil, consoleBaseURL)
			},
			target:     "/admin/clients/3/tokens",
			form:       tokensWith("refreshTokenOfflineMaxLifetimeInSeconds", "soon"),
			english:    "Enter the offline maximum lifetime as a whole number of seconds using digits 0 to 9.",
			portuguese: "Informe a duração máxima offline como um número inteiro de segundos usando os dígitos de 0 a 9.",
		},
	}

	for _, testCase := range testCases {
		for _, language := range []struct{ name, tag, want string }{
			{"with no language", "", testCase.english},
			{"in pt-BR", "pt-BR", testCase.portuguese},
		} {
			t.Run(testCase.name+" "+language.name, func(t *testing.T) {
				httpHelper := handlersmocks.NewHTTPHelper(t)
				handlertest.RefuseInternalServerError(t, httpHelper)
				handlertest.ExpectRender(httpHelper, mock.Anything, testCase.template).Once()

				req := handlertest.Request(http.MethodPost, testCase.target,
					handlertest.WithAccessToken(), routed, handlertest.WithLocale(language.tag),
					handlertest.WithForm(testCase.form))
				testCase.handler(httpHelper).ServeHTTP(httptest.NewRecorder(), req)

				assert.Equal(t, language.want, handlertest.Bind(t, httpHelper)["error"])
			})
		}
	}
}
