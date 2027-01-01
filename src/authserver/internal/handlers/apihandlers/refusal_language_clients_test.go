package apihandlers

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/mock"

	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/inputvalidation"
)

// The refusals of clients, their redirect URIs, web origins, permissions, tokens and
// administrative scopes, served once with no language and once in pt-BR through
// assertRefusalLanguages (#559 decisions 1 and 2). The missing or malformed ids, the body that does
// not parse and the missing expectedRedirectURIs, expectedWebOrigins and expectedPermissionIds are
// an integrator's, and stay English. The logo's refusals were already catalog keys. Every other
// refusal answers its catalog key as its error_code, which the console reads the field off (#617).

// clientRefusalRequest is a request to one client endpoint, for the client with id 7, under a manage
// token and the settings the redirect URIs' flow gate reads.
func clientRefusalRequest(method, target, body, acceptLanguage string) *http.Request {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	r = r.WithContext(reqctx.WithSettings(r.Context(), &record.Settings{}))
	r = setTokenContextWithClaims(r, map[string]interface{}{"scope": "authserver:manage"})
	return inRequestLanguage(withPathValue(r, "id", "7"), acceptLanguage)
}

// serveClient answers one request to the handler built over a database holding stored as client 7,
// and expecting what expect registers.
func serveClient(method, target, body string, stored *record.Client, expect func(database *datamocks.Database),
	handler func(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) http.Handler,
) func(*testing.T, string) *httptest.ResponseRecorder {
	return func(t *testing.T, acceptLanguage string) *httptest.ResponseRecorder {
		database := datamocks.NewDatabase(t)
		if stored != nil {
			database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(stored, nil).Once()
		}
		if expect != nil {
			expect(database)
		}
		rr := httptest.NewRecorder()
		handler(database, handlersmocks.NewAuditLogger(t)).ServeHTTP(rr, clientRefusalRequest(method, target, body, acceptLanguage))
		return rr
	}
}

// TestClientRefusals_AreInTheRequestsLanguage covers creating, updating, deleting a client, its
// authentication and its administrative scopes.
func TestClientRefusals_AreInTheRequestsLanguage(t *testing.T) {
	stored := func() *record.Client {
		return &record.Client{ID: 7, ClientIdentifier: "a-client", AuthorizationCodeEnabled: true}
	}
	create := func(body string, expect func(database *datamocks.Database)) func(*testing.T, string) *httptest.ResponseRecorder {
		return serveClient(http.MethodPost, "/api/v1/admin/clients", body, nil, expect,
			func(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) http.Handler {
				return HandleClientCreatePost(database, inputvalidation.NewIdentifierValidator(), auditLogger, nil)
			})
	}
	update := func(client *record.Client, body string, expect func(database *datamocks.Database)) func(*testing.T, string) *httptest.ResponseRecorder {
		return serveClient(http.MethodPut, "/api/v1/admin/clients/7", withExpectedClientSettingsJSON(body, client), client, expect,
			func(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) http.Handler {
				return HandleClientUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger)
			})
	}
	identifierHeldBy := func(identifier string, holder *record.Client) func(database *datamocks.Database) {
		return func(database *datamocks.Database) {
			database.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), identifier).Return(holder, nil).Once()
		}
	}
	// renameChecked registers the settings save's transaction up to its checks of a changed
	// identifier, which it makes under the client's row, on that transaction (#710 decision 4).
	renameChecked := func(lookups func(database *datamocks.Database)) func(database *datamocks.Database) {
		return func(database *datamocks.Database) {
			datamocks.ExpectRunInTransaction(database, clientUpdateTx)
			expectAdministratorsLock(database, clientUpdateTx)
			database.On("AcquireClientRow", mock.Anything, clientUpdateTx, int64(7)).Return(nil).Once()
			database.On("GetClientByID", mock.Anything, clientUpdateTx, int64(7)).Return(stored(), nil).Once()
			lookups(database)
		}
	}
	long := func(n int) string { return strings.Repeat("a", n) }

	assertRefusalLanguages(t, []refusalCase{
		{
			name: "update when client settings changed concurrently",
			serve: update(stored(), `{"clientIdentifier":"a-client","description":"updated"}`, func(database *datamocks.Database) {
				datamocks.ExpectRunInTransaction(database, clientUpdateTx)
				expectAdministratorsLock(database, clientUpdateTx)
				database.On("AcquireClientRow", mock.Anything, clientUpdateTx, int64(7)).Return(nil).Once()
				changed := stored()
				changed.Description = "changed meanwhile"
				database.On("GetClientByID", mock.Anything, clientUpdateTx, int64(7)).Return(changed, nil).Once()
			}),
			status:     http.StatusConflict,
			code:       "CONCURRENT_UPDATE",
			english:    "This client's settings changed after they were loaded. Nothing was saved: read the client again, review it and try again.",
			portuguese: "As configurações deste cliente mudaram depois de serem carregadas. Nada foi salvo: leia o cliente novamente, revise e tente novamente.",
		},
		{
			name:       "create with no identifier",
			serve:      create(`{"clientIdentifier":" "}`, nil),
			status:     http.StatusBadRequest,
			code:       "handler.client.identifier_required",
			english:    "Client identifier is required.",
			portuguese: "O identificador do cliente é obrigatório.",
		},
		{
			name:       "create with a description past the bound",
			serve:      create(`{"clientIdentifier":"a-client","description":"`+long(101)+`"}`, nil),
			status:     http.StatusBadRequest,
			code:       "handler.client.description_too_long",
			english:    "The description cannot exceed a maximum length of 100 characters.",
			portuguese: "A descrição não pode ter mais que 100 caracteres.",
		},
		{
			name:       "create with a display name past the bound",
			serve:      create(`{"clientIdentifier":"a-client","displayName":"`+long(101)+`"}`, nil),
			status:     http.StatusBadRequest,
			code:       "handler.client.display_name_too_long",
			english:    "The display name cannot exceed a maximum length of 100 characters.",
			portuguese: "O nome de exibição não pode ter mais que 100 caracteres.",
		},
		{
			name:       "create with an identifier in use",
			serve:      create(`{"clientIdentifier":"a-client"}`, identifierHeldBy("a-client", stored())),
			status:     http.StatusBadRequest,
			code:       "handler.client.identifier_in_use",
			english:    "The client identifier is already in use.",
			portuguese: "O identificador do cliente já está em uso.",
		},
		{
			name: "create naming a resource's identifier",
			serve: create(`{"clientIdentifier":"a-client"}`, func(database *datamocks.Database) {
				database.On("GetClientByClientIdentifier", mock.Anything, (*sql.Tx)(nil), "a-client").Return(nil, nil).Once()
				database.On("GetResourceByResourceIdentifier", mock.Anything, (*sql.Tx)(nil), "a-client").Return(&record.Resource{ID: 4, ResourceIdentifier: "a-client"}, nil).Once()
			}),
			status:     http.StatusBadRequest,
			code:       "handler.client.identifier_names_resource",
			english:    "The client identifier is already in use by a resource.",
			portuguese: "O identificador do cliente já está em uso por um recurso.",
		},
		{
			name:       "update with no identifier",
			serve:      update(stored(), `{"clientIdentifier":""}`, nil),
			status:     http.StatusBadRequest,
			code:       "handler.client.identifier_required",
			english:    "Client identifier is required.",
			portuguese: "O identificador do cliente é obrigatório.",
		},
		{
			name:       "update with a description past the bound",
			serve:      update(stored(), `{"clientIdentifier":"a-client","description":"`+long(101)+`"}`, nil),
			status:     http.StatusBadRequest,
			code:       "handler.client.description_too_long",
			english:    "The description cannot exceed a maximum length of 100 characters.",
			portuguese: "A descrição não pode ter mais que 100 caracteres.",
		},
		{
			name: "renaming the system-level client",
			serve: update(&record.Client{ID: 7, ClientIdentifier: builtin.AdminConsoleClientIdentifier},
				`{"clientIdentifier":"renamed"}`, nil),
			status:     http.StatusBadRequest,
			code:       "handler.client.system_level_identifier_fixed",
			english:    "The identifier of a system-level client cannot be changed.",
			portuguese: "O identificador de um cliente em nível de sistema não pode ser alterado.",
		},
		{
			name: "disabling the admin console's client",
			serve: update(&record.Client{ID: 7, ClientIdentifier: builtin.AdminConsoleClientIdentifier, Enabled: true},
				`{"clientIdentifier":"admin-console-client","enabled":false}`, nil),
			status:     http.StatusBadRequest,
			code:       "handler.client.admin_console_disable_not_allowed",
			english:    "The admin console's client can't be disabled.",
			portuguese: "O cliente do console de administração não pode ser desabilitado.",
		},
		{
			name: "renaming a self-registered client",
			serve: update(&record.Client{ID: 7, ClientIdentifier: "dcr_a", CreatedViaDCR: true},
				`{"clientIdentifier":"renamed"}`, nil),
			status:     http.StatusBadRequest,
			code:       "handler.client.self_registered_identifier_fixed",
			english:    "The identifier of a self-registered client cannot be changed.",
			portuguese: "O identificador de um cliente autorregistrado não pode ser alterado.",
		},
		{
			name: "update onto another client's identifier",
			serve: update(stored(), `{"clientIdentifier":"other-client"}`, renameChecked(func(database *datamocks.Database) {
				database.On("GetClientByClientIdentifier", mock.Anything, clientUpdateTx, "other-client").
					Return(&record.Client{ID: 8, ClientIdentifier: "other-client"}, nil).Once()
			})),
			status:     http.StatusBadRequest,
			code:       "handler.client.identifier_in_use",
			english:    "The client identifier is already in use.",
			portuguese: "O identificador do cliente já está em uso.",
		},
		{
			name: "update onto a resource's identifier",
			serve: update(stored(), `{"clientIdentifier":"named-like-a-resource"}`, renameChecked(func(database *datamocks.Database) {
				database.On("GetClientByClientIdentifier", mock.Anything, clientUpdateTx, "named-like-a-resource").Return(nil, nil).Once()
				database.On("GetResourceByResourceIdentifier", mock.Anything, clientUpdateTx, "named-like-a-resource").Return(&record.Resource{ID: 9, ResourceIdentifier: "named-like-a-resource"}, nil).Once()
			})),
			status:     http.StatusBadRequest,
			code:       "handler.client.identifier_names_resource",
			english:    "The client identifier is already in use by a resource.",
			portuguese: "O identificador do cliente já está em uso por um recurso.",
		},
		{
			name: "a default ACR level with the authorization code flow off",
			serve: update(&record.Client{ID: 7, ClientIdentifier: "a-client"},
				`{"clientIdentifier":"a-client","defaultAcrLevel":"urn:goiabada:level1"}`, nil),
			status:     http.StatusBadRequest,
			code:       "handler.client.default_acr_not_applicable",
			english:    "Default ACR level is not applicable when authorization code flow is disabled.",
			portuguese: "O nível ACR padrão não se aplica quando o authorization code flow está desabilitado.",
		},
		{
			name:       "a website URL past the bound",
			serve:      update(stored(), `{"clientIdentifier":"a-client","websiteUrl":"https://example.com/`+long(240)+`"}`, nil),
			status:     http.StatusBadRequest,
			code:       "handler.client.website_url_too_long",
			english:    "The website URL cannot exceed a maximum length of 256 characters.",
			portuguese: "A URL do site não pode ter mais que 256 caracteres.",
		},
		{
			name:       "a website URL without a host",
			serve:      update(stored(), `{"clientIdentifier":"a-client","websiteUrl":"https:///website"}`, nil),
			status:     http.StatusBadRequest,
			code:       "handler.client.website_url_invalid",
			english:    "Invalid website URL. Use http or https with a valid host and no user name or password. Percent-encode spaces, non-ASCII text, brackets and other invalid characters in the path, query or fragment.",
			portuguese: "URL do site inválida. Use http ou https com um host válido, sem nome de usuário nem senha. No caminho, na consulta ou no fragmento, codifique por porcentagem espaços, caracteres não ASCII, colchetes e outros caracteres inválidos.",
		},
		{
			name:       "a website URL with another scheme",
			serve:      update(stored(), `{"clientIdentifier":"a-client","websiteUrl":"ftp://example.com"}`, nil),
			status:     http.StatusBadRequest,
			code:       "handler.client.website_url_scheme_invalid",
			english:    "Website URL must use http or https scheme.",
			portuguese: "A URL do site precisa usar o esquema http ou https.",
		},
		{
			name:       "a privacy policy URL past the bound",
			serve:      update(stored(), `{"clientIdentifier":"a-client","privacyPolicyUrl":"https://example.com/`+long(240)+`"}`, nil),
			status:     http.StatusBadRequest,
			code:       "handler.client.privacy_policy_url_too_long",
			english:    "The privacy policy URL cannot exceed a maximum length of 256 characters.",
			portuguese: "A URL da política de privacidade não pode ter mais que 256 caracteres.",
		},
		{
			name:       "a privacy policy URL with brackets in the path",
			serve:      update(stored(), `{"clientIdentifier":"a-client","privacyPolicyUrl":"https://app.example/privacy[1]"}`, nil),
			status:     http.StatusBadRequest,
			code:       "handler.client.privacy_policy_url_invalid",
			english:    "Invalid privacy policy URL. Use http or https with a valid host and no user name or password. Percent-encode spaces, non-ASCII text, brackets and other invalid characters in the path, query or fragment.",
			portuguese: "URL da política de privacidade inválida. Use http ou https com um host válido, sem nome de usuário nem senha. No caminho, na consulta ou no fragmento, codifique por porcentagem espaços, caracteres não ASCII, colchetes e outros caracteres inválidos.",
		},
		{
			name:       "a privacy policy URL with another scheme",
			serve:      update(stored(), `{"clientIdentifier":"a-client","privacyPolicyUrl":"ftp://example.com/privacy"}`, nil),
			status:     http.StatusBadRequest,
			code:       "handler.client.privacy_policy_url_scheme_invalid",
			english:    "Privacy policy URL must use http or https scheme.",
			portuguese: "A URL da política de privacidade precisa usar o esquema http ou https.",
		},
		{
			name:       "a terms of service URL past the bound",
			serve:      update(stored(), `{"clientIdentifier":"a-client","termsOfServiceUrl":"https://example.com/`+long(240)+`"}`, nil),
			status:     http.StatusBadRequest,
			code:       "handler.client.terms_of_service_url_too_long",
			english:    "The terms of service URL cannot exceed a maximum length of 256 characters.",
			portuguese: "A URL dos termos de serviço não pode ter mais que 256 caracteres.",
		},
		{
			name:       "a terms of service URL with user information",
			serve:      update(stored(), `{"clientIdentifier":"a-client","termsOfServiceUrl":"https://user:pw@app.example/terms"}`, nil),
			status:     http.StatusBadRequest,
			code:       "handler.client.terms_of_service_url_invalid",
			english:    "Invalid terms of service URL. Use http or https with a valid host and no user name or password. Percent-encode spaces, non-ASCII text, brackets and other invalid characters in the path, query or fragment.",
			portuguese: "URL dos termos de serviço inválida. Use http ou https com um host válido, sem nome de usuário nem senha. No caminho, na consulta ou no fragmento, codifique por porcentagem espaços, caracteres não ASCII, colchetes e outros caracteres inválidos.",
		},
		{
			name:       "a terms of service URL with another scheme",
			serve:      update(stored(), `{"clientIdentifier":"a-client","termsOfServiceUrl":"javascript:alert(1)"}`, nil),
			status:     http.StatusBadRequest,
			code:       "handler.client.terms_of_service_url_scheme_invalid",
			english:    "Terms of service URL must use http or https scheme.",
			portuguese: "A URL dos termos de serviço precisa usar o esquema http ou https.",
		},
		{
			name:       "update with a display name past the bound",
			serve:      update(stored(), `{"clientIdentifier":"a-client","displayName":"`+long(101)+`"}`, nil),
			status:     http.StatusBadRequest,
			code:       "handler.client.display_name_too_long",
			english:    "The display name cannot exceed a maximum length of 100 characters.",
			portuguese: "O nome de exibição não pode ter mais que 100 caracteres.",
		},
		{
			name:       "a default ACR level that is no level",
			serve:      update(stored(), `{"clientIdentifier":"a-client","defaultAcrLevel":"level9"}`, nil),
			status:     http.StatusBadRequest,
			code:       "handler.client.default_acr_invalid",
			english:    "Invalid default ACR level",
			portuguese: "Nível ACR padrão inválido",
		},
		{
			name: "deleting the system-level client",
			serve: serveClient(http.MethodDelete, "/api/v1/admin/clients/7", "",
				&record.Client{ID: 7, ClientIdentifier: builtin.AdminConsoleClientIdentifier}, nil,
				func(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) http.Handler {
					return HandleClientDelete(database, auditLogger)
				}),
			status:     http.StatusBadRequest,
			code:       "handler.client.system_level_delete_not_allowed",
			english:    "Trying to delete a system-level client",
			portuguese: "Tentativa de excluir um cliente em nível de sistema",
		},
		{
			name: "a confidential client with a weak secret",
			serve: serveClient(http.MethodPut, "/api/v1/admin/clients/7/authentication", `{"isPublic":false,"clientSecret":"short"}`,
				stored(), nil,
				func(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) http.Handler {
					return HandleClientAuthenticationPut(database, auditLogger, nil)
				}),
			status:     http.StatusBadRequest,
			code:       "handler.client.secret_invalid",
			english:    "Invalid client secret. Please generate a new one.",
			portuguese: "Client secret inválido. Gere um novo.",
		},
		{
			name: "making the admin console's client public",
			serve: serveClient(http.MethodPut, "/api/v1/admin/clients/7/authentication", `{"isPublic":true}`,
				&record.Client{ID: 7, ClientIdentifier: builtin.AdminConsoleClientIdentifier}, nil,
				func(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) http.Handler {
					return HandleClientAuthenticationPut(database, auditLogger, nil)
				}),
			status:     http.StatusBadRequest,
			code:       "handler.client_authentication.admin_console_public_not_allowed",
			english:    "The admin console's client can't be a public client.",
			portuguese: "O cliente do console de administração não pode ser um cliente público.",
		},
		{
			name: "replacing the admin console's client secret directly",
			serve: serveClient(http.MethodPut, "/api/v1/admin/clients/7/authentication", `{"isPublic":false,"clientSecret":"`+strings.Repeat("Ab3", 20)+`"}`,
				&record.Client{ID: 7, ClientIdentifier: builtin.AdminConsoleClientIdentifier}, nil,
				func(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) http.Handler {
					return HandleClientAuthenticationPut(database, auditLogger, nil)
				}),
			status:     http.StatusBadRequest,
			code:       "handler.client_authentication.admin_console_secret_rotation_required",
			english:    "The admin console's client secret can't be replaced directly. Use the staged rotation procedure in the Rotate secrets guide.",
			portuguese: "O client secret do console de administração não pode ser substituído diretamente. Siga o procedimento de rotação em etapas no guia de rotação de segredos.",
		},
		{
			name: "turning off the admin console's authorization code flow",
			serve: serveClient(http.MethodPut, "/api/v1/admin/clients/7/oauth2-flows", `{"authorizationCodeEnabled":false,"clientCredentialsEnabled":true,"pkceRequired":null,"implicitGrantEnabled":null,"resourceOwnerPasswordCredentialsEnabled":null}`,
				&record.Client{ID: 7, ClientIdentifier: builtin.AdminConsoleClientIdentifier}, nil,
				func(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) http.Handler {
					return HandleClientOAuth2FlowsPut(database, auditLogger)
				}),
			status:     http.StatusBadRequest,
			code:       "handler.client_oauth2_flows.admin_console_authorization_code_required",
			english:    "The admin console's client requires the authorization code flow.",
			portuguese: "O cliente do console de administração exige o authorization code flow.",
		},
		{
			name: "turning off the admin console's client credentials flow",
			serve: serveClient(http.MethodPut, "/api/v1/admin/clients/7/oauth2-flows", `{"authorizationCodeEnabled":true,"clientCredentialsEnabled":false,"pkceRequired":null,"implicitGrantEnabled":null,"resourceOwnerPasswordCredentialsEnabled":null}`,
				&record.Client{ID: 7, ClientIdentifier: builtin.AdminConsoleClientIdentifier}, nil,
				func(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) http.Handler {
					return HandleClientOAuth2FlowsPut(database, auditLogger)
				}),
			status:     http.StatusBadRequest,
			code:       "handler.client_oauth2_flows.admin_console_client_credentials_required",
			english:    "The admin console's client requires the client credentials flow.",
			portuguese: "O cliente do console de administração exige o client credentials flow.",
		},
		{
			name: "the administrative scopes with no allowed",
			serve: serveClient(http.MethodPut, "/api/v1/admin/clients/7/administrative-scopes", `{}`, stored(), nil,
				func(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) http.Handler {
					return HandleClientAdministrativeScopesPut(database, auditLogger)
				}),
			status:     http.StatusBadRequest,
			code:       "handler.client_administrative_scopes.allowed_required",
			english:    "allowed is required.",
			portuguese: "allowed é obrigatório.",
		},
		{
			name: "the admin console's client denied the administrative scopes",
			serve: serveClient(http.MethodPut, "/api/v1/admin/clients/7/administrative-scopes", `{"allowed":false}`,
				&record.Client{ID: 7, ClientIdentifier: builtin.AdminConsoleClientIdentifier}, nil,
				func(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) http.Handler {
					return HandleClientAdministrativeScopesPut(database, auditLogger)
				}),
			status:     http.StatusBadRequest,
			code:       "handler.client_administrative_scopes.console_always_allowed",
			english:    "The admin console's client is always allowed to request the administrative scopes.",
			portuguese: "O cliente do console de administração sempre pode solicitar os scopes administrativos.",
		},
	})
}

// TestClientDPoPRefusals_AreInTheRequestsLanguage covers the "Require DPoP for token requests"
// save (#42 decision 12).
func TestClientDPoPRefusals_AreInTheRequestsLanguage(t *testing.T) {
	save := func(client *record.Client, body string) func(*testing.T, string) *httptest.ResponseRecorder {
		return serveClient(http.MethodPut, "/api/v1/admin/clients/7/dpop", body, client, nil,
			func(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) http.Handler {
				return HandleClientDPoPPut(database, auditLogger)
			})
	}
	assertRefusalLanguages(t, []refusalCase{
		{
			name:       "no dpopBoundAccessTokens",
			serve:      save(&record.Client{ID: 7, ClientIdentifier: "a-client"}, `{}`),
			status:     http.StatusBadRequest,
			code:       "handler.client_dpop.dpop_bound_access_tokens_required",
			english:    "dpopBoundAccessTokens is required: send true or false.",
			portuguese: "dpopBoundAccessTokens é obrigatório: envie true ou false.",
		},
		{
			name:       "the admin console's client switched on",
			serve:      save(&record.Client{ID: 7, ClientIdentifier: builtin.AdminConsoleClientIdentifier}, `{"dpopBoundAccessTokens":true}`),
			status:     http.StatusBadRequest,
			code:       "handler.client_dpop.admin_console_not_allowed",
			english:    "The admin console's client can't require DPoP for token requests.",
			portuguese: "O cliente do console de administração não pode exigir DPoP nas solicitações de token.",
		},
	})
}

// TestClientPermissionRefusals_AreInTheRequestsLanguage covers the client permissions save.
func TestClientPermissionRefusals_AreInTheRequestsLanguage(t *testing.T) {
	assertRefusalLanguages(t, []refusalCase{
		{
			name: "admin console client without browser-sessions",
			serve: serveClient(http.MethodPut, "/api/v1/admin/clients/7/permissions", `{"permissionIds":[],"expectedPermissionIds":[]}`,
				&record.Client{ID: 7, ClientIdentifier: builtin.AdminConsoleClientIdentifier, ClientCredentialsEnabled: true}, nil,
				func(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) http.Handler {
					return HandleClientPermissionsPut(database, auditLogger)
				}),
			status:     http.StatusBadRequest,
			code:       "handler.client_permissions.admin_console_browser_sessions_required",
			english:    "The admin console's client requires the authserver:browser-sessions permission.",
			portuguese: "O cliente do console de administração exige a permissão authserver:browser-sessions.",
		},
	})
}

// TestClientRedirectURIRefusals_AreInTheRequestsLanguage covers the redirect URIs save, whose
// refusals name the value refused.
func TestClientRedirectURIRefusals_AreInTheRequestsLanguage(t *testing.T) {
	save := func(client *record.Client, uris []string) func(*testing.T, string) *httptest.ResponseRecorder {
		return func(t *testing.T, acceptLanguage string) *httptest.ResponseRecorder {
			return serveClient(http.MethodPut, "/api/v1/admin/clients/7/redirect-uris", redirectURIsBody(t, uris, []string{}),
				client, nil,
				func(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) http.Handler {
					return HandleClientRedirectURIsPut(database, auditLogger)
				})(t, acceptLanguage)
		}
	}
	codeFlow := func() *record.Client { return &record.Client{ID: 7, AuthorizationCodeEnabled: true} }
	tooMany := make([]string, record.RedirectURIsMaxPerClient+1)
	for i := range tooMany {
		tooMany[i] = "https://example.com/cb"
	}
	overlong := "https://example.com/" + strings.Repeat("x", record.RedirectURIMaxBytes)

	assertRefusalLanguages(t, []refusalCase{
		{
			name:       "a client with no redirect-based flow",
			serve:      save(&record.Client{ID: 7}, []string{"https://example.com/cb"}),
			status:     http.StatusBadRequest,
			code:       "handler.client_redirect_uris.no_redirect_flow",
			english:    "Redirect URIs are used by the authorization code with PKCE flow and by the implicit flow, and neither is enabled for this client.",
			portuguese: "Redirect URIs são usadas pelo authorization code with PKCE flow e pelo implicit flow, e nenhum deles está habilitado para este cliente.",
		},
		{
			name:       "more redirect URIs than a client holds",
			serve:      save(codeFlow(), tooMany),
			status:     http.StatusBadRequest,
			code:       "handler.client_redirect_uris.too_many",
			english:    "A client can have at most 60 redirect URIs, and this list has 61.",
			portuguese: "Um cliente pode ter no máximo 60 redirect URIs, e esta lista tem 61.",
		},
		{
			name:       "an empty redirect URI",
			serve:      save(codeFlow(), []string{" "}),
			status:     http.StatusBadRequest,
			code:       "handler.client_redirect_uris.empty",
			english:    "Redirect URI cannot be empty",
			portuguese: "A redirect URI não pode ficar vazia",
		},
		{
			name:       "a redirect URI past the bound",
			serve:      save(codeFlow(), []string{overlong}),
			status:     http.StatusBadRequest,
			code:       "handler.client_redirect_uris.too_long",
			english:    "Redirect URI is too long (2068 bytes, the maximum is 2048): https://example.com/" + strings.Repeat("x", 60) + "...",
			portuguese: "A redirect URI é longa demais (2068 bytes, o máximo é 2048): https://example.com/" + strings.Repeat("x", 60) + "...",
		},
		{
			name:       "a redirect URI that does not parse",
			serve:      save(codeFlow(), []string{"not a uri"}),
			status:     http.StatusBadRequest,
			code:       "handler.client_redirect_uris.invalid",
			english:    "Invalid redirect URI: not a uri",
			portuguese: "Redirect URI inválida: not a uri",
		},
		{
			name:       "a redirect URI carrying @ that does not parse",
			serve:      save(codeFlow(), []string{"https://user:pa/ss@app.example.com/cb"}),
			status:     http.StatusBadRequest,
			code:       "handler.client_redirect_uris.invalid",
			english:    "Invalid redirect URI.",
			portuguese: "Redirect URI inválida.",
		},
		{
			name:       "a redirect URI that is not absolute",
			serve:      save(codeFlow(), []string{"https://example.com/cb#fragment"}),
			status:     http.StatusBadRequest,
			code:       "handler.client_redirect_uris.not_absolute",
			english:    "Redirect URI must be an absolute URI (a scheme is required, a fragment is not permitted, percent-escapes must be well formed, and an http or https URI must name a host): https://example.com/cb#fragment",
			portuguese: "A redirect URI precisa ser absoluta (o esquema é obrigatório, fragmentos não são permitidos, os escapes por porcentagem precisam estar bem formados e uma URI http ou https precisa nomear um host): https://example.com/cb#fragment",
		},
		{
			name:       "a redirect URI with userinfo and a port-only authority",
			serve:      save(codeFlow(), []string{"https://alice:s3cr3t@:443/return"}),
			status:     http.StatusBadRequest,
			code:       "handler.client_redirect_uris.not_absolute",
			english:    "Redirect URI must be an absolute URI (a scheme is required, a fragment is not permitted, percent-escapes must be well formed, and an http or https URI must name a host).",
			portuguese: "A redirect URI precisa ser absoluta (o esquema é obrigatório, fragmentos não são permitidos, os escapes por porcentagem precisam estar bem formados e uma URI http ou https precisa nomear um host).",
		},
		{
			name:       "a plain-http redirect URI on a host other than loopback",
			serve:      save(codeFlow(), []string{"http://app.example.com/cb"}),
			status:     http.StatusBadRequest,
			code:       "handler.client_redirect_uris.insecure_http",
			english:    "Redirect URI must not use plain http on a host other than the loopback interface (127.0.0.1, [::1] or localhost): http://app.example.com/cb",
			portuguese: "A redirect URI não pode usar http simples em um host que não seja a interface de loopback (127.0.0.1, [::1] ou localhost): http://app.example.com/cb",
		},
		{
			name: "a stored plain-http redirect URI carrying userinfo",
			serve: func(t *testing.T, acceptLanguage string) *httptest.ResponseRecorder {
				return serveClient(http.MethodPut, "/api/v1/admin/clients/7/redirect-uris",
					redirectURIsBody(t, []string{"http://user:pw@app.example.com/cb"}, []string{"http://user:pw@app.example.com/cb"}),
					codeFlow(), nil,
					func(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) http.Handler {
						return HandleClientRedirectURIsPut(database, auditLogger)
					})(t, acceptLanguage)
			},
			status:     http.StatusBadRequest,
			code:       "handler.client_redirect_uris.insecure_http",
			english:    "Redirect URI must not use plain http on a host other than the loopback interface (127.0.0.1, [::1] or localhost).",
			portuguese: "A redirect URI não pode usar http simples em um host que não seja a interface de loopback (127.0.0.1, [::1] ou localhost).",
		},
		{
			name:       "a redirect URI carrying a user name or password",
			serve:      save(codeFlow(), []string{"https://user:pw@app.example.com/cb"}),
			status:     http.StatusBadRequest,
			code:       "handler.client_redirect_uris.userinfo",
			english:    "An http or https redirect URI must not carry a user name or password.",
			portuguese: "Uma redirect URI http ou https não pode conter nome de usuário nem senha.",
		},
		{
			name:       "a redirect URI breaking RFC 3986 syntax",
			serve:      save(codeFlow(), []string{"https://app.example.com/cb[bad]"}),
			status:     http.StatusBadRequest,
			code:       "handler.client_redirect_uris.invalid_syntax",
			english:    "Redirect URI must be valid RFC 3986 syntax (percent-encode spaces, non-ASCII characters and brackets outside an IPv6 address): https://app.example.com/cb[bad]",
			portuguese: "A redirect URI precisa seguir a sintaxe da RFC 3986 (codifique por porcentagem espaços, caracteres não ASCII e colchetes fora de um endereço IPv6): https://app.example.com/cb[bad]",
		},
		{
			name:       "a redirect URI using a reserved query parameter",
			serve:      save(codeFlow(), []string{"https://app.example.com/cb?state=fixed"}),
			status:     http.StatusBadRequest,
			code:       "handler.client_redirect_uris.reserved_query_parameter",
			english:    "Redirect URI must not use the reserved query parameter state (code, state, error, error_description and iss are reserved for authorization responses): https://app.example.com/cb?state=fixed",
			portuguese: "A redirect URI não pode usar o parâmetro de consulta reservado state (code, state, error, error_description e iss são reservados para respostas de autorização): https://app.example.com/cb?state=fixed",
		},
		{
			name:       "a redirect URI twice",
			serve:      save(codeFlow(), []string{"https://example.com/cb", "https://example.com/cb"}),
			status:     http.StatusBadRequest,
			code:       "handler.client_redirect_uris.duplicate",
			english:    "Duplicate redirect URIs are not allowed",
			portuguese: "Redirect URIs duplicadas não são permitidas",
		},
	})
}

// TestClientPostLogoutRedirectURIRefusals_AreInTheRequestsLanguage covers the sign-out redirect URIs
// save, whose refusals name the sign-out list and the value refused (#147 decision 5).
func TestClientPostLogoutRedirectURIRefusals_AreInTheRequestsLanguage(t *testing.T) {
	save := func(client *record.Client, uris []string) func(*testing.T, string) *httptest.ResponseRecorder {
		return func(t *testing.T, acceptLanguage string) *httptest.ResponseRecorder {
			return serveClient(http.MethodPut, "/api/v1/admin/clients/7/post-logout-redirect-uris",
				postLogoutRedirectURIsBody(t, uris, []string{}), client, nil,
				func(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) http.Handler {
					return HandleClientPostLogoutRedirectURIsPut(database, auditLogger)
				})(t, acceptLanguage)
		}
	}
	codeFlow := func() *record.Client { return &record.Client{ID: 7, AuthorizationCodeEnabled: true} }
	tooMany := make([]string, 61)
	for i := range tooMany {
		tooMany[i] = "https://example.com/bye"
	}
	overlong := "https://example.com/" + strings.Repeat("x", 2048)

	assertRefusalLanguages(t, []refusalCase{
		{
			name:       "a client with no redirect-based flow",
			serve:      save(&record.Client{ID: 7}, []string{"https://example.com/bye"}),
			status:     http.StatusBadRequest,
			code:       "handler.client_post_logout_redirect_uris.no_redirect_flow",
			english:    "Sign-out redirect URIs are used by clients that sign users in through the authorization code with PKCE flow or the implicit flow, and neither is enabled for this client.",
			portuguese: "Redirect URIs de saída servem a clientes que fazem usuários entrarem pelo authorization code with PKCE flow ou pelo implicit flow, e nenhum deles está habilitado para este cliente.", //nolint:misspell // the pt-BR catalog's text: "clientes" is Portuguese, not a misspelling of "clients"
		},
		{
			name:       "more sign-out redirect URIs than a client holds",
			serve:      save(codeFlow(), tooMany),
			status:     http.StatusBadRequest,
			code:       "handler.client_post_logout_redirect_uris.too_many",
			english:    "A client can have at most 60 sign-out redirect URIs, and this list has 61.",
			portuguese: "Um cliente pode ter no máximo 60 redirect URIs de saída, e esta lista tem 61.",
		},
		{
			name:       "an empty sign-out redirect URI",
			serve:      save(codeFlow(), []string{" "}),
			status:     http.StatusBadRequest,
			code:       "handler.client_post_logout_redirect_uris.empty",
			english:    "Sign-out redirect URI cannot be empty",
			portuguese: "A redirect URI de saída não pode ficar vazia",
		},
		{
			name:       "a sign-out redirect URI past the bound",
			serve:      save(codeFlow(), []string{overlong}),
			status:     http.StatusBadRequest,
			code:       "handler.client_post_logout_redirect_uris.too_long",
			english:    "Sign-out redirect URI is too long (2068 bytes, the maximum is 2048): https://example.com/" + strings.Repeat("x", 60) + "...",
			portuguese: "A redirect URI de saída é longa demais (2068 bytes, o máximo é 2048): https://example.com/" + strings.Repeat("x", 60) + "...",
		},
		{
			name:       "a sign-out redirect URI that does not parse",
			serve:      save(codeFlow(), []string{"not a uri"}),
			status:     http.StatusBadRequest,
			code:       "handler.client_post_logout_redirect_uris.invalid",
			english:    "Invalid sign-out redirect URI: not a uri",
			portuguese: "Redirect URI de saída inválida: not a uri",
		},
		{
			name:       "a sign-out redirect URI carrying @ that does not parse",
			serve:      save(codeFlow(), []string{"https://user:pa/ss@app.example.com/bye"}),
			status:     http.StatusBadRequest,
			code:       "handler.client_post_logout_redirect_uris.invalid",
			english:    "Invalid sign-out redirect URI.",
			portuguese: "Redirect URI de saída inválida.",
		},
		{
			name:       "a sign-out redirect URI that is not absolute",
			serve:      save(codeFlow(), []string{"https://example.com/bye#fragment"}),
			status:     http.StatusBadRequest,
			code:       "handler.client_post_logout_redirect_uris.not_absolute",
			english:    "Sign-out redirect URI must be an absolute URI (a scheme is required, a fragment is not permitted, percent-escapes must be well formed, and an http or https URI must name a host): https://example.com/bye#fragment",
			portuguese: "A redirect URI de saída precisa ser absoluta (o esquema é obrigatório, fragmentos não são permitidos, os escapes por porcentagem precisam estar bem formados e uma URI http ou https precisa nomear um host): https://example.com/bye#fragment",
		},
		{
			name:       "a sign-out redirect URI with userinfo and a port-only authority",
			serve:      save(codeFlow(), []string{"https://alice:s3cr3t@:443/return"}),
			status:     http.StatusBadRequest,
			code:       "handler.client_post_logout_redirect_uris.not_absolute",
			english:    "Sign-out redirect URI must be an absolute URI (a scheme is required, a fragment is not permitted, percent-escapes must be well formed, and an http or https URI must name a host).",
			portuguese: "A redirect URI de saída precisa ser absoluta (o esquema é obrigatório, fragmentos não são permitidos, os escapes por porcentagem precisam estar bem formados e uma URI http ou https precisa nomear um host).",
		},
		{
			name:       "a plain-http sign-out redirect URI on a host other than loopback",
			serve:      save(codeFlow(), []string{"http://app.example.com/bye"}),
			status:     http.StatusBadRequest,
			code:       "handler.client_post_logout_redirect_uris.insecure_http",
			english:    "Sign-out redirect URI must not use plain http on a host other than the loopback interface (127.0.0.1, [::1] or localhost): http://app.example.com/bye",
			portuguese: "A redirect URI de saída não pode usar http simples em um host que não seja a interface de loopback (127.0.0.1, [::1] ou localhost): http://app.example.com/bye",
		},
		{
			name: "a stored plain-http sign-out redirect URI carrying userinfo",
			serve: func(t *testing.T, acceptLanguage string) *httptest.ResponseRecorder {
				return serveClient(http.MethodPut, "/api/v1/admin/clients/7/post-logout-redirect-uris",
					postLogoutRedirectURIsBody(t, []string{"http://user:pw@app.example.com/bye"}, []string{"http://user:pw@app.example.com/bye"}),
					codeFlow(), nil,
					func(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) http.Handler {
						return HandleClientPostLogoutRedirectURIsPut(database, auditLogger)
					})(t, acceptLanguage)
			},
			status:     http.StatusBadRequest,
			code:       "handler.client_post_logout_redirect_uris.insecure_http",
			english:    "Sign-out redirect URI must not use plain http on a host other than the loopback interface (127.0.0.1, [::1] or localhost).",
			portuguese: "A redirect URI de saída não pode usar http simples em um host que não seja a interface de loopback (127.0.0.1, [::1] ou localhost).",
		},
		{
			name:       "a sign-out redirect URI carrying a user name or password",
			serve:      save(codeFlow(), []string{"https://user:pw@app.example.com/bye"}),
			status:     http.StatusBadRequest,
			code:       "handler.client_post_logout_redirect_uris.userinfo",
			english:    "An http or https sign-out redirect URI must not carry a user name or password.",
			portuguese: "Uma redirect URI de saída http ou https não pode conter nome de usuário nem senha.",
		},
		{
			name:       "a sign-out redirect URI breaking RFC 3986 syntax",
			serve:      save(codeFlow(), []string{"https://app.example.com/bye[bad]"}),
			status:     http.StatusBadRequest,
			code:       "handler.client_post_logout_redirect_uris.invalid_syntax",
			english:    "Sign-out redirect URI must be valid RFC 3986 syntax (percent-encode spaces, non-ASCII characters and brackets outside an IPv6 address): https://app.example.com/bye[bad]",
			portuguese: "A redirect URI de saída precisa seguir a sintaxe da RFC 3986 (codifique por porcentagem espaços, caracteres não ASCII e colchetes fora de um endereço IPv6): https://app.example.com/bye[bad]",
		},
		{
			name:       "a sign-out redirect URI twice",
			serve:      save(codeFlow(), []string{"https://example.com/bye", "https://example.com/bye"}),
			status:     http.StatusBadRequest,
			code:       "handler.client_post_logout_redirect_uris.duplicate",
			english:    "Duplicate sign-out redirect URIs are not allowed",
			portuguese: "Redirect URIs de saída duplicadas não são permitidas",
		},
	})
}

// TestClientWebOriginRefusals_AreInTheRequestsLanguage covers the web origins save, whose
// refusals name the value refused unless its submitted text contains "@".
func TestClientWebOriginRefusals_AreInTheRequestsLanguage(t *testing.T) {
	save := func(origins, expected []string) func(*testing.T, string) *httptest.ResponseRecorder {
		return func(t *testing.T, acceptLanguage string) *httptest.ResponseRecorder {
			return serveClient(http.MethodPut, "/api/v1/admin/clients/7/web-origins", webOriginsBody(t, origins, expected),
				&record.Client{ID: 7}, nil,
				func(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) http.Handler {
					return HandleClientWebOriginsPut(database, auditLogger)
				})(t, acceptLanguage)
		}
	}
	// 268 bytes, one past record.WebOriginMaxBytes, already canonical.
	overlong := "https://" + strings.Repeat("a", 63) + "." + strings.Repeat("a", 63) + "." + strings.Repeat("a", 63) + "." + strings.Repeat("b", 62) + ":65535"

	assertRefusalLanguages(t, []refusalCase{
		{
			name:       "an empty web origin",
			serve:      save([]string{" "}, []string{}),
			status:     http.StatusBadRequest,
			code:       "handler.client_web_origins.empty",
			english:    "Web origin cannot be empty",
			portuguese: "A origem web não pode ficar vazia",
		},
		{
			name:    "a web origin that is no origin",
			serve:   save([]string{"ftp://example.com"}, []string{}),
			status:  http.StatusBadRequest,
			code:    "handler.client_web_origins.invalid",
			english: "Invalid web origin: ftp://example.com. A web origin is a scheme, a host and an optional port, with nothing after the host: for example https://www.example.com or https://myapp:8080. The scheme must be http or https; the host must be ASCII, must carry no user information, and must not be an IPv6 literal or an abbreviated IPv4 address; and a port, if present, must be plain decimal below 65536 with no leading zero.",
			portuguese: "Origem web inválida: ftp://example.com. Uma origem web é um esquema, um host e uma porta opcional, sem nada depois do host: por exemplo https://www.example.com ou https://myapp:8080. " +
				"O esquema precisa ser http ou https; o host precisa ser ASCII, não pode conter informações de usuário e não pode ser um literal IPv6 nem um endereço IPv4 abreviado; e a porta, se houver, precisa ser decimal simples abaixo de 65536, sem zero à esquerda.",
		},
		{
			name:    "a web origin carrying user information",
			serve:   save([]string{"https://user@example.com"}, []string{}),
			status:  http.StatusBadRequest,
			code:    "handler.client_web_origins.invalid",
			english: "Invalid web origin. A web origin is a scheme, a host and an optional port, with nothing after the host: for example https://www.example.com or https://myapp:8080. The scheme must be http or https; the host must be ASCII, must carry no user information, and must not be an IPv6 literal or an abbreviated IPv4 address; and a port, if present, must be plain decimal below 65536 with no leading zero.",
			portuguese: "Origem web inválida. Uma origem web é um esquema, um host e uma porta opcional, sem nada depois do host: por exemplo https://www.example.com ou https://myapp:8080. " +
				"O esquema precisa ser http ou https; o host precisa ser ASCII, não pode conter informações de usuário e não pode ser um literal IPv6 nem um endereço IPv4 abreviado; e a porta, se houver, precisa ser decimal simples abaixo de 65536, sem zero à esquerda.",
		},
		{
			name:       "a web origin past the bound",
			serve:      save([]string{overlong}, []string{}),
			status:     http.StatusBadRequest,
			code:       "handler.client_web_origins.too_long",
			english:    "Web origin is too long (268 characters, the maximum is 267): " + overlong,
			portuguese: "A origem web é longa demais (268 caracteres, o máximo é 267): " + overlong,
		},
		{
			name:       "a web origin past the bound carrying @ after its host",
			serve:      save([]string{overlong + "/@s3cr3t"}, []string{}),
			status:     http.StatusBadRequest,
			code:       "handler.client_web_origins.too_long",
			english:    "Web origin is too long (268 characters, the maximum is 267).",
			portuguese: "A origem web é longa demais (268 caracteres, o máximo é 267).",
		},
		{
			name:       "a web origin twice",
			serve:      save([]string{"https://example.com", "https://example.com/"}, []string{}),
			status:     http.StatusBadRequest,
			code:       "handler.client_web_origins.duplicate",
			english:    "Duplicate web origins are not allowed",
			portuguese: "Origens web duplicadas não são permitidas",
		},
		{
			name:       "a loaded web origin that is no origin",
			serve:      save([]string{"https://example.com"}, []string{"ftp://example.com"}),
			status:     http.StatusBadRequest,
			code:       "handler.client_web_origins.expected_invalid",
			english:    "Invalid web origin in expectedWebOrigins: ftp://example.com. Send the web origins exactly as you last read them.",
			portuguese: "Origem web inválida em expectedWebOrigins: ftp://example.com. Envie as origens web exatamente como as leu pela última vez.",
		},
		{
			name:       "a loaded web origin carrying user information",
			serve:      save([]string{"https://example.com"}, []string{"https://user@example.com"}),
			status:     http.StatusBadRequest,
			code:       "handler.client_web_origins.expected_invalid",
			english:    "Invalid web origin in expectedWebOrigins. Send the web origins exactly as you last read them.",
			portuguese: "Origem web inválida em expectedWebOrigins. Envie as origens web exatamente como as leu pela última vez.",
		},
	})
}

// TestClientTokenRefusals_AreInTheRequestsLanguage covers the client tokens save.
func TestClientTokenRefusals_AreInTheRequestsLanguage(t *testing.T) {
	save := func(body string) func(*testing.T, string) *httptest.ResponseRecorder {
		return serveClient(http.MethodPut, "/api/v1/admin/clients/7/tokens", body, &record.Client{ID: 7}, nil,
			func(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) http.Handler {
				return HandleClientTokensPut(database, auditLogger)
			})
	}
	saveWithGlobalMax := func(body string, globalMax int) func(*testing.T, string) *httptest.ResponseRecorder {
		return func(t *testing.T, acceptLanguage string) *httptest.ResponseRecorder {
			database := datamocks.NewDatabase(t)
			database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Client{ID: 7}, nil).Once()
			r := clientRefusalRequest(http.MethodPut, "/api/v1/admin/clients/7/tokens", body, acceptLanguage)
			r = r.WithContext(reqctx.WithSettings(r.Context(), &record.Settings{
				RefreshTokenOfflineMaxLifetimeInSeconds: globalMax,
			}))
			rr := httptest.NewRecorder()
			HandleClientTokensPut(database, handlersmocks.NewAuditLogger(t)).ServeHTTP(rr, r)
			return rr
		}
	}
	valid := `"includeOpenIDConnectClaimsInAccessToken":"default","includeOpenIDConnectClaimsInIdToken":"default"`

	assertRefusalLanguages(t, []refusalCase{
		{
			name:       "a token expiration past the bound",
			serve:      save(`{"tokenExpirationInSeconds":160000001,"refreshTokenOfflineIdleTimeoutInSeconds":0,"refreshTokenOfflineMaxLifetimeInSeconds":0,` + valid + `}`),
			status:     http.StatusBadRequest,
			code:       "handler.client_tokens.token_expiration_out_of_range",
			english:    "Token lifetime must be between 0 and 160000000 seconds.",
			portuguese: "A duração do token precisa estar entre 0 e 160000000 segundos.",
		},
		{
			name:       "a negative offline idle timeout",
			serve:      save(`{"tokenExpirationInSeconds":0,"refreshTokenOfflineIdleTimeoutInSeconds":-1,"refreshTokenOfflineMaxLifetimeInSeconds":0,` + valid + `}`),
			status:     http.StatusBadRequest,
			code:       "handler.client_tokens.offline_idle_timeout_out_of_range",
			english:    "Offline idle timeout must be between 0 and 160000000 seconds.",
			portuguese: "O tempo ocioso offline precisa estar entre 0 e 160000000 segundos.",
		},
		{
			name:       "an offline max lifetime past the bound",
			serve:      save(`{"tokenExpirationInSeconds":0,"refreshTokenOfflineIdleTimeoutInSeconds":0,"refreshTokenOfflineMaxLifetimeInSeconds":160000001,` + valid + `}`),
			status:     http.StatusBadRequest,
			code:       "handler.client_tokens.offline_max_lifetime_out_of_range",
			english:    "Offline maximum lifetime must be between 0 and 160000000 seconds.",
			portuguese: "A duração máxima offline precisa estar entre 0 e 160000000 segundos.",
		},
		{
			name:       "an offline idle timeout above the max lifetime",
			serve:      save(`{"tokenExpirationInSeconds":0,"refreshTokenOfflineIdleTimeoutInSeconds":20,"refreshTokenOfflineMaxLifetimeInSeconds":10,` + valid + `}`),
			status:     http.StatusBadRequest,
			code:       "handler.client_tokens.offline_idle_timeout_above_max_lifetime",
			english:    "The offline idle timeout can't be longer than the offline maximum lifetime.",
			portuguese: "O tempo ocioso offline não pode ser maior que a duração máxima offline.",
		},
		{
			name:       "an offline idle timeout above the inherited global max lifetime",
			serve:      saveWithGlobalMax(`{"tokenExpirationInSeconds":0,"refreshTokenOfflineIdleTimeoutInSeconds":2592001,"refreshTokenOfflineMaxLifetimeInSeconds":0,`+valid+`}`, 2592000),
			status:     http.StatusBadRequest,
			code:       "handler.client_tokens.offline_idle_timeout_above_global_max_lifetime",
			english:    "The offline idle timeout can't be longer than the global offline maximum lifetime of 2592000 seconds, which this client uses.",
			portuguese: "O tempo ocioso offline não pode ser maior que a duração máxima offline global de 2592000 segundos, usada por este cliente.",
		},
		{
			name:       "an unknown value for the access token's claims",
			serve:      save(`{"tokenExpirationInSeconds":0,"refreshTokenOfflineIdleTimeoutInSeconds":0,"refreshTokenOfflineMaxLifetimeInSeconds":0,"includeOpenIDConnectClaimsInAccessToken":"sometimes","includeOpenIDConnectClaimsInIdToken":"default"}`),
			status:     http.StatusBadRequest,
			code:       "handler.client_tokens.include_claims_in_access_token_invalid",
			english:    "Invalid value for includeOpenIDConnectClaimsInAccessToken.",
			portuguese: "Valor inválido para includeOpenIDConnectClaimsInAccessToken.",
		},
		{
			name:       "an unknown value for the ID token's claims",
			serve:      save(`{"tokenExpirationInSeconds":0,"refreshTokenOfflineIdleTimeoutInSeconds":0,"refreshTokenOfflineMaxLifetimeInSeconds":0,"includeOpenIDConnectClaimsInAccessToken":"default","includeOpenIDConnectClaimsInIdToken":"sometimes"}`),
			status:     http.StatusBadRequest,
			code:       "handler.client_tokens.include_claims_in_id_token_invalid",
			english:    "Invalid value for includeOpenIDConnectClaimsInIdToken.",
			portuguese: "Valor inválido para includeOpenIDConnectClaimsInIdToken.",
		},
	})
}

// TestClientBackchannelLogoutRefusals_AreInTheRequestsLanguage covers the back-channel logout save,
// whose refusals name the field and, for the URI, the value refused (#784 decisions 6 and 9).
func TestClientBackchannelLogoutRefusals_AreInTheRequestsLanguage(t *testing.T) {
	save := func(client *record.Client, body string) func(*testing.T, string) *httptest.ResponseRecorder {
		return serveClient(http.MethodPut, "/api/v1/admin/clients/7/backchannel-logout", body, client, nil,
			func(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger) http.Handler {
				return HandleClientBackchannelLogoutPut(database, auditLogger)
			})
	}
	saveURI := func(client *record.Client, uri string) func(*testing.T, string) *httptest.ResponseRecorder {
		return func(t *testing.T, acceptLanguage string) *httptest.ResponseRecorder {
			return save(client, backchannelLogoutBody(t, uri, false))(t, acceptLanguage)
		}
	}
	codeFlow := func() *record.Client { return &record.Client{ID: 7, AuthorizationCodeEnabled: true} }
	publicCodeFlow := func() *record.Client { return &record.Client{ID: 7, AuthorizationCodeEnabled: true, IsPublic: true} }
	selfRegisteredCodeFlow := func() *record.Client {
		return &record.Client{ID: 7, AuthorizationCodeEnabled: true, CreatedViaDCR: true}
	}
	overlong := "https://example.com/" + strings.Repeat("x", 2048)

	assertRefusalLanguages(t, []refusalCase{
		{
			name:       "no URI",
			serve:      save(codeFlow(), `{"backchannelLogoutSessionRequired": true}`),
			status:     http.StatusBadRequest,
			code:       "handler.client_backchannel_logout.uri_required",
			english:    "backchannelLogoutUri is required: send the back-channel logout URI, or an empty string for none.",
			portuguese: "backchannelLogoutUri é obrigatório: envie a back-channel logout URI, ou uma string vazia para nenhuma.",
		},
		{
			name:       "no session-required flag",
			serve:      save(codeFlow(), `{"backchannelLogoutUri": ""}`),
			status:     http.StatusBadRequest,
			code:       "handler.client_backchannel_logout.session_required_required",
			english:    "backchannelLogoutSessionRequired is required: send true or false.",
			portuguese: "backchannelLogoutSessionRequired é obrigatório: envie true ou false.",
		},
		{
			name:       "a client with no flow that signs users in",
			serve:      saveURI(&record.Client{ID: 7}, "https://example.com/bcl"),
			status:     http.StatusBadRequest,
			code:       "handler.client_backchannel_logout.no_sign_in_flow",
			english:    "A back-channel logout URI is used by clients that sign users in through the authorization code with PKCE flow or the implicit flow, and neither is enabled for this client.",
			portuguese: "Uma back-channel logout URI serve a clientes que fazem usuários entrarem pelo authorization code with PKCE flow ou pelo implicit flow, e nenhum deles está habilitado para este cliente.", //nolint:misspell // the pt-BR catalog's text: "clientes" is Portuguese, not a misspelling of "clients"
		},
		{
			name:       "a URI past the bound",
			serve:      saveURI(codeFlow(), overlong),
			status:     http.StatusBadRequest,
			code:       "handler.client_backchannel_logout.uri_too_long",
			english:    "Back-channel logout URI is too long (2068 bytes, the maximum is 2048): https://example.com/" + strings.Repeat("x", 60) + "...",
			portuguese: "A back-channel logout URI é longa demais (2068 bytes, o máximo é 2048): https://example.com/" + strings.Repeat("x", 60) + "...",
		},
		{
			name:       "a URI with a fragment",
			serve:      saveURI(codeFlow(), "https://example.com/bcl#x"),
			status:     http.StatusBadRequest,
			code:       "handler.client_backchannel_logout.uri_invalid",
			english:    "Back-channel logout URI must be an absolute URI that names a host, with no fragment, well-formed percent-escapes and no spaces or characters a URI excludes: https://example.com/bcl#x",
			portuguese: "A back-channel logout URI precisa ser uma URI absoluta que nomeie um host, sem fragmento, com escapes por porcentagem bem formados e sem espaços ou caracteres que uma URI exclui: https://example.com/bcl#x",
		},
		{
			name:       "a URI of another scheme",
			serve:      saveURI(codeFlow(), "ftp://example.com/bcl"),
			status:     http.StatusBadRequest,
			code:       "handler.client_backchannel_logout.uri_scheme_invalid",
			english:    "Back-channel logout URI must use https or http: ftp://example.com/bcl",
			portuguese: "A back-channel logout URI precisa usar https ou http: ftp://example.com/bcl",
		},
		{
			name:       "a URI of another scheme carrying @",
			serve:      saveURI(codeFlow(), "ftp://alice:s3cr3t@example.com/bcl"),
			status:     http.StatusBadRequest,
			code:       "handler.client_backchannel_logout.uri_scheme_invalid",
			english:    "Back-channel logout URI must use https or http.",
			portuguese: "A back-channel logout URI precisa usar https ou http.",
		},
		{
			name:       "a URI with userinfo",
			serve:      saveURI(codeFlow(), "https://me@example.com/bcl"),
			status:     http.StatusBadRequest,
			code:       "handler.client_backchannel_logout.uri_userinfo",
			english:    "Back-channel logout URI must not carry a user name or password.",
			portuguese: "A back-channel logout URI não pode conter nome de usuário nem senha.",
		},
		{
			name:    "an http URI on a public client",
			serve:   saveURI(publicCodeFlow(), "http://app.internal/bcl"),
			status:  http.StatusBadRequest,
			code:    "handler.client_backchannel_logout.uri_http_public_client",
			english: "Back-channel logout URI must use https on a public client. Plain http is allowed only on a confidential client an administrator created: http://app.internal/bcl",
			//nolint:misspell // the pt-BR catalog's text: "confidencial" is Portuguese, not a misspelling of "confidential"
			portuguese: "A back-channel logout URI precisa usar https em um cliente público. http simples só é permitido em um cliente confidencial criado por um administrador: http://app.internal/bcl",
		},
		{
			name:    "an http URI carrying @ on a public client",
			serve:   saveURI(publicCodeFlow(), "http://app.internal/bcl?email=a@example.com"),
			status:  http.StatusBadRequest,
			code:    "handler.client_backchannel_logout.uri_http_public_client",
			english: "Back-channel logout URI must use https on a public client. Plain http is allowed only on a confidential client an administrator created.",
			//nolint:misspell // the pt-BR catalog's text: "confidencial" is Portuguese, not a misspelling of "confidential"
			portuguese: "A back-channel logout URI precisa usar https em um cliente público. http simples só é permitido em um cliente confidencial criado por um administrador.",
		},
		{
			name:    "an http URI on a confidential client that registered itself",
			serve:   saveURI(selfRegisteredCodeFlow(), "http://app.internal/bcl"),
			status:  http.StatusBadRequest,
			code:    "handler.client_backchannel_logout.uri_http_self_registered",
			english: "Back-channel logout URI must use https on a client that registered itself, whatever its type. Plain http is allowed only on a confidential client an administrator created: http://app.internal/bcl",
			//nolint:misspell // the pt-BR catalog's text: "confidencial" is Portuguese, not a misspelling of "confidential"
			portuguese: "A back-channel logout URI precisa usar https em um cliente que se registrou sozinho, seja qual for o tipo. http simples só é permitido em um cliente confidencial criado por um administrador: http://app.internal/bcl",
		},
		{
			name:    "an http URI carrying @ on a confidential client that registered itself",
			serve:   saveURI(selfRegisteredCodeFlow(), "http://app.internal/bcl?email=a@example.com"),
			status:  http.StatusBadRequest,
			code:    "handler.client_backchannel_logout.uri_http_self_registered",
			english: "Back-channel logout URI must use https on a client that registered itself, whatever its type. Plain http is allowed only on a confidential client an administrator created.",
			//nolint:misspell // the pt-BR catalog's text: "confidencial" is Portuguese, not a misspelling of "confidential"
			portuguese: "A back-channel logout URI precisa usar https em um cliente que se registrou sozinho, seja qual for o tipo. http simples só é permitido em um cliente confidencial criado por um administrador.",
		},
		{
			name:       "a URI breaking RFC 3986 syntax",
			serve:      saveURI(codeFlow(), "https://example.com/bcl[bad]"),
			status:     http.StatusBadRequest,
			code:       "handler.client_backchannel_logout.uri_invalid_syntax",
			english:    "Back-channel logout URI must be valid RFC 3986 syntax (percent-encode spaces, non-ASCII characters and brackets outside an IPv6 address).",
			portuguese: "A back-channel logout URI precisa seguir a sintaxe da RFC 3986 (codifique por porcentagem espaços, caracteres não ASCII e colchetes fora de um endereço IPv6).",
		},
	})
}

func TestClientGroupMembershipRefusals_AreInTheRequestsLanguage(t *testing.T) {
	tooManyGroups := make([]string, maxGroupIDsPerRequest+1)
	for i := range tooManyGroups {
		tooManyGroups[i] = "1"
	}

	assertRefusalLanguages(t, []refusalCase{
		{
			name: "a client's groups saved with too many ids",
			serve: func(t *testing.T, acceptLanguage string) *httptest.ResponseRecorder {
				body := `{"groupIds":[` + strings.Join(tooManyGroups, ",") + `],"expectedGroupIds":[]}`
				rr := httptest.NewRecorder()
				HandleClientGroupsPut(datamocks.NewDatabase(t), handlersmocks.NewAuditLogger(t)).
					ServeHTTP(rr, clientRefusalRequest(http.MethodPut, "/api/v1/admin/clients/7/groups", body, acceptLanguage))
				return rr
			},
			status:     http.StatusBadRequest,
			code:       "handler.client_groups.too_many",
			english:    "Too many group ids",
			portuguese: "Há IDs de grupo demais na requisição",
		},
		{
			name: "a client's groups naming a missing group",
			serve: func(t *testing.T, acceptLanguage string) *httptest.ResponseRecorder {
				database := datamocks.NewDatabase(t)
				database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).
					Return(&record.Client{ID: 7, ClientIdentifier: "svc"}, nil).Once()
				database.On("GetGroupsByIDs", mock.Anything, (*sql.Tx)(nil), []int64{99}).
					Return([]record.Group{}, nil).Once()
				rr := httptest.NewRecorder()
				HandleClientGroupsPut(database, handlersmocks.NewAuditLogger(t)).
					ServeHTTP(rr, clientRefusalRequest(http.MethodPut, "/api/v1/admin/clients/7/groups", `{"groupIds":[99],"expectedGroupIds":[]}`, acceptLanguage))
				return rr
			},
			status:     http.StatusBadRequest,
			code:       "handler.client_groups.not_found",
			english:    "One or more groups not found.",
			portuguese: "Um ou mais grupos não foram encontrados.",
		},
		{
			name: "adding a client already in the group",
			serve: func(t *testing.T, acceptLanguage string) *httptest.ResponseRecorder {
				database := datamocks.NewDatabase(t)
				database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(5)).
					Return(&record.Group{ID: 5, GroupIdentifier: "ops"}, nil).Once()
				database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).
					Return(&record.Client{ID: 7, ClientIdentifier: "svc"}, nil).Once()
				database.On("GetClientGroupByClientIDAndGroupID", mock.Anything, (*sql.Tx)(nil), int64(7), int64(5)).
					Return(&record.ClientGroup{ID: 9, ClientID: 7, GroupID: 5}, nil).Once()
				req := inRequestLanguage(withPathValue(httptest.NewRequest(http.MethodPost, "/api/v1/admin/groups/5/client-members", strings.NewReader(`{"clientId":7}`)), "id", "5"), acceptLanguage)
				rr := httptest.NewRecorder()
				HandleGroupClientMemberAddPost(database, handlersmocks.NewAuditLogger(t)).ServeHTTP(rr, req)
				return rr
			},
			status:     http.StatusBadRequest,
			code:       "handler.group_client_member.already_member",
			english:    "Client is already a member of this group.",
			portuguese: "O cliente já é membro deste grupo.",
		},
		{
			name: "removing a client not in the group",
			serve: func(t *testing.T, acceptLanguage string) *httptest.ResponseRecorder {
				database := datamocks.NewDatabase(t)
				database.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(5)).
					Return(&record.Group{ID: 5, GroupIdentifier: "ops"}, nil).Once()
				database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).
					Return(&record.Client{ID: 7, ClientIdentifier: "svc"}, nil).Once()
				database.On("GetClientGroupByClientIDAndGroupID", mock.Anything, (*sql.Tx)(nil), int64(7), int64(5)).
					Return((*record.ClientGroup)(nil), nil).Once()
				req := httptest.NewRequest(http.MethodDelete, "/api/v1/admin/groups/5/client-members/7", nil)
				req.SetPathValue("id", "5")
				req.SetPathValue("clientId", "7")
				req = inRequestLanguage(req, acceptLanguage)
				rr := httptest.NewRecorder()
				HandleGroupClientMemberDelete(database, handlersmocks.NewAuditLogger(t)).ServeHTTP(rr, req)
				return rr
			},
			status:     http.StatusBadRequest,
			code:       "handler.group_client_member.not_member",
			english:    "Client is not a member of this group.",
			portuguese: "O cliente não é membro deste grupo.",
		},
	})
}
