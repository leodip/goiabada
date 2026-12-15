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
	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminclienthandlers"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/sessionkeys"
	web "github.com/leodip/goiabada/adminconsole/web"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/sessionstore"
	"github.com/leodip/goiabada/core/sessionstore/sessiontest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// tokensTabAPI is the auth server as the client Tokens tab reaches it: the client as stored, and a
// save it refuses with a 400 the administrator can act on.
type tokensTabAPI struct {
	stored  *api.ClientResponse
	refusal string
	// code is the refusal's error_code, its catalog key, as the auth server answers a client's
	// refusal (#617).
	code  string
	saved bool
	// dpopRefusal is the message the DPoP requirement's write is refused with, when set.
	dpopRefusal string
}

func (s *tokensTabAPI) GetClient(_ context.Context, _ string, _ int64) (*api.GetClientResponse, error) {
	return &api.GetClientResponse{
		Client: *s.stored,
		GlobalSettings: api.ClientGlobalSettingsResponse{
			TokenExpirationInSeconds:                3600,
			RefreshTokenOfflineIdleTimeoutInSeconds: 86400,
			RefreshTokenOfflineMaxLifetimeInSeconds: 2592000,
			IncludeOpenIDConnectClaimsInIDToken:     true,
		},
		CallerCan: api.ClientCallerCanResponse{Change: true},
	}, nil
}

func (s *tokensTabAPI) UpdateClientTokens(_ context.Context, _ string, _ int64,
	_ *api.UpdateClientTokensRequest) (*api.ClientResponse, error) {
	s.saved = true
	return nil, &apiclient.APIError{Code: s.code, Message: s.refusal, StatusCode: http.StatusBadRequest}
}

// UpdateClientDPoP refuses the requirement with dpopRefusal when one is set, and answers the stored
// client otherwise.
func (s *tokensTabAPI) UpdateClientDPoP(_ context.Context, _ string, _ int64,
	_ *api.UpdateClientDPoPRequest) (*api.ClientResponse, error) {
	if s.dpopRefusal != "" {
		return nil, &apiclient.APIError{Code: "VALIDATION_ERROR", Message: s.dpopRefusal, StatusCode: http.StatusBadRequest}
	}
	return s.stored, nil
}

// storedTokensClient is the client as stored: every duration a number, and the two OpenID Connect
// claims choices each a different one of the three values.
func storedTokensClient() *api.ClientResponse {
	return &api.ClientResponse{ID: 7, ClientIdentifier: "portal", Enabled: true,
		TokenExpirationInSeconds:                300,
		RefreshTokenOfflineIdleTimeoutInSeconds: 3600,
		RefreshTokenOfflineMaxLifetimeInSeconds: 86400,
		IncludeOpenIDConnectClaimsInAccessToken: "default",
		IncludeOpenIDConnectClaimsInIDToken:     "on",
	}
}

// newRenderSessionStore is the real session store over an in-memory backend, which is what a
// page's first draw reads its saved flash from.
func newRenderSessionStore(t *testing.T) sessionstore.Store {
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

// serveClientTokens drives one of the Tokens tab's handlers through the real renderer, in pt-BR,
// and returns the page it answers with.
func serveClientTokens(t *testing.T, handler http.HandlerFunc, method string, form url.Values) string {
	t.Helper()
	opts := []handlertest.Option{withFullAdminJWT(), handlertest.WithPathValue("clientId", "7"),
		handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test"})}
	if form != nil {
		opts = append(opts, handlertest.WithForm(form))
	}
	req := handlertest.Request(method, "/admin/clients/7/tokens", opts...)
	req = req.WithContext(i18n.WithLocale(req.Context(), true, "pt-BR"))
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code, "the tab is drawn, not redirected: %s", rec.Body.String())
	return rec.Body.String()
}

// checkedChoice returns the value of the one radio of the named group the page draws checked, and
// fails when it draws none or more than one.
func checkedChoice(t *testing.T, out, name string) string {
	t.Helper()
	radios := regexp.MustCompile(`<input type="radio" name="`+name+`"[^>]*>`).FindAllString(out, -1)
	require.Len(t, radios, 3, "the three choices of %s", name)
	var checked []string
	for _, radio := range radios {
		if regexp.MustCompile(`\schecked(?:\s|>|$)`).MatchString(radio) {
			checked = append(checked, regexp.MustCompile(`value="([^"]*)"`).FindStringSubmatch(radio)[1])
		}
	}
	require.Len(t, checked, 1, "one choice of %s is checked: %v", name, checked)
	return checked[0]
}

// durationValue returns the value the page draws in the named duration input.
func durationValue(t *testing.T, out, id string) string {
	t.Helper()
	input := regexp.MustCompile(`<input [^>]*id="` + id + `"[^>]*>`).FindString(out)
	require.NotEmpty(t, input, "the %s input is rendered", id)
	value := regexp.MustCompile(`value="([^"]*)"`).FindStringSubmatch(input)
	require.NotNil(t, value, "the %s input has a value", id)
	return value[1]
}

// The first draw of the tab shows the client as stored: every duration and both choices.
func TestRender_AdminClientTokens_TheFirstDrawShowsTheStoredClient(t *testing.T) {
	apiClient := &tokensTabAPI{stored: storedTokensClient()}

	out := serveClientTokens(t,
		adminclienthandlers.HandleTokensGet(render.New(web.TemplateFS(), web.StaticFS()), newRenderSessionStore(t), apiClient),
		http.MethodGet, nil)

	assert.Contains(t, out, `<h1 class="page-title" id="page-title"><bdi dir="ltr">portal</bdi></h1>`)
	assert.Equal(t, "300", durationValue(t, out, "tokenExpirationInSeconds"))
	assert.Equal(t, "3600", durationValue(t, out, "refreshTokenOfflineIdleTimeoutInSeconds"))
	assert.Equal(t, "86400", durationValue(t, out, "refreshTokenOfflineMaxLifetimeInSeconds"))
	assert.Equal(t, "default", checkedChoice(t, out, "includeOpenIDConnectClaimsInAccessToken"))
	assert.Equal(t, "on", checkedChoice(t, out, "includeOpenIDConnectClaimsInIdToken"))

	// Each "use the global setting" names what the global setting is now: the claims left out of the
	// access token and included in the ID token, and each duration's own, which the script says
	// beside a 0 in the script string the page hands over, which the script fills (#667 decision 17).
	assert.Contains(t, out, `value="default" checked><span>Usar a configuração global (não incluir)</span>`)
	assert.Equal(t, 1, strings.Count(out, `Usar a configuração global (incluir)`))
	assert.Contains(t, out, `data-duration-for="tokenExpirationInSeconds" data-duration-global="3600" data-duration-min="0" data-duration-max="160000000"`)
	assert.Contains(t, out, `data-duration-for="refreshTokenOfflineIdleTimeoutInSeconds" data-duration-global="86400" data-duration-min="0" data-duration-max="160000000"`)
	assert.Contains(t, out, `data-duration-for="refreshTokenOfflineMaxLifetimeInSeconds" data-duration-global="2592000" data-duration-min="0" data-duration-max="160000000"`)
	assert.Contains(t, out, `data-duration-too-short="Informe 0 ou mais segundos."`)
	assert.Contains(t, out, `data-duration-zero="Usa a configuração global">`)
}

// A refused save draws the tab again with every input as the administrator submitted it: each
// duration as typed, a number or not, and both OpenID Connect claims choices as chosen. The choices
// used to be drawn from the stored client and a duration that was not a number replaced by the
// stored one, so the page showed values nobody had submitted beside the refusal (#562).
func TestRender_AdminClientTokens_ARefusedSaveKeepsWhatWasSubmitted(t *testing.T) {
	const localRangeRefusal = "A duração do token precisa estar entre 0 e 160000000 segundos."
	const globalMaxRefusal = "O tempo ocioso offline não pode ser maior que a duração máxima offline global de 2592000 segundos, usada por este cliente."
	testCases := []struct {
		name        string
		expiration  string
		idle        string
		maxLife     string
		code        string
		message     string
		field       string
		describedBy string
		nextID      string
		wantSaved   bool
	}{
		{name: "an expiration that is not a number", expiration: "5 minutes", idle: "7200", maxLife: "90000",
			message: "Informe a duração do token como um número inteiro de segundos usando os dígitos de 0 a 9.", field: "tokenExpirationInSeconds",
			describedBy: "tokenExpirationInSeconds-error tokenExpirationDescription tokenExpirationHint", nextID: "tokenExpirationDescription"},
		{name: "an idle timeout that is not a number", expiration: "600", idle: "two hours", maxLife: "90000",
			message: "Informe o tempo ocioso offline como um número inteiro de segundos usando os dígitos de 0 a 9.", field: "refreshTokenOfflineIdleTimeoutInSeconds",
			describedBy: "refreshTokenOfflineIdleTimeoutInSeconds-error refreshTokenOfflineIdleTimeoutDescription refreshTokenOfflineIdleTimeoutHint", nextID: "refreshTokenOfflineIdleTimeoutDescription"},
		{name: "a max lifetime that is not a number", expiration: "600", idle: "7200", maxLife: "a day",
			message: "Informe a duração máxima offline como um número inteiro de segundos usando os dígitos de 0 a 9.", field: "refreshTokenOfflineMaxLifetimeInSeconds",
			describedBy: "refreshTokenOfflineMaxLifetimeInSeconds-error refreshTokenOfflineMaxLifetimeDescription refreshTokenOfflineMaxLifetimeHint", nextID: "refreshTokenOfflineMaxLifetimeDescription"},
		{name: "an expiration above the shared maximum refused by the console", expiration: "160000001", idle: "7200", maxLife: "90000",
			message: localRangeRefusal, field: "tokenExpirationInSeconds",
			describedBy: "tokenExpirationInSeconds-error tokenExpirationDescription tokenExpirationHint", nextID: "tokenExpirationDescription"},
		{name: "an idle timeout above the inherited global maximum lifetime", expiration: "600", idle: "2592001", maxLife: "0",
			code: "handler.client_tokens.offline_idle_timeout_above_global_max_lifetime", message: globalMaxRefusal, field: "refreshTokenOfflineIdleTimeoutInSeconds",
			describedBy: "refreshTokenOfflineIdleTimeoutInSeconds-error refreshTokenOfflineIdleTimeoutDescription refreshTokenOfflineIdleTimeoutHint", nextID: "refreshTokenOfflineIdleTimeoutDescription", wantSaved: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			apiClient := &tokensTabAPI{stored: storedTokensClient(), refusal: tc.message,
				code: tc.code}

			out := serveClientTokens(t,
				adminclienthandlers.HandleTokensPost(render.New(web.TemplateFS(), web.StaticFS()), nil, apiClient, nil, "https://console.example"),
				http.MethodPost, url.Values{
					"tokenExpirationInSeconds":                {tc.expiration},
					"refreshTokenOfflineIdleTimeoutInSeconds": {tc.idle},
					"refreshTokenOfflineMaxLifetimeInSeconds": {tc.maxLife},
					"includeOpenIDConnectClaimsInAccessToken": {"off"},
					"includeOpenIDConnectClaimsInIdToken":     {"default"},
				})

			assert.Equal(t, tc.wantSaved, apiClient.saved)
			assert.NotContains(t, out, `id="tokens-error"`)
			assert.NotContains(t, out, `notice-danger`)
			assert.Contains(t, out, `<h1 class="page-title" id="page-title"><bdi dir="ltr">portal</bdi></h1>`, "the page heading names the stored client")

			assert.Equal(t, tc.expiration, durationValue(t, out, "tokenExpirationInSeconds"))
			assert.Equal(t, tc.idle, durationValue(t, out, "refreshTokenOfflineIdleTimeoutInSeconds"))
			assert.Equal(t, tc.maxLife, durationValue(t, out, "refreshTokenOfflineMaxLifetimeInSeconds"))
			assert.Equal(t, "off", checkedChoice(t, out, "includeOpenIDConnectClaimsInAccessToken"))
			assert.Equal(t, "default", checkedChoice(t, out, "includeOpenIDConnectClaimsInIdToken"))

			// The duration a refusal names, the console's own or the auth server's by its key, is
			// marked invalid, focused, and described first by the field-error drawn directly under
			// it, before its duration readout and help (#845).
			assert.Regexp(t, `<input class="control" id="`+tc.field+`"[^>]* aria-describedby="`+tc.describedBy+`" aria-invalid="true" autofocus>\s*<p class="field-error" id="`+tc.field+`-error">`+regexp.QuoteMeta(tc.message)+`</p>\s*<p class="field-hint font-semibold" id="`+tc.nextID+`"`, out)
			assert.Equal(t, 1, strings.Count(out, tc.message))
			assert.Equal(t, 1, strings.Count(out, `autofocus`))
		})
	}

	t.Run("no field", func(t *testing.T) {
		apiClient := &tokensTabAPI{stored: storedTokensClient(), refusal: "Erro geral de tokens.", code: "VALIDATION_ERROR"}

		out := serveClientTokens(t,
			adminclienthandlers.HandleTokensPost(render.New(web.TemplateFS(), web.StaticFS()), nil, apiClient, nil, "https://console.example"),
			http.MethodPost, url.Values{
				"tokenExpirationInSeconds":                {"600"},
				"refreshTokenOfflineIdleTimeoutInSeconds": {"7200"},
				"refreshTokenOfflineMaxLifetimeInSeconds": {"90000"},
				"includeOpenIDConnectClaimsInAccessToken": {"off"},
				"includeOpenIDConnectClaimsInIdToken":     {"default"},
			})

		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="tokens-error">`)
		assert.Contains(t, out, `<p>Erro geral de tokens.</p>`)
		assert.NotContains(t, out, `class="field-error"`)
		assert.NotContains(t, out, `aria-invalid="true"`)
		assert.NotContains(t, out, `autofocus`)
	})
}

// dpopSwitchRe finds the DPoP requirement's checkbox.
var dpopSwitchRe = regexp.MustCompile(`<input [^>]*id="dpopBoundAccessTokens"[^>]*>`)

// The Tokens tab draws "Require DPoP for token requests" as a checkbox of the tab's own form, saved
// by its one Save, ticked as the client stores it, with the implicit-flow restriction said beside it
// (#42 decisions 12 and 13).
func TestRender_AdminClientTokens_TheDPoPRequirementIsASwitchOfTheTab(t *testing.T) {
	for _, stored := range []bool{true, false} {
		client := storedTokensClient()
		client.DPoPBoundAccessTokens = stored

		out := serveClientTokens(t,
			adminclienthandlers.HandleTokensGet(render.New(web.TemplateFS(), web.StaticFS()), newRenderSessionStore(t), &tokensTabAPI{stored: client}),
			http.MethodGet, nil)

		toggle := dpopSwitchRe.FindString(out)
		require.NotEmpty(t, toggle, "the switch is drawn")
		assert.Contains(t, toggle, `type="checkbox"`)
		assert.Contains(t, toggle, `name="dpopBoundAccessTokens"`)
		assert.Equal(t, stored, regexp.MustCompile(`\schecked(?:\s|>|$)`).MatchString(toggle), "stored %v", stored)
		assert.Contains(t, toggle, `aria-labelledby="dpopBoundAccessTokensLabel"`)
		assert.Contains(t, toggle, `aria-describedby="dpopBoundAccessTokensHint dpopBoundAccessTokensImplicit"`)

		assert.Contains(t, out, `<span class="choice-label" id="dpopBoundAccessTokensLabel">Exigir DPoP nas solicitações de token</span>`)
		assert.Contains(t, out, `<span class="field-hint" id="dpopBoundAccessTokensHint">Toda solicitação de token deste cliente precisa trazer uma prova DPoP`)
		assert.Contains(t, out, `<span class="field-hint" id="dpopBoundAccessTokensImplicit">Enquanto esta opção estiver ativa, o cliente não consegue access tokens pelo implicit flow`)

		// Inside the tab's one form, before its Save.
		formStart := strings.Index(out, `<form class="panel" method="post"`)
		switchAt := strings.Index(out, `id="dpopBoundAccessTokens"`)
		saveAt := strings.Index(out, `id="btnSave"`)
		formEnd := strings.Index(out, `</form>`)
		require.True(t, formStart >= 0 && switchAt > formStart && saveAt > switchAt && formEnd > saveAt,
			"the switch is in the form, before Save")
		assert.Equal(t, 1, strings.Count(out, `<form `), "the tab has one form")
	}
}

// The admin console's own client is not offered the requirement (#42 decision 12): its tab draws
// neither the switch nor its words.
func TestRender_AdminClientTokens_TheAdminConsolesClientIsNotOfferedTheDPoPRequirement(t *testing.T) {
	client := storedTokensClient()
	client.ClientIdentifier = "admin-console-client"
	client.IsSystemLevelClient = true

	out := serveClientTokens(t,
		adminclienthandlers.HandleTokensGet(render.New(web.TemplateFS(), web.StaticFS()), newRenderSessionStore(t), &tokensTabAPI{stored: client}),
		http.MethodGet, nil)

	assert.Contains(t, out, `id="tokenExpirationInSeconds"`, "the rest of the tab is drawn")
	assert.NotContains(t, out, `dpopBoundAccessTokens`)
	assert.NotContains(t, out, `Exigir DPoP`)
}

// A refused requirement, which comes after the token settings were saved, draws its field-error
// directly under the switch's label before its hints, with no top refusal notice; the switch
// names it first in aria-describedby, is marked invalid and focused, while the tab says the token
// settings were saved (#845).
func TestRender_AdminClientTokens_ARefusedRequirementIsShownBesideTheSwitch(t *testing.T) {
	const refusal = "O cliente do console de administração não pode exigir DPoP nas solicitações de token."
	apiClient := &tokensTabAPI{stored: storedTokensClient(), dpopRefusal: refusal}

	out := serveClientTokens(t,
		adminclienthandlers.HandleTokensPost(render.New(web.TemplateFS(), web.StaticFS()), nil, &savingTokensTabAPI{apiClient}, nil, "https://console.example"),
		http.MethodPost, url.Values{
			"tokenExpirationInSeconds":                {"300"},
			"refreshTokenOfflineIdleTimeoutInSeconds": {"3600"},
			"refreshTokenOfflineMaxLifetimeInSeconds": {"86400"},
			"includeOpenIDConnectClaimsInAccessToken": {"default"},
			"includeOpenIDConnectClaimsInIdToken":     {"on"},
			"dpopBoundAccessTokens":                   {"on"},
		})

	assert.NotContains(t, out, `id="dpop-error"`)
	assert.NotContains(t, out, `notice-danger`)
	assert.Contains(t, out, `<p>Configurações de tokens salvas.</p>`, "the token settings were saved first")
	toggle := dpopSwitchRe.FindString(out)
	require.NotEmpty(t, toggle)
	assert.Contains(t, toggle, `aria-labelledby="dpopBoundAccessTokensLabel"`)
	assert.Contains(t, toggle, `aria-describedby="dpopBoundAccessTokens-error dpopBoundAccessTokensHint dpopBoundAccessTokensImplicit"`)
	assert.Contains(t, toggle, ` aria-invalid="true"`)
	assert.Contains(t, toggle, ` autofocus`)
	assert.NotRegexp(t, `\schecked(?:\s|>|$)`, toggle, "the stored requirement, not the refused one")
	assert.Regexp(t, `<span class="choice-label" id="dpopBoundAccessTokensLabel">Exigir DPoP nas solicitações de token</span>\s*<span class="field-error" id="dpopBoundAccessTokens-error">`+regexp.QuoteMeta(refusal)+`</span>\s*<span class="field-hint" id="dpopBoundAccessTokensHint">`, out)
}

// savingTokensTabAPI is tokensTabAPI with a token settings write that succeeds, answering the client
// as stored.
type savingTokensTabAPI struct{ *tokensTabAPI }

func (s *savingTokensTabAPI) UpdateClientTokens(_ context.Context, _ string, _ int64,
	_ *api.UpdateClientTokensRequest) (*api.ClientResponse, error) {
	s.saved = true
	return s.stored, nil
}
