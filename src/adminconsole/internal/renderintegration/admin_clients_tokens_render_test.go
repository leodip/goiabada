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
	global  *api.ClientGlobalSettingsResponse
	refusal string
	// code is the refusal's error_code, its catalog key, as the auth server answers a client's
	// refusal (#617).
	code  string
	saved bool
	// dpopRefusal is the message the DPoP requirement's write is refused with, when set.
	dpopRefusal string
}

func (s *tokensTabAPI) GetClient(_ context.Context, _ string, _ int64) (*api.GetClientResponse, error) {
	global := api.ClientGlobalSettingsResponse{
		TokenExpirationInSeconds:                3600,
		RefreshTokenOfflineIdleTimeoutInSeconds: 86400,
		RefreshTokenOfflineMaxLifetimeInSeconds: 2592000,
		IncludeOpenIDConnectClaimsInIDToken:     true,
	}
	if s.global != nil {
		global = *s.global
	}
	return &api.GetClientResponse{
		Client:         *s.stored,
		GlobalSettings: global,
		CallerCan:      api.ClientCallerCanResponse{Change: true},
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

// The first draw of the tab shows the client as stored: every duration in its largest exact whole
// unit through days (or 0 seconds for inheritance), the shared always-visible zero hint linked to
// all three duration fields, the current global readout, fixed-value distinction, and both claims
// choices (#1204 decisions 4-7).
func TestRender_AdminClientTokens_TheFirstDrawShowsTheStoredClient(t *testing.T) {
	t.Run("fixed overrides open in largest exact whole unit through days without global readout", func(t *testing.T) {
		// tokenExpiration = 3600 equals global 3600: fixed value shows 1 hour, never "Uses the global setting".
		client := storedTokensClient()
		client.TokenExpirationInSeconds = 3600
		apiClient := &tokensTabAPI{stored: client}

		out := serveClientTokens(t,
			adminclienthandlers.HandleTokensGet(render.New(web.TemplateFS(), web.StaticFS()), newRenderSessionStore(t), apiClient),
			http.MethodGet, nil)

		assert.Contains(t, out, `<h1 class="page-title" id="page-title"><bdi dir="ltr">portal</bdi></h1>`)
		assert.Equal(t, "1", durationValue(t, out, "tokenExpirationAmount"))
		assert.Contains(t, out, `<input type="hidden" name="tokenExpirationUnit" value="hours" data-duration-unit-input>`)
		assert.Equal(t, "1", durationValue(t, out, "refreshTokenOfflineIdleTimeoutAmount"))
		assert.Contains(t, out, `<input type="hidden" name="refreshTokenOfflineIdleTimeoutUnit" value="hours" data-duration-unit-input>`)
		assert.Equal(t, "1", durationValue(t, out, "refreshTokenOfflineMaxLifetimeAmount"))
		assert.Contains(t, out, `<input type="hidden" name="refreshTokenOfflineMaxLifetimeUnit" value="days" data-duration-unit-input>`)
		assert.NotContains(t, out, `name="tokenExpirationInSeconds"`)
		assert.NotContains(t, out, `name="refreshTokenOfflineIdleTimeoutInSeconds"`)
		assert.NotContains(t, out, `name="refreshTokenOfflineMaxLifetimeInSeconds"`)
		assert.Equal(t, "default", checkedChoice(t, out, "includeOpenIDConnectClaimsInAccessToken"))
		assert.Equal(t, "on", checkedChoice(t, out, "includeOpenIDConnectClaimsInIdToken"))

		// Shared zero hint is rendered once in the lead and associated with all three duration fields.
		assert.Contains(t, out, `<span id="tokensZeroHint">`)
		assert.Contains(t, out, `aria-describedby="tokenExpirationFixedUnit tokenExpirationDescription tokenExpirationHint tokensZeroHint"`)
		assert.Contains(t, out, `aria-describedby="refreshTokenOfflineIdleTimeoutFixedUnit refreshTokenOfflineIdleTimeoutDescription refreshTokenOfflineIdleTimeoutHint tokensZeroHint"`)
		assert.Contains(t, out, `aria-describedby="refreshTokenOfflineMaxLifetimeFixedUnit refreshTokenOfflineMaxLifetimeDescription refreshTokenOfflineMaxLifetimeHint tokensZeroHint"`)

		// Each "use the global setting" claims choice names what the global setting is now, and each
		// duration readout carries its global seconds and shared bounds (0..160000000).
		assert.Contains(t, out, `value="default" checked><span>Usar a configuração global (não incluir)</span>`)
		assert.Equal(t, 1, strings.Count(out, `Usar a configuração global (incluir)`))
		assert.Contains(t, out, `data-duration-for="tokenExpirationAmount" data-duration-global="3600" data-duration-min="0" data-duration-max="160000000"`)
		assert.Contains(t, out, `data-duration-for="refreshTokenOfflineIdleTimeoutAmount" data-duration-global="86400" data-duration-min="0" data-duration-max="160000000"`)
		assert.Contains(t, out, `data-duration-for="refreshTokenOfflineMaxLifetimeAmount" data-duration-global="2592000" data-duration-min="0" data-duration-max="160000000"`)
		assert.Contains(t, out, `data-duration-zero="Usa a configuração global"`)
		assert.NotContains(t, out, `data-duration-too-short=`)
		// Fixed value equal to global (3600s) is not labeled as using the global setting.
		assert.NotContains(t, out, `Usa a configuração global (1 hora)`)
		assert.NotContains(t, out, `0 usa a configuração global (1 hora)`)
	})

	t.Run("inherited overrides open as 0 seconds with server-rendered current global readout", func(t *testing.T) {
		client := storedTokensClient()
		client.TokenExpirationInSeconds = 0
		client.RefreshTokenOfflineIdleTimeoutInSeconds = 0
		client.RefreshTokenOfflineMaxLifetimeInSeconds = 0
		apiClient := &tokensTabAPI{stored: client}

		out := serveClientTokens(t,
			adminclienthandlers.HandleTokensGet(render.New(web.TemplateFS(), web.StaticFS()), newRenderSessionStore(t), apiClient),
			http.MethodGet, nil)

		assert.Equal(t, "0", durationValue(t, out, "tokenExpirationAmount"))
		assert.Contains(t, out, `<input type="hidden" name="tokenExpirationUnit" value="seconds" data-duration-unit-input>`)
		assert.Contains(t, out, `id="tokenExpirationDescription" data-duration-for="tokenExpirationAmount" data-duration-global="3600" data-duration-min="0" data-duration-max="160000000" aria-live="polite">0 usa a configuração global (1 hora)</p>`)
		assert.Contains(t, out, `id="refreshTokenOfflineIdleTimeoutDescription" data-duration-for="refreshTokenOfflineIdleTimeoutAmount" data-duration-global="86400" data-duration-min="0" data-duration-max="160000000" aria-live="polite">0 usa a configuração global (1 dia)</p>`)
		assert.Contains(t, out, `id="refreshTokenOfflineMaxLifetimeDescription" data-duration-for="refreshTokenOfflineMaxLifetimeAmount" data-duration-global="2592000" data-duration-min="0" data-duration-max="160000000" aria-live="polite">0 usa a configuração global (30 dias)</p>`)
	})

	t.Run("fixed value equal to global stays fixed after global changes while inherited follows global", func(t *testing.T) {
		client := storedTokensClient()
		client.TokenExpirationInSeconds = 3600 // fixed equal to initial global 3600
		client.RefreshTokenOfflineIdleTimeoutInSeconds = 0
		apiClient := &tokensTabAPI{
			stored: client,
			global: &api.ClientGlobalSettingsResponse{
				TokenExpirationInSeconds:                7200, // global changed to 2 hours
				RefreshTokenOfflineIdleTimeoutInSeconds: 172800,
				RefreshTokenOfflineMaxLifetimeInSeconds: 2592000,
			},
		}

		out := serveClientTokens(t,
			adminclienthandlers.HandleTokensGet(render.New(web.TemplateFS(), web.StaticFS()), newRenderSessionStore(t), apiClient),
			http.MethodGet, nil)

		assert.Equal(t, "1", durationValue(t, out, "tokenExpirationAmount"))
		assert.Contains(t, out, `<input type="hidden" name="tokenExpirationUnit" value="hours" data-duration-unit-input>`)
		assert.Contains(t, out, `id="tokenExpirationDescription" data-duration-for="tokenExpirationAmount" data-duration-global="7200" data-duration-min="0" data-duration-max="160000000" aria-live="polite"></p>`)
		assert.Equal(t, "0", durationValue(t, out, "refreshTokenOfflineIdleTimeoutAmount"))
		assert.Contains(t, out, `id="refreshTokenOfflineIdleTimeoutDescription" data-duration-for="refreshTokenOfflineIdleTimeoutAmount" data-duration-global="172800" data-duration-min="0" data-duration-max="160000000" aria-live="polite">0 usa a configuração global (2 dias)</p>`)
	})
}

// A refused save draws the tab again with every input as the administrator submitted it: each
// duration amount and unit as chosen, and both OpenID Connect claims choices as chosen (#562, #1204).
func TestRender_AdminClientTokens_ARefusedSaveKeepsWhatWasSubmitted(t *testing.T) {
	const invalidWholeNum = "Informe um número inteiro usando os dígitos de 0 a 9."
	const localRangeRefusal = "Informe no máximo 61 meses (máximo: 160000000 segundos)."
	const globalMaxRefusal = "O tempo ocioso offline não pode ser maior que a duração máxima offline global usada por este cliente (exibida como 30 dias; o limite do servidor pode ser diferente). Informe no máximo 4 semanas (máximo: 30 dias)."
	testCases := []struct {
		name        string
		expAmt      string
		expUnit     string
		idleAmt     string
		idleUnit    string
		maxAmt      string
		maxUnit     string
		code        string
		message     string
		field       string
		describedBy string
		nextID      string
		wantSaved   bool
	}{
		{name: "an expiration that is not a number", expAmt: "5 minutes", expUnit: "minutes", idleAmt: "2", idleUnit: "hours", maxAmt: "1", maxUnit: "days",
			message: invalidWholeNum, field: "tokenExpirationAmount",
			describedBy: "tokenExpirationAmount-error tokenExpirationFixedUnit tokenExpirationDescription tokenExpirationHint tokensZeroHint", nextID: "tokenExpirationDescription"},
		{name: "an idle timeout that is not a number", expAmt: "10", expUnit: "minutes", idleAmt: "two hours", idleUnit: "hours", maxAmt: "1", maxUnit: "days",
			message: invalidWholeNum, field: "refreshTokenOfflineIdleTimeoutAmount",
			describedBy: "refreshTokenOfflineIdleTimeoutAmount-error refreshTokenOfflineIdleTimeoutFixedUnit refreshTokenOfflineIdleTimeoutDescription refreshTokenOfflineIdleTimeoutHint tokensZeroHint", nextID: "refreshTokenOfflineIdleTimeoutDescription"},
		{name: "a max lifetime that is not a number", expAmt: "10", expUnit: "minutes", idleAmt: "2", idleUnit: "hours", maxAmt: "a day", maxUnit: "days",
			message: invalidWholeNum, field: "refreshTokenOfflineMaxLifetimeAmount",
			describedBy: "refreshTokenOfflineMaxLifetimeAmount-error refreshTokenOfflineMaxLifetimeFixedUnit refreshTokenOfflineMaxLifetimeDescription refreshTokenOfflineMaxLifetimeHint tokensZeroHint", nextID: "refreshTokenOfflineMaxLifetimeDescription"},
		{name: "an expiration above the shared maximum in months refused by the console", expAmt: "62", expUnit: "months", idleAmt: "2", idleUnit: "hours", maxAmt: "1", maxUnit: "days",
			message: localRangeRefusal, field: "tokenExpirationAmount",
			describedBy: "tokenExpirationAmount-error tokenExpirationFixedUnit tokenExpirationDescription tokenExpirationHint tokensZeroHint", nextID: "tokenExpirationDescription"},
		{name: "an idle timeout above the inherited global maximum lifetime", expAmt: "10", expUnit: "minutes", idleAmt: "5", idleUnit: "weeks", maxAmt: "0", maxUnit: "seconds",
			code: "handler.client_tokens.offline_idle_timeout_above_global_max_lifetime", message: globalMaxRefusal, field: "refreshTokenOfflineIdleTimeoutAmount",
			describedBy: "refreshTokenOfflineIdleTimeoutAmount-error refreshTokenOfflineIdleTimeoutFixedUnit refreshTokenOfflineIdleTimeoutDescription refreshTokenOfflineIdleTimeoutHint tokensZeroHint", nextID: "refreshTokenOfflineIdleTimeoutDescription", wantSaved: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			apiClient := &tokensTabAPI{stored: storedTokensClient(), refusal: tc.message,
				code: tc.code}

			out := serveClientTokens(t,
				adminclienthandlers.HandleTokensPost(render.New(web.TemplateFS(), web.StaticFS()), nil, apiClient, nil, "https://console.example"),
				http.MethodPost, url.Values{
					"tokenExpirationAmount":                   {tc.expAmt},
					"tokenExpirationUnit":                     {tc.expUnit},
					"refreshTokenOfflineIdleTimeoutAmount":    {tc.idleAmt},
					"refreshTokenOfflineIdleTimeoutUnit":      {tc.idleUnit},
					"refreshTokenOfflineMaxLifetimeAmount":    {tc.maxAmt},
					"refreshTokenOfflineMaxLifetimeUnit":      {tc.maxUnit},
					"includeOpenIDConnectClaimsInAccessToken": {"off"},
					"includeOpenIDConnectClaimsInIdToken":     {"default"},
				})

			assert.Equal(t, tc.wantSaved, apiClient.saved)
			assert.NotContains(t, out, `id="tokens-error"`)
			assert.NotContains(t, out, `notice-danger`)
			assert.Contains(t, out, `<h1 class="page-title" id="page-title"><bdi dir="ltr">portal</bdi></h1>`, "the page heading names the stored client")

			assert.Equal(t, tc.expAmt, durationValue(t, out, "tokenExpirationAmount"))
			assert.Contains(t, out, `<input type="hidden" name="tokenExpirationUnit" value="`+tc.expUnit+`" data-duration-unit-input>`)
			assert.Equal(t, tc.idleAmt, durationValue(t, out, "refreshTokenOfflineIdleTimeoutAmount"))
			assert.Contains(t, out, `<input type="hidden" name="refreshTokenOfflineIdleTimeoutUnit" value="`+tc.idleUnit+`" data-duration-unit-input>`)
			assert.Equal(t, tc.maxAmt, durationValue(t, out, "refreshTokenOfflineMaxLifetimeAmount"))
			assert.Contains(t, out, `<input type="hidden" name="refreshTokenOfflineMaxLifetimeUnit" value="`+tc.maxUnit+`" data-duration-unit-input>`)
			assert.Equal(t, "off", checkedChoice(t, out, "includeOpenIDConnectClaimsInAccessToken"))
			assert.Equal(t, "default", checkedChoice(t, out, "includeOpenIDConnectClaimsInIdToken"))

			// The duration a refusal names, the console's own or the auth server's by its key, is
			// marked invalid, focused, and described first by the field-error drawn directly under
			// its controls row, before its duration readout and help (#845, #1204).
			assert.Contains(t, out, `id="`+tc.field+`" type="text" inputmode="numeric" name="`+tc.field+`"`)
			assert.Contains(t, out, `aria-describedby="`+tc.describedBy+`" aria-invalid="true" autofocus>`)
			assert.Regexp(t, `<p class="field-error" id="`+tc.field+`-error">`+regexp.QuoteMeta(tc.message)+`</p>\s*<div class="min-w-0">\s*<p class="field-hint font-semibold" id="`+tc.nextID+`"`, out)
			assert.Equal(t, 1, strings.Count(out, `class="field-error"`))
			assert.Equal(t, 1, strings.Count(out, `autofocus`))
		})
	}

	t.Run("no field", func(t *testing.T) {
		apiClient := &tokensTabAPI{stored: storedTokensClient(), refusal: "Erro geral de tokens.", code: "VALIDATION_ERROR"}

		out := serveClientTokens(t,
			adminclienthandlers.HandleTokensPost(render.New(web.TemplateFS(), web.StaticFS()), nil, apiClient, nil, "https://console.example"),
			http.MethodPost, url.Values{
				"tokenExpirationAmount":                   {"10"},
				"tokenExpirationUnit":                     {"minutes"},
				"refreshTokenOfflineIdleTimeoutAmount":    {"2"},
				"refreshTokenOfflineIdleTimeoutUnit":      {"hours"},
				"refreshTokenOfflineMaxLifetimeAmount":    {"1"},
				"refreshTokenOfflineMaxLifetimeUnit":      {"days"},
				"includeOpenIDConnectClaimsInAccessToken": {"off"},
				"includeOpenIDConnectClaimsInIdToken":     {"default"},
			})

		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="tokens-error">`)
		assert.Contains(t, out, `<p>Erro geral de tokens.</p>`)
		assert.NotContains(t, out, `class="field-error"`)
		assert.NotContains(t, out, `aria-invalid="true"`)
		assert.NotContains(t, out, `autofocus`)
	})

	t.Run("stale legacy form redraws stored values with top review notice", func(t *testing.T) {
		apiClient := &tokensTabAPI{stored: storedTokensClient()}

		out := serveClientTokens(t,
			adminclienthandlers.HandleTokensPost(render.New(web.TemplateFS(), web.StaticFS()), nil, apiClient, nil, "https://console.example"),
			http.MethodPost, url.Values{
				"tokenExpirationInSeconds":                {"600"},
				"refreshTokenOfflineIdleTimeoutInSeconds": {"7200"},
				"refreshTokenOfflineMaxLifetimeInSeconds": {"90000"},
				"includeOpenIDConnectClaimsInAccessToken": {"off"},
				"includeOpenIDConnectClaimsInIdToken":     {"default"},
			})

		assert.False(t, apiClient.saved)
		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="tokens-error">`)
		assert.Equal(t, "5", durationValue(t, out, "tokenExpirationAmount"))
		assert.Equal(t, "default", checkedChoice(t, out, "includeOpenIDConnectClaimsInAccessToken"))
		assert.Equal(t, "on", checkedChoice(t, out, "includeOpenIDConnectClaimsInIdToken"))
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

	assert.Contains(t, out, `id="tokenExpirationAmount"`, "the rest of the tab is drawn")
	assert.Contains(t, out, `data-confirm-dialog="confirmSave"`, "system client confirmation is preserved")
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
			"tokenExpirationAmount":                   {"5"},
			"tokenExpirationUnit":                     {"minutes"},
			"refreshTokenOfflineIdleTimeoutAmount":    {"1"},
			"refreshTokenOfflineIdleTimeoutUnit":      {"hours"},
			"refreshTokenOfflineMaxLifetimeAmount":    {"1"},
			"refreshTokenOfflineMaxLifetimeUnit":      {"days"},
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

// Slice 7: Read-only client Tokens formats inherited and fixed durations using the shared exact
// unit rule, distinguishes fixed values even when equal to the global value, preserves global-link
// and manage-only access rules, and draws no form controls (#1204 decisions 5 and 9).
func TestRender_AdminClientTokens_ReadOnlyMatchesEditor(t *testing.T) {
	renderer := partialAccessRenderer()
	publicSettings := &api.PublicSettingsResponse{AppName: "Test"}

	t.Run("distinguishes inherited from fixed including fixed equal to global, and gates global link", func(t *testing.T) {
		client := &api.ClientResponse{
			ID:                                      7,
			ClientIdentifier:                        "portal",
			TokenExpirationInSeconds:                3600, // fixed, equal to global 3600
			RefreshTokenOfflineIdleTimeoutInSeconds: 90,   // fixed 90 seconds
			RefreshTokenOfflineMaxLifetimeInSeconds: 0,    // inherited (global 604800 -> 7 days)
			IncludeOpenIDConnectClaimsInAccessToken: "default",
			IncludeOpenIDConnectClaimsInIDToken:     "off",
			DPoPBoundAccessTokens:                   true,
		}
		bind := map[string]interface{}{
			"client":   client,
			"settings": adminclienthandlers.ClientTokensFrom(client),
			"global": api.ClientGlobalSettingsResponse{
				TokenExpirationInSeconds:                3600,
				RefreshTokenOfflineIdleTimeoutInSeconds: 86400,
				RefreshTokenOfflineMaxLifetimeInSeconds: 604800,
				IncludeOpenIDConnectClaimsInAccessToken: true,
				IncludeOpenIDConnectClaimsInIDToken:     false,
			},
			"callerCan": api.ClientCallerCanResponse{Change: true},
		}

		// read-clients alone: no global link, no form controls, inherited vs fixed clearly distinct.
		reader := renderPageWithScope(t, renderer, "/admin/clients/7/tokens", "/layouts/menu_layout.html", "/admin_clients_tokens.html",
			bind, nil, "openid authserver:read-clients", "en", publicSettings)
		assert.NotContains(t, reader, `<form`)
		assert.NotContains(t, reader, `<input`)
		assert.NotContains(t, reader, `<select`)
		assert.NotContains(t, reader, `id="btnSave"`)
		assert.NotContains(t, reader, `/admin/settings/tokens`)
		assert.NotContains(t, reader, "in seconds")
		assert.Contains(t, reader, `<dd>1 hour</dd>`)
		assert.NotContains(t, reader, `Uses the global setting (1 hour)`, "fixed value equal to global must not claim inheritance")
		assert.Contains(t, reader, `<dd>90 seconds</dd>`)
		assert.Contains(t, reader, `<dd>Uses the global setting (7 days)</dd>`)
		assert.NotContains(t, reader, `3600 seconds`)
		assert.NotContains(t, reader, `604800 seconds`)
		assert.Contains(t, reader, `<dd>Use the global setting (include them)</dd>`)
		assert.Contains(t, reader, `<dd>Leave them out</dd>`)
		assert.Contains(t, reader, `<dd>Yes</dd>`)

		// admin-read (clients.read + settings.read): shows global link while staying read-only.
		adminReader := renderPageWithScope(t, renderer, "/admin/clients/7/tokens", "/layouts/menu_layout.html", "/admin_clients_tokens.html",
			bind, nil, "openid authserver:admin-read", "en", publicSettings)
		assert.Contains(t, adminReader, `href="/admin/settings/tokens"`)
		assert.NotContains(t, adminReader, `<form`)
		assert.NotContains(t, adminReader, `id="btnSave"`)

		// Localized pt-BR read-only counts.
		ptReader := renderPageWithScope(t, renderer, "/admin/clients/7/tokens", "/layouts/menu_layout.html", "/admin_clients_tokens.html",
			bind, nil, "openid authserver:read-clients", "pt-BR", publicSettings)
		assert.Contains(t, ptReader, `<dd>1 hora</dd>`)
		assert.Contains(t, ptReader, `<dd>90 segundos</dd>`)
		assert.Contains(t, ptReader, `<dd>Usa a configuração global (7 dias)</dd>`)
	})

	t.Run("zero global fallback omits parenthesized duration and system client hides DPoP", func(t *testing.T) {
		client := &api.ClientResponse{
			ID:                                      7,
			ClientIdentifier:                        "admin-console-client",
			IsSystemLevelClient:                     true,
			TokenExpirationInSeconds:                0,
			RefreshTokenOfflineIdleTimeoutInSeconds: 0,
			RefreshTokenOfflineMaxLifetimeInSeconds: 604800,
			IncludeOpenIDConnectClaimsInAccessToken: "on",
			IncludeOpenIDConnectClaimsInIDToken:     "default",
		}
		out := renderPageWithScope(t, renderer, "/admin/clients/7/tokens", "/layouts/menu_layout.html", "/admin_clients_tokens.html",
			map[string]interface{}{
				"client":    client,
				"settings":  adminclienthandlers.ClientTokensFrom(client),
				"global":    api.ClientGlobalSettingsResponse{},
				"callerCan": api.ClientCallerCanResponse{Change: false},
			}, nil, "openid authserver:manage-clients", "en", publicSettings)

		assert.Contains(t, out, "Only a person who holds authserver:manage can change this.")
		assert.Contains(t, out, `<dd>Uses the global setting</dd>`)
		assert.NotContains(t, out, `0 seconds`)
		assert.Contains(t, out, `<dd>7 days</dd>`)
		assert.NotContains(t, out, `Require DPoP`)
		assert.NotContains(t, out, `<form`)
	})
}
