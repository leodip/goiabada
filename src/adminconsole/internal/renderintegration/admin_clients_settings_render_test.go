package renderintegration

import (
	"context"
	"html"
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
	web "github.com/leodip/goiabada/adminconsole/web"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// allowanceSwitchRe matches the administrative scopes checkbox, whatever order its attributes come in.
var allowanceSwitchRe = regexp.MustCompile(`<input [^>]*id="administrativeScopesAllowed"[^>]*>`)

// hasAttr says whether tag carries the boolean attribute name, such as checked, as an attribute of
// its own rather than inside another's name or value, such as data-stored-checked.
func hasAttr(tag, name string) bool {
	return regexp.MustCompile(`\s` + name + `(?:\s|>|$)`).MatchString(tag)
}

// buttonRe matches every button the page draws.
var buttonRe = regexp.MustCompile(`<button[^>]*>`)

func renderClientSettings(t *testing.T, client adminclienthandlers.ClientSettings, extra map[string]interface{}) string {
	t.Helper()
	return renderClientSettingsWithScope(t, client, extra, "openid authserver:manage")
}

func renderClientSettingsWithScope(t *testing.T, client adminclienthandlers.ClientSettings, extra map[string]interface{}, scope string) string {
	t.Helper()
	isManage := strings.Contains(scope, "authserver:manage ") || strings.HasSuffix(scope, "authserver:manage")
	bind := map[string]interface{}{
		"client":            client,
		"storedClient":      client,
		"savedSuccessfully": false,
		"callerCan": api.ClientCallerCanResponse{
			Change:                     true,
			SwitchAdministrativeScopes: isManage,
		},
	}
	for k, v := range extra {
		bind[k] = v
	}
	return renderPageWithScope(t, sharedRenderer, "/admin/clients/7/settings", "/layouts/menu_layout.html", "/admin_clients_settings.html",
		bind, nil, scope, "pt-BR", &api.PublicSettingsResponse{AppName: "Test", SMTPEnabled: true})
}

// The allowance is a field of the settings form, under Consent required, saved by the tab's one Save
// (#542). It had a Save of its own in the middle of the form, which saved it alone and reloaded the
// page, dropping every other change; nothing here may bring a second form or a second Save back.
func TestRender_AdminClientSettings_TheAllowanceIsSavedByTheTabsOneSave(t *testing.T) {
	out := renderClientSettings(t, adminclienthandlers.ClientSettings{ClientID: 7, ClientIdentifier: "ops-tool"}, nil)

	formStart := strings.Index(out, `<form id="formClientSettings"`)
	require.NotEqual(t, -1, formStart, "the settings form is rendered")
	formEnd := strings.Index(out[formStart:], "</form>") + formStart
	assert.NotContains(t, out, "formAdministrativeScopes", "no form of the allowance's own")
	assert.NotContains(t, out, "/settings/administrative-scopes", "and no route of its own")

	toggle := allowanceSwitchRe.FindString(out)
	require.NotEmpty(t, toggle, "the switch is rendered")
	assert.Contains(t, toggle, `name="administrativeScopesAllowed"`)
	assert.NotContains(t, toggle, `form=`, "the switch belongs to the settings form")
	switchAt := strings.Index(out, `id="administrativeScopesAllowed"`)
	assert.True(t, switchAt > formStart && switchAt < formEnd, "inside the settings form")

	var saves []string
	for _, button := range buttonRe.FindAllString(out, -1) {
		if !strings.Contains(button, `id="btnSave"`) && strings.Contains(button, "button-primary") && !strings.Contains(button, "_btnModal") {
			saves = append(saves, button)
		}
	}
	assert.Empty(t, saves, "no primary button but the one Save")
	assert.Equal(t, 1, strings.Count(out, `id="btnSave"`))

	assert.Contains(t, out, "Pode solicitar scopes administrativos", "the label, in pt-BR")

	consentAt := strings.Index(out, `name="consentRequired"`)
	saveAt := strings.Index(out, `id="btnSave"`)
	require.NotEqual(t, -1, consentAt)
	assert.Greater(t, switchAt, consentAt, "the switch sits under Consent required")
	assert.Less(t, switchAt, saveAt, "and before the one Save")
}

// The switch shows the allowance: on for an allowed client, off for one that is not, and for the
// admin console's own client on and disabled, with a sentence saying why (#499 decision 5).
func TestRender_AdminClientSettings_TheSwitchShowsTheAllowance(t *testing.T) {
	testCases := []struct {
		name         string
		client       adminclienthandlers.ClientSettings
		wantChecked  bool
		wantDisabled bool
	}{
		{
			name:        "an allowed client",
			client:      adminclienthandlers.ClientSettings{ClientID: 7, ClientIdentifier: "ops-tool", AdministrativeScopesAllowed: true},
			wantChecked: true,
		},
		{
			name:   "a client that is not allowed",
			client: adminclienthandlers.ClientSettings{ClientID: 7, ClientIdentifier: "portal"},
		},
		{
			name: "the admin console's client",
			client: adminclienthandlers.ClientSettings{ClientID: 1, ClientIdentifier: "admin-console-client",
				AdministrativeScopesAllowed: true, IsSystemLevelClient: true},
			wantChecked:  true,
			wantDisabled: true,
		},
	}

	const alwaysAllowed = "O cliente do console de administração sempre pode solicitar os scopes administrativos."

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			out := renderClientSettings(t, tc.client, nil)

			toggle := allowanceSwitchRe.FindString(out)
			require.NotEmpty(t, toggle, "the switch is rendered")
			assert.Equal(t, tc.wantChecked, hasAttr(toggle, "checked"), "checked: %s", toggle)
			assert.Equal(t, tc.wantDisabled, hasAttr(toggle, "disabled"), "disabled: %s", toggle)
			assert.Equal(t, tc.wantDisabled, strings.Contains(out, alwaysAllowed))
		})
	}
}

// A refused allowance is drawn directly under the checkbox's label as a field-error, before its
// hint, with no top refusal notice; the checkbox names it first in aria-describedby, is marked
// invalid and focused, and the settings written before it still say they were saved (#845).
func TestRender_AdminClientSettings_ARefusedAllowanceIsShownBesideTheSwitch(t *testing.T) {
	client := adminclienthandlers.ClientSettings{ClientID: 7, ClientIdentifier: "ops-tool"}

	out := renderClientSettings(t, client, map[string]interface{}{
		"savedSuccessfully":         true,
		"administrativeScopesError": "Only authserver:manage may switch this.",
	})

	assert.NotContains(t, out, `id="administrative-scopes-error"`)
	assert.NotContains(t, out, `notice-danger`)
	toggle := allowanceSwitchRe.FindString(out)
	assert.Contains(t, toggle, `aria-labelledby="administrativeScopesAllowedLabel"`)
	assert.Contains(t, toggle, `aria-describedby="administrativeScopesAllowed-error administrativeScopesAllowedHint"`)
	assert.True(t, hasAttr(toggle, `aria-invalid="true"`) || strings.Contains(toggle, ` aria-invalid="true"`))
	assert.True(t, hasAttr(toggle, "autofocus"), "the refused checkbox takes the focus: %s", toggle)
	assert.Regexp(t, `<span class="choice-label" id="administrativeScopesAllowedLabel">[^<]*</span>\s*<span class="field-error" id="administrativeScopesAllowed-error">Only authserver:manage may switch this\.</span>\s*<span class="field-hint" id="administrativeScopesAllowedHint">`, out)
	assert.Contains(t, out, "Configurações salvas.")
}

// The question asked before a save that switches the allowance on compares against the stored
// allowance, not the switch as a refused save drew it again: otherwise the second save of the same
// switch would ask nothing.
func TestRender_AdminClientSettings_TheSwitchingOnQuestionComparesWithTheStoredAllowance(t *testing.T) {
	typed := adminclienthandlers.ClientSettings{ClientID: 7, ClientIdentifier: "ops-tool", AdministrativeScopesAllowed: true}
	stored := adminclienthandlers.ClientSettings{ClientID: 7, ClientIdentifier: "ops-tool"}

	out := renderMenuPage(t, "/admin_clients_settings.html", map[string]interface{}{
		"client": typed, "storedClient": stored, "savedSuccessfully": false,
		"callerCan": api.ClientCallerCanResponse{Change: true, SwitchAdministrativeScopes: true},
	})

	toggle := allowanceSwitchRe.FindString(out)
	assert.True(t, hasAttr(toggle, "checked"), "the checkbox keeps what was submitted: on")
	assert.Contains(t, toggle, `data-confirm-when="checked" data-stored-checked="false"`,
		"the question compares with the allowance as stored")
}

// identifierInputRe matches the client identifier input, whatever order its attributes come in.
var identifierInputRe = regexp.MustCompile(`<input [^>]*id="clientIdentifier"[^>]*>`)

// selfRegisteredIdentifierLine is the line beneath the identifier of a self-registered client, in pt-BR.
const selfRegisteredIdentifierLine = "Um cliente autorregistrado mantém o identificador com que se registrou."

// The identifier input is read-only for a client whose identifier the API refuses to change: the
// system-level client, and a self-registered one, which also says why beneath it. An ordinary
// client's identifier stays editable, with no line.
func TestRender_AdminClientSettings_TheIdentifierIsReadOnlyWhereItCannotChange(t *testing.T) {
	testCases := []struct {
		name         string
		client       adminclienthandlers.ClientSettings
		wantReadOnly bool
		wantLine     bool
	}{
		{
			name:   "an ordinary client",
			client: adminclienthandlers.ClientSettings{ClientID: 7, ClientIdentifier: "portal"},
		},
		{
			name: "a self-registered client",
			client: adminclienthandlers.ClientSettings{ClientID: 8,
				ClientIdentifier: "dcr_3f6c1d2e-8a4b-4c5d-9e0f-1a2b3c4d5e6f", CreatedViaDCR: true},
			wantReadOnly: true,
			wantLine:     true,
		},
		{
			name: "the admin console's client",
			client: adminclienthandlers.ClientSettings{ClientID: 1, ClientIdentifier: "admin-console-client",
				AdministrativeScopesAllowed: true, IsSystemLevelClient: true},
			wantReadOnly: true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			out := renderClientSettings(t, tc.client, nil)

			input := identifierInputRe.FindString(out)
			require.NotEmpty(t, input, "the identifier input is rendered")
			assert.Contains(t, input, `value="`+tc.client.ClientIdentifier+`"`)
			assert.Equal(t, tc.wantReadOnly, hasAttr(input, "readonly"), "readonly: %s", input)
			assert.Equal(t, tc.wantLine, strings.Contains(out, selfRegisteredIdentifierLine))
		})
	}
}

// settingsTabAPI is the auth server as the Settings tab reaches it: the client as stored, and a
// save it refuses with a 400 the administrator can act on.
type settingsTabAPI struct {
	stored  *api.ClientResponse
	refusal string
	// code is the refusal's error_code; VALIDATION_ERROR when empty.
	code string
}

func (s *settingsTabAPI) GetClient(_ context.Context, _ string, _ int64) (*api.GetClientResponse, error) {
	return &api.GetClientResponse{
		Client: *s.stored,
		CallerCan: api.ClientCallerCanResponse{
			Change:                     true,
			SwitchAdministrativeScopes: true,
		},
	}, nil
}

func (s *settingsTabAPI) UpdateClient(_ context.Context, _ string, _ int64,
	_ *api.UpdateClientSettingsRequest) (*api.ClientResponse, error) {
	code := s.code
	if code == "" {
		code = "VALIDATION_ERROR"
	}
	return nil, &apiclient.APIError{Code: code, Message: s.refusal, StatusCode: http.StatusBadRequest}
}

// GetLookupBrands answers the brands the Brand select offers when the refused tab is drawn again.
func (s *settingsTabAPI) GetLookupBrands(context.Context, string) ([]api.LookupBrandResponse, error) {
	return []api.LookupBrandResponse{{ID: 5, Name: "Default", IsDefault: true}}, nil
}

// UpdateClientBrand is never reached: the settings' write before it is refused.
func (s *settingsTabAPI) UpdateClientBrand(_ context.Context, _ string, _ int64,
	_ *api.UpdateClientBrandRequest) (*api.ClientResponse, error) {
	return nil, &apiclient.APIError{Code: "UNEXPECTED", Message: "the brand was written after a refused save", StatusCode: http.StatusInternalServerError}
}

// UpdateClientAdministrativeScopes is never reached: the settings' write before it is refused.
func (s *settingsTabAPI) UpdateClientAdministrativeScopes(_ context.Context, _ string, _ int64,
	_ *api.UpdateClientAdministrativeScopesRequest) (*api.ClientResponse, error) {
	return nil, &apiclient.APIError{Code: "UNEXPECTED", Message: "the allowance was written after a refused save", StatusCode: http.StatusInternalServerError}
}

// postClientSettings drives the Settings tab's save through the real renderer, in pt-BR, and
// returns the page it answers with.
func postClientSettings(t *testing.T, apiClient *settingsTabAPI, form url.Values) string {
	t.Helper()
	req := handlertest.Request(http.MethodPost, "/admin/clients/7/settings",
		withFullAdminJWT(), handlertest.WithPathValue("clientId", "7"),
		handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test"}),
		handlertest.WithForm(form))
	req = req.WithContext(i18n.WithLocale(req.Context(), true, "pt-BR"))
	rec := httptest.NewRecorder()

	adminclienthandlers.HandleSettingsPost(render.New(web.TemplateFS(), web.StaticFS()), nil, apiClient, noInvalidation{t}, "https://console.example").
		ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code, "the refused save is drawn again, not redirected: %s", rec.Body.String())
	return rec.Body.String()
}

// A refused save draws the tab again with the inputs as the administrator typed them, and
// everything that stands for the client as it is from the stored client: the page title, and the
// original identifier and enabled state the confirmation dialogs compare against. Drawn from the
// submission instead, a second save of the same rename or the same disable would ask nothing.
func TestRender_AdminClientSettings_ARefusedSaveKeepsTheStoredClient(t *testing.T) {
	const refusal = "The client identifier is already in use."
	apiClient := &settingsTabAPI{
		stored:  &api.ClientResponse{ID: 7, ClientIdentifier: "portal", DisplayName: "Portal", Enabled: true},
		refusal: refusal,
	}

	out := postClientSettings(t, apiClient, url.Values{
		"clientIdentifier": {"portal-renamed"},
		"displayName":      {"Renamed portal"},
	})

	assert.Contains(t, out, refusal)

	assert.Contains(t, out, `<title>Configurações – portal – Test</title>`, "the page title names the stored client")
	assert.Contains(t, out, `<h1 class="page-title" id="page-title"><bdi dir="ltr">portal</bdi></h1>`, "and so does its heading")
	assert.NotContains(t, out, `>portal-renamed</h1>`)

	input := identifierInputRe.FindString(out)
	require.NotEmpty(t, input)
	assert.Contains(t, input, `value="portal-renamed"`, "the input keeps what was typed")
	assert.Contains(t, input, `data-stored-value="portal"`, "and the question compares with the stored identifier")
	assert.Contains(t, out, `value="Renamed portal"`)
	enabled := regexp.MustCompile(`<input [^>]*id="enabledDisabled"[^>]*>`).FindString(out)
	require.NotEmpty(t, enabled)
	assert.False(t, hasAttr(enabled, "checked"), "the checkbox keeps what was submitted: off")
	assert.Contains(t, enabled, `data-confirm-when="unchecked" data-stored-checked="true"`,
		"and the question compares with the stored enabled state")
}

// A self-registered client's identifier stays read-only, with its line, when a refused save draws
// the tab again.
func TestRender_AdminClientSettings_ARefusedSaveKeepsASelfRegisteredIdentifierReadOnly(t *testing.T) {
	const identifier = "dcr_3f6c1d2e-8a4b-4c5d-9e0f-1a2b3c4d5e6f"
	apiClient := &settingsTabAPI{
		stored:  &api.ClientResponse{ID: 7, ClientIdentifier: identifier, Enabled: true, CreatedViaDCR: true},
		refusal: "Invalid website URL.",
	}

	out := postClientSettings(t, apiClient, url.Values{
		"clientIdentifier": {identifier},
		"enabled":          {"on"},
		"websiteUrl":       {"not a url"},
	})

	input := identifierInputRe.FindString(out)
	require.NotEmpty(t, input)
	assert.True(t, hasAttr(input, "readonly"))
	assert.Contains(t, out, selfRegisteredIdentifierLine)
}

// For an administrator without authserver:manage the switch is drawn disabled, with a sentence saying
// who can change it, since the auth server would refuse the change (#499 decision 4).
func TestRender_AdminClientSettings_WithoutManageTheSwitchIsDisabled(t *testing.T) {
	const manageOnly = "Somente um administrador com authserver:manage pode alterar isto."
	client := adminclienthandlers.ClientSettings{ClientID: 7, ClientIdentifier: "ops-tool", AdministrativeScopesAllowed: true}

	out := renderClientSettingsWithScope(t, client, nil, "openid authserver:manage-clients")
	toggle := allowanceSwitchRe.FindString(out)
	require.NotEmpty(t, toggle)
	assert.True(t, hasAttr(toggle, "disabled"))
	assert.True(t, hasAttr(toggle, "checked"), "it still shows the allowance")
	assert.Contains(t, out, manageOnly)

	asManager := renderClientSettings(t, client, nil)
	assert.False(t, hasAttr(allowanceSwitchRe.FindString(asManager), "disabled"))
	assert.NotContains(t, asManager, manageOnly)
}

// The Consent required hint keeps what the setting does and says when users are asked whatever it
// says: a client requesting offline_access or sending prompt=consent, and a client other than the
// admin console's requesting authserver:manage-account (#509 decision 5). An operator puzzled by an
// unexpected consent screen looks there first.
func TestRender_AdminClientSettings_TheConsentTooltipSaysWhenUsersAreAskedRegardless(t *testing.T) {
	out := renderClientSettings(t, adminclienthandlers.ClientSettings{ClientID: 7, ClientIdentifier: "portal"}, nil)

	consent := regexp.MustCompile(`<input [^>]*id="consentRequired"[^>]*>`).FindString(out)
	require.NotEmpty(t, consent, "the setting is rendered")
	assert.Contains(t, consent, `aria-describedby="consentRequiredHint"`, "the setting is described by its hint")
	m := regexp.MustCompile(`<span class="field-hint" id="consentRequiredHint">([^<]*)</span>`).FindStringSubmatch(out)
	require.NotNil(t, m, "the hint is rendered")

	//nolint:misspell // the pt-BR catalog's text: "Eles" is Portuguese, not a misspelling of "Eels"
	assert.Equal(t, "Depois de entrar, os usuários escolhem quais dos scopes solicitados o cliente recebe. Eles são "+
		"consultados de qualquer forma quando um cliente solicita offline_access ou envia prompt=consent, e quando "+
		"um cliente que não seja o do console de administração solicita authserver:manage-account.", html.UnescapeString(m[1]))
}

// The same sentence in English, which the render above cannot reach, since every page in this
// package renders in pt-BR.
func TestConsentRequiredTooltip_English(t *testing.T) {
	ctx := i18n.WithLocale(context.Background(), true, "en")

	assert.Equal(t, "After signing in, users choose which of the requested scopes the client gets. Users are asked "+
		"anyway when a client requests offline_access or sends prompt=consent, and when a client other than the admin "+
		"console's requests authserver:manage-account.",
		i18n.T(ctx, "adminconsole.admin_clients.settings.field.consent_required_tooltip"))
}

// A refusal the auth server answers by its key draws a field-error directly under the field it is
// about and before its help, names the error first in aria-describedby, marks the field invalid
// and focuses it, with no top notice; a refusal naming no field keeps #client-error at the top
// and marks nothing invalid (#845).
func TestRender_AdminClientSettings_ARefusalByKeyMarksItsField(t *testing.T) {
	for _, tc := range []struct {
		code, refusal, field string
		isSelect             bool
	}{
		{"handler.client.identifier_in_use", "The client identifier is already in use.", "clientIdentifier", false},
		{"handler.client.display_name_too_long", "The display name cannot exceed a maximum length of 100 characters.", "displayName", false},
		{"handler.client.description_too_long", "The description cannot exceed a maximum length of 100 characters.", "description", false},
		{"handler.client.website_url_invalid", "Invalid website URL.", "websiteUrl", false},
		{"handler.client.privacy_policy_url_too_long", "The privacy policy URL cannot exceed a maximum length of 256 characters.", "privacyPolicyUrl", false},
		{"handler.client.privacy_policy_url_invalid", "Invalid privacy policy URL.", "privacyPolicyUrl", false},
		{"handler.client.privacy_policy_url_scheme_invalid", "Privacy policy URL must use http or https scheme.", "privacyPolicyUrl", false},
		{"handler.client.terms_of_service_url_too_long", "The terms of service URL cannot exceed a maximum length of 256 characters.", "termsOfServiceUrl", false},
		{"handler.client.terms_of_service_url_invalid", "Invalid terms of service URL.", "termsOfServiceUrl", false},
		{"handler.client.terms_of_service_url_scheme_invalid", "Terms of service URL must use http or https scheme.", "termsOfServiceUrl", false},
		{"handler.client.default_acr_invalid", "Invalid default ACR level.", "defaultAcrLevel", true},
	} {
		t.Run(tc.code, func(t *testing.T) {
			apiClient := &settingsTabAPI{
				stored:  &api.ClientResponse{ID: 7, ClientIdentifier: "portal", Enabled: true, AuthorizationCodeEnabled: true},
				refusal: tc.refusal,
				code:    tc.code,
			}
			out := postClientSettings(t, apiClient, url.Values{"clientIdentifier": {"portal"}, "websiteUrl": {"not a url"}})

			assert.NotContains(t, out, `id="client-error"`)
			assert.NotContains(t, out, `notice-danger`)
			target := tagWith(t, out, `id="`+tc.field+`"`)
			assert.Contains(t, target, `aria-invalid="true"`)
			assert.Contains(t, target, `aria-describedby="`+tc.field+`-error `+tc.field+`Hint"`)
			assert.Contains(t, target, ` autofocus`)
			if tc.isSelect {
				assert.Regexp(t, `(?s)<select [^>]*id="`+tc.field+`"[^>]*>.*?</select>\s*<p class="field-error" id="`+tc.field+`-error">`+regexp.QuoteMeta(tc.refusal)+`</p>\s*<p class="field-hint" id="`+tc.field+`Hint">`, out)
			} else {
				assert.Regexp(t, `<input [^>]*id="`+tc.field+`"[^>]*>\s*<p class="field-error" id="`+tc.field+`-error">`+regexp.QuoteMeta(tc.refusal)+`</p>\s*<p class="field-hint" id="`+tc.field+`Hint">`, out)
			}
			assert.Equal(t, 1, strings.Count(out, tc.refusal))
			assert.Equal(t, 1, strings.Count(out, `autofocus`))
		})
	}

	t.Run("no field", func(t *testing.T) {
		apiClient := &settingsTabAPI{
			stored:  &api.ClientResponse{ID: 7, ClientIdentifier: "portal", Enabled: true, AuthorizationCodeEnabled: true},
			refusal: "General settings refusal.",
			code:    "VALIDATION_ERROR",
		}
		out := postClientSettings(t, apiClient, url.Values{"clientIdentifier": {"portal"}})

		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="client-error">`)
		assert.Contains(t, out, `<p>General settings refusal.</p>`)
		assert.NotContains(t, out, `class="field-error"`)
		assert.NotContains(t, out, `aria-invalid="true"`)
		assert.NotContains(t, out, `autofocus`)
	})
}

// The Settings tab has a field for each of the client's own documents, labelled, described and
// holding the stored URL, drawn here in pt-BR, beside the website URL (#622 decision 12). Neither has a switch under
// Sign-in and consent pages: the consent screen links them whenever set.
func TestRender_AdminClientSettings_TheClientsDocumentURLFields(t *testing.T) {
	out := renderClientSettings(t, adminclienthandlers.ClientSettings{
		ClientID: 7, ClientIdentifier: "portal", Enabled: true,
		PrivacyPolicyURL:  "https://portal.example.com/privacy",
		TermsOfServiceURL: "https://portal.example.com/terms?v=2",
	}, nil)

	for _, field := range []struct{ name, value, label, hint string }{
		{"privacyPolicyUrl", "https://portal.example.com/privacy", "URL da política de privacidade",
			"A política de privacidade do próprio cliente. A tela de consentimento a mostra como link sempre que ela estiver definida."},
		{"termsOfServiceUrl", "https://portal.example.com/terms?v=2", "URL dos termos de serviço",
			"Os termos de serviço do próprio cliente. A tela de consentimento os mostra como link sempre que estiverem definidos."},
	} {
		input := regexp.MustCompile(`<input [^>]*id="` + field.name + `"[^>]*>`).FindString(out)
		require.NotEmptyf(t, input, "the %s field", field.name)
		assert.Contains(t, input, `name="`+field.name+`"`)
		assert.Contains(t, input, `type="url"`)
		assert.Contains(t, input, `value="`+field.value+`"`, "the field holds the stored URL")
		assert.Contains(t, input, `aria-describedby="`+field.name+`Hint"`)
		assert.Contains(t, out, `<label class="field-label" for="`+field.name+`">`+field.label+`</label>`)
		assert.Contains(t, out, `<p class="field-hint" id="`+field.name+`Hint">`+field.hint+`</p>`)
	}
	assert.NotContains(t, out, `name="showPrivacyPolicyUrl"`, "no switch: the consent screen links it whenever set")
	assert.NotContains(t, out, `name="showTermsOfServiceUrl"`)
}

// brandSelectRe matches the Brand select's opening tag, and brandOptionRe each of its options.
var (
	brandSelectRe = regexp.MustCompile(`<select [^>]*id="brandId"[^>]*>`)
	brandOptionRe = regexp.MustCompile(`<option value="[^"]*"[^>]*>[^<]*</option>`)
)

// brandOptions are the Brand select's options, in order.
func brandOptions(t *testing.T, out string) []string {
	t.Helper()
	start := strings.Index(out, `id="brandId"`)
	require.Positive(t, start, "the Brand select is drawn")
	end := strings.Index(out[start:], "</select>")
	require.Positive(t, end)
	return brandOptionRe.FindAllString(out[start:start+end], -1)
}

var renderBrands = []adminclienthandlers.BrandOption{{ID: 4, Name: "<i>Autumn</i>"}, {ID: 5, Name: "Default"}, {ID: 6, Name: "Spring"}}

// The Brand select sits under Sign-in and consent pages, in the tab's one form (#812 decision 6):
// Default brand first, naming the current default, then every brand by name, the client's brand
// selected, or Default brand for a client with none of its own.
func TestRender_AdminClientSettings_TheBrandSelect(t *testing.T) {
	out := renderClientSettings(t, adminclienthandlers.ClientSettings{ClientID: 7, ClientIdentifier: "portal"},
		map[string]interface{}{"brands": renderBrands, "defaultBrandName": "Default"})

	legendAt := strings.Index(out, "Páginas de entrada e de consentimento</legend>")
	selectAt := strings.Index(out, `id="brandId"`)
	formEnd := strings.Index(out, "</form>")
	require.Positive(t, legendAt)
	assert.True(t, selectAt > legendAt && selectAt < formEnd, "under Sign-in and consent pages, inside the form")
	assert.Equal(t, 1, strings.Count(out, `id="formClientSettings"`), "the tab's one form")

	assert.Regexp(t, `<label class="field-label" for="brandId">Marca</label>`, out)
	tag := brandSelectRe.FindString(out)
	assert.Contains(t, tag, `name="brandId"`)
	assert.Contains(t, tag, `aria-describedby="brandIdHint"`)
	assert.NotContains(t, tag, "aria-invalid")
	assert.Contains(t, out, `<p class="field-hint" id="brandIdHint">A marca usada nas páginas de entrada e de saída do cliente. Com a Marca padrão, elas acompanham a padrão quando ela muda.</p>`)

	assert.Equal(t, []string{
		`<option value="" selected>Marca padrão (Default)</option>`,
		`<option value="4">&lt;i&gt;Autumn&lt;/i&gt;</option>`,
		`<option value="5">Default</option>`,
		`<option value="6">Spring</option>`,
	}, brandOptions(t, out))

	out = renderClientSettings(t, adminclienthandlers.ClientSettings{ClientID: 7, ClientIdentifier: "portal", BrandID: 6},
		map[string]interface{}{"brands": renderBrands, "defaultBrandName": "Default"})
	assert.Equal(t, []string{
		`<option value="">Marca padrão (Default)</option>`,
		`<option value="4">&lt;i&gt;Autumn&lt;/i&gt;</option>`,
		`<option value="5">Default</option>`,
		`<option value="6" selected>Spring</option>`,
	}, brandOptions(t, out), "a client given a brand has it selected")
}

// A brand refused by the auth server draws its field-error directly under the Brand select before
// its help, with no top refusal notice; the select names it first in aria-describedby, is marked
// invalid and focused, and the settings written before it still say they were saved (#845).
func TestRender_AdminClientSettings_ARefusedBrandIsShownOnTheSelect(t *testing.T) {
	out := renderClientSettings(t, adminclienthandlers.ClientSettings{ClientID: 7, ClientIdentifier: "portal"},
		map[string]interface{}{"brands": renderBrands, "defaultBrandName": "Default",
			"savedSuccessfully": true, "brandError": "A marca não existe."})

	assert.NotContains(t, out, `id="brand-error"`)
	assert.NotContains(t, out, `notice-danger`)
	tag := brandSelectRe.FindString(out)
	assert.Contains(t, tag, `aria-describedby="brandId-error brandIdHint"`)
	assert.Contains(t, tag, `aria-invalid="true"`)
	assert.True(t, hasAttr(tag, "autofocus"))
	assert.Regexp(t, `(?s)<select [^>]*id="brandId"[^>]*>.*?</select>\s*<p class="field-error" id="brandId-error">A marca não existe\.</p>\s*<p class="field-hint" id="brandIdHint">`, out)
	assert.Contains(t, out, `<div class="notice notice-positive" role="status">`, "the settings were saved")
}

func TestRender_AdminClientSettings_CheckboxRowsNameOnlyTheirVisibleLabels(t *testing.T) {
	t.Run("confidential client", func(t *testing.T) {
		client := adminclienthandlers.ClientSettings{
			ClientID:         7,
			ClientIdentifier: "portal",
			ShowDisplayName:  true,
			ShowLogo:         false,
			ShowDescription:  true,
			ShowWebsiteURL:   false,
			Enabled:          true,
			ConsentRequired:  true,
		}
		out := renderClientSettingsIn(t, "en", client, client)

		assertCheckRow(t, out, checkRowWant{
			inputID:   "showDisplayName",
			name:      "showDisplayName",
			checked:   true,
			labelID:   "showDisplayNameLabel",
			labelText: "Display name",
			describedBy: []checkRowDescription{{
				id:    "showDisplayNameHint",
				class: "field-hint",
				text:  "Shown in place of the client identifier.",
			}},
		})
		assertCheckRow(t, out, checkRowWant{
			inputID:   "showLogo",
			name:      "showLogo",
			checked:   false,
			labelID:   "showLogoLabel",
			labelText: "Logo",
			describedBy: []checkRowDescription{{
				id:    "showLogoHint",
				class: "field-hint",
				text:  "Upload it on the Logo tab.",
			}},
		})
		assertCheckRow(t, out, checkRowWant{
			inputID:   "showDescription",
			name:      "showDescription",
			checked:   true,
			labelID:   "showDescriptionLabel",
			labelText: "Description",
			describedBy: []checkRowDescription{{
				id:    "showDescriptionHint",
				class: "field-hint",
				text:  "Shown under the client's name.",
			}},
		})
		assertCheckRow(t, out, checkRowWant{
			inputID:   "showWebsiteUrl",
			name:      "showWebsiteUrl",
			checked:   false,
			labelID:   "showWebsiteUrlLabel",
			labelText: "Website URL",
			describedBy: []checkRowDescription{{
				id:    "showWebsiteUrlHint",
				class: "field-hint",
				text:  "Shown as a link.",
			}},
		})
		assertCheckRow(t, out, checkRowWant{
			inputID:   "enabledDisabled",
			name:      "enabled",
			checked:   true,
			labelID:   "enabledDisabledLabel",
			labelText: "Enabled",
			describedBy: []checkRowDescription{{
				id:    "enabledHint",
				class: "field-hint",
				text:  "A disabled client can't sign anyone in or get tokens.",
			}},
		})
		assertCheckRow(t, out, checkRowWant{
			inputID:   "consentRequired",
			name:      "consentRequired",
			checked:   true,
			labelID:   "consentRequiredLabel",
			labelText: "Ask users for consent",
			describedBy: []checkRowDescription{{
				id:    "consentRequiredHint",
				class: "field-hint",
				text:  "After signing in, users choose which of the requested scopes the client gets. Users are asked anyway when a client requests offline_access or sends prompt=consent, and when a client other than the admin console's requests authserver:manage-account.",
			}},
		})
		assert.NotContains(t, out, `id="rememberConsent"`, "confidential clients omit Remember consent")
		assert.NotContains(t, out, `id="rememberConsentLabel"`, "confidential clients omit Remember consent label")
	})

	t.Run("public client includes Remember consent", func(t *testing.T) {
		client := adminclienthandlers.ClientSettings{
			ClientID:         8,
			ClientIdentifier: "spa",
			IsPublic:         true,
			ShowLogo:         true,
			ShowWebsiteURL:   true,
			Enabled:          false,
			ConsentRequired:  false,
			RememberConsent:  true,
		}
		out := renderClientSettingsIn(t, "en", client, client)

		assertCheckRow(t, out, checkRowWant{
			inputID:   "showLogo",
			name:      "showLogo",
			checked:   true,
			labelID:   "showLogoLabel",
			labelText: "Logo",
			describedBy: []checkRowDescription{{
				id:    "showLogoHint",
				class: "field-hint",
				text:  "Upload it on the Logo tab.",
			}},
		})
		assertCheckRow(t, out, checkRowWant{
			inputID:   "showWebsiteUrl",
			name:      "showWebsiteUrl",
			checked:   true,
			labelID:   "showWebsiteUrlLabel",
			labelText: "Website URL",
			describedBy: []checkRowDescription{{
				id:    "showWebsiteUrlHint",
				class: "field-hint",
				text:  "Shown as a link.",
			}},
		})
		assertCheckRow(t, out, checkRowWant{
			inputID:   "enabledDisabled",
			name:      "enabled",
			checked:   false,
			labelID:   "enabledDisabledLabel",
			labelText: "Enabled",
			describedBy: []checkRowDescription{{
				id:    "enabledHint",
				class: "field-hint",
				text:  "A disabled client can't sign anyone in or get tokens.",
			}},
		})
		assertCheckRow(t, out, checkRowWant{
			inputID:   "consentRequired",
			name:      "consentRequired",
			checked:   false,
			labelID:   "consentRequiredLabel",
			labelText: "Ask users for consent",
			describedBy: []checkRowDescription{{
				id:    "consentRequiredHint",
				class: "field-hint",
				text:  "After signing in, users choose which of the requested scopes the client gets. Users are asked anyway when a client requests offline_access or sends prompt=consent, and when a client other than the admin console's requests authserver:manage-account.",
			}},
		})
		assertCheckRow(t, out, checkRowWant{
			inputID:   "rememberConsent",
			name:      "rememberConsent",
			checked:   true,
			labelID:   "rememberConsentLabel",
			labelText: rememberConsentLabel,
			describedBy: []checkRowDescription{{
				id:    "rememberConsentHint",
				class: "field-hint",
				text:  rememberConsentHint,
			}},
		})
	})
}
