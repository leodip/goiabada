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
	readOnly bool
	methods  []api.ClientSignInMethod
	stored   *api.ClientResponse
	refusal  string
	// code is the refusal's error_code; VALIDATION_ERROR when empty.
	code   string
	gotReq *api.UpdateClientSettingsRequest
}

func (s *settingsTabAPI) GetClient(_ context.Context, _ string, _ int64) (*api.GetClientResponse, error) {
	return &api.GetClientResponse{
		Client:         *s.stored,
		GlobalSettings: api.ClientGlobalSettingsResponse{SignInMethods: s.methods},
		CallerCan: api.ClientCallerCanResponse{
			Change:                     !s.readOnly,
			SwitchAdministrativeScopes: !s.readOnly,
		},
	}, nil
}

func (s *settingsTabAPI) UpdateClient(_ context.Context, _ string, _ int64,
	req *api.UpdateClientSettingsRequest) (*api.ClientResponse, error) {
	s.gotReq = req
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
	cloned := make(url.Values, len(form)+2)
	for k, v := range form {
		cloned[k] = append([]string(nil), v...)
	}
	if apiClient != nil && apiClient.stored != nil {
		c := apiClient.stored
		if _, hasExp := cloned["expectedSettings"]; !hasExp {
			encoded, err := render.EncodeExpectedSettings(render.ExpectedClientSettingsForm{
				ExpectedClientSettings: api.ExpectedClientSettings{
					DisabledSignInMethods:    append([]string{}, c.DisabledSignInMethods...),
					ClientIdentifier:         c.ClientIdentifier,
					Description:              c.Description,
					WebsiteURL:               c.WebsiteURL,
					PrivacyPolicyURL:         c.PrivacyPolicyURL,
					TermsOfServiceURL:        c.TermsOfServiceURL,
					DisplayName:              c.DisplayName,
					Enabled:                  c.Enabled,
					ConsentRequired:          c.ConsentRequired,
					RememberConsent:          c.RememberConsent,
					ShowLogo:                 c.ShowLogo,
					ShowDisplayName:          c.ShowDisplayName,
					ShowDescription:          c.ShowDescription,
					ShowWebsiteURL:           c.ShowWebsiteURL,
					DefaultACRLevel:          c.DefaultACRLevel,
					AllowRememberedBrowser:   c.AllowRememberedBrowser,
					IsPublic:                 c.IsPublic,
					AuthorizationCodeEnabled: c.AuthorizationCodeEnabled,
				},
				AdministrativeScopesAllowed: c.AdministrativeScopesAllowed,
				BrandID:                     c.BrandID,
			})
			require.NoError(t, err)
			cloned.Set("expectedSettings", encoded)
		}
		if _, hasDesc := cloned["description"]; !hasDesc {
			cloned.Set("description", c.Description)
		}
		if _, hasName := cloned["displayName"]; !hasName {
			cloned.Set("displayName", c.DisplayName)
		}
	}
	req := handlertest.Request(http.MethodPost, "/admin/clients/7/settings",
		withFullAdminJWT(), handlertest.WithPathValue("clientId", "7"),
		handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test"}),
		handlertest.WithForm(cloned))
	req = req.WithContext(i18n.WithLocale(req.Context(), true, "pt-BR"))
	rec := httptest.NewRecorder()

	adminclienthandlers.HandleSettingsPost(render.New(web.TemplateFS(), web.StaticFS()), nil, apiClient, noInvalidation{t}, nil, "https://console.example").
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

// A refusal the auth server answers by its key draws a field-error directly under the field it is
// about and before its help, names the error first in aria-describedby, marks the field invalid
// and focuses it, with no top notice; a refusal naming no field keeps #client-error at the top
// and marks nothing invalid (#845).
func TestRender_AdminClientSettings_ARefusalByKeyMarksItsField(t *testing.T) {
	for _, tc := range []struct {
		code, refusal, field, tag string
	}{
		{"handler.client.identifier_in_use", "The client identifier is already in use.", "clientIdentifier", "input"},
		{"handler.client.display_name_too_long", "The display name cannot exceed a maximum length of 100 characters.", "displayName", "input"},
		{"handler.client.description_too_long", "The description cannot exceed a maximum length of 100 characters.", "description", "textarea"},
		{"handler.client.website_url_invalid", "Invalid website URL.", "websiteUrl", "input"},
		{"handler.client.privacy_policy_url_too_long", "The privacy policy URL cannot exceed a maximum length of 256 characters.", "privacyPolicyUrl", "input"},
		{"handler.client.privacy_policy_url_invalid", "Invalid privacy policy URL.", "privacyPolicyUrl", "input"},
		{"handler.client.privacy_policy_url_scheme_invalid", "Privacy policy URL must use http or https scheme.", "privacyPolicyUrl", "input"},
		{"handler.client.terms_of_service_url_too_long", "The terms of service URL cannot exceed a maximum length of 256 characters.", "termsOfServiceUrl", "input"},
		{"handler.client.terms_of_service_url_invalid", "Invalid terms of service URL.", "termsOfServiceUrl", "input"},
		{"handler.client.terms_of_service_url_scheme_invalid", "Terms of service URL must use http or https scheme.", "termsOfServiceUrl", "input"},
		{"handler.client.default_acr_invalid", "Invalid default ACR level.", "defaultAcrLevel", "select"},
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
			switch tc.tag {
			case "select", "textarea":
				assert.Regexp(t, `(?s)<`+tc.tag+` [^>]*id="`+tc.field+`"[^>]*>.*?</`+tc.tag+`>\s*<p class="field-error" id="`+tc.field+`-error">`+regexp.QuoteMeta(tc.refusal)+`</p>\s*<p class="field-hint" id="`+tc.field+`Hint">`, out)
			default:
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
	const consentRequiredHint = "After signing in, users choose which of the requested scopes the client gets. " +
		"Users are asked anyway when a client requests offline_access or sends prompt=consent, and when a client " +
		"other than the admin console's requests authserver:manage-account."

	t.Run("initial checked states", func(t *testing.T) {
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
				text:  consentRequiredHint,
			}},
		})
	})

	t.Run("alternate checked states", func(t *testing.T) {
		client := adminclienthandlers.ClientSettings{
			ClientID:         8,
			ClientIdentifier: "spa",
			ShowLogo:         true,
			ShowWebsiteURL:   true,
			Enabled:          false,
			ConsentRequired:  false,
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
				text:  consentRequiredHint,
			}},
		})
	})
}

func TestRender_AdminClientSettings_OptionalACRLabelIsUpdatedAndLocalized(t *testing.T) {
	const wantEnglish = "Level 2: password and, when required, a one-time code"

	client := adminclienthandlers.ClientSettings{
		ClientID:                 7,
		ClientIdentifier:         "portal",
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
		DefaultACRLevel:          "urn:goiabada:level2_optional",
	}

	editable := renderClientSettingsIn(t, "en", client, client)
	assert.Contains(t, editable, wantEnglish)
	assert.Contains(t, editable, `<ul class="field-hint list-disc ps-5 grid gap-0.5" id="defaultAcrLevelOptions">`)
	assert.Contains(t, editable, `<li>Level 1: password only</li>`)
	assert.Contains(t, editable, `<li>`+wantEnglish+`</li>`)
	assert.Contains(t, editable, `<li>Level 3: password and a one-time code, always</li>`)

	reader := renderPageWithScope(t, partialAccessRenderer(), "/admin/clients/7/settings", "/layouts/menu_layout.html", "/admin_clients_settings.html",
		map[string]interface{}{
			"client":           client,
			"storedClient":     client,
			"callerCan":        api.ClientCallerCanResponse{Change: true},
			"brands":           []adminclienthandlers.BrandOption{{ID: 1, Name: "Default"}},
			"defaultBrandName": "Default",
		}, nil, "openid authserver:read-clients", "en", &api.PublicSettingsResponse{AppName: "Test"})
	assert.Contains(t, reader, wantEnglish)

	for _, locale := range []string{"de", "es", "fr", "it", "pt-BR", "id", "pl", "ru", "sw", "hi", "ar", "ja", "ko", "zh-Hans"} {
		out := html.UnescapeString(renderClientSettingsIn(t, locale, client, client))
		assert.NotContains(t, out, wantEnglish, "locale %s must translate optional ACR label", locale)
	}
}

func TestRender_AdminClientSettings_AllowRememberedBrowserAndSavedSummary(t *testing.T) {
	const (
		rememberLabel   = "Allow remembering a browser"
		rememberHint    = "Lets eligible users choose to remember their browser over HTTPS when signing in to this client with optional two-factor authentication, when the global setting is on. Saving this preference works even while another setting overrides it."
		securityWarning = "A password plus a copied cookie can skip the one-time code in participating clients, so an enrolled user can get a token without entering a new code. An external API that checks only optional ACR and authentication age will accept it. Turn off client participation to prevent this exception for a client, or choose Level 3 to require two-factor authentication."
		permittedText   = "Based on saved settings, this client can offer to remember a browser when sign-in conditions are met (such as over HTTPS for an enrolled user without a stricter request)."
		blockedLead     = "Based on saved settings, this client cannot offer to remember a browser:"
		blockerGlobal   = "Remembered browsers are turned off in global settings."
		blockerPolicy   = "Current sign-in policy prevents remembering a browser for this client."
		blockerDisabled = "This client is disabled."
		blockerClient   = "Allow remembering a browser is off for this client."
		blockerAuthCode = "The authorization code flow is off for this client."
		blockerLevel1   = "Default ACR level is Level 1, which does not ask for a one-time code."
		blockerLevel3   = "Default ACR level is Level 3, which always requires a one-time code."
		globalOnText    = "Global remembered-browser setting: Enabled."
		globalOffText   = "Global remembered-browser setting: Disabled."
	)

	renderWithGlobal := func(client, stored adminclienthandlers.ClientSettings, global api.ClientGlobalSettingsResponse, scope string, callerCan api.ClientCallerCanResponse) string {
		return renderPageWithScope(t, partialAccessRenderer(), "/admin/clients/7/settings", "/layouts/menu_layout.html", "/admin_clients_settings.html",
			map[string]interface{}{
				"client":           client,
				"storedClient":     stored,
				"global":           global,
				"callerCan":        callerCan,
				"brands":           []adminclienthandlers.BrandOption{{ID: 1, Name: "Default"}},
				"defaultBrandName": "Default",
			}, nil, scope, "en", &api.PublicSettingsResponse{AppName: "Test"})
	}
	renderWith := func(client, stored adminclienthandlers.ClientSettings, globalEnabled bool, scope string, callerCan api.ClientCallerCanResponse) string {
		return renderWithGlobal(client, stored, api.ClientGlobalSettingsResponse{RememberBrowserEnabled: globalEnabled}, scope, callerCan)
	}

	permittedClient := adminclienthandlers.ClientSettings{
		ClientID:                 7,
		ClientIdentifier:         "portal",
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
		DefaultACRLevel:          "urn:goiabada:level2_optional",
		AllowRememberedBrowser:   true,
	}

	t.Run("editable checkbox row, hidden presence marker, and permitted summary", func(t *testing.T) {
		out := renderWith(permittedClient, permittedClient, true, "openid authserver:manage", api.ClientCallerCanResponse{Change: true, SwitchAdministrativeScopes: true})

		assert.Contains(t, out, `<input type="hidden" name="allowRememberedBrowserPresent" value="1">`)
		assertCheckRow(t, out, checkRowWant{
			inputID:   "allowRememberedBrowser",
			name:      "allowRememberedBrowser",
			checked:   true,
			labelID:   "allowRememberedBrowserLabel",
			labelText: rememberLabel,
			describedBy: []checkRowDescription{
				{id: "allowRememberedBrowserHint", class: "field-hint", text: rememberHint},
				{id: "allowRememberedBrowserSecurityWarning", class: "field-hint", text: securityWarning},
			},
		})
		assert.Contains(t, out, `id="rememberBrowserSavedSummary"`)
		assert.Contains(t, out, permittedText)
		assert.NotContains(t, out, blockedLead)
		assert.Contains(t, out, globalOnText)
		assert.Contains(t, out, `href="/admin/settings/remember-browser"`)
	})

	t.Run("every single blocker and multi-blocker combination appear in the saved summary", func(t *testing.T) {
		cases := []struct {
			name          string
			modify        func(*adminclienthandlers.ClientSettings)
			globalEnabled bool
			wantBlockers  []string
			omitBlockers  []string
		}{
			{
				name:          "global off alone",
				globalEnabled: false,
				wantBlockers:  []string{blockerGlobal},
				omitBlockers:  []string{blockerDisabled, blockerClient, blockerAuthCode, blockerLevel1, blockerLevel3},
			},
			{
				name:          "client disabled alone",
				modify:        func(c *adminclienthandlers.ClientSettings) { c.Enabled = false },
				globalEnabled: true,
				wantBlockers:  []string{blockerDisabled},
				omitBlockers:  []string{blockerGlobal, blockerClient, blockerAuthCode, blockerLevel1, blockerLevel3},
			},
			{
				name:          "participation off alone",
				modify:        func(c *adminclienthandlers.ClientSettings) { c.AllowRememberedBrowser = false },
				globalEnabled: true,
				wantBlockers:  []string{blockerClient},
				omitBlockers:  []string{blockerGlobal, blockerDisabled, blockerAuthCode, blockerLevel1, blockerLevel3},
			},
			{
				name:          "authorization code off alone",
				modify:        func(c *adminclienthandlers.ClientSettings) { c.AuthorizationCodeEnabled = false },
				globalEnabled: true,
				wantBlockers:  []string{blockerAuthCode},
				omitBlockers:  []string{blockerGlobal, blockerDisabled, blockerClient, blockerLevel1, blockerLevel3},
			},
			{
				name:          "level 1 alone",
				modify:        func(c *adminclienthandlers.ClientSettings) { c.DefaultACRLevel = "urn:goiabada:level1" },
				globalEnabled: true,
				wantBlockers:  []string{blockerLevel1},
				omitBlockers:  []string{blockerGlobal, blockerDisabled, blockerClient, blockerAuthCode, blockerLevel3},
			},
			{
				name:          "mandatory level 3 alone",
				modify:        func(c *adminclienthandlers.ClientSettings) { c.DefaultACRLevel = "urn:goiabada:level2_mandatory" },
				globalEnabled: true,
				wantBlockers:  []string{blockerLevel3},
				omitBlockers:  []string{blockerGlobal, blockerDisabled, blockerClient, blockerAuthCode, blockerLevel1},
			},
			{
				name: "combination of all applicable blockers",
				modify: func(c *adminclienthandlers.ClientSettings) {
					c.Enabled = false
					c.AllowRememberedBrowser = false
					c.AuthorizationCodeEnabled = false
					c.DefaultACRLevel = "urn:goiabada:level2_mandatory"
				},
				globalEnabled: false,
				wantBlockers:  []string{blockerGlobal, blockerDisabled, blockerClient, blockerAuthCode, blockerLevel3},
				omitBlockers:  []string{blockerLevel1},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				c := permittedClient
				if tc.modify != nil {
					tc.modify(&c)
				}
				out := renderWith(c, c, tc.globalEnabled, "openid authserver:manage", api.ClientCallerCanResponse{Change: true, SwitchAdministrativeScopes: true})
				assert.Contains(t, out, blockedLead)
				assert.NotContains(t, out, permittedText)
				for _, b := range tc.wantBlockers {
					assert.Contains(t, out, b)
				}
				for _, b := range tc.omitBlockers {
					assert.NotContains(t, out, b)
				}
				if tc.globalEnabled {
					assert.Contains(t, out, globalOnText)
				} else {
					assert.Contains(t, out, globalOffText)
				}
			})
		}
	})

	t.Run("choice stays editable on system, DCR and non-auth-code clients", func(t *testing.T) {
		for _, c := range []adminclienthandlers.ClientSettings{
			{ClientID: 1, ClientIdentifier: "admin-console-client", Enabled: true, AuthorizationCodeEnabled: true, DefaultACRLevel: "urn:goiabada:level2_optional", AllowRememberedBrowser: true, IsSystemLevelClient: true},
			{ClientID: 8, ClientIdentifier: "dcr_1234", Enabled: true, AuthorizationCodeEnabled: true, DefaultACRLevel: "urn:goiabada:level2_optional", AllowRememberedBrowser: false, CreatedViaDCR: true},
			{ClientID: 9, ClientIdentifier: "m2m", Enabled: true, AuthorizationCodeEnabled: false, DefaultACRLevel: "urn:goiabada:level2_optional", AllowRememberedBrowser: true},
		} {
			out := renderWith(c, c, true, "openid authserver:manage", api.ClientCallerCanResponse{Change: true, SwitchAdministrativeScopes: true})
			assertCheckRow(t, out, checkRowWant{
				inputID:   "allowRememberedBrowser",
				name:      "allowRememberedBrowser",
				checked:   c.AllowRememberedBrowser,
				disabled:  false,
				labelID:   "allowRememberedBrowserLabel",
				labelText: rememberLabel,
				describedBy: []checkRowDescription{
					{id: "allowRememberedBrowserHint", class: "field-hint", text: rememberHint},
					{id: "allowRememberedBrowserSecurityWarning", class: "field-hint", text: securityWarning},
				},
			})
		}
	})

	t.Run("pending edits on a refused save do not alter the saved-state summary", func(t *testing.T) {
		pending := permittedClient
		pending.AllowRememberedBrowser = false
		pending.Enabled = false
		pending.DefaultACRLevel = "urn:goiabada:level2_mandatory"

		out := renderWith(pending, permittedClient, true, "openid authserver:manage", api.ClientCallerCanResponse{Change: true, SwitchAdministrativeScopes: true})

		assertCheckRow(t, out, checkRowWant{
			inputID:   "allowRememberedBrowser",
			name:      "allowRememberedBrowser",
			checked:   false,
			labelID:   "allowRememberedBrowserLabel",
			labelText: rememberLabel,
			describedBy: []checkRowDescription{
				{id: "allowRememberedBrowserHint", class: "field-hint", text: rememberHint},
				{id: "allowRememberedBrowserSecurityWarning", class: "field-hint", text: securityWarning},
			},
		})
		assert.Contains(t, out, permittedText, "saved summary still describes storedClient")
		assert.NotContains(t, out, blockerClient)
		assert.NotContains(t, out, blockerDisabled)
		assert.NotContains(t, out, blockerLevel3)
	})

	t.Run("settings link is gated by settings.read and reader sees plain detail list and security warning", func(t *testing.T) {
		clientOnlyWriter := renderWith(permittedClient, permittedClient, false, "openid authserver:manage-clients", api.ClientCallerCanResponse{Change: true})
		assert.Contains(t, clientOnlyWriter, blockerGlobal)
		assert.NotContains(t, clientOnlyWriter, `href="/admin/settings/remember-browser"`)

		clientOnlyReader := renderWith(permittedClient, permittedClient, false, "openid authserver:read-clients", api.ClientCallerCanResponse{Change: true})
		assert.NotContains(t, clientOnlyReader, `<form `)
		assert.NotContains(t, clientOnlyReader, `id="allowRememberedBrowser"`)
		assert.Contains(t, clientOnlyReader, rememberLabel)
		assert.Contains(t, clientOnlyReader, blockerGlobal)
		assert.Contains(t, clientOnlyReader, globalOffText)
		assert.Contains(t, clientOnlyReader, securityWarning)
		assert.NotContains(t, clientOnlyReader, `href="/admin/settings/remember-browser"`)

		readerWithSettings := renderWith(permittedClient, permittedClient, true, "openid authserver:read-clients authserver:read-settings", api.ClientCallerCanResponse{Change: true})
		assert.Contains(t, readerWithSettings, permittedText)
		assert.Contains(t, readerWithSettings, `href="/admin/settings/remember-browser"`)
		assert.Contains(t, readerWithSettings, securityWarning)

		blockedWriter := renderWith(permittedClient, permittedClient, true, "openid authserver:manage-clients", api.ClientCallerCanResponse{Change: false})
		assert.NotContains(t, blockedWriter, `<form `)
		assert.Contains(t, blockedWriter, permittedText)
		assert.Contains(t, blockedWriter, securityWarning)
		assert.NotContains(t, blockedWriter, `href="/admin/settings/remember-browser"`)
	})

	t.Run("policy blocker appears in both editor and reader views and survives refused saves", func(t *testing.T) {
		blockedGlobal := api.ClientGlobalSettingsResponse{
			RememberBrowserEnabled:         true,
			RememberBrowserBlockedByPolicy: true,
		}
		editorOut := renderWithGlobal(permittedClient, permittedClient, blockedGlobal, "openid authserver:manage", api.ClientCallerCanResponse{Change: true, SwitchAdministrativeScopes: true})
		assert.Contains(t, editorOut, blockedLead)
		assert.Contains(t, editorOut, blockerPolicy)
		assert.NotContains(t, editorOut, permittedText)
		assert.NotContains(t, editorOut, blockerGlobal)
		assert.Contains(t, editorOut, globalOnText)

		readerOut := renderWithGlobal(permittedClient, permittedClient, blockedGlobal, "openid authserver:read-clients", api.ClientCallerCanResponse{Change: true})
		assert.NotContains(t, readerOut, `<form `)
		assert.Contains(t, readerOut, blockedLead)
		assert.Contains(t, readerOut, blockerPolicy)
		assert.NotContains(t, readerOut, permittedText)
		assert.NotContains(t, readerOut, blockerGlobal)
		assert.Contains(t, readerOut, globalOnText)

		// Combined with global off and client blockers.
		bothOff := api.ClientGlobalSettingsResponse{
			RememberBrowserEnabled:         false,
			RememberBrowserBlockedByPolicy: true,
		}
		disabledClient := permittedClient
		disabledClient.Enabled = false
		combinedOut := renderWithGlobal(disabledClient, disabledClient, bothOff, "openid authserver:manage", api.ClientCallerCanResponse{Change: true})
		assert.Contains(t, combinedOut, blockerGlobal)
		assert.Contains(t, combinedOut, blockerPolicy)
		assert.Contains(t, combinedOut, blockerDisabled)

		// Refused save with pending edits still shows the saved policy blocker without applying pending edits.
		pending := permittedClient
		pending.AllowRememberedBrowser = false
		refusedOut := renderWithGlobal(pending, permittedClient, blockedGlobal, "openid authserver:manage", api.ClientCallerCanResponse{Change: true})
		assert.Contains(t, refusedOut, blockerPolicy)
		assert.NotContains(t, refusedOut, blockerClient)

		// Older server response omitting rememberBrowserBlockedByPolicy (zero value false) preserves permitted display.
		olderOut := renderWithGlobal(permittedClient, permittedClient, api.ClientGlobalSettingsResponse{RememberBrowserEnabled: true}, "openid authserver:manage", api.ClientCallerCanResponse{Change: true})
		assert.Contains(t, olderOut, permittedText)
		assert.NotContains(t, olderOut, blockerPolicy)
	})

	t.Run("built-in console shows policy blocker in editor, reader and refused views while control client stays permitted", func(t *testing.T) {
		consoleClient := adminclienthandlers.ClientSettings{
			ClientID:                    1,
			ClientIdentifier:            "admin-console-client",
			Enabled:                     true,
			AuthorizationCodeEnabled:    true,
			DefaultACRLevel:             "urn:goiabada:level2_optional",
			AllowRememberedBrowser:      true,
			AdministrativeScopesAllowed: true,
			IsSystemLevelClient:         true,
		}
		blockedGlobal := api.ClientGlobalSettingsResponse{
			RememberBrowserEnabled:         true,
			RememberBrowserBlockedByPolicy: true,
		}
		unblockedGlobal := api.ClientGlobalSettingsResponse{
			RememberBrowserEnabled:         true,
			RememberBrowserBlockedByPolicy: false,
		}

		// Built-in console editor view: checkbox stays editable and checked while summary shows policy blocker.
		consoleEditorOut := renderWithGlobal(consoleClient, consoleClient, blockedGlobal, "openid authserver:manage", api.ClientCallerCanResponse{Change: true, SwitchAdministrativeScopes: true})
		assertCheckRow(t, consoleEditorOut, checkRowWant{
			inputID:   "allowRememberedBrowser",
			name:      "allowRememberedBrowser",
			checked:   true,
			disabled:  false,
			labelID:   "allowRememberedBrowserLabel",
			labelText: rememberLabel,
			describedBy: []checkRowDescription{
				{id: "allowRememberedBrowserHint", class: "field-hint", text: rememberHint},
				{id: "allowRememberedBrowserSecurityWarning", class: "field-hint", text: securityWarning},
			},
		})
		assert.Contains(t, consoleEditorOut, blockedLead)
		assert.Contains(t, consoleEditorOut, blockerPolicy)
		assert.NotContains(t, consoleEditorOut, permittedText)
		assert.NotContains(t, consoleEditorOut, blockerGlobal)
		assert.Contains(t, consoleEditorOut, globalOnText)

		// Built-in console reader view (read-clients and delegated manage-clients blocked by callerCan.Change=false).
		for _, tc := range []struct {
			name      string
			scope     string
			callerCan api.ClientCallerCanResponse
		}{
			{"read-clients", "openid authserver:read-clients", api.ClientCallerCanResponse{Change: false}},
			{"manage-clients blocked by manage ceiling", "openid authserver:manage-clients", api.ClientCallerCanResponse{Change: false}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				out := renderWithGlobal(consoleClient, consoleClient, blockedGlobal, tc.scope, tc.callerCan)
				assert.NotContains(t, out, `<form `)
				assert.Contains(t, out, blockedLead)
				assert.Contains(t, out, blockerPolicy)
				assert.NotContains(t, out, permittedText)
				assert.NotContains(t, out, blockerGlobal)
				assert.Contains(t, out, globalOnText)
			})
		}

		// Built-in console refused save keeps pending unchecked box while saved summary shows policy blocker only.
		pendingConsole := consoleClient
		pendingConsole.AllowRememberedBrowser = false
		consoleRefusedOut := renderWithGlobal(pendingConsole, consoleClient, blockedGlobal, "openid authserver:manage", api.ClientCallerCanResponse{Change: true})
		assert.Contains(t, consoleRefusedOut, blockedLead)
		assert.Contains(t, consoleRefusedOut, blockerPolicy)
		assert.NotContains(t, consoleRefusedOut, blockerClient)

		// Older server response omitting rememberBrowserBlockedByPolicy preserves permitted display on the built-in console.
		consoleOlderOut := renderWithGlobal(consoleClient, consoleClient, unblockedGlobal, "openid authserver:manage", api.ClientCallerCanResponse{Change: true})
		assert.Contains(t, consoleOlderOut, permittedText)
		assert.NotContains(t, consoleOlderOut, blockerPolicy)

		// Different client control remains permitted when entry verification does not block it.
		controlOut := renderWithGlobal(permittedClient, permittedClient, unblockedGlobal, "openid authserver:manage", api.ClientCallerCanResponse{Change: true})
		assert.Contains(t, controlOut, permittedText)
		assert.NotContains(t, controlOut, blockerPolicy)
	})
}

func TestRender_AdminClientSettings_ShowsStoredDescriptionVerbatimInPtBR(t *testing.T) {
	consoleClient := adminclienthandlers.ClientSettings{
		ClientID:            1,
		ClientIdentifier:    "admin-console-client",
		Description:         "Admin console client (system-level)",
		Enabled:             true,
		IsSystemLevelClient: true,
	}

	editable := renderClientSettings(t, consoleClient, nil)
	assert.Regexp(t, `<textarea class="control" id="description" name="description" rows="3"[^>]*>\nAdmin console client \(system-level\)</textarea>`, editable)
	assert.NotRegexp(t, `<input [^>]*id="description"`, editable)

	readOnly := renderClientSettingsWithScope(t, consoleClient, nil, "openid authserver:read-clients")
	assertDetailListMultilineDescriptionBDI(t, readOnly, "Descrição", "Admin console client (system-level)")
}

func TestRender_AdminClientSettings_MultilineDescription(t *testing.T) {
	renderer := render.New(web.TemplateFS(), web.StaticFS())
	store := newRenderSessionStore(t)

	t.Run("GET always uses three-row textarea for empty, single-line and multiline descriptions", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			storedDesc string
		}{
			{"empty", ""},
			{"single line", "Portal app"},
			{"internal LF", "Line 1\nLine 2"},
			{"internal CRLF", "Line 1\r\nLine 2"},
			{"internal lone CR", "Line 1\rLine 2"},
			{"leading blank line", "\nLine 1\nLine 2"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				apiClient := &settingsTabAPI{
					stored: &api.ClientResponse{ID: 7, ClientIdentifier: "portal", Description: tc.storedDesc, Enabled: true},
				}
				out := servePage(t,
					adminclienthandlers.HandleSettingsGet(renderer, store, apiClient),
					http.MethodGet, "/admin/clients/7/settings",
					handlertest.WithPathValue("clientId", "7"),
				)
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
			apiClient := &settingsTabAPI{
				stored:  &api.ClientResponse{ID: 7, ClientIdentifier: "portal", Description: "Line 1\nLine 2", Enabled: true},
				code:    i18n.ErrCodeClientDescriptionTooLong,
				refusal: "A descrição não pode exceder o limite de 100 caracteres.",
			}
			out := postClientSettings(t, apiClient, url.Values{
				"clientIdentifier": {"portal"},
				"description":      {overLimitCRLF},
			})
			require.NotNil(t, apiClient.gotReq)
			assert.Equal(t, overLimitLF, apiClient.gotReq.Description)
			assert.Regexp(t, `<textarea class="control" id="description" name="description" rows="3"[^>]* aria-describedby="description-error descriptionHint" aria-invalid="true" autofocus>\n`+regexp.QuoteMeta(overLimitLF)+`</textarea>\s*<p class="field-error" id="description-error">A descrição não pode exceder o limite de 100 caracteres\.</p>\s*<p class="field-hint" id="descriptionHint">`, out)
			assert.NotRegexp(t, `<input [^>]*id="description"`, out)
		})

		t.Run("angle brackets draft with leading blank line keeps textarea and escapes markup", func(t *testing.T) {
			apiClient := &settingsTabAPI{
				stored:  &api.ClientResponse{ID: 7, ClientIdentifier: "portal", Description: "Line 1\r\nLine 2", Enabled: true},
				code:    i18n.ErrCodeDescriptionAngleBrackets,
				refusal: "A descrição não pode conter < ou >.",
			}
			out := postClientSettings(t, apiClient, url.Values{
				"clientIdentifier": {"portal"},
				"description":      {"\r\n  <b>Reduced to one line</b>  "},
			})
			require.NotNil(t, apiClient.gotReq)
			assert.Equal(t, "<b>Reduced to one line</b>", apiClient.gotReq.Description)
			assert.Regexp(t, `<textarea class="control" id="description" name="description" rows="3"[^>]* aria-describedby="description-error descriptionHint" aria-invalid="true" autofocus>\n\n  &lt;b&gt;Reduced to one line&lt;/b&gt;  </textarea>\s*<p class="field-error" id="description-error">A descrição não pode conter &lt; ou &gt;\.</p>\s*<p class="field-hint" id="descriptionHint">`, out)
			assert.NotRegexp(t, `<input [^>]*id="description"`, out)
		})

		t.Run("ordinary single-line refusal uses textarea", func(t *testing.T) {
			apiClient := &settingsTabAPI{
				stored:  &api.ClientResponse{ID: 7, ClientIdentifier: "portal", Description: "Single line", Enabled: true},
				code:    i18n.ErrCodeDescriptionAngleBrackets,
				refusal: "A descrição não pode conter < ou >.",
			}
			out := postClientSettings(t, apiClient, url.Values{
				"clientIdentifier": {"portal"},
				"description":      {"<b>bad</b>"},
			})
			assert.Regexp(t, `<textarea class="control" id="description" name="description" rows="3"[^>]* aria-describedby="description-error descriptionHint" aria-invalid="true" autofocus>\n&lt;b&gt;bad&lt;/b&gt;</textarea>`, out)
			assert.NotRegexp(t, `<input [^>]*id="description"`, out)
		})
	})
}

func TestRender_AdminClientSettings_ExpectedSettingsHiddenInputAndConflictRecovery(t *testing.T) {
	renderer := render.New(web.TemplateFS(), web.StaticFS())
	store := newRenderSessionStore(t)

	t.Run("editable GET includes single expectedSettings hidden input inside form; read-only omits it", func(t *testing.T) {
		apiClient := &settingsTabAPI{
			stored: &api.ClientResponse{
				ID:               7,
				ClientIdentifier: "portal",
				Description:      "Sales\r\nSupport",
				Enabled:          true,
			},
		}
		out := servePage(t,
			adminclienthandlers.HandleSettingsGet(renderer, store, apiClient),
			http.MethodGet, "/admin/clients/7/settings",
			handlertest.WithPathValue("clientId", "7"),
		)
		formStart := strings.Index(out, `<form id="formClientSettings"`)
		require.NotEqual(t, -1, formStart)
		formEnd := strings.Index(out[formStart:], "</form>") + formStart
		inputRe := regexp.MustCompile(`<input type="hidden" name="expectedSettings" value="([^"]+)">`)
		matches := inputRe.FindAllStringSubmatchIndex(out, -1)
		require.Len(t, matches, 1)
		assert.True(t, matches[0][0] > formStart && matches[0][1] < formEnd, "expectedSettings must sit inside formClientSettings")

		encoded := out[matches[0][2]:matches[0][3]]
		decoded, ok := render.DecodeExpectedClientSettingsForm([]string{encoded})
		require.True(t, ok)
		assert.Equal(t, "portal", decoded.ClientIdentifier)
		assert.Equal(t, "Sales\r\nSupport", decoded.Description)

		readOnly := renderPageWithScope(t, partialAccessRenderer(), "/admin/clients/7/settings", "/layouts/menu_layout.html", "/admin_clients_settings.html",
			map[string]interface{}{
				"client":           adminclienthandlers.ClientSettings{ClientID: 7, ClientIdentifier: "portal"},
				"storedClient":     adminclienthandlers.ClientSettings{ClientID: 7, ClientIdentifier: "portal"},
				"callerCan":        api.ClientCallerCanResponse{Change: false},
				"expectedSettings": encoded,
			}, nil, "openid authserver:read-clients", "en", &api.PublicSettingsResponse{AppName: "Test"})
		assert.NotContains(t, readOnly, `name="expectedSettings"`)
		assert.NotContains(t, readOnly, `id="formClientSettings"`)
	})

	t.Run("read-only recovery on conflict renders #client-error alert without form or expectedSettings", func(t *testing.T) {
		out := renderPageWithScope(t, partialAccessRenderer(), "/admin/clients/7/settings", "/layouts/menu_layout.html", "/admin_clients_settings.html",
			map[string]interface{}{
				"client":           adminclienthandlers.ClientSettings{ClientID: 7, ClientIdentifier: "portal", Description: "Unauthorized draft"},
				"storedClient":     adminclienthandlers.ClientSettings{ClientID: 7, ClientIdentifier: "portal", Description: "Fresh value"},
				"callerCan":        api.ClientCallerCanResponse{Change: false},
				"error":            "This client's settings changed after they were loaded.",
				"expectedSettings": "",
			}, nil, "openid authserver:manage-clients", "en", &api.PublicSettingsResponse{AppName: "Test"})
		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="client-error">`)
		assert.Contains(t, out, "This client&#39;s settings changed after they were loaded.")
		assert.Contains(t, out, "Fresh value")
		assert.NotContains(t, out, "Unauthorized draft")
		assert.NotContains(t, out, `id="formClientSettings"`)
		assert.NotContains(t, out, `name="expectedSettings"`)
	})
}

func TestRender_AdminClientSettings_MultilineDisplayName(t *testing.T) {
	renderer := render.New(web.TemplateFS(), web.StaticFS())
	store := newRenderSessionStore(t)

	t.Run("GET uses text input for empty and single-line names and three-row textarea for names with CR or LF", func(t *testing.T) {
		for _, tc := range []struct {
			name          string
			storedName    string
			wantMultiline bool
		}{
			{"empty", "", false},
			{"single line", "Portal app", false},
			{"internal LF", "Line 1\nLine 2", true},
			{"internal CRLF", "Line 1\r\nLine 2", true},
			{"internal lone CR", "Line 1\rLine 2", true},
			{"leading blank line", "\nLine 1\r\nLine 2\rLine 3", true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				apiClient := &settingsTabAPI{
					stored: &api.ClientResponse{ID: 7, ClientIdentifier: "portal", DisplayName: tc.storedName, Enabled: true},
				}
				out := servePage(t,
					adminclienthandlers.HandleSettingsGet(renderer, store, apiClient),
					http.MethodGet, "/admin/clients/7/settings",
					handlertest.WithPathValue("clientId", "7"),
				)
				assert.Contains(t, out, `<label class="field-label" for="displayName">`)
				assert.Contains(t, out, `id="displayNameHint"`)
				assert.Equal(t, 1, strings.Count(out, `id="displayName"`))
				if tc.wantMultiline {
					assert.Regexp(t, `<textarea class="control" id="displayName" name="displayName" rows="3"[^>]* aria-describedby="displayNameHint">\n`+regexp.QuoteMeta(tc.storedName)+`</textarea>`, out)
					assert.NotRegexp(t, `<input [^>]*id="displayName"`, out)
				} else {
					assert.Regexp(t, `<input class="control" id="displayName" type="text" name="displayName" value="`+regexp.QuoteMeta(tc.storedName)+`"[^>]* aria-describedby="displayNameHint">`, out)
					assert.NotRegexp(t, `<textarea [^>]*id="displayName"`, out)
				}

				inputRe := regexp.MustCompile(`<input type="hidden" name="expectedSettings" value="([^"]+)">`)
				m := inputRe.FindStringSubmatch(out)
				require.Len(t, m, 2)
				decoded, ok := render.DecodeExpectedClientSettingsForm([]string{m[1]})
				require.True(t, ok)
				assert.Equal(t, tc.storedName, decoded.DisplayName)
			})
		}
	})

	t.Run("refused edits keep textarea for multiline stored names or multiline drafts and text input for ordinary refusals", func(t *testing.T) {
		overLimitCRLF := strings.Repeat("a", 99) + "\r\nb"
		overLimitLF := strings.Repeat("a", 99) + "\nb"

		t.Run("over-limit multiline display name", func(t *testing.T) {
			apiClient := &settingsTabAPI{
				stored:  &api.ClientResponse{ID: 7, ClientIdentifier: "portal", DisplayName: "Acme\nPortal", Enabled: true},
				code:    i18n.ErrCodeClientDisplayNameTooLong,
				refusal: "O nome de exibição não pode exceder o limite de 100 caracteres.",
			}
			out := postClientSettings(t, apiClient, url.Values{
				"clientIdentifier": {"portal"},
				"displayName":      {overLimitCRLF},
			})
			require.NotNil(t, apiClient.gotReq)
			assert.Equal(t, overLimitLF, apiClient.gotReq.DisplayName)
			assert.Regexp(t, `<textarea class="control" id="displayName" name="displayName" rows="3"[^>]* aria-describedby="displayName-error displayNameHint" aria-invalid="true" autofocus>\n`+regexp.QuoteMeta(overLimitLF)+`</textarea>\s*<p class="field-error" id="displayName-error">O nome de exibição não pode exceder o limite de 100 caracteres\.</p>\s*<p class="field-hint" id="displayNameHint">`, out)
			assert.NotRegexp(t, `<input [^>]*id="displayName"`, out)
		})

		t.Run("angle brackets draft with leading blank line escapes markup and keeps textarea", func(t *testing.T) {
			apiClient := &settingsTabAPI{
				stored:  &api.ClientResponse{ID: 7, ClientIdentifier: "portal", DisplayName: "Acme\r\nPortal", Enabled: true},
				code:    i18n.ErrCodeDisplayNameAngleBrackets,
				refusal: "O nome de exibição não pode conter < ou >.",
			}
			out := postClientSettings(t, apiClient, url.Values{
				"clientIdentifier": {"portal"},
				"displayName":      {"\r\n  <b>Joined</b>  "},
			})
			require.NotNil(t, apiClient.gotReq)
			assert.Equal(t, "<b>Joined</b>", apiClient.gotReq.DisplayName)
			assert.Regexp(t, `<textarea class="control" id="displayName" name="displayName" rows="3"[^>]* aria-describedby="displayName-error displayNameHint" aria-invalid="true" autofocus>\n\n  &lt;b&gt;Joined&lt;/b&gt;  </textarea>\s*<p class="field-error" id="displayName-error">O nome de exibição não pode conter &lt; ou &gt;\.</p>\s*<p class="field-hint" id="displayNameHint">`, out)
			assert.NotRegexp(t, `<input [^>]*id="displayName"`, out)
		})

		t.Run("multiline stored name joined to one line or cleared during unrelated refusal keeps textarea", func(t *testing.T) {
			for _, tc := range []struct {
				name  string
				draft string
			}{
				{"joined to one line", "Acme Portal"},
				{"cleared", ""},
			} {
				t.Run(tc.name, func(t *testing.T) {
					apiClient := &settingsTabAPI{
						stored:  &api.ClientResponse{ID: 7, ClientIdentifier: "portal", DisplayName: "Acme\r\nPortal", Enabled: true},
						code:    i18n.ErrCodeClientWebsiteURLSchemeInvalid,
						refusal: "URL inválida.",
					}
					out := postClientSettings(t, apiClient, url.Values{
						"clientIdentifier": {"portal"},
						"displayName":      {tc.draft},
						"websiteUrl":       {"ftp://bad.example"},
					})
					assert.Regexp(t, `<textarea class="control" id="displayName" name="displayName" rows="3"[^>]* aria-describedby="displayNameHint">\n`+regexp.QuoteMeta(tc.draft)+`</textarea>`, out)
					assert.NotRegexp(t, `<input [^>]*id="displayName"`, out)
				})
			}
		})

		t.Run("ordinary single-line refusal stays text input", func(t *testing.T) {
			apiClient := &settingsTabAPI{
				stored:  &api.ClientResponse{ID: 7, ClientIdentifier: "portal", DisplayName: "Portal", Enabled: true},
				code:    i18n.ErrCodeDisplayNameAngleBrackets,
				refusal: "O nome de exibição não pode conter < ou >.",
			}
			out := postClientSettings(t, apiClient, url.Values{
				"clientIdentifier": {"portal"},
				"displayName":      {"<b>bad</b>"},
			})
			assert.Regexp(t, `<input class="control" id="displayName" type="text" name="displayName" value="&lt;b&gt;bad&lt;/b&gt;"[^>]* aria-describedby="displayName-error displayNameHint" aria-invalid="true" autofocus>`, out)
			assert.NotRegexp(t, `<textarea [^>]*id="displayName"`, out)
		})

		t.Run("single-line stored name with crafted multiline draft never puts breaks into text input", func(t *testing.T) {
			apiClient := &settingsTabAPI{
				stored:  &api.ClientResponse{ID: 7, ClientIdentifier: "portal", DisplayName: "Portal", Enabled: true},
				code:    i18n.ErrCodeDisplayNameAngleBrackets,
				refusal: "O nome de exibição não pode conter < ou >.",
			}
			out := postClientSettings(t, apiClient, url.Values{
				"clientIdentifier": {"portal"},
				"displayName":      {"Line 1\r\n<b>Line 2</b>"},
			})
			assert.Regexp(t, `<textarea class="control" id="displayName" name="displayName" rows="3"[^>]* aria-describedby="displayName-error displayNameHint" aria-invalid="true" autofocus>\nLine 1\n&lt;b&gt;Line 2&lt;/b&gt;</textarea>`, out)
			assert.NotRegexp(t, `<input [^>]*id="displayName"`, out)
		})
	})

	t.Run("read-only settings, account applications and New Client keep compact or single-line presentation", func(t *testing.T) {
		readOnly := renderClientSettingsWithScope(t, adminclienthandlers.ClientSettings{
			ClientID:         7,
			ClientIdentifier: "portal",
			DisplayName:      "Acme\r\nPortal",
			Enabled:          true,
		}, nil, "openid authserver:read-clients")
		assert.Contains(t, readOnly, "<dd><bdi>Acme\r\nPortal</bdi></dd>")
		assert.NotContains(t, readOnly, "whitespace-pre-line")

		newClient := renderPageWithScope(t, sharedRenderer, "/admin/clients/new", "/layouts/menu_layout.html", "/admin_clients_new.html",
			map[string]interface{}{"authorizationCodeEnabled": true}, nil, "openid authserver:manage", "pt-BR",
			&api.PublicSettingsResponse{AppName: "Test"})
		assert.Regexp(t, `<input class="control" id="displayName" type="text" name="displayName"`, newClient)
		assert.NotRegexp(t, `<textarea [^>]*id="displayName"`, newClient)

		apps := renderMenuPage(t, "/account_applications.html", map[string]interface{}{
			"clients": []render.ConnectedClientInfo{
				{ClientID: 7, Client: "portal", ClientName: "Acme\r\nPortal", GrantScope: "openid"},
			},
		})
		assert.Contains(t, apps, "<span class=\"font-semibold\"><bdi>Acme\r\nPortal</bdi></span>")
		assert.NotContains(t, apps, "whitespace-pre-line")
	})
}

func TestRender_AdminClientSettings_RequiredAndOptionalMethods(t *testing.T) {
	client := &settingsTabAPI{
		stored:  &api.ClientResponse{ID: 7, ClientIdentifier: "portal", Enabled: true, AuthorizationCodeEnabled: true},
		methods: []api.ClientSignInMethod{{ID: "pwd", Required: true}, {ID: "otp", Required: true}, {ID: "passkey"}},
		refusal: "Review the attempted settings.",
	}
	out := postClientSettings(t, client, url.Values{"clientIdentifier": {"portal"}, "shownSignInMethod": {"passkey"}})
	require.NotNil(t, client.gotReq)
	require.NotNil(t, client.gotReq.DisabledSignInMethods)
	assert.Equal(t, []string{"passkey"}, *client.gotReq.DisabledSignInMethods)
	assert.Empty(t, client.gotReq.ExpectedSettings.DisabledSignInMethods)
	inputs := regexp.MustCompile(`<input [^>]*name="allowedSignInMethod"[^>]*>`).FindAllString(out, -1)
	require.Len(t, inputs, 3)
	for _, input := range inputs[:2] {
		assert.True(t, hasAttr(input, "disabled"), input)
		assert.True(t, hasAttr(input, "checked"), input)
	}
	assert.Contains(t, inputs[2], `value="passkey"`)
	assert.False(t, hasAttr(inputs[2], "checked"))
	assert.False(t, hasAttr(inputs[2], "disabled"))
	assert.Equal(t, 1, strings.Count(out, `name="shownSignInMethod"`))
}

func TestRender_AdminClientSettings_RestoreExcludedRequiredMethod(t *testing.T) {
	client := &settingsTabAPI{
		stored:  &api.ClientResponse{ID: 7, ClientIdentifier: "portal", Enabled: true, DisabledSignInMethods: []string{"pwd"}},
		methods: []api.ClientSignInMethod{{ID: "pwd", Required: true}},
		refusal: "Review the attempted settings.",
	}
	get := func() string {
		return servePage(t,
			adminclienthandlers.HandleSettingsGet(render.New(web.TemplateFS(), web.StaticFS()), newRenderSessionStore(t), client),
			http.MethodGet, "/admin/clients/7/settings", handlertest.WithPathValue("clientId", "7"))
	}
	input := regexp.MustCompile(`<input [^>]*name="allowedSignInMethod"[^>]*>`)
	check := func(page string, checked bool) {
		t.Helper()
		assert.Contains(t, page, `name="shownSignInMethod" value="pwd"`)
		tag := input.FindString(page)
		require.Contains(t, tag, `value="pwd"`)
		assert.False(t, hasAttr(tag, "disabled"))
		assert.Equal(t, checked, hasAttr(tag, "checked"))
	}
	check(get(), false)

	// A refusal on another field must leave the restoration in the next submission.
	out := postClientSettings(t, client, url.Values{"clientIdentifier": {"portal"}, "shownSignInMethod": {"pwd"}, "allowedSignInMethod": {"pwd"}})
	require.NotNil(t, client.gotReq)
	require.NotNil(t, client.gotReq.DisabledSignInMethods)
	assert.Equal(t, []string{}, *client.gotReq.DisabledSignInMethods)
	assert.Equal(t, []string{"pwd"}, client.gotReq.ExpectedSettings.DisabledSignInMethods)
	check(out, true)

	client.readOnly = true
	readOnly := get()
	assert.Regexp(t, `<dt><bdi>Senha</bdi></dt>\s*<dd>Não</dd>`, readOnly)
	assert.NotContains(t, readOnly, `name="allowedSignInMethod"`)
}
