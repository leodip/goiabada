package adminclienthandlers

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/sessionstore"
)

// clientSettingsBrandsAPI is the narrow lookup read shared by settings GET and POST.
type clientSettingsBrandsAPI interface {
	GetLookupBrands(ctx context.Context, accessToken string) ([]api.LookupBrandResponse, error)
}

// clientSettingsGetAPI is what the client settings page GET needs: the client with callerCan and
// the names-only brands lookup (#1127 decisions 13 and 14).
type clientSettingsGetAPI interface {
	clientSettingsBrandsAPI
	GetClient(ctx context.Context, accessToken string, clientID int64) (*api.GetClientResponse, error)
}

// clientSettingsPostAPI is what the client settings page POST needs: the client with callerCan,
// the names-only brands lookup, and the settings, allowance, and brand writes.
type clientSettingsPostAPI interface {
	clientSettingsBrandsAPI
	GetClient(ctx context.Context, accessToken string, clientID int64) (*api.GetClientResponse, error)
	UpdateClient(ctx context.Context, accessToken string, clientID int64, request *api.UpdateClientSettingsRequest) (*api.ClientResponse, error)
	UpdateClientAdministrativeScopes(ctx context.Context, accessToken string, clientID int64,
		request *api.UpdateClientAdministrativeScopesRequest) (*api.ClientResponse, error)
	UpdateClientTrustedFirstParty(ctx context.Context, accessToken string, clientID int64,
		request *api.UpdateClientTrustedFirstPartyRequest) (*api.ClientResponse, error)
	UpdateClientBrand(ctx context.Context, accessToken string, clientID int64,
		request *api.UpdateClientBrandRequest) (*api.ClientResponse, error)
}

// settingsInvalidator drops the console's cached copy of the public settings, whose brand is the
// brand of the console's own client, so the next page is drawn in the brand just saved.
type settingsInvalidator interface {
	Invalidate()
}

// BrandOption is one brand the Brand select offers by name: its id is the value the select sends.
type BrandOption struct {
	ID   int64
	Name string
}

// ClientSettings is what the Settings tab is drawn from. AdministrativeScopesAllowed and
// TrustedFirstParty are fields of the settings form like the others, under Consent required, saved
// by the same Save. The auth server keeps each on a route of its own, which only authserver:manage
// may write (#499 decisions 4 and 5, #1278), so HandleSettingsPost writes each there, and only when
// it changed (#542). RememberConsent sits
// under Consent required too, drawn and sent for a public client only: a confidential client's is
// always on, and its tab draws no checkbox (#711 decisions 4 and 8).
//
// The tab binds two: "client", the values its inputs show, and "storedClient", the client as the
// auth server holds it, which the page title and the confirmation dialogs' original identifier and
// enabled state are drawn from. They differ only when a refused save is drawn again, with the
// inputs keeping what was typed (#522).
type ClientSettings struct {
	DisabledSignInMethods       []string
	ClientID                    int64
	ClientIdentifier            string
	Description                 string
	WebsiteURL                  string
	WebsiteURLProblems          []api.URIProblemResponse
	PrivacyPolicyURL            string
	PrivacyPolicyURLProblems    []api.URIProblemResponse
	TermsOfServiceURL           string
	TermsOfServiceURLProblems   []api.URIProblemResponse
	DisplayName                 string
	Enabled                     bool
	ConsentRequired             bool
	RememberConsent             bool
	AdministrativeScopesAllowed bool
	TrustedFirstParty           bool
	ShowLogo                    bool
	ShowDisplayName             bool
	ShowDescription             bool
	ShowWebsiteURL              bool
	AuthorizationCodeEnabled    bool
	DefaultACRLevel             string
	AllowRememberedBrowser      bool
	IsSystemLevelClient         bool
	CreatedViaDCR               bool
	// BrandID is the client's own brand, or 0 for a client with none, drawn in the default brand.
	BrandID int64
	// IsPublic is not edited here; the tab bar reads it, from the client as stored, to leave out
	// the Introspection tab of a public client.
	IsPublic bool
}

// clientSettingsFrom draws the Settings tab from the client as the auth server answers it.
func clientSettingsFrom(c *api.ClientResponse) ClientSettings {
	return ClientSettings{
		ClientID:                    c.ID,
		ClientIdentifier:            c.ClientIdentifier,
		Description:                 c.Description,
		WebsiteURL:                  c.WebsiteURL,
		WebsiteURLProblems:          c.WebsiteURLProblems,
		PrivacyPolicyURL:            c.PrivacyPolicyURL,
		PrivacyPolicyURLProblems:    c.PrivacyPolicyURLProblems,
		TermsOfServiceURL:           c.TermsOfServiceURL,
		TermsOfServiceURLProblems:   c.TermsOfServiceURLProblems,
		DisplayName:                 c.DisplayName,
		Enabled:                     c.Enabled,
		ConsentRequired:             c.ConsentRequired,
		RememberConsent:             c.RememberConsent,
		AdministrativeScopesAllowed: c.AdministrativeScopesAllowed,
		TrustedFirstParty:           c.TrustedFirstParty,
		ShowLogo:                    c.ShowLogo,
		ShowDisplayName:             c.ShowDisplayName,
		ShowDescription:             c.ShowDescription,
		ShowWebsiteURL:              c.ShowWebsiteURL,
		AuthorizationCodeEnabled:    c.AuthorizationCodeEnabled,
		DefaultACRLevel:             c.DefaultACRLevel,
		AllowRememberedBrowser:      c.AllowRememberedBrowser,
		DisabledSignInMethods:       c.DisabledSignInMethods,
		IsSystemLevelClient:         c.IsSystemLevelClient,
		CreatedViaDCR:               c.CreatedViaDCR,
		BrandID:                     brandIDOf(c.BrandID),
		IsPublic:                    c.IsPublic,
	}
}

// expectedClientSettingsFormFromResponse builds the single hidden form snapshot carried by the
// editable Client Settings page: the fields sent to PUT /api/v1/admin/clients/{id} plus the
// page-load administrativeScopesAllowed, trustedFirstParty and brandId choices used in the console
// only (#1202 decisions 5 and 7, #1278).
func expectedClientSettingsFormFromResponse(c *api.ClientResponse) render.ExpectedClientSettingsForm {
	var brandID *int64
	if c.BrandID != nil {
		id := *c.BrandID
		brandID = &id
	}
	return render.ExpectedClientSettingsForm{
		ExpectedClientSettings: api.ExpectedClientSettings{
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
			DisabledSignInMethods:    append([]string{}, c.DisabledSignInMethods...),
			IsPublic:                 c.IsPublic,
			AuthorizationCodeEnabled: c.AuthorizationCodeEnabled,
		},
		AdministrativeScopesAllowed: c.AdministrativeScopesAllowed,
		TrustedFirstParty:           c.TrustedFirstParty,
		BrandID:                     brandID,
	}
}

// useMultilineDisplayName reports whether Client Settings should draw a three-row textarea for
// displayName rather than a one-line text input: true only when the stored/expected name or the
// refused draft contains a CR or LF break, so existing API-set multiline display names survive
// unrelated saves and refusals without inviting multiline naming on ordinary single-line clients
// (#1202 decision 10).
func useMultilineDisplayName(original, draft string) bool {
	return strings.ContainsAny(original, "\r\n") || strings.ContainsAny(draft, "\r\n")
}

// brandIDOf is the Brand select's value for a client's brand: the brand's id, or 0 for none.
func brandIDOf(brandID *int64) int64 {
	if brandID == nil {
		return 0
	}
	return *brandID
}

// submittedBrand is the brand the save gives the client, as the Brand select sent it in the body:
// empty puts it on the default brand, which is nil, and a brand's id gives it that brand. A select
// that was not submitted, was repeated, or carried a value it never sends keeps the stored brand
// and reports submitted=false, so a save that says nothing valid about the brand cannot reset it.
func submittedBrand(r *http.Request, stored *int64) (*int64, bool) {
	values, sent := r.PostForm["brandId"]
	if !sent || len(values) != 1 {
		return stored, false
	}
	if values[0] == "" {
		return nil, true
	}
	id, err := strconv.ParseInt(values[0], 10, 64)
	if err != nil || id <= 0 {
		return stored, false
	}
	return &id, true
}

func sameBrand(a, b *int64) bool {
	return brandIDOf(a) == brandIDOf(b)
}

// submittedAllowRememberedBrowser reads the remembered-browser participation choice from the
// request body alone. Forms draw a hidden allowRememberedBrowserPresent=1 marker so an intentional
// unchecked submission sends explicit false while an undrawn or legacy submission omits
// allowRememberedBrowser (nil), keeping the creation default or stored client value. When the
// presence marker is valid, only a single "on" value opts in; malformed or duplicate checkbox
// values fail closed to false.
func submittedAllowRememberedBrowser(r *http.Request, fallback bool) (bool, *bool) {
	_ = r.PostFormValue("allowRememberedBrowserPresent") // parses the body
	presentVals := r.PostForm["allowRememberedBrowserPresent"]
	if len(presentVals) != 1 || presentVals[0] != "1" {
		return fallback, nil
	}
	vals := r.PostForm["allowRememberedBrowser"]
	allowed := len(vals) == 1 && vals[0] == "on"
	return allowed, &allowed
}

// bindBrands adds what the Brand select is drawn from to bind: every brand by name from the
// names-only brands lookup, in the auth server's order, and the name of the default brand, which
// its first choice names (#1127 decision 14). It answers false, having answered the page that says
// why, when the brands cannot be read.
func bindBrands(httpHelper HTTPHelper, w http.ResponseWriter, r *http.Request, apiClient clientSettingsBrandsAPI,
	accessToken string, bind map[string]interface{}) bool {

	brands, err := apiClient.GetLookupBrands(r.Context(), accessToken)
	if err != nil {
		render.HandleAPIError(httpHelper, w, r, err)
		return false
	}
	options := make([]BrandOption, 0, len(brands))
	defaultName := ""
	for _, brand := range brands {
		options = append(options, BrandOption{ID: brand.ID, Name: brand.Name})
		if brand.IsDefault {
			defaultName = brand.Name
		}
	}
	bind["brands"] = options
	bind["defaultBrandName"] = defaultName
	return true
}

type clientMethodChoice struct {
	ID, Label                   string
	Allowed, Required, Editable bool
}

func clientMethodChoices(ctx context.Context, methods []api.ClientSignInMethod, disabled, storedDisabled []string) []clientMethodChoice {
	choices := make([]clientMethodChoice, 0, len(methods))
	for _, method := range methods {
		label, _ := render.SignInMethodName(ctx, method.ID)
		// A reset can make an excluded method required. Keep it editable
		// until the restoration is saved, including after a refused edit.
		allowed := !slices.Contains(disabled, method.ID)
		choices = append(choices, clientMethodChoice{
			ID: method.ID, Label: label, Allowed: allowed, Required: method.Required,
			Editable: !method.Required || !allowed || slices.Contains(storedDisabled, method.ID),
		})
	}
	return choices
}

// Only change methods drawn on the submitted page. A newly registered method
// follows the deployment even if the page predates its registration.
func submittedDisabledMethods(r *http.Request, baseline []string) []string {
	disabled := append([]string{}, baseline...)
	for _, id := range r.PostForm["shownSignInMethod"] {
		if slices.Contains(r.PostForm["allowedSignInMethod"], id) {
			disabled = slices.DeleteFunc(disabled, func(old string) bool { return old == id })
		} else if !slices.Contains(disabled, id) {
			disabled = append(disabled, id)
		}
	}
	return disabled
}

// renderSettings draws the Settings tab from bind, with the Brand select's brands.
func renderSettings(httpHelper HTTPHelper, w http.ResponseWriter, r *http.Request, apiClient clientSettingsBrandsAPI,
	accessToken string, bind map[string]interface{}) {

	client := bind["client"].(ClientSettings)
	global := bind["global"].(api.ClientGlobalSettingsResponse)
	stored := bind["storedClient"].(ClientSettings)
	bind["methodChoices"] = clientMethodChoices(r.Context(), global.SignInMethods, client.DisabledSignInMethods, stored.DisabledSignInMethods)
	if !bindBrands(httpHelper, w, r, apiClient, accessToken, bind) {
		return
	}
	if err := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_clients_settings.html", bind); err != nil {
		httpHelper.InternalServerError(w, r, err)
	}
}

func HandleSettingsGet(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient clientSettingsGetAPI,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		idStr := r.PathValue("clientId")
		if len(idStr) == 0 {
			httpHelper.NotFound(w, r)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			httpHelper.NotFound(w, r)
			return
		}
		// Get JWT info from context to extract access token
		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.InternalServerError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		clientEnvelope, err := apiClient.GetClient(r.Context(), jwtInfo.TokenResponse.AccessToken, id)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if clientEnvelope == nil {
			httpHelper.NotFound(w, r)
			return
		}

		adminClientSettings := clientSettingsFrom(&clientEnvelope.Client)
		expectedSettings, err := render.EncodeExpectedSettings(expectedClientSettingsFormFromResponse(&clientEnvelope.Client))
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		sess, err := httpSession.Get(r, builtin.AdminConsoleSessionName)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		_, savedSuccessfully := sess.TakeFlash(r.URL.Path, "savedSuccessfully")
		if savedSuccessfully {
			err = httpSession.Save(r, w, sess)
			if err != nil {
				httpHelper.InternalServerError(w, r, err)
				return
			}
		}

		renderSettings(httpHelper, w, r, apiClient, jwtInfo.TokenResponse.AccessToken, map[string]interface{}{
			"client":               adminClientSettings,
			"storedClient":         adminClientSettings,
			"multilineDisplayName": useMultilineDisplayName(adminClientSettings.DisplayName, adminClientSettings.DisplayName),
			"global":               clientEnvelope.GlobalSettings,
			"callerCan":            clientEnvelope.CallerCan,
			"expectedSettings":     expectedSettings,
			"savedSuccessfully":    savedSuccessfully,
		})
	}
}

// HandleSettingsPost saves the Settings tab: the settings through the client's update, then the
// administrative scopes allowance, the Trusted First-Party switch and the brand, each through its
// own route and only when it changed. One Save stores the whole tab; until #542 the allowance had a
// Save of its own in the middle of the form, which saved it alone and reloaded the page, dropping
// every other change.
//
// The allowance is written only when it changed, and the auth server's record of it,
// updated_client_administrative_scopes, with it, not for every save of the tab. It is never written
// for a system-level client, or by an administrator without authserver:manage, the one scope the
// auth server lets switch it: for both the switch is drawn disabled, and the stored allowance stands,
// so such an administrator saves every other setting as before. The switch is read from the body alone: a browser submits an unticked checkbox as
// nothing, so its absence means "not allowed", and a value in the query is no submission of this
// form. Only the checkbox's own value switches it on.
//
// The Brand select is saved the same way, last and only when it differs from the client's stored
// brand, through the brand's own route (#812 decision 6): an empty value puts the client back on
// the default brand, and a brand's id gives it that brand. A save of the admin console's own client
// that changes its brand drops the console's cached public settings, whose brand is that client's,
// so the console's pages take it at once rather than when the cache expires.
//
// The writes are separate requests, so a refused allowance, Trusted First-Party switch or brand
// leaves the earlier saves in place: the tab is drawn again from the client as it now stands,
// saying the settings were saved, with the refusal beside its control. A refused one stops those
// after it.
func HandleSettingsPost(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient clientSettingsPostAPI,
	settingsCache settingsInvalidator,
	signIn render.StepUpPreparer,
	baseURL string,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		idStr := r.PathValue("clientId")
		if len(idStr) == 0 {
			httpHelper.NotFound(w, r)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			httpHelper.NotFound(w, r)
			return
		}

		// Get JWT info from context to extract access token
		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.InternalServerError(w, r, reqctx.ErrNoJWTInfo)
			return
		}
		accessToken := jwtInfo.TokenResponse.AccessToken
		pagePath := fmt.Sprintf("/admin/clients/%v/settings", id)

		clientEnvelope, err := apiClient.GetClient(r.Context(), accessToken, id)
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, pagePath)
				return
			}
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if clientEnvelope == nil {
			httpHelper.NotFound(w, r)
			return
		}
		clientResp := &clientEnvelope.Client

		if err = r.ParseForm(); err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		renderStoredWithError := func(env *api.GetClientResponse, message string) {
			current := clientSettingsFrom(&env.Client)
			freshExpected, encodeErr := render.EncodeExpectedSettings(expectedClientSettingsFormFromResponse(&env.Client))
			if encodeErr != nil {
				httpHelper.InternalServerError(w, r, encodeErr)
				return
			}
			renderSettings(httpHelper, w, r, apiClient, accessToken, map[string]interface{}{
				"client":               current,
				"storedClient":         current,
				"multilineDisplayName": useMultilineDisplayName(current.DisplayName, current.DisplayName),
				"global":               env.GlobalSettings,
				"callerCan":            env.CallerCan,
				"expectedSettings":     freshExpected,
				"error":                message,
				"errorField":           "",
			})
		}

		expectedForm, expectedOK := render.DecodeExpectedClientSettingsForm(r.PostForm["expectedSettings"])
		descValues := r.PostForm["description"]
		displayNameValues := r.PostForm["displayName"]
		if !expectedOK || len(descValues) != 1 || len(displayNameValues) != 1 {
			// Refuse missing, repeated, query-only, malformed, or pre-upgrade form baselines
			// locally without writing, showing current authorized settings for review (#1202
			// decisions 7 and 10).
			renderStoredWithError(clientEnvelope, render.StaleSettingsFormMessage(r.Context()))
			return
		}

		// Read every submitted field from POST body only (no query fallback).
		enabled := r.PostFormValue("enabled") == "on"
		consentRequired := r.PostFormValue("consentRequired") == "on"
		showLogo := r.PostFormValue("showLogo") == "on"
		showDisplayName := r.PostFormValue("showDisplayName") == "on"
		showDescription := r.PostFormValue("showDescription") == "on"
		showWebsiteURL := r.PostFormValue("showWebsiteUrl") == "on"

		isSystemLevelClient := clientResp.IsSystemLevelClient

		// On the admin console's own client, Enabled is drawn disabled and never submitted by a
		// browser, so the stored value stands whatever the form posted (#1033 decisions 5 and 11).
		if isSystemLevelClient {
			enabled = clientResp.Enabled
		}

		// The switch as submitted, kept for a refusal to draw again as typed. Only
		// full-administrator with callerCan.switchAdministrativeScopes switches the allowance
		// (#499 decision 4, #1127 decisions 8 and 13), so for anyone else it is drawn disabled,
		// as it is for a system-level client, and a disabled switch is never submitted: its
		// absence there is no "off", and the stored allowance stands.
		allowed := r.PostFormValue("administrativeScopesAllowed") == "on"
		maySwitchAdminScopes := jwtInfo.HasAbility(abilities.FullAdministrator) && clientEnvelope.CallerCan.SwitchAdministrativeScopes
		if isSystemLevelClient || !maySwitchAdminScopes {
			allowed = clientResp.AdministrativeScopesAllowed
		}

		trustedFirstParty := r.PostFormValue("trustedFirstParty") == "on"
		maySwitchTrustedFirstParty := jwtInfo.HasAbility(abilities.FullAdministrator) && clientEnvelope.CallerCan.SwitchTrustedFirstParty
		if isSystemLevelClient || !maySwitchTrustedFirstParty {
			trustedFirstParty = clientResp.TrustedFirstParty
		}

		// Remember consent is drawn and sent for a client public as loaded here only (#711 decision
		// 8). It is read from the body alone, as the allowance is: an unticked checkbox is submitted
		// as nothing, so its absence means off, and only the checkbox's own value turns it on. A
		// confidential client's save carries no value, and the auth server keeps it on; were the
		// client made public since it was loaded, the auth server applies nothing either way.
		rememberConsent := clientResp.RememberConsent
		var sentRememberConsent *bool
		if clientResp.IsPublic {
			rememberConsent = r.PostFormValue("rememberConsent") == "on"
			sentRememberConsent = &rememberConsent
		}

		disabled := submittedDisabledMethods(r, expectedForm.DisabledSignInMethods)
		allowRememberedBrowser, sentAllowRememberedBrowser := submittedAllowRememberedBrowser(r, clientResp.AllowRememberedBrowser)

		brandID, brandSubmitted := submittedBrand(r, clientResp.BrandID)

		rawDescription := descValues[0]
		resolvedDescription, _ := render.ResolveSubmittedDescription(expectedForm.Description, rawDescription)
		rawDisplayName := displayNameValues[0]
		resolvedDisplayName, _ := render.ResolveSubmittedDescription(expectedForm.DisplayName, rawDisplayName)

		originalExpectedSettings, err := render.EncodeExpectedSettings(expectedForm)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		adminClientSettings := ClientSettings{
			ClientID:                    id,
			ClientIdentifier:            r.PostFormValue("clientIdentifier"),
			Description:                 render.NormalizeDescriptionLineEndings(rawDescription),
			WebsiteURL:                  r.PostFormValue("websiteUrl"),
			PrivacyPolicyURL:            r.PostFormValue("privacyPolicyUrl"),
			TermsOfServiceURL:           r.PostFormValue("termsOfServiceUrl"),
			DisplayName:                 render.NormalizeDescriptionLineEndings(rawDisplayName),
			Enabled:                     enabled,
			ConsentRequired:             consentRequired,
			RememberConsent:             rememberConsent,
			AdministrativeScopesAllowed: allowed,
			TrustedFirstParty:           trustedFirstParty,
			ShowLogo:                    showLogo,
			ShowDisplayName:             showDisplayName,
			ShowDescription:             showDescription,
			ShowWebsiteURL:              showWebsiteURL,
			AuthorizationCodeEnabled:    clientResp.AuthorizationCodeEnabled,
			DefaultACRLevel:             r.PostFormValue("defaultAcrLevel"),
			AllowRememberedBrowser:      allowRememberedBrowser,
			DisabledSignInMethods:       disabled,
			IsSystemLevelClient:         isSystemLevelClient,
			CreatedViaDCR:               clientResp.CreatedViaDCR,
			BrandID:                     brandIDOf(brandID),
			IsPublic:                    clientResp.IsPublic,
		}

		// A refusal draws the tab again with the inputs as typed, the original page-load
		// expectedSettings baseline, and the title and confirmation dialogs' original values from
		// the client as stored, so a second save of the same rename or disable still asks first.
		renderError := func(message, errorField string) {
			renderSettings(httpHelper, w, r, apiClient, accessToken, map[string]interface{}{
				"client":               adminClientSettings,
				"storedClient":         clientSettingsFrom(clientResp),
				"multilineDisplayName": useMultilineDisplayName(expectedForm.DisplayName, adminClientSettings.DisplayName),
				"global":               clientEnvelope.GlobalSettings,
				"callerCan":            clientEnvelope.CallerCan,
				"expectedSettings":     originalExpectedSettings,
				"error":                message,
				"errorField":           errorField,
			})
		}

		// Send links as typed. The API compares them with the original values before
		// trimming edits, so an untouched legacy link keeps even a trailing U+00A0.
		expectedAPI := expectedForm.ExpectedClientSettings
		updateReq := &api.UpdateClientSettingsRequest{
			ClientIdentifier:       strings.TrimSpace(adminClientSettings.ClientIdentifier),
			Description:            resolvedDescription,
			WebsiteURL:             adminClientSettings.WebsiteURL,
			PrivacyPolicyURL:       adminClientSettings.PrivacyPolicyURL,
			TermsOfServiceURL:      adminClientSettings.TermsOfServiceURL,
			DisplayName:            resolvedDisplayName,
			Enabled:                adminClientSettings.Enabled,
			ConsentRequired:        adminClientSettings.ConsentRequired,
			RememberConsent:        sentRememberConsent,
			ShowLogo:               adminClientSettings.ShowLogo,
			ShowDisplayName:        adminClientSettings.ShowDisplayName,
			ShowDescription:        adminClientSettings.ShowDescription,
			ShowWebsiteURL:         adminClientSettings.ShowWebsiteURL,
			AllowRememberedBrowser: sentAllowRememberedBrowser,
			ExpectedSettings:       &expectedAPI,
		}
		if !slices.Equal(disabled, expectedAPI.DisabledSignInMethods) {
			updateReq.DisabledSignInMethods = &disabled
		}
		if clientResp.AuthorizationCodeEnabled {
			updateReq.DefaultACRLevel = r.PostFormValue("defaultAcrLevel")
		}

		updated, err := apiClient.UpdateClient(r.Context(), accessToken, id, updateReq)
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, pagePath)
				return
			}
			render.HandleAPIErrorWithCallback(httpHelper, w, r, err, func(message string) {
				if render.IsConcurrentUpdate(err) {
					// Reload fresh stored state and edit permissions after a concurrent-update
					// conflict so the administrator reviews current values before reapplying (#1202
					// decision 7).
					freshEnvelope, reloadErr := apiClient.GetClient(r.Context(), accessToken, id)
					if reloadErr != nil {
						if render.IsStepUpRequired(reloadErr) {
							render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, pagePath)
							return
						}
						render.HandleAPIError(httpHelper, w, r, reloadErr)
						return
					}
					if freshEnvelope == nil {
						httpHelper.NotFound(w, r)
						return
					}
					renderStoredWithError(freshEnvelope, message)
					return
				}
				renderError(message, render.ErrorField(err, clientErrorFields))
			})
			return
		}

		// stored is the client as the writes so far have left it, which a later refusal draws the tab
		// from, saying the settings were saved and refreshing expectedSettings to match what was
		// committed, with the refusal named by errorKey (#1202 decision 7).
		stored := clientResp
		if updated != nil {
			stored = updated
		}
		renderSavedWith := func(errorKey string) func(message string) {
			return func(message string) {
				saved := clientSettingsFrom(stored)
				freshExpected, encodeErr := render.EncodeExpectedSettings(expectedClientSettingsFormFromResponse(stored))
				if encodeErr != nil {
					httpHelper.InternalServerError(w, r, encodeErr)
					return
				}
				renderSettings(httpHelper, w, r, apiClient, accessToken, map[string]interface{}{
					"client":               saved,
					"storedClient":         saved,
					"multilineDisplayName": useMultilineDisplayName(saved.DisplayName, saved.DisplayName),
					"global":               clientEnvelope.GlobalSettings,
					"callerCan":            clientEnvelope.CallerCan,
					"expectedSettings":     freshExpected,
					"savedSuccessfully":    true,
					errorKey:               message,
				})
			}
		}

		// Sub-operations run only for deliberate changes from the page-load snapshot (never
		// replaying an unchanged choice over another administrator's concurrent edit) and only
		// when current authority still permits them (#1202 decision 5).
		if !isSystemLevelClient && maySwitchAdminScopes &&
			allowed != expectedForm.AdministrativeScopesAllowed &&
			allowed != stored.AdministrativeScopesAllowed {
			answered, allowanceErr := apiClient.UpdateClientAdministrativeScopes(r.Context(), accessToken, id,
				&api.UpdateClientAdministrativeScopesRequest{Allowed: &allowed})
			if allowanceErr != nil {
				if render.IsStepUpRequired(allowanceErr) {
					render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, pagePath)
					return
				}
				render.HandleAPIErrorWithCallback(httpHelper, w, r, allowanceErr, renderSavedWith("administrativeScopesError"))
				return
			}
			if answered != nil {
				stored = answered
			}
		}

		if !isSystemLevelClient && maySwitchTrustedFirstParty &&
			trustedFirstParty != expectedForm.TrustedFirstParty &&
			trustedFirstParty != stored.TrustedFirstParty {
			answered, tfpErr := apiClient.UpdateClientTrustedFirstParty(r.Context(), accessToken, id,
				&api.UpdateClientTrustedFirstPartyRequest{TrustedFirstParty: &trustedFirstParty})
			if tfpErr != nil {
				if render.IsStepUpRequired(tfpErr) {
					render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, pagePath)
					return
				}
				render.HandleAPIErrorWithCallback(httpHelper, w, r, tfpErr, renderSavedWith("trustedFirstPartyError"))
				return
			}
			if answered != nil {
				stored = answered
			}
		}

		if brandSubmitted &&
			!sameBrand(brandID, expectedForm.BrandID) &&
			!sameBrand(brandID, stored.BrandID) {
			_, err = apiClient.UpdateClientBrand(r.Context(), accessToken, id, &api.UpdateClientBrandRequest{BrandID: brandID})
			if err != nil {
				if render.IsStepUpRequired(err) {
					render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, pagePath)
					return
				}
				render.HandleAPIErrorWithCallback(httpHelper, w, r, err, renderSavedWith("brandError"))
				return
			}
			if stored.ClientIdentifier == builtin.AdminConsoleClientIdentifier {
				settingsCache.Invalidate()
			}
		}

		sess, err := httpSession.Get(r, builtin.AdminConsoleSessionName)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		sess.SetFlash(pagePath, "savedSuccessfully", "true")
		err = httpSession.Save(r, w, sess)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		http.Redirect(w, r, baseURL+pagePath, http.StatusFound)
	}
}
