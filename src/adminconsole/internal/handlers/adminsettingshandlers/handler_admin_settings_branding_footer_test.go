package adminsettingshandlers

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	handlersmocks "github.com/leodip/goiabada/adminconsole/internal/handlers/mocks"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
)

// The editor's Footer links and Support contact sections (#814 decision 11): three fixed rows, each a
// label, a URL and a label for each built-in language, and the contact's three fields. A
// row left empty is no link, and the links keep their order with empty rows skipped. A refusal about
// a link names the input it is about in the error answer's error_field (decision 10), which the editor
// marks.

// footerForm is a brand form's own fields, with the footer fields named added.
func footerForm(values url.Values) url.Values {
	return withValues(url.Values{"name": {"Spring"}, "appearance": {"auto"}, "theme": {"plum"},
		"corners": {"rounded"}, "font": {"system-ui"}, "backgroundFit": {"cover"}}, values)
}

// refusalAt is a refusal of the admin API about the member of the body field points at.
func refusalAt(code, message, field string) error {
	return &apiclient.APIError{Code: code, Message: message, Field: field, StatusCode: http.StatusBadRequest}
}

// A stored brand's links fill the rows in their order, the rest left empty, and its contact the three
// fields, the phone number as stored. The language labels are offered for the built-in languages.
func TestHandleBrandGet_DrawsTheStoredFooterInItsRows(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_settings_branding_brand.html").Once()

	HandleBrandGet(httpHelper, newSettingsTestStore(), newBrandingAPI()).ServeHTTP(httptest.NewRecorder(),
		handlertest.Request(http.MethodGet, "/admin/settings/branding/4/edit", withScopeJWT("openid authserver:manage"),
			handlertest.WithPathValue("brandId", "4")))

	bind := handlertest.Bind(t, httpHelper)
	form := bind["brand"].(BrandForm)
	assert.Equal(t, [3]BrandFooterLinkRow{
		{Label: "Privacy", URL: "https://autumn.example/privacy", Labels: map[string]string{"de": "Datenschutz", "pt-BR": "Privacidade"}},
		{Label: "Status", URL: "https://status.autumn.example"},
		{},
	}, form.FooterLinks)
	assert.Equal(t, "help@autumn.example", form.SupportEmail)
	assert.Equal(t, "https://help.autumn.example", form.SupportURL)
	assert.Equal(t, "+15550100199", form.SupportPhone)

	views, ok := bind["footerLinkLanguages"].([brandFooterRows]BrandFooterLinkLanguages)
	require.True(t, ok, "footerLinkLanguages bound")
	allBuiltIn := []string{"en", "ar", "de", "es", "fr", "hi", "id", "it", "ja", "ko", "pl", "pt-BR", "ru", "sw", "zh-Hans"}
	for i := range brandFooterRows {
		var rowTags []string
		for _, row := range views[i].Rows {
			rowTags = append(rowTags, row.Tag)
		}
		assert.Equal(t, allBuiltIn, rowTags, "link %d row order", i)
	}
	var link0Shown, link0Available []string
	for _, row := range views[0].Rows {
		if row.Shown {
			link0Shown = append(link0Shown, row.Tag)
		}
	}
	for _, lang := range views[0].Available {
		link0Available = append(link0Available, lang.Tag)
	}
	assert.Equal(t, []string{"de", "pt-BR"}, link0Shown)
	assert.Equal(t, []string{"en", "ar", "es", "fr", "hi", "id", "it", "ja", "ko", "pl", "ru", "sw", "zh-Hans"}, link0Available)
	for _, i := range []int{1, 2} {
		for _, row := range views[i].Rows {
			assert.False(t, row.Shown, "link %d %s hidden", i, row.Tag)
		}
		var avail []string
		for _, lang := range views[i].Available {
			avail = append(avail, lang.Tag)
		}
		assert.Equal(t, allBuiltIn, avail, "link %d picker", i)
	}
}

// A new brand's form starts with its three rows and its contact empty, and offers every built-in
// language in each link's picker with no language row on view.
func TestHandleBrandNewGet_StartsWithNoFooter(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_settings_branding_brand.html").Once()

	HandleBrandNewGet(httpHelper, newBrandingAPI()).ServeHTTP(httptest.NewRecorder(),
		handlertest.Request(http.MethodGet, "/admin/settings/branding/new", withScopeJWT("openid authserver:manage")))

	bind := handlertest.Bind(t, httpHelper)
	form := bind["brand"].(BrandForm)
	assert.Equal(t, [3]BrandFooterLinkRow{}, form.FooterLinks)
	assert.Empty(t, form.SupportEmail+form.SupportURL+form.SupportPhone)
	views, ok := bind["footerLinkLanguages"].([brandFooterRows]BrandFooterLinkLanguages)
	require.True(t, ok, "footerLinkLanguages bound")
	allBuiltIn := []string{"en", "ar", "de", "es", "fr", "hi", "id", "it", "ja", "ko", "pl", "pt-BR", "ru", "sw", "zh-Hans"}
	assert.Len(t, allBuiltIn, len(i18n.CatalogTags()))
	for i := range brandFooterRows {
		for _, row := range views[i].Rows {
			assert.False(t, row.Shown, "link %d %s hidden", i, row.Tag)
		}
		var avail []string
		for _, lang := range views[i].Available {
			avail = append(avail, lang.Tag)
		}
		assert.Equal(t, allBuiltIn, avail, "link %d picker", i)
	}
}

// The links are sent in the rows' order with empty rows skipped: an empty first row, a row whose
// language labels are blank but for one, and a row with a label and no URL, which is sent for the
// admin API to refuse at its URL. A row is empty only when its fallback label, URL and all language
// labels are blank; blank language labels are left out. The contact is sent as typed, the phone
// number with its separators, which the auth server strips.
func TestHandleBrandNewPost_SendsTheRowsInOrderSkippingEmptyOnes(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	apiClient := newBrandingAPI()

	HandleBrandNewPost(httpHelper, apiClient, &invalidationRecorder{}, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(),
		handlertest.Request(http.MethodPost, "/admin/settings/branding/new", withScopeJWT("openid authserver:manage"),
			handlertest.WithForm(footerForm(url.Values{
				"footerLinks-0-label": {"  "}, "footerLinks-0-url": {""}, "footerLinks-0-labels-de": {" "},
				"footerLinks-1-label": {" Privacy "}, "footerLinks-1-url": {" https://spring.example/privacy "},
				"footerLinks-1-labels-de": {" Datenschutz "}, "footerLinks-1-labels-fr": {"  "},
				"footerLinks-2-label": {"Status"},
				"supportEmail":        {" help@spring.example "}, "supportUrl": {" https://help.spring.example "},
				"supportPhone": {" +1 (555) 010-0199 "},
			}))))

	require.NotNil(t, apiClient.created)
	assert.Equal(t, []api.BrandFooterLink{
		{URL: "https://spring.example/privacy", Label: "Privacy", Labels: map[string]string{"de": "Datenschutz"}},
		{URL: "", Label: "Status"},
	}, apiClient.created.FooterLinks)
	assert.Equal(t, "help@spring.example", apiClient.created.SupportEmail)
	assert.Equal(t, "https://help.spring.example", apiClient.created.SupportURL)
	assert.Equal(t, "+1 (555) 010-0199", apiClient.created.SupportPhone)
}

// A row holding only a language label is a link, sent for the admin API to refuse at its label.
func TestHandleBrandNewPost_ARowWithOnlyALanguageLabelIsALink(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	apiClient := newBrandingAPI()

	HandleBrandNewPost(httpHelper, apiClient, &invalidationRecorder{}, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(),
		handlertest.Request(http.MethodPost, "/admin/settings/branding/new", withScopeJWT("openid authserver:manage"),
			handlertest.WithForm(footerForm(url.Values{"footerLinks-2-labels-pt-BR": {"Ajuda"}}))))

	require.NotNil(t, apiClient.created)
	assert.Equal(t, []api.BrandFooterLink{{Labels: map[string]string{"pt-BR": "Ajuda"}}}, apiClient.created.FooterLinks)
}

// A form with every row and the contact empty sends no links and no contact, which a save of a stored
// brand with them therefore clears: the form holds the footer now.
func TestHandleBrandPost_SendsTheFooterTheFormHolds(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	apiClient := newBrandingAPI()

	HandleBrandPost(httpHelper, newSettingsTestStore(), apiClient, &invalidationRecorder{}, nil, consoleBaseURL).ServeHTTP(
		httptest.NewRecorder(), handlertest.Request(http.MethodPost, "/admin/settings/branding/4/edit",
			withScopeJWT("openid authserver:manage"), handlertest.WithPathValue("brandId", "4"),
			handlertest.WithForm(footerForm(url.Values{
				"footerLinks-0-label": {""}, "footerLinks-0-url": {""},
				"footerLinks-2-label": {"Status"}, "footerLinks-2-url": {"https://status.autumn.example"},
				"supportEmail": {""}, "supportUrl": {""}, "supportPhone": {"+15550100199"},
			}))))

	require.NotNil(t, apiClient.updated)
	assert.Equal(t, []api.BrandFooterLink{{URL: "https://status.autumn.example", Label: "Status"}}, apiClient.updated.FooterLinks)
	assert.Empty(t, apiClient.updated.SupportEmail, "the stored address is cleared")
	assert.Empty(t, apiClient.updated.SupportURL)
	assert.Equal(t, "+15550100199", apiClient.updated.SupportPhone)

	apiClient = newBrandingAPI()
	HandleBrandPost(httpHelper, newSettingsTestStore(), apiClient, &invalidationRecorder{}, nil, consoleBaseURL).ServeHTTP(
		httptest.NewRecorder(), handlertest.Request(http.MethodPost, "/admin/settings/branding/4/edit",
			withScopeJWT("openid authserver:manage"), handlertest.WithPathValue("brandId", "4"), handlertest.WithForm(footerForm(nil))))
	require.NotNil(t, apiClient.updated)
	assert.NotNil(t, apiClient.updated.FooterLinks, "no links, sent as [] rather than null")
	assert.Empty(t, apiClient.updated.FooterLinks)
}

// A refused form is drawn again with its links in the order they were sent, empty rows last, so the
// link a refusal names by its index, and its sentence by its number, is the row of that number.
func TestHandleBrandWrite_ARefusedFormDrawsItsLinksInTheOrderSent(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_settings_branding_brand.html").Once()
	apiClient := newBrandingAPI()
	apiClient.writeErr = refusalAt("handler.brand.footer_link_url_required", "Link 1 needs a URL.", "/footerLinks/0/url")

	HandleBrandPost(httpHelper, newSettingsTestStore(), apiClient, &invalidationRecorder{}, nil, consoleBaseURL).ServeHTTP(
		httptest.NewRecorder(), handlertest.Request(http.MethodPost, "/admin/settings/branding/4/edit",
			withScopeJWT("openid authserver:manage"), handlertest.WithPathValue("brandId", "4"),
			handlertest.WithForm(footerForm(url.Values{
				"footerLinks-1-label": {"Help"}, "footerLinks-1-labels-it": {"Aiuto"},
				"supportEmail": {"not an address"}, "supportPhone": {"555 0100"},
			}))))

	bind := handlertest.Bind(t, httpHelper)
	form := bind["brand"].(BrandForm)
	assert.Equal(t, [3]BrandFooterLinkRow{{Label: "Help", Labels: map[string]string{"it": "Aiuto"}}, {}, {}}, form.FooterLinks)
	assert.Equal(t, "not an address", form.SupportEmail, "with what was sent")
	assert.Equal(t, "555 0100", form.SupportPhone)
	assert.Equal(t, "footerLinks-0-url", bind["errorField"])
	assert.Equal(t, "Link 1 needs a URL.", bind["error"])
}

// Each refusal about a link is marked at the input its error_field points at: the label, the URL or
// one language's label of the row of its index. A pointer to no input the form has, a fourth link
// or a language the form does not offer, marks none. The contact's refusals, one code per field, mark
// their fields.
func TestHandleBrandWrite_EachFooterRefusalIsShownOnItsInput(t *testing.T) {
	cases := []struct {
		err   error
		field string
	}{
		{refusalAt("handler.brand.footer_link_label_required", "No.", "/footerLinks/0/label"), "footerLinks-0-label"},
		{refusalAt("handler.brand.footer_link_label_too_long", "No.", "/footerLinks/2/label"), "footerLinks-2-label"},
		{refusalAt("handler.brand.footer_link_url_invalid", "No.", "/footerLinks/1/url"), "footerLinks-1-url"},
		{refusalAt("handler.brand.footer_link_url_too_long", "No.", "/footerLinks/2/url"), "footerLinks-2-url"},
		{refusalAt("handler.brand.footer_link_language_label_too_long", "No.", "/footerLinks/1/labels/pt-BR"), "footerLinks-1-labels-pt-BR"},
		{refusalAt("handler.brand.footer_link_language_label_angle_brackets", "No.", "/footerLinks/0/labels/en"), "footerLinks-0-labels-en"},
		{refusalAt("handler.brand.footer_link_language_invalid", "No.", "/footerLinks/0/labels/nl"), ""},
		{refusalAt("handler.brand.footer_links_too_many", "No.", "/footerLinks/3"), ""},
		{refusalAt("handler.brand.footer_link_url_invalid", "No.", "/footerLinks/3/url"), ""},
		{refusalAt("handler.brand.footer_link_url_invalid", "No.", "/footerLinks/01/url"), ""},
		{refusalAt("handler.brand.footer_link_url_invalid", "No.", "/footerLinks/-1/url"), ""},
		{refusalAt("handler.brand.footer_link_url_invalid", "No.", "/footerLinks/1/url/x"), ""},
		{refusalAt("handler.brand.footer_link_url_invalid", "No.", "/footerLinks/1/website"), ""},
		{refusalAt("handler.brand.footer_link_url_invalid", "No.", "/supportLinks/1/url"), ""},
		{refusal("handler.brand.support_email_invalid", "No."), "supportEmail"},
		{refusal("handler.brand.support_email_too_long", "No."), "supportEmail"},
		{refusal("handler.brand.support_url_invalid", "No."), "supportUrl"},
		{refusal("handler.brand.support_url_too_long", "No."), "supportUrl"},
		{refusal("handler.brand.support_phone_invalid", "No."), "supportPhone"},
		{refusalAt("handler.brand.name_required", "No.", ""), "name"},
	}
	for _, tc := range cases {
		var apiErr *apiclient.APIError
		require.ErrorAs(t, tc.err, &apiErr)
		t.Run(apiErr.Code+apiErr.Field, func(t *testing.T) {
			for name, post := range map[string]func(httpHelper *handlersmocks.HTTPHelper, apiClient *brandingAPI){
				"new form": func(httpHelper *handlersmocks.HTTPHelper, apiClient *brandingAPI) {
					HandleBrandNewPost(httpHelper, apiClient, &invalidationRecorder{}, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(),
						handlertest.Request(http.MethodPost, "/admin/settings/branding/new", withScopeJWT("openid authserver:manage"),
							handlertest.WithForm(footerForm(nil))))
				},
				"brand's form": func(httpHelper *handlersmocks.HTTPHelper, apiClient *brandingAPI) {
					HandleBrandPost(httpHelper, newSettingsTestStore(), apiClient, &invalidationRecorder{}, nil, consoleBaseURL).ServeHTTP(
						httptest.NewRecorder(), handlertest.Request(http.MethodPost, "/admin/settings/branding/4/edit",
							withScopeJWT("openid authserver:manage"), handlertest.WithPathValue("brandId", "4"), handlertest.WithForm(footerForm(nil))))
				},
			} {
				t.Run(name, func(t *testing.T) {
					httpHelper := handlersmocks.NewHTTPHelper(t)
					handlertest.RefuseInternalServerError(t, httpHelper)
					handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_settings_branding_brand.html").Once()
					apiClient := newBrandingAPI()
					apiClient.writeErr = tc.err

					post(httpHelper, apiClient)

					assert.Equal(t, tc.field, handlertest.Bind(t, httpHelper)["errorField"])
				})
			}
		})
	}
}

// A refused language row is marked shown and refused, and absent from that link's picker, even when
// its input holds nothing.
func TestHandleBrandWrite_ARefusedLanguageRowIsShownAndAbsentFromThePicker(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_settings_branding_brand.html").Once()
	apiClient := newBrandingAPI()
	apiClient.writeErr = refusalAt("handler.brand.footer_link_language_label_too_long", "Too long.", "/footerLinks/1/labels/pt-BR")

	HandleBrandPost(httpHelper, newSettingsTestStore(), apiClient, &invalidationRecorder{}, nil, consoleBaseURL).ServeHTTP(
		httptest.NewRecorder(), handlertest.Request(http.MethodPost, "/admin/settings/branding/4/edit",
			withScopeJWT("openid authserver:manage"), handlertest.WithPathValue("brandId", "4"),
			handlertest.WithForm(footerForm(url.Values{
				"footerLinks-0-label": {"Help"}, "footerLinks-0-url": {"https://help.example"}, "footerLinks-0-labels-it": {"Aiuto"},
				"footerLinks-1-label": {"Privacy"}, "footerLinks-1-url": {"https://privacy.example"},
			}))))

	bind := handlertest.Bind(t, httpHelper)
	views, ok := bind["footerLinkLanguages"].([brandFooterRows]BrandFooterLinkLanguages)
	require.True(t, ok, "footerLinkLanguages bound")

	var link1Shown, link1Refused, link1Available []string
	for _, row := range views[1].Rows {
		if row.Shown {
			link1Shown = append(link1Shown, row.Tag)
		}
		if row.Refused {
			link1Refused = append(link1Refused, row.Tag)
		}
	}
	for _, lang := range views[1].Available {
		link1Available = append(link1Available, lang.Tag)
	}
	assert.Equal(t, []string{"pt-BR"}, link1Shown)
	assert.Equal(t, []string{"pt-BR"}, link1Refused)
	assert.Equal(t, []string{"en", "ar", "de", "es", "fr", "hi", "id", "it", "ja", "ko", "pl", "ru", "sw", "zh-Hans"}, link1Available)
}

// NewBrandFooterLanguagesView treats blank-once-trimmed labels as absent, shows a refused row even
// when blank, and leaves Available empty when every language holds a label.
func TestNewBrandFooterLanguagesView_ShownAndAvailableRules(t *testing.T) {
	langs := []FooterLanguage{
		{Tag: "en", Name: "English"},
		{Tag: "de", Name: "German"},
		{Tag: "pt-BR", Name: "Portuguese (Brazil)"},
	}
	rows := [brandFooterRows]BrandFooterLinkRow{
		{Label: "Full", Labels: map[string]string{"en": "Full", "de": "Voll", "pt-BR": "Completo"}},
		{Label: "Whitespace", Labels: map[string]string{"en": "   ", "de": "Deutsch"}},
		{Label: "Empty"},
	}

	views := NewBrandFooterLanguagesView(rows, langs, "footerLinks-1-labels-pt-BR")

	require.Len(t, views[0].Rows, 3)
	assert.Empty(t, views[0].Available, "all languages shown leaves picker empty")
	for _, r := range views[0].Rows {
		assert.True(t, r.Shown, "link 0 %s shown", r.Tag)
		assert.False(t, r.Refused)
	}

	require.Len(t, views[1].Rows, 3)
	assert.Equal(t, []BrandFooterLanguageRow{
		{Tag: "en", Name: "English", ID: "footerLinks-1-labels-en", Value: "   ", Shown: false, Refused: false},
		{Tag: "de", Name: "German", ID: "footerLinks-1-labels-de", Value: "Deutsch", Shown: true, Refused: false},
		{Tag: "pt-BR", Name: "Portuguese (Brazil)", ID: "footerLinks-1-labels-pt-BR", Value: "", Shown: true, Refused: true},
	}, views[1].Rows)
	assert.Equal(t, []FooterLanguage{{Tag: "en", Name: "English"}}, views[1].Available)

	require.Len(t, views[2].Rows, 3)
	assert.Equal(t, langs, views[2].Available)
}
