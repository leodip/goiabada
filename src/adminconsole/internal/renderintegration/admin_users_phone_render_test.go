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
	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminuserhandlers"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	web "github.com/leodip/goiabada/adminconsole/web"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/oauth"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// phoneTabAPI is the auth server as the user Phone tab reaches it: the user as stored, the country
// list, and a save it refuses with a 400 the administrator can act on.
type phoneTabAPI struct {
	stored  *api.UserResponse
	refusal string
}

func (s *phoneTabAPI) GetPhoneCountries(_ context.Context, _ string) ([]api.PhoneCountryResponse, error) {
	return []api.PhoneCountryResponse{
		{UniqueID: "BRA_0", Alpha2: "BR", CallingCode: "+55", Name: "Brazil"},
		{UniqueID: "PRT_0", Alpha2: "PT", CallingCode: "+351", Name: "Portugal"},
	}, nil
}

func (s *phoneTabAPI) GetUser(_ context.Context, _ string, _ int64) (*api.GetUserResponse, error) {
	if s.stored == nil {
		return nil, nil
	}
	return &api.GetUserResponse{User: *s.stored, CallerCan: api.UserCallerCanResponse{Change: true}}, nil
}

func (s *phoneTabAPI) UpdateUserPhone(_ context.Context, _ string, _ int64,
	_ *api.UpdateUserPhoneRequest) (*api.UserResponse, error) {
	return nil, &apiclient.APIError{Code: "VALIDATION_ERROR", Message: s.refusal, StatusCode: http.StatusBadRequest}
}

// userTabLinkRe matches the href of every tab the users tab strip draws.
var userTabLinkRe = regexp.MustCompile(`<a class="tab-item" href="(/admin/users/[^"]*)"`)

// A refused save draws the tab with its user, as the first draw does: the title names the user's
// email and every tab links to that user, keeping the list position. It used to bind no user at
// all, so the title named nobody and every tab linked to /admin/users//… (#562). The inputs keep
// what was submitted.
func TestRender_AdminUserPhone_ARefusedSaveDrawsThePageWithItsUser(t *testing.T) {
	const refusal = "The phone number is invalid."
	apiClient := &phoneTabAPI{
		stored: &api.UserResponse{ID: 9, Email: "ana@example.com", PhoneNumberCountryUniqueID: "PRT_0",
			PhoneNumber: "912345678", PhoneNumberVerified: true},
		refusal: refusal,
	}

	req := handlertest.Request(http.MethodPost, "/admin/users/9/phone?page=2&query=ana",
		handlertest.WithJWTInfo(oauthclient.JWTInfo{
			TokenResponse: oauth.TokenResponse{
				AccessToken: handlertest.AccessToken,
				Scope:       "openid authserver:manage",
			},
		}),
		handlertest.WithPathValue("userId", "9"),
		handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test"}),
		handlertest.WithForm(url.Values{"phoneCountryUniqueId": {"BRA_0"}, "phoneNumber": {"12"}}))
	req = req.WithContext(i18n.WithLocale(req.Context(), true, "pt-BR"))
	rec := httptest.NewRecorder()

	adminuserhandlers.HandlePhonePost(render.New(web.TemplateFS(), web.StaticFS()), nil, apiClient, nil, "https://console.example").
		ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code, "the refused save is drawn again, not redirected: %s", rec.Body.String())
	out := rec.Body.String()

	assert.Contains(t, out, `<p>`+refusal+`</p>`)
	assert.Contains(t, out, `<h1 class="page-title" id="page-title"><bdi dir="ltr">ana@example.com</bdi></h1>`, "the heading names the user")
	assert.Contains(t, out, `<title>Telefone – ana@example.com – Test</title>`)

	links := userTabLinkRe.FindAllStringSubmatch(out, -1)
	require.Len(t, links, 14, "the fourteen user tabs")
	for _, link := range links {
		assert.True(t, strings.HasPrefix(link[1], "/admin/users/9/"), "a tab links to the user: %s", link[1])
		assert.True(t, strings.HasSuffix(link[1], "?page=2&query=ana"), "and keeps the list position: %s", link[1])
	}

	assert.Contains(t, out, `<option value="BRA_0" selected>`, "the country as submitted")
	assert.NotContains(t, out, `value="PRT_0" selected`)
	assert.Contains(t, out, `name="phoneNumber" inputmode="tel" value="12"`, "the number as typed")
	verified := regexp.MustCompile(`<input type="checkbox" id="phoneNumberVerified" name="phoneNumberVerified"[^>]*>`).FindString(out)
	require.NotEmpty(t, verified)
	assert.NotContains(t, verified, "checked", "the verified switch as submitted: off")
}

func TestRender_AdminUsersPhone_CheckboxRowNamesOnlyItsVisibleLabel(t *testing.T) {
	for _, checked := range []bool{true, false} {
		out := renderMenuPageIn(t, "/admin_users_phone.html", map[string]interface{}{
			"user":                         &api.UserResponse{ID: 9, Email: "ana@example.com", PhoneNumberVerified: checked},
			"callerCan":                    api.UserCallerCanResponse{Change: true},
			"phoneCountries":               []api.PhoneCountryResponse{{UniqueID: "BRA_0", Alpha2: "BR", CallingCode: "+55", Name: "Brazil"}},
			"selectedPhoneCountryUniqueId": "BRA_0",
			"phoneNumber":                  "912345678",
			"phoneNumberVerified":          checked,
			"page":                         "1",
			"query":                        "",
		}, "en", true)

		assertCheckRow(t, out, checkRowWant{
			inputID:   "phoneNumberVerified",
			name:      "phoneNumberVerified",
			checked:   checked,
			labelID:   "phoneNumberVerifiedLabel",
			labelText: "Phone number verified",
			describedBy: []checkRowDescription{{
				id:    "phoneNumberVerifiedHint",
				class: "field-hint",
				text:  "Whether the user has shown they own this number. Clients receive it in the phone_number_verified claim.",
			}},
		})
	}
}
