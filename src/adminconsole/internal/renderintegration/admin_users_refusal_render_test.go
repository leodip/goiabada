package renderintegration

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminuserhandlers"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	web "github.com/leodip/goiabada/adminconsole/web"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"

	"github.com/stretchr/testify/assert"
)

// ---- Users > New ----

type userNewRefusalAPI struct{ err error }

func (a *userNewRefusalAPI) CreateUserAdmin(_ context.Context, _ string, _ *api.CreateUserAdminRequest) (*api.CreateUserResponse, error) {
	return nil, a.err
}

// A refusal about a field on New user draws its message directly under that field (and before
// #password-rules on password), names the message first in aria-describedby, marks the field
// invalid and focuses it, with no top notice; a refusal naming no field keeps #user-error at the
// top, marks nothing invalid and leaves focus on the email (#845).
func TestRender_AdminUserNew_RefusedFieldsAndNoField(t *testing.T) {
	post := func(err error, form url.Values, opts ...handlertest.Option) string {
		t.Helper()
		return serveRefusal(t,
			adminuserhandlers.HandleNewPost(render.New(web.TemplateFS(), web.StaticFS()), nil, &userNewRefusalAPI{err: err}, nil, "https://console.example"),
			"/admin/users/new", form, opts...)
	}

	t.Run("empty email", func(t *testing.T) {
		out := post(nil, url.Values{"email": {""}, "password": {"a-good-password"}})

		assert.NotContains(t, out, `id="user-error"`)
		assert.NotContains(t, out, `notice-danger`)
		assert.Regexp(t, `<input [^>]*id="email"[^>]* aria-invalid="true" aria-describedby="email-error" autofocus>\s*<p class="field-error" id="email-error">O endereço de e-mail não pode ficar vazio\.</p>`, out)
		assert.Equal(t, 1, strings.Count(out, "O endereço de e-mail não pode ficar vazio."))
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	for _, order := range []struct {
		name string
		tag  string
	}{
		{"given first", "en"},
		{"family first", "ja-JP"},
	} {
		for _, tc := range []struct {
			field string
			code  string
			msg   string
		}{
			{"familyName", i18n.ErrCodeProfileFamilyNameInvalid, "Invalid family name."},
			{"givenName", i18n.ErrCodeProfileGivenNameInvalid, "Invalid given name."},
			{"middleName", i18n.ErrCodeProfileMiddleNameInvalid, "Invalid middle name."},
		} {
			t.Run(tc.field+" refused ("+order.name+")", func(t *testing.T) {
				out := post(&apiclient.APIError{
					Code: tc.code, Message: tc.msg, StatusCode: http.StatusBadRequest,
				}, url.Values{"email": {"ada@example.com"}, tc.field: {"123"}, "password": {"a-good-password"}},
					handlertest.WithLocale(order.tag))

				assert.NotContains(t, out, `id="user-error"`)
				assert.NotContains(t, out, `notice-danger`)
				assert.Regexp(t, `<input [^>]*id="`+tc.field+`"[^>]* aria-invalid="true" aria-describedby="`+tc.field+`-error" autofocus>\s*<p class="field-error" id="`+tc.field+`-error">`+regexp.QuoteMeta(tc.msg)+`</p>`, out)
				assert.NotContains(t, inputRe("email").FindString(out), `autofocus`)
				assert.Equal(t, 1, strings.Count(out, tc.msg))
				assert.Equal(t, 1, strings.Count(out, `autofocus`))
			})
		}
	}

	t.Run("password refused with rules", func(t *testing.T) {
		out := post(&apiclient.APIError{
			Code: i18n.ErrCodePasswordTooShort, Message: "Use at least 15 characters.", StatusCode: http.StatusBadRequest,
		}, url.Values{"email": {"ada@example.com"}, "password": {"abc"}},
			handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test", PasswordRules: nistRules}))

		assert.NotContains(t, out, `id="user-error"`)
		assert.NotContains(t, out, `notice-danger`)
		assert.Regexp(t, `<input [^>]*id="password"[^>]* aria-invalid="true" autofocus aria-describedby="password-error password-rules">\s*<button [^>]*aria-controls="password"[^>]*>[^<]*</button>\s*</div>\s*<p class="field-error" id="password-error">Use at least 15 characters\.</p>\s*<p class="field-hint" id="password-rules">`, out)
		assert.NotContains(t, inputRe("email").FindString(out), `autofocus`)
		assert.Equal(t, 1, strings.Count(out, "Use at least 15 characters."))
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	t.Run("password refused without rules", func(t *testing.T) {
		out := post(&apiclient.APIError{
			Code: i18n.ErrCodeUserPasswordRequired, Message: "Password is required", StatusCode: http.StatusBadRequest,
		}, url.Values{"email": {"ada@example.com"}, "password": {""}},
			handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test", PasswordRules: api.PasswordRulesResponse{MinLength: 1}}))

		assert.NotContains(t, out, `id="user-error"`)
		assert.NotContains(t, out, `notice-danger`)
		assert.Regexp(t, `<input [^>]*id="password"[^>]* aria-invalid="true" autofocus aria-describedby="password-error">\s*<button [^>]*aria-controls="password"[^>]*>[^<]*</button>\s*</div>\s*<p class="field-error" id="password-error">Password is required</p>`, out)
		assert.NotContains(t, out, `id="password-rules"`)
		assert.Equal(t, 1, strings.Count(out, "Password is required"))
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	t.Run("password required when SMTP cached enabled and email chosen", func(t *testing.T) {
		out := post(&apiclient.APIError{
			Code: i18n.ErrCodeUserPasswordRequired, Message: "Password is required.", StatusCode: http.StatusBadRequest,
		}, url.Values{
			"email":           {"ada@example.com"},
			"givenName":       {"Ada"},
			"familyName":      {"Lovelace"},
			"setPasswordType": {api.SetPasswordTypeEmail},
		}, handlertest.WithSettings(&api.PublicSettingsResponse{
			AppName:       "Test",
			SMTPEnabled:   true,
			PasswordRules: nistRules,
		}))

		assert.NotContains(t, out, `id="user-error"`)
		assert.NotContains(t, out, `notice-danger`)
		assert.Contains(t, inputRe("setPasswordTypeNow").FindString(out), `checked`)
		assert.NotContains(t, inputRe("setPasswordTypeEmail").FindString(out), `checked`)
		assert.Regexp(t, `<div class="form-grid" id="passwordField">`, out)
		assert.Regexp(t, `<input [^>]*id="password"[^>]* aria-invalid="true" autofocus aria-describedby="password-error password-rules">\s*<button [^>]*aria-controls="password"[^>]*>[^<]*</button>\s*</div>\s*<p class="field-error" id="password-error">Password is required\.</p>\s*<p class="field-hint" id="password-rules">`, out)
		assert.Contains(t, inputRe("email").FindString(out), `value="ada@example.com"`)
		assert.Contains(t, inputRe("givenName").FindString(out), `value="Ada"`)
		assert.Contains(t, inputRe("familyName").FindString(out), `value="Lovelace"`)
		assert.Equal(t, 1, strings.Count(out, `Password is required.`))
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	t.Run("no field", func(t *testing.T) {
		out := post(refusedSave("Erro geral."), url.Values{"email": {"ada@example.com"}, "password": {"a-good-password"}})

		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="user-error">`)
		assert.Contains(t, out, `<p>Erro geral.</p>`)
		assert.NotContains(t, out, `class="field-error"`)
		assert.NotContains(t, out, `aria-invalid="true"`)
		assert.Contains(t, inputRe("email").FindString(out), `autofocus`)
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	t.Run("stale policy email refusal falls back to top alert when email input is omitted", func(t *testing.T) {
		out := post(&apiclient.APIError{
			Code:       i18n.ErrCodeEmailCollectionDisabled,
			Message:    "This site does not collect account email addresses.",
			StatusCode: http.StatusBadRequest,
		}, url.Values{"username": {"Ana23"}, "email": {"ada@example.com"}, "password": {"a-good-password"}},
			handlertest.WithSettings(&api.PublicSettingsResponse{
				AppName:          "Test",
				SignInIdentifier: "username",
				EmailCollection:  "none",
			}))

		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="user-error">`)
		assert.Contains(t, out, `<p>This site does not collect account email addresses.</p>`)
		assert.NotContains(t, out, `id="email-error"`)
	})

	t.Run("stale policy username refusal falls back to top alert when username input is omitted", func(t *testing.T) {
		out := post(&apiclient.APIError{
			Code:       "USERNAME_REQUIRED",
			Message:    "A username is required under the current sign-in settings.",
			StatusCode: http.StatusBadRequest,
		}, url.Values{"email": {"ada@example.com"}, "password": {"a-good-password"}},
			handlertest.WithSettings(&api.PublicSettingsResponse{
				AppName:          "Test",
				SignInIdentifier: "email",
				EmailCollection:  "required",
			}))

		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="user-error">`)
		assert.Contains(t, out, `<p>A username is required under the current sign-in settings.</p>`)
		assert.NotContains(t, out, `id="username-error"`)
	})
}

// ---- Users > Profile ----

type userProfileRefusalAPI struct {
	stored *api.UserResponse
	err    error
}

func (a *userProfileRefusalAPI) GetUser(_ context.Context, _ string, _ int64) (*api.GetUserResponse, error) {
	stored := *a.stored
	return &api.GetUserResponse{User: stored, CallerCan: api.UserCallerCanResponse{Change: true}}, nil
}

func (a *userProfileRefusalAPI) UpdateUserProfile(_ context.Context, _ string, _ int64, _ *api.UpdateUserProfileRequest) (*api.UserResponse, error) {
	return nil, a.err
}

// Every refusable field on a user's Profile tab draws its refusal directly under that field (and
// before its hint where it has one), with no top notice; a refusal naming no field keeps
// #profile-error at the top (#845).
func TestRender_AdminUserProfile_RefusedFieldsAndNoField(t *testing.T) {
	stored := &api.UserResponse{ID: 7, Email: "ada@example.com"}
	post := func(t *testing.T, err error, form url.Values, opts ...handlertest.Option) string {
		t.Helper()
		allOpts := append([]handlertest.Option{handlertest.WithPathValue("userId", "7")}, opts...)
		return serveRefusal(t,
			adminuserhandlers.HandleProfilePost(render.New(web.TemplateFS(), web.StaticFS()), nil, &userProfileRefusalAPI{stored: stored, err: err}, nil, "https://console.example"),
			"/admin/users/7/profile", form, allOpts...)
	}

	// Input fields without hints (including the three name templates, verified in both orders).
	for _, tc := range []struct {
		field string
		code  string
		msg   string
		tag   string
	}{
		{"familyName", i18n.ErrCodeProfileFamilyNameInvalid, "Invalid family name.", "en"},
		{"familyName", i18n.ErrCodeProfileFamilyNameInvalid, "Invalid family name.", "ja-JP"},
		{"givenName", i18n.ErrCodeProfileGivenNameInvalid, "Invalid given name.", "en"},
		{"givenName", i18n.ErrCodeProfileGivenNameInvalid, "Invalid given name.", "ja-JP"},
		{"middleName", i18n.ErrCodeProfileMiddleNameInvalid, "Invalid middle name.", "en"},
		{"nickname", i18n.ErrCodeProfileNicknameAngleBrackets, "No angle brackets.", "en"},
		{"username", i18n.ErrCodeProfileUsernameTaken, "Username taken.", "en"},
		{"website", i18n.ErrCodeProfileWebsiteInvalid, "Invalid website.", "en"},
	} {
		t.Run(tc.field+" ("+tc.tag+")", func(t *testing.T) {
			out := post(t, &apiclient.APIError{
				Code: tc.code, Message: tc.msg, StatusCode: http.StatusBadRequest,
			}, url.Values{tc.field: {"bad"}}, handlertest.WithLocale(tc.tag))

			assert.NotContains(t, out, `id="profile-error"`)
			assert.NotContains(t, out, `notice-danger`)
			assert.Regexp(t, `<input [^>]*id="`+tc.field+`"[^>]* aria-invalid="true" aria-describedby="`+tc.field+`-error" autofocus>\s*<p class="field-error" id="`+tc.field+`-error">`+regexp.QuoteMeta(tc.msg)+`</p>`, out)
			assert.Equal(t, 1, strings.Count(out, tc.msg))
			assert.Equal(t, 1, strings.Count(out, `autofocus`))
		})
	}

	t.Run("gender select", func(t *testing.T) {
		out := post(t, &apiclient.APIError{
			Code: i18n.ErrCodeProfileGenderInvalid, Message: "Invalid gender.", StatusCode: http.StatusBadRequest,
		}, url.Values{"gender": {"9"}})

		assert.NotContains(t, out, `id="profile-error"`)
		assert.NotContains(t, out, `notice-danger`)
		assert.Regexp(t, `<select [^>]*id="gender"[^>]* aria-invalid="true" aria-describedby="gender-error" autofocus>[\s\S]*?</select>\s*<p class="field-error" id="gender-error">Invalid gender\.</p>`, out)
		assert.Equal(t, 1, strings.Count(out, "Invalid gender."))
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	t.Run("dateOfBirth before hint", func(t *testing.T) {
		out := post(t, &apiclient.APIError{
			Code: i18n.ErrCodeProfileDobInvalidFormat, Message: "Invalid birth date.", StatusCode: http.StatusBadRequest,
		}, url.Values{"dateOfBirth": {"17/05/1990"}})

		assert.NotContains(t, out, `id="profile-error"`)
		assert.NotContains(t, out, `notice-danger`)
		assert.Regexp(t, `<input [^>]*id="dateOfBirth"[^>]* aria-invalid="true" autofocus aria-describedby="dateOfBirth-error dateOfBirthHint">\s*<p class="field-error" id="dateOfBirth-error">Invalid birth date\.</p>\s*<p class="field-hint" id="dateOfBirthHint">`, out)
		assert.Equal(t, 1, strings.Count(out, "Invalid birth date."))
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	for _, tc := range []struct {
		field string
		hint  string
		val   string
		code  string
		msg   string
	}{
		{"zoneInfo", "zoneInfoHint", "Portugal___Europe/Lisbon", i18n.ErrCodeProfileZoneInfoInvalid, "Invalid time zone."},
		{"locale", "localeHint", "xx", i18n.ErrCodeProfileLocaleInvalid, "Invalid locale."},
		{"pageLanguage", "pageLanguageHint", "xx", i18n.ErrCodeProfilePageLanguageInvalid, "Invalid language."},
	} {
		t.Run(tc.field+" select before hint", func(t *testing.T) {
			out := post(t, &apiclient.APIError{
				Code: tc.code, Message: tc.msg, StatusCode: http.StatusBadRequest,
			}, url.Values{tc.field: {tc.val}})

			assert.NotContains(t, out, `id="profile-error"`)
			assert.NotContains(t, out, `notice-danger`)
			assert.Regexp(t, `<select [^>]*id="`+tc.field+`"[^>]* aria-invalid="true" autofocus aria-describedby="`+tc.field+`-error `+tc.hint+`">[\s\S]*?</select>\s*<p class="field-error" id="`+tc.field+`-error">`+regexp.QuoteMeta(tc.msg)+`</p>\s*<p class="field-hint" id="`+tc.hint+`">`, out)
			assert.Equal(t, 1, strings.Count(out, tc.msg))
			assert.Equal(t, 1, strings.Count(out, `autofocus`))
		})
	}

	t.Run("no field", func(t *testing.T) {
		out := post(t, refusedSave("Erro geral."), url.Values{"givenName": {"Ada"}})

		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="profile-error">`)
		assert.Contains(t, out, `<p>Erro geral.</p>`)
		assert.NotContains(t, out, `class="field-error"`)
		assert.NotContains(t, out, `aria-invalid="true"`)
	})

	t.Run("cleared required username keeps saved username in header and title", func(t *testing.T) {
		usernameOnly := &api.UserResponse{ID: 7, Subject: "sub-uuid-7", Username: "NoMailUser"}
		out := serveRefusal(t,
			adminuserhandlers.HandleProfilePost(render.New(web.TemplateFS(), web.StaticFS()), nil, &userProfileRefusalAPI{
				stored: usernameOnly,
				err: &apiclient.APIError{
					Code:       i18n.ErrCodeUsernameRequiredWithoutEmail,
					Message:    "Cannot remove the username because this account has no email address. Add an email address first.",
					StatusCode: http.StatusBadRequest,
				},
			}, nil, "https://console.example"),
			"/admin/users/7/profile",
			url.Values{"username": {""}},
			handlertest.WithPathValue("userId", "7"),
			handlertest.WithLocale("en"),
			handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test", SignInIdentifier: "email_or_username", EmailCollection: "optional"}),
		)

		assert.Contains(t, out, `<h1 class="page-title" id="page-title"><bdi dir="ltr">NoMailUser</bdi></h1>`)
		assert.Contains(t, out, `<title>Perfil – NoMailUser – Test</title>`)
		assert.NotContains(t, out, `sub-uuid-7`)
		assert.NotContains(t, out, `id="profile-error"`)
		assert.Regexp(t, `<input [^>]*id="username"[^>]* value=""[^>]* aria-invalid="true" aria-describedby="username-error" autofocus>\s*<p class="field-error" id="username-error">Cannot remove the username because this account has no email address\. Add an email address first\.</p>`, out)
	})
}

// ---- Users > Address ----

type userAddressRefusalAPI struct {
	stored *api.UserResponse
	err    error
}

func (a *userAddressRefusalAPI) GetUser(_ context.Context, _ string, _ int64) (*api.GetUserResponse, error) {
	return &api.GetUserResponse{User: *a.stored, CallerCan: api.UserCallerCanResponse{Change: true}}, nil
}

func (a *userAddressRefusalAPI) UpdateUserAddress(_ context.Context, _ string, _ int64, _ *api.UpdateUserAddressRequest) (*api.UserResponse, error) {
	return nil, a.err
}

// Every refusable field on a user's Address tab draws its message directly under that field with no
// top notice; a refusal naming no field (such as angle brackets across the address fields) stays in
// #address-error at the top and marks nothing invalid (#845).
func TestRender_AdminUserAddress_RefusedFieldsAndNoField(t *testing.T) {
	stored := &api.UserResponse{ID: 7, Email: "ada@example.com"}
	post := func(err error, form url.Values) string {
		t.Helper()
		return serveRefusal(t,
			adminuserhandlers.HandleAddressPost(render.New(web.TemplateFS(), web.StaticFS()), nil, &userAddressRefusalAPI{stored: stored, err: err}, nil, "https://console.example"),
			"/admin/users/7/address", form, handlertest.WithPathValue("userId", "7"))
	}

	for _, tc := range []struct {
		field string
		code  string
		msg   string
	}{
		{"addressLine1", i18n.ErrCodeAddressLine1TooLong, "Address line 1 is too long."},
		{"addressLine2", i18n.ErrCodeAddressLine2TooLong, "Address line 2 is too long."},
		{"addressLocality", i18n.ErrCodeAddressLocalityTooLong, "Locality is too long."},
		{"addressRegion", i18n.ErrCodeAddressRegionTooLong, "Region is too long."},
		{"addressPostalCode", i18n.ErrCodeAddressPostalCodeTooLong, "Postal code is too long."},
	} {
		t.Run(tc.field, func(t *testing.T) {
			out := post(&apiclient.APIError{
				Code: tc.code, Message: tc.msg, StatusCode: http.StatusBadRequest,
			}, url.Values{tc.field: {"x"}})

			assert.NotContains(t, out, `id="address-error"`)
			assert.NotContains(t, out, `notice-danger`)
			assert.Regexp(t, `<input [^>]*id="`+tc.field+`"[^>]* aria-invalid="true" aria-describedby="`+tc.field+`-error" autofocus>\s*<p class="field-error" id="`+tc.field+`-error">`+regexp.QuoteMeta(tc.msg)+`</p>`, out)
			assert.Equal(t, 1, strings.Count(out, tc.msg))
			assert.Equal(t, 1, strings.Count(out, `autofocus`))
		})
	}

	t.Run("addressCountry select", func(t *testing.T) {
		out := post(&apiclient.APIError{
			Code: i18n.ErrCodeAddressCountryInvalid, Message: "Invalid country.", StatusCode: http.StatusBadRequest,
		}, url.Values{"addressCountry": {"ZZ"}})

		assert.NotContains(t, out, `id="address-error"`)
		assert.NotContains(t, out, `notice-danger`)
		assert.Regexp(t, `<select [^>]*id="addressCountry"[^>]* aria-invalid="true" aria-describedby="addressCountry-error" autofocus>[\s\S]*?</select>\s*<p class="field-error" id="addressCountry-error">Invalid country\.</p>`, out)
		assert.Equal(t, 1, strings.Count(out, "Invalid country."))
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	t.Run("no field (angle brackets)", func(t *testing.T) {
		out := post(&apiclient.APIError{
			Code: i18n.ErrCodeAddressAngleBrackets, Message: "Address fields cannot contain < or >.", StatusCode: http.StatusBadRequest,
		}, url.Values{"addressLine1": {"<b>street</b>"}})

		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="address-error">`)
		assert.Contains(t, out, `<p>Address fields cannot contain &lt; or &gt;.</p>`)
		assert.NotContains(t, out, `class="field-error"`)
		assert.NotContains(t, out, `aria-invalid="true"`)
	})
}

// ---- Users > Phone ----

type userPhoneRefusalAPI struct {
	stored *api.UserResponse
	err    error
}

func (a *userPhoneRefusalAPI) GetUser(_ context.Context, _ string, _ int64) (*api.GetUserResponse, error) {
	return &api.GetUserResponse{User: *a.stored, CallerCan: api.UserCallerCanResponse{Change: true}}, nil
}

func (a *userPhoneRefusalAPI) UpdateUserPhone(_ context.Context, _ string, _ int64, _ *api.UpdateUserPhoneRequest) (*api.UserResponse, error) {
	return nil, a.err
}

// A refusal about country or number on a user's Phone tab draws directly under that control (and
// before #phoneNumberHint for the number), with no top notice; a refusal naming no field keeps
// #phone-error at the top (#845).
func TestRender_AdminUserPhone_RefusedFieldsAndNoField(t *testing.T) {
	stored := &api.UserResponse{ID: 7, Email: "ada@example.com"}
	post := func(err error, form url.Values) string {
		t.Helper()
		return serveRefusal(t,
			adminuserhandlers.HandlePhonePost(render.New(web.TemplateFS(), web.StaticFS()), nil, &userPhoneRefusalAPI{stored: stored, err: err}, nil, "https://console.example"),
			"/admin/users/7/phone", form, handlertest.WithPathValue("userId", "7"))
	}

	t.Run("country refused", func(t *testing.T) {
		out := post(&apiclient.APIError{
			Code: i18n.ErrCodePhoneCountryRequired, Message: "Select a country.", StatusCode: http.StatusBadRequest,
		}, url.Values{"phoneNumber": {"912345678"}})

		assert.NotContains(t, out, `id="phone-error"`)
		assert.NotContains(t, out, `notice-danger`)
		assert.Regexp(t, `<select [^>]*id="phoneCountryUniqueId"[^>]* aria-invalid="true" aria-describedby="phoneCountryUniqueId-error" autofocus>[\s\S]*?</select>\s*<p class="field-error" id="phoneCountryUniqueId-error">Select a country\.</p>`, out)
		assert.Equal(t, 1, strings.Count(out, "Select a country."))
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	t.Run("number refused", func(t *testing.T) {
		out := post(&apiclient.APIError{
			Code: i18n.ErrCodePhoneInvalidFormat, Message: "Enter a valid number.", StatusCode: http.StatusBadRequest,
		}, url.Values{"phoneCountryUniqueId": {"PRT_0"}, "phoneNumber": {"abc"}})

		assert.NotContains(t, out, `id="phone-error"`)
		assert.NotContains(t, out, `notice-danger`)
		assert.Regexp(t, `<input [^>]*id="phoneNumber"[^>]* aria-invalid="true" autofocus aria-describedby="phoneNumber-error phoneNumberHint">\s*<p class="field-error" id="phoneNumber-error">Enter a valid number\.</p>\s*<p class="field-hint" id="phoneNumberHint">`, out)
		assert.Equal(t, 1, strings.Count(out, "Enter a valid number."))
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	t.Run("no field", func(t *testing.T) {
		out := post(refusedSave("Erro geral."), url.Values{"phoneNumber": {"123"}})

		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="phone-error">`)
		assert.Contains(t, out, `<p>Erro geral.</p>`)
		assert.NotContains(t, out, `class="field-error"`)
		assert.NotContains(t, out, `aria-invalid="true"`)
	})
}

// ---- Users > Email ----

type userEmailRefusalAPI struct {
	stored *api.UserResponse
	err    error
}

func (a *userEmailRefusalAPI) GetUser(_ context.Context, _ string, _ int64) (*api.GetUserResponse, error) {
	return &api.GetUserResponse{User: *a.stored, CallerCan: api.UserCallerCanResponse{Change: true}}, nil
}

func (a *userEmailRefusalAPI) UpdateUserEmail(_ context.Context, _ string, _ int64, _ *api.UpdateUserEmailRequest) (*api.UserResponse, error) {
	return nil, a.err
}

// Every refusal on a user's Email tab is attributed to #email and drawn directly under it as a
// field-error with no top notice (#845).
func TestRender_AdminUserEmail_Refusal(t *testing.T) {
	stored := &api.UserResponse{ID: 7, Email: "ada@example.com"}
	out := serveRefusal(t,
		adminuserhandlers.HandleEmailPost(render.New(web.TemplateFS(), web.StaticFS()), nil,
			&userEmailRefusalAPI{stored: stored, err: &apiclient.APIError{
				Code: i18n.ErrCodeEmailAlreadyRegistered, Message: "Email already registered.", StatusCode: http.StatusConflict,
			}}, nil, "https://console.example"),
		"/admin/users/7/email", url.Values{"email": {"other@example.com"}}, handlertest.WithPathValue("userId", "7"))

	assert.NotContains(t, out, `notice-danger`)
	assert.Regexp(t, `<input [^>]*id="email"[^>]* aria-invalid="true" aria-describedby="email-error" autofocus>\s*<p class="field-error" id="email-error">Email already registered\.</p>`, out)
	assert.Equal(t, 1, strings.Count(out, "Email already registered."))
	assert.Equal(t, 1, strings.Count(out, `autofocus`))

	t.Run("refused remove email keeps stored email and shows top form alert", func(t *testing.T) {
		out := serveRefusal(t,
			adminuserhandlers.HandleEmailPost(render.New(web.TemplateFS(), web.StaticFS()), nil,
				&userEmailRefusalAPI{stored: &api.UserResponse{ID: 7, Email: "ada@example.com", EmailVerified: true}, err: &apiclient.APIError{
					Code:       i18n.ErrCodeEmailRemovalRequiresUsername,
					Message:    "Add a username before removing the email address.",
					StatusCode: http.StatusBadRequest,
				}}, nil, "https://console.example"),
			"/admin/users/7/email",
			url.Values{"remove": {"yes"}, "confirmRemoval": {"on"}},
			handlertest.WithPathValue("userId", "7"),
			handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test", SignInIdentifier: "email_or_username", EmailCollection: "optional"}),
		)

		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="email-form-error">`)
		assert.Contains(t, out, `<p>Add a username before removing the email address.</p>`)
		assert.NotContains(t, out, `id="email-error"`)
		assert.Contains(t, inputRe("email").FindString(out), `value="ada@example.com"`)
		assert.Contains(t, inputRe("emailVerified").FindString(out), `checked`)
	})
}

// ---- Users > Details ----

type userDetailsRefusalAPI struct {
	stored *api.UserResponse
	err    error
}

func (a *userDetailsRefusalAPI) GetUser(_ context.Context, _ string, _ int64) (*api.GetUserResponse, error) {
	return &api.GetUserResponse{User: *a.stored, CallerCan: api.UserCallerCanResponse{Change: true}}, nil
}

func (a *userDetailsRefusalAPI) UpdateUserEnabled(_ context.Context, _ string, _ int64, _ bool) (*api.UserResponse, error) {
	return nil, a.err
}

// A refusal on a user's Details tab (such as refusing to disable the last administrator) draws
// directly under the Enabled switch's label inside check-row, before its hint, with the checkbox
// labelled by the choice-label alone so screen readers hear the error once as its description
// (#845).
func TestRender_AdminUserDetails_Refusal(t *testing.T) {
	stored := &api.UserResponse{ID: 7, Email: "admin@example.com", Enabled: true}
	out := serveRefusal(t,
		adminuserhandlers.HandleDetailsPost(render.New(web.TemplateFS(), web.StaticFS()), nil,
			&userDetailsRefusalAPI{stored: stored, err: &apiclient.APIError{
				Code: "LAST_ADMINISTRATOR", Message: "The last administrator can't be disabled.", StatusCode: http.StatusConflict,
			}}, nil, "https://console.example"),
		"/admin/users/7/details", url.Values{}, handlertest.WithPathValue("userId", "7"))

	assert.NotContains(t, out, `id="details-error"`)
	assert.NotContains(t, out, `notice-danger`)
	assert.Regexp(t, `<input type="checkbox" id="enabledDisabled" name="enabled" aria-labelledby="enabledDisabledLabel" aria-describedby="enabledDisabled-error enabledHint" aria-invalid="true" autofocus checked[^>]*>\s*<span [^>]*>\s*<span class="choice-label" id="enabledDisabledLabel">[^<]*</span>\s*<span class="field-error" id="enabledDisabled-error">The last administrator can&#39;t be disabled\.</span>\s*<span class="field-hint" id="enabledHint">`, out)
	assert.Equal(t, 1, strings.Count(out, "The last administrator can&#39;t be disabled."))
	assert.Equal(t, 1, strings.Count(out, `autofocus`))
}

// ---- Users > Authentication ----

type userAuthRefusalAPI struct {
	stored *api.UserResponse
	err    error
}

func (a *userAuthRefusalAPI) GetUser(_ context.Context, _ string, _ int64) (*api.GetUserResponse, error) {
	return &api.GetUserResponse{User: *a.stored, CallerCan: api.UserCallerCanResponse{Change: true}}, nil
}

func (a *userAuthRefusalAPI) UpdateUserOTP(_ context.Context, _ string, _ int64, _ *api.UpdateUserOTPRequest) (*api.UserResponse, error) {
	return a.stored, nil
}

func (a *userAuthRefusalAPI) UpdateUserPassword(_ context.Context, _ string, _ int64, _ *api.UpdateUserPasswordRequest) (*api.UserResponse, error) {
	return nil, a.err
}

// A refusal on a user's Authentication tab draws directly under the #newPassword input row and
// before #password-rules and #newPasswordHint, with no top notice; the stored-data two-factor
// caution (#otpAuthenticatorDisabled) stays unchanged beside it (#845 decision 11).
func TestRender_AdminUserAuthentication_RefusalKeepsTwoFactorCaution(t *testing.T) {
	stored := &api.UserResponse{
		ID: 7, Email: "ada@example.com", OTPEnabled: true, OTPAuthenticatorDisabled: true,
	}
	post := func(rules api.PasswordRulesResponse) string {
		t.Helper()
		return serveRefusal(t,
			adminuserhandlers.HandleAuthenticationPost(render.New(web.TemplateFS(), web.StaticFS()), nil,
				&userAuthRefusalAPI{stored: stored, err: &apiclient.APIError{
					Code: i18n.ErrCodePasswordTooShort, Message: "Use at least 15 characters.", StatusCode: http.StatusBadRequest,
				}}, nil, "https://console.example"),
			"/admin/users/7/authentication", url.Values{"newPassword": {"abc"}, "otpEnabled": {"on"}},
			handlertest.WithPathValue("userId", "7"),
			handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test", PasswordRules: rules}))
	}

	t.Run("with password rules and two-factor caution", func(t *testing.T) {
		out := post(nistRules)

		assert.NotContains(t, out, `id="authentication-error"`)
		assert.NotContains(t, out, `notice-danger`)
		assert.Regexp(t, `<input [^>]*id="newPassword"[^>]* aria-describedby="newPassword-error password-rules newPasswordHint" aria-invalid="true" autofocus>\s*<button [^>]*aria-controls="newPassword"[^>]*>[^<]*</button>\s*</div>\s*<p class="field-error" id="newPassword-error">Use at least 15 characters\.</p>\s*<p class="field-hint" id="password-rules">[\s\S]*?</p>\s*<p class="field-hint" id="newPasswordHint">`, out)
		assert.Contains(t, out, `<div class="notice notice-caution" id="otpAuthenticatorDisabled">`)
		assert.Contains(t, out, `aria-describedby="otpAuthenticatorDisabled otpEnabledHint"`)
		assert.Equal(t, 1, strings.Count(out, "Use at least 15 characters."))
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	t.Run("without password rules", func(t *testing.T) {
		out := post(api.PasswordRulesResponse{MinLength: 1})

		assert.NotContains(t, out, `id="authentication-error"`)
		assert.NotContains(t, out, `notice-danger`)
		assert.Regexp(t, `<input [^>]*id="newPassword"[^>]* aria-describedby="newPassword-error newPasswordHint" aria-invalid="true" autofocus>\s*<button [^>]*aria-controls="newPassword"[^>]*>[^<]*</button>\s*</div>\s*<p class="field-error" id="newPassword-error">Use at least 15 characters\.</p>\s*<p class="field-hint" id="newPasswordHint">`, out)
		assert.Equal(t, 1, strings.Count(out, "Use at least 15 characters."))
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})
}

// ---- Users > Attributes > Add & Edit ----

type userAttributesRefusalAPI struct {
	user *api.UserResponse
	attr *api.UserAttributeResponse
	err  error
}

func (a *userAttributesRefusalAPI) GetUser(_ context.Context, _ string, _ int64) (*api.GetUserResponse, error) {
	return &api.GetUserResponse{User: *a.user, CallerCan: api.UserCallerCanResponse{Change: true}}, nil
}

func (a *userAttributesRefusalAPI) GetUserAttributeByID(_ context.Context, _ string, _ int64) (*api.UserAttributeResponse, error) {
	attr := *a.attr
	return &attr, nil
}

func (a *userAttributesRefusalAPI) CreateUserAttribute(_ context.Context, _ string, _ *api.CreateUserAttributeRequest) (*api.UserAttributeResponse, error) {
	return nil, a.err
}

func (a *userAttributesRefusalAPI) UpdateUserAttribute(_ context.Context, _ string, _ int64, _ *api.UpdateUserAttributeRequest) (*api.UserAttributeResponse, error) {
	return nil, a.err
}

// A refusal about key or value on a user's attribute add or edit form draws directly under that
// field and before its hint, with no top notice; a refusal naming no field stays in
// #attribute-error and leaves focus on attributeKey (#845).
func TestRender_AdminUserAttributesAddAndEdit_RefusedFieldsAndNoField(t *testing.T) {
	user := &api.UserResponse{ID: 7, Email: "ada@example.com"}
	attr := &api.UserAttributeResponse{ID: 12, UserID: 7, Key: "department", Value: "Sales"}

	forms := []struct {
		name string
		post func(err error, form url.Values) string
	}{
		{
			name: "add",
			post: func(err error, form url.Values) string {
				return serveRefusal(t,
					adminuserhandlers.HandleAttributesAddPost(render.New(web.TemplateFS(), web.StaticFS()),
						&userAttributesRefusalAPI{user: user, err: err}, nil, "https://console.example"),
					"/admin/users/7/attributes/add", form, handlertest.WithPathValue("userId", "7"))
			},
		},
		{
			name: "edit",
			post: func(err error, form url.Values) string {
				return serveRefusal(t,
					adminuserhandlers.HandleAttributesEditPost(render.New(web.TemplateFS(), web.StaticFS()),
						&userAttributesRefusalAPI{user: user, attr: attr, err: err}, nil, "https://console.example"),
					"/admin/users/7/attributes/edit/12", form,
					handlertest.WithPathValue("userId", "7"), handlertest.WithPathValue("attributeId", "12"))
			},
		},
	}

	for _, f := range forms {
		t.Run(f.name+"/key refused", func(t *testing.T) {
			out := f.post(&apiclient.APIError{
				Code: i18n.ErrCodeIdentifierInvalidFormat, Message: "Invalid identifier format.", StatusCode: http.StatusBadRequest,
			}, url.Values{"attributeKey": {"not valid"}, "attributeValue": {"x"}})

			assert.NotContains(t, out, `id="attribute-error"`)
			assert.NotContains(t, out, `notice-danger`)
			assert.Regexp(t, `<input [^>]*id="attributeKey"[^>]* aria-describedby="attributeKey-error attributeKeyHint" aria-invalid="true" autofocus>\s*<p class="field-error" id="attributeKey-error">Invalid identifier format\.</p>\s*<p class="field-hint" id="attributeKeyHint">`, out)
			assert.Equal(t, 1, strings.Count(out, "Invalid identifier format."))
			assert.Equal(t, 1, strings.Count(out, `autofocus`))
		})

		t.Run(f.name+"/value refused", func(t *testing.T) {
			out := f.post(&apiclient.APIError{
				Code: i18n.ErrCodeAttributeValueAngleBrackets, Message: "The attribute value cannot contain < or >.", StatusCode: http.StatusBadRequest,
			}, url.Values{"attributeKey": {"department"}, "attributeValue": {"<b>x</b>"}})

			assert.NotContains(t, out, `id="attribute-error"`)
			assert.NotContains(t, out, `notice-danger`)
			assert.Regexp(t, `<input [^>]*id="attributeValue"[^>]* aria-describedby="attributeValue-error attributeValueHint" aria-invalid="true" autofocus>\s*<p class="field-error" id="attributeValue-error">The attribute value cannot contain &lt; or &gt;\.</p>\s*<p class="field-hint" id="attributeValueHint">`, out)
			assert.NotContains(t, inputRe("attributeKey").FindString(out), `autofocus`)
			assert.Equal(t, 1, strings.Count(out, "The attribute value cannot contain &lt; or &gt;."))
			assert.Equal(t, 1, strings.Count(out, `autofocus`))
		})

		t.Run(f.name+"/no field", func(t *testing.T) {
			out := f.post(refusedSave("Erro geral."), url.Values{"attributeKey": {"department"}, "attributeValue": {"x"}})

			assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="attribute-error">`)
			assert.Contains(t, out, `<p>Erro geral.</p>`)
			assert.NotContains(t, out, `class="field-error"`)
			assert.NotContains(t, out, `aria-invalid="true"`)
			assert.Contains(t, inputRe("attributeKey").FindString(out), `autofocus`)
			assert.Equal(t, 1, strings.Count(out, `autofocus`))
		})
	}
}

// ---- Users > Delete ----

type userDeleteRefusalAPI struct {
	stored  *api.UserResponse
	err     error
	deleted bool
}

func (a *userDeleteRefusalAPI) GetUser(_ context.Context, _ string, _ int64) (*api.GetUserResponse, error) {
	return &api.GetUserResponse{User: *a.stored, CallerCan: api.UserCallerCanResponse{Change: true}}, nil
}

func (a *userDeleteRefusalAPI) GetUserGroups(_ context.Context, _ string, _ int64) (*api.UserResponse, []api.GroupResponse, error) {
	return a.stored, nil, nil
}

func (a *userDeleteRefusalAPI) DeleteUser(_ context.Context, _ string, _ int64) error {
	a.deleted = true
	return a.err
}

// Every refusal on a user's delete confirmation (blank email, wrong email, or refusing to delete
// the last administrator) is attributed to #email and drawn directly under it as a field-error
// with no top notice (#845).
func TestRender_AdminUserDelete_Refusals(t *testing.T) {
	stored := &api.UserResponse{ID: 7, Email: "ada@example.com"}

	for _, tc := range []struct {
		name        string
		typed       string
		apiErr      error
		want        string
		wantDeleted bool
	}{
		{"empty email", "", nil, "Digite o e-mail do usuário para confirmar.", false},
		{"wrong email", "other@example.com", nil, "Este não é o e-mail deste usuário. Digite-o como aparece acima.", false},
		{
			"last administrator",
			"ada@example.com",
			&apiclient.APIError{Code: "LAST_ADMINISTRATOR", Message: "The last administrator can't be deleted.", StatusCode: http.StatusConflict},
			"The last administrator can&#39;t be deleted.",
			true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			apiClient := &userDeleteRefusalAPI{stored: stored, err: tc.apiErr}
			out := serveRefusal(t,
				adminuserhandlers.HandleDeletePost(render.New(web.TemplateFS(), web.StaticFS()), apiClient, nil, "https://console.example"),
				"/admin/users/7/delete", url.Values{"email": {tc.typed}}, handlertest.WithPathValue("userId", "7"))

			assert.Equal(t, tc.wantDeleted, apiClient.deleted)
			assert.NotContains(t, out, `id="delete-error"`)
			assert.NotContains(t, out, `notice-danger`)
			assert.Regexp(t, `<input [^>]*id="email"[^>]* autofocus aria-invalid="true" aria-describedby="email-error">\s*<p class="field-error" id="email-error">`+regexp.QuoteMeta(tc.want)+`</p>`, out)
			assert.Equal(t, 1, strings.Count(out, tc.want))
			assert.Equal(t, 1, strings.Count(out, `autofocus`))
		})
	}
}

// ---- Users > Groups & Permissions pickers ----

// Both the Groups and Permissions pickers draw their script-shown field-error directly under the
// control row, before the description help, and name the error first in aria-describedby (#845
// decision 4).
func TestRender_AdminUserPickers_ErrorDirectlyUnderControlBeforeHelp(t *testing.T) {
	t.Run("groups picker", func(t *testing.T) {
		out := renderMenuPage(t, "/admin_users_groups.html", map[string]interface{}{
			"user":              &api.UserResponse{ID: 5, Email: "ada@example.com"},
			"callerCan":         api.UserCallerCanResponse{Change: true},
			"memberships":       nil,
			"groupChoices":      []render.Choice{{ID: 3, Identifier: "admins", Label: "admins"}},
			"page":              "",
			"query":             "",
			"savedSuccessfully": false,
		})

		assert.Contains(t, out, `id="groupsSelect" data-group-select aria-describedby="groupsSelect-error groupsSelect-description"`)
		assert.Regexp(t, `<button [^>]*id="addGroupBtn"[^>]*>[^<]*</button>\s*</div>\s*<p class="field-error" id="groupsSelect-error" data-group-error hidden></p>\s*<p class="field-hint" id="groupsSelect-description"`, out)
	})

	t.Run("permissions picker", func(t *testing.T) {
		out := renderMenuPage(t, "/admin_users_permissions.html", map[string]interface{}{
			"user":              &api.UserResponse{ID: 5, Email: "ada@example.com"},
			"callerCan":         api.UserCallerCanResponse{Change: true},
			"granted":           nil,
			"resources":         []render.Choice{},
			"page":              "",
			"query":             "",
			"savedSuccessfully": false,
		})

		assert.Contains(t, out, `id="permissionsSelect" disabled data-permission-select aria-describedby="permissionsSelect-error permissionsSelect-description"`)
		assert.Regexp(t, `<button [^>]*id="grantPermissionBtn"[^>]*>[^<]*</button>\s*</div>\s*<p class="field-error" id="permissionsSelect-error" data-permission-error hidden></p>\s*<p class="field-hint" id="permissionsSelect-description"`, out)
		assert.NotContains(t, out, `-mt-3`)
		assertBuiltInPermissionHelpBlock(t, out, "pt-BR")
	})
}

func (*userAuthRefusalAPI) GetUserRecoveryCodes(context.Context, string, int64) (*api.UserRecoveryCodesResponse, error) {
	return &api.UserRecoveryCodesResponse{}, nil
}
