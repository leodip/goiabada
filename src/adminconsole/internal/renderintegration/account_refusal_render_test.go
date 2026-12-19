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
	"github.com/leodip/goiabada/adminconsole/internal/handlers/accounthandlers"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	web "github.com/leodip/goiabada/adminconsole/web"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/i18n"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ---- Account > Profile ----

type accountProfileRefusalAPI struct {
	stored *api.UserResponse
	err    error
}

func (a *accountProfileRefusalAPI) GetAccountProfile(context.Context, string) (*api.UserResponse, error) {
	stored := *a.stored
	return &stored, nil
}

func (a *accountProfileRefusalAPI) UpdateAccountProfile(context.Context, string, *api.UpdateUserProfileRequest) (*api.UserResponse, error) {
	return nil, a.err
}

// Every refusable field on Account > Profile draws its refusal directly under that field (and
// before its hint where it has one), with no top notice; a refusal naming no field keeps
// #profile-error at the top (#845).
func TestRender_AccountProfile_RefusedFieldsAndNoField(t *testing.T) {
	stored := &api.UserResponse{ID: 7, Email: "ada@example.com"}
	post := func(t *testing.T, err error, form url.Values, opts ...handlertest.Option) string {
		t.Helper()
		return serveRefusal(t,
			accounthandlers.HandleProfilePost(render.New(web.TemplateFS(), web.StaticFS()), nil, &accountProfileRefusalAPI{stored: stored, err: err}, "https://console.example"),
			"/account/profile", form, opts...)
	}

	// Input fields without hints, including the three name templates in both orders.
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
		{"middleName", i18n.ErrCodeProfileMiddleNameInvalid, "Invalid middle name.", "ja-JP"},
		{"nickname", i18n.ErrCodeProfileNicknameTooLong, "Nickname is too long.", "en"},
		{"username", i18n.ErrCodeProfileUsernameInvalid, "Invalid username.", "en"},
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

	t.Run("gender", func(t *testing.T) {
		out := post(t, &apiclient.APIError{
			Code: i18n.ErrCodeProfileGenderInvalid, Message: "Invalid gender.", StatusCode: http.StatusBadRequest,
		}, url.Values{"gender": {"99"}})

		assert.NotContains(t, out, `id="profile-error"`)
		assert.NotContains(t, out, `notice-danger`)
		assert.Regexp(t, `<select [^>]*id="gender"[^>]* aria-invalid="true" aria-describedby="gender-error" autofocus>[\s\S]*?</select>\s*<p class="field-error" id="gender-error">Invalid gender\.</p>`, out)
		assert.Equal(t, 1, strings.Count(out, "Invalid gender."))
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	t.Run("dateOfBirth", func(t *testing.T) {
		out := post(t, &apiclient.APIError{
			Code: i18n.ErrCodeProfileDobInvalidFormat, Message: "Invalid date of birth.", StatusCode: http.StatusBadRequest,
		}, url.Values{"dateOfBirth": {"bad"}})

		assert.NotContains(t, out, `id="profile-error"`)
		assert.NotContains(t, out, `notice-danger`)
		assert.Regexp(t, `<input [^>]*id="dateOfBirth"[^>]* aria-invalid="true" autofocus aria-describedby="dateOfBirth-error dateOfBirthHint">\s*<p class="field-error" id="dateOfBirth-error">Invalid date of birth\.</p>\s*<p class="field-hint" id="dateOfBirthHint">`, out)
		assert.Equal(t, 1, strings.Count(out, "Invalid date of birth."))
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	for _, tc := range []struct {
		field string
		hint  string
		value string
		code  string
		msg   string
	}{
		{"zoneInfo", "zoneInfoHint", "Portugal___Europe/Lisbon", i18n.ErrCodeProfileZoneInfoInvalid, "Invalid time zone."},
		{"locale", "localeHint", "xx", i18n.ErrCodeProfileLocaleInvalid, "Invalid locale."},
		{"pageLanguage", "pageLanguageHint", "xx", i18n.ErrCodeProfilePageLanguageInvalid, "Invalid page language."},
	} {
		t.Run(tc.field, func(t *testing.T) {
			out := post(t, &apiclient.APIError{
				Code: tc.code, Message: tc.msg, StatusCode: http.StatusBadRequest,
			}, url.Values{tc.field: {tc.value}})

			assert.NotContains(t, out, `id="profile-error"`)
			assert.NotContains(t, out, `notice-danger`)
			assert.Regexp(t, `<select [^>]*id="`+tc.field+`"[^>]* aria-invalid="true" autofocus aria-describedby="`+tc.field+`-error `+tc.hint+`">[\s\S]*?</select>\s*<p class="field-error" id="`+tc.field+`-error">`+regexp.QuoteMeta(tc.msg)+`</p>\s*<p class="field-hint" id="`+tc.hint+`">`, out)
			assert.Equal(t, 1, strings.Count(out, tc.msg))
			assert.Equal(t, 1, strings.Count(out, `autofocus`))
		})
	}

	t.Run("no field", func(t *testing.T) {
		out := post(t, refusedSave("Erro geral."), url.Values{"nickname": {"Ada"}})

		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="profile-error">`)
		assert.Contains(t, out, `<p>Erro geral.</p>`)
		assert.NotContains(t, out, `class="field-error"`)
		assert.NotContains(t, out, `aria-invalid="true"`)
		assert.NotContains(t, out, `autofocus`)
	})

	t.Run("stale username refusal under username mode shows in #profile-error and keeps saved username", func(t *testing.T) {
		saved := &api.UserResponse{ID: 7, Email: "ada@example.com", Username: "saved_ada"}
		out := serveRefusal(t,
			accounthandlers.HandleProfilePost(render.New(web.TemplateFS(), web.StaticFS()), nil, &accountProfileRefusalAPI{
				stored: saved,
				err: &apiclient.APIError{
					Code: i18n.ErrCodeProfileUsernameTaken, Message: "Username is already taken.", StatusCode: http.StatusBadRequest,
				},
			}, "https://console.example"),
			"/account/profile",
			url.Values{"username": {"taken_draft"}, "nickname": {"Ada"}},
			handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test", SignInIdentifier: "username", EmailCollection: "optional"}),
		)

		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="profile-error">`)
		assert.Contains(t, out, `<p>Username is already taken.</p>`)
		assert.Equal(t, 1, strings.Count(out, "Username is already taken."))
		assert.Contains(t, out, `<input type="hidden" name="username" value="saved_ada">`)
		assert.NotContains(t, out, `value="taken_draft"`)
	})

	t.Run("flashed identifierError renders once in email-only and username modes", func(t *testing.T) {
		const msg = "Sign-in usernames are not enabled. Update your username in your profile instead."
		for _, mode := range []string{"email", "username"} {
			t.Run(mode, func(t *testing.T) {
				store := newRenderSessionStore(t)
				seedRec := httptest.NewRecorder()
				seedReq := handlertest.Request(http.MethodGet, "/account/profile")
				sess, err := store.Get(seedReq, builtin.AdminConsoleSessionName)
				require.NoError(t, err)
				sess.SetFlash("/account/profile", "identifierError", msg)
				require.NoError(t, store.Save(seedReq, seedRec, sess))

				cookies := seedRec.Result().Cookies()
				require.NotEmpty(t, cookies)
				req := handlertest.Request(http.MethodGet, "/account/profile",
					handlertest.WithAccessToken(),
					handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test", SignInIdentifier: mode, EmailCollection: "required"}),
				)
				req = req.WithContext(i18n.WithLocale(req.Context(), true, "en"))
				for _, c := range cookies {
					req.AddCookie(c)
				}
				rec := httptest.NewRecorder()
				accounthandlers.HandleProfileGet(render.New(web.TemplateFS(), web.StaticFS()), store, &accountProfileRefusalAPI{stored: stored}).ServeHTTP(rec, req)
				require.Equal(t, http.StatusOK, rec.Code)
				out := rec.Body.String()

				assert.Equal(t, 1, strings.Count(out, msg), "identifierError must render once in %s mode", mode)
			})
		}
	})
}

// ---- Account > Address ----

type accountAddressRefusalAPI struct {
	err error
}

func (*accountAddressRefusalAPI) GetAccountProfile(context.Context, string) (*api.UserResponse, error) {
	return &api.UserResponse{ID: 7, Email: "ada@example.com"}, nil
}

func (a *accountAddressRefusalAPI) UpdateAccountAddress(context.Context, string, *api.UpdateUserAddressRequest) (*api.UserResponse, error) {
	return nil, a.err
}

// Every refusable field on Account > Address draws its refusal directly under that field, with no
// top notice; a refusal naming no field keeps #address-error at the top (#845).
func TestRender_AccountAddress_RefusedFieldsAndNoField(t *testing.T) {
	post := func(t *testing.T, err error, form url.Values) string {
		t.Helper()
		return serveRefusal(t,
			accounthandlers.HandleAddressPost(render.New(web.TemplateFS(), web.StaticFS()), nil, &accountAddressRefusalAPI{err: err}, "https://console.example"),
			"/account/address", form)
	}

	for _, tc := range []struct {
		field string
		code  string
		msg   string
	}{
		{"addressLine1", i18n.ErrCodeAddressLine1TooLong, "Address line 1 is too long."},
		{"addressLine2", i18n.ErrCodeAddressLine2TooLong, "Address line 2 is too long."},
		{"addressLocality", i18n.ErrCodeAddressLocalityTooLong, "City is too long."},
		{"addressRegion", i18n.ErrCodeAddressRegionTooLong, "Region is too long."},
		{"addressPostalCode", i18n.ErrCodeAddressPostalCodeTooLong, "Postal code is too long."},
	} {
		t.Run(tc.field, func(t *testing.T) {
			out := post(t, &apiclient.APIError{
				Code: tc.code, Message: tc.msg, StatusCode: http.StatusBadRequest,
			}, url.Values{tc.field: {"too-long"}})

			assert.NotContains(t, out, `id="address-error"`)
			assert.NotContains(t, out, `notice-danger`)
			assert.Regexp(t, `<input [^>]*id="`+tc.field+`"[^>]* aria-invalid="true" aria-describedby="`+tc.field+`-error" autofocus>\s*<p class="field-error" id="`+tc.field+`-error">`+regexp.QuoteMeta(tc.msg)+`</p>`, out)
			assert.Equal(t, 1, strings.Count(out, tc.msg))
			assert.Equal(t, 1, strings.Count(out, `autofocus`))
		})
	}

	t.Run("addressCountry", func(t *testing.T) {
		out := post(t, &apiclient.APIError{
			Code: i18n.ErrCodeAddressCountryInvalid, Message: "Invalid country.", StatusCode: http.StatusBadRequest,
		}, url.Values{"addressCountry": {"ZZ"}})

		assert.NotContains(t, out, `id="address-error"`)
		assert.NotContains(t, out, `notice-danger`)
		assert.Regexp(t, `<select [^>]*id="addressCountry"[^>]* aria-invalid="true" aria-describedby="addressCountry-error" autofocus>[\s\S]*?</select>\s*<p class="field-error" id="addressCountry-error">Invalid country\.</p>`, out)
		assert.Equal(t, 1, strings.Count(out, "Invalid country."))
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	t.Run("no field", func(t *testing.T) {
		out := post(t, refusedSave("Angle brackets are not allowed."), url.Values{"addressLine1": {"<bad>"}})

		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="address-error">`)
		assert.Contains(t, out, `<p>Angle brackets are not allowed.</p>`)
		assert.NotContains(t, out, `class="field-error"`)
		assert.NotContains(t, out, `aria-invalid="true"`)
		assert.NotContains(t, out, `autofocus`)
	})
}

// ---- Account > Phone ----

type accountPhoneRefusalAPI struct {
	err error
}

func (*accountPhoneRefusalAPI) GetAccountProfile(context.Context, string) (*api.UserResponse, error) {
	return &api.UserResponse{ID: 7, Email: "ada@example.com"}, nil
}

func (a *accountPhoneRefusalAPI) UpdateAccountPhone(context.Context, string, *api.UpdateAccountPhoneRequest) (*api.UserResponse, error) {
	return nil, a.err
}

// Both fields on Account > Phone draw their refusal directly under the field (before #phoneNumberHint
// on the number), with no top notice; a refusal naming no field keeps #phone-error at the top (#845).
func TestRender_AccountPhone_RefusedFieldsAndNoField(t *testing.T) {
	post := func(t *testing.T, err error, form url.Values) string {
		t.Helper()
		return serveRefusal(t,
			accounthandlers.HandlePhonePost(render.New(web.TemplateFS(), web.StaticFS()), nil, &accountPhoneRefusalAPI{err: err}, "https://console.example"),
			"/account/phone", form)
	}

	t.Run("phoneCountryUniqueId", func(t *testing.T) {
		out := post(t, &apiclient.APIError{
			Code: i18n.ErrCodePhoneCountryRequired, Message: "Select a country.", StatusCode: http.StatusBadRequest,
		}, url.Values{"phoneNumber": {"912345678"}})

		assert.NotContains(t, out, `id="phone-error"`)
		assert.NotContains(t, out, `notice-danger`)
		assert.Regexp(t, `<select [^>]*id="phoneCountryUniqueId"[^>]* aria-invalid="true" aria-describedby="phoneCountryUniqueId-error" autofocus>[\s\S]*?</select>\s*<p class="field-error" id="phoneCountryUniqueId-error">Select a country\.</p>`, out)
		assert.Equal(t, 1, strings.Count(out, "Select a country."))
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	t.Run("phoneNumber", func(t *testing.T) {
		out := post(t, &apiclient.APIError{
			Code: i18n.ErrCodePhoneInvalidFormat, Message: "Enter a valid phone number.", StatusCode: http.StatusBadRequest,
		}, url.Values{"phoneCountryUniqueId": {"PRT_0"}, "phoneNumber": {"abc"}})

		assert.NotContains(t, out, `id="phone-error"`)
		assert.NotContains(t, out, `notice-danger`)
		assert.Regexp(t, `<input [^>]*id="phoneNumber"[^>]* aria-invalid="true" autofocus aria-describedby="phoneNumber-error phoneNumberHint">\s*<p class="field-error" id="phoneNumber-error">Enter a valid phone number\.</p>\s*<p class="field-hint" id="phoneNumberHint">`, out)
		assert.Equal(t, 1, strings.Count(out, "Enter a valid phone number."))
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	t.Run("no field", func(t *testing.T) {
		out := post(t, refusedSave("Erro geral."), url.Values{"phoneNumber": {"912345678"}})

		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="phone-error">`)
		assert.Contains(t, out, `<p>Erro geral.</p>`)
		assert.NotContains(t, out, `class="field-error"`)
		assert.NotContains(t, out, `aria-invalid="true"`)
		assert.NotContains(t, out, `autofocus`)
	})
}

// ---- Account > Email ----

// Account > Email shares id="email-error" between the top notice (no-field refusal) and the email
// input's field-error: each state draws one element with id="email-error", of its own class.
// Refusals about emailConfirmation and currentPassword draw under their own fields, and a no-field
// refusal keeps focus on #currentPassword (#845).
func TestRender_AccountEmail_RefusedFieldsSharedIDAndNoField(t *testing.T) {
	post := func(t *testing.T, smtpEnabled bool, refusal error, form url.Values) string {
		t.Helper()
		return serveRefusal(t,
			accounthandlers.HandleEmailPost(render.New(web.TemplateFS(), web.StaticFS()), &refusingEmailAPI{refusal: refusal}, nil, "https://console.example"),
			"/account/email", form,
			handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test", SMTPEnabled: smtpEnabled}))
	}

	t.Run("email refused uses shared id as field-error", func(t *testing.T) {
		out := post(t, true, &apiclient.APIError{
			Code: i18n.ErrCodeEmailInvalidFormat, Message: "Informe um endereço de e-mail válido.", StatusCode: http.StatusBadRequest,
		}, url.Values{"email": {"not-an-email"}, "emailConfirmation": {"not-an-email"}, "currentPassword": {"secret"}})

		assert.Equal(t, 1, strings.Count(out, `id="email-error"`), "exactly one element carries the shared id")
		assert.NotContains(t, out, `notice-danger`)
		assert.Regexp(t, `<input [^>]*id="email"[^>]* aria-invalid="true" aria-describedby="email-error" autofocus>\s*<p class="field-error" id="email-error">Informe um endereço de e-mail válido\.</p>`, out)
		assert.NotContains(t, inputRe("currentPassword").FindString(out), `autofocus`)
		assert.NotContains(t, inputRe("currentPassword").FindString(out), `value=`)
		assert.Equal(t, 1, strings.Count(out, "Informe um endereço de e-mail válido."))
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	t.Run("emailConfirmation mismatch", func(t *testing.T) {
		out := post(t, true, nil, url.Values{"email": {"a@example.com"}, "emailConfirmation": {"b@example.com"}, "currentPassword": {"secret"}})

		assert.NotContains(t, out, `id="email-error"`)
		assert.NotContains(t, out, `notice-danger`)
		m := regexp.MustCompile(`<input [^>]*id="emailConfirmation"[^>]* aria-invalid="true" aria-describedby="emailConfirmation-error" autofocus>\s*<p class="field-error" id="emailConfirmation-error">([^<]+)</p>`).FindStringSubmatch(out)
		require.Len(t, m, 2)
		assert.NotContains(t, inputRe("currentPassword").FindString(out), `autofocus`)
		assert.Equal(t, 1, strings.Count(out, m[1]))
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	t.Run("currentPassword refused", func(t *testing.T) {
		out := post(t, true, &apiclient.APIError{
			Code: "AUTHENTICATION_FAILED", Message: "Senha incorreta.", StatusCode: http.StatusBadRequest,
		}, url.Values{"email": {"a@example.com"}, "emailConfirmation": {"a@example.com"}, "currentPassword": {"wrong"}})

		assert.NotContains(t, out, `id="email-error"`)
		assert.NotContains(t, out, `notice-danger`)
		assert.Regexp(t, `<input [^>]*id="currentPassword"[^>]* aria-invalid="true" aria-describedby="currentPassword-error" autofocus>\s*<button [^>]*aria-controls="currentPassword"[^>]*>[^<]*</button>\s*</div>\s*<p class="field-error" id="currentPassword-error">Senha incorreta\.</p>`, out)
		assert.NotContains(t, inputRe("currentPassword").FindString(out), `value=`)
		assert.Equal(t, 1, strings.Count(out, "Senha incorreta."))
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	t.Run("no field uses shared id as notice-danger and focuses currentPassword", func(t *testing.T) {
		out := post(t, true, tooManyRequests, url.Values{"email": {"a@example.com"}, "emailConfirmation": {"a@example.com"}, "currentPassword": {"secret"}})

		assert.Equal(t, 1, strings.Count(out, `id="email-error"`), "exactly one element carries the shared id")
		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="email-error">`)
		assert.NotContains(t, out, `class="field-error"`)
		assert.NotContains(t, out, `aria-invalid="true"`)
		assert.Contains(t, inputRe("currentPassword").FindString(out), `autofocus`)
		assert.NotContains(t, inputRe("currentPassword").FindString(out), `value=`)
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	t.Run("SMTP turned off draws top notice with no form", func(t *testing.T) {
		out := post(t, false, &apiclient.APIError{
			Code: "SMTP_NOT_ENABLED", Message: "SMTP is not enabled", StatusCode: http.StatusBadRequest,
		}, url.Values{"email": {"a@example.com"}, "emailConfirmation": {"a@example.com"}, "currentPassword": {"secret"}})

		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="email-error">`)
		assert.Contains(t, out, `<p>SMTP is not enabled</p>`)
		assert.NotContains(t, out, `id="email"`)
		assert.NotContains(t, out, `class="field-error"`)
		assert.NotContains(t, out, `aria-invalid="true"`)
	})
}

// ---- Account > Email verification ----

// A wrong verification code draws #verificationCode-error directly under #verificationCode with no
// top notice; a refusal naming no field keeps #verification-error at the top (#845).
func TestRender_AccountEmailVerification_RefusedCodeAndNoField(t *testing.T) {
	post := func(t *testing.T, smtpEnabled bool, refusal error) string {
		t.Helper()
		apiClient := &emailVerificationAPI{
			profile: &api.UserResponse{ID: 11, Email: "someone@example.com"},
			refusal: refusal,
		}
		return serveRefusal(t,
			accounthandlers.HandleEmailVerificationPost(render.New(web.TemplateFS(), web.StaticFS()), nil, apiClient, nil, "https://console.example"),
			"/account/email-verification", url.Values{"verificationCode": {"WRONG1"}},
			handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test", SMTPEnabled: smtpEnabled}))
	}

	t.Run("invalid code", func(t *testing.T) {
		out := post(t, true, &apiclient.APIError{
			Code: "INVALID_OR_EXPIRED_VERIFICATION_CODE", Message: "Código inválido.", StatusCode: http.StatusBadRequest,
		})

		assert.NotContains(t, out, `id="verification-error"`)
		assert.NotContains(t, out, `notice-danger`)
		assert.Regexp(t, `<input [^>]*id="verificationCode"[^>]* aria-invalid="true" aria-describedby="verificationCode-error" autofocus>\s*<p class="field-error" id="verificationCode-error">Código inválido\.</p>`, out)
		assert.Equal(t, 1, strings.Count(out, "Código inválido."))
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	t.Run("no field with code form", func(t *testing.T) {
		out := post(t, true, tooManyRequests)

		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="verification-error">`)
		assert.NotContains(t, out, `class="field-error"`)
		assert.NotContains(t, out, `aria-invalid="true"`)
		assert.Contains(t, inputRe("verificationCode").FindString(out), `autofocus`)
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	t.Run("invalid code when SMTP turned off draws top notice", func(t *testing.T) {
		out := post(t, false, &apiclient.APIError{
			Code: "INVALID_OR_EXPIRED_VERIFICATION_CODE", Message: "Código inválido.", StatusCode: http.StatusBadRequest,
		})

		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="verification-error">`)
		assert.Contains(t, out, `<p>Código inválido.</p>`)
		assert.Equal(t, 1, strings.Count(out, `Código inválido.`))
		assert.NotContains(t, out, `id="verificationCode"`)
		assert.NotContains(t, out, `class="field-error"`)
		assert.NotContains(t, out, `aria-invalid="true"`)
	})

	t.Run("pending change address already exists draws top notice and drops pending state", func(t *testing.T) {
		apiClient := &emailVerificationAPI{
			profile:      &api.UserResponse{ID: 11, Email: "someone@example.com", EmailVerified: true, PendingEmail: "taken@example.com"},
			profileAfter: &api.UserResponse{ID: 11, Email: "someone@example.com", EmailVerified: true},
			refusal: &apiclient.APIError{
				Code: "EMAIL_ALREADY_EXISTS", Message: "Este e-mail já está em uso.", StatusCode: http.StatusConflict,
			},
		}
		out := serveRefusal(t,
			accounthandlers.HandleEmailVerificationPost(render.New(web.TemplateFS(), web.StaticFS()), nil, apiClient, nil, "https://console.example"),
			"/account/email-verification", url.Values{"verificationCode": {"GOOD1234"}},
			handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test", SMTPEnabled: true}))

		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="verification-error">`)
		assert.Contains(t, out, `<p>Este e-mail já está em uso.</p>`)
		assert.NotContains(t, out, "taken@example.com")
		assert.NotContains(t, out, "cancelEmailChangeForm")
		assert.NotContains(t, out, `id="verificationCode"`)
	})

	t.Run("pending change address already exists preserves replacement pending state", func(t *testing.T) {
		apiClient := &emailVerificationAPI{
			profile:      &api.UserResponse{ID: 11, Email: "someone@example.com", EmailVerified: true, PendingEmail: "taken@example.com"},
			profileAfter: &api.UserResponse{ID: 11, Email: "someone@example.com", EmailVerified: true, PendingEmail: "replacement@example.com"},
			refusal: &apiclient.APIError{
				Code: "EMAIL_ALREADY_EXISTS", Message: "Este e-mail já está em uso.", StatusCode: http.StatusConflict,
			},
		}
		out := serveRefusal(t,
			accounthandlers.HandleEmailVerificationPost(render.New(web.TemplateFS(), web.StaticFS()), nil, apiClient, nil, "https://console.example"),
			"/account/email-verification", url.Values{"verificationCode": {"GOOD1234"}},
			handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test", SMTPEnabled: true}))

		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="verification-error">`)
		assert.Contains(t, out, `<p>Este e-mail já está em uso.</p>`)
		assert.NotContains(t, out, "taken@example.com")
		assert.Contains(t, out, "replacement@example.com")
		assert.Contains(t, out, "cancelEmailChangeForm")
		assert.Contains(t, out, `id="verificationCode"`)
	})
}

// ---- Account > Change password ----

// On Account > Change password, a refusal about a field draws under that field and focuses it
// (decision 10), while all three password fields come back empty; a refusal about no field keeps
// #password-error at the top and focuses #currentPassword (#845).
func TestRender_AccountChangePassword_FocusesRefusedFieldAndKeepsNoFieldFocus(t *testing.T) {
	post := func(t *testing.T, refusal error, form url.Values, opts ...handlertest.Option) string {
		t.Helper()
		return serveRefusal(t,
			accounthandlers.HandleChangePasswordPost(render.New(web.TemplateFS(), web.StaticFS()), nil, &refusingPasswordAPI{refusal: refusal}, nil, "https://console.example"),
			"/account/change-password", form, opts...)
	}

	assertPasswordsEmpty := func(t *testing.T, out string) {
		t.Helper()
		for _, id := range []string{"currentPassword", "newPassword", "newPasswordConfirmation"} {
			assert.NotContains(t, inputRe(id).FindString(out), `value=`, "%s must come back empty", id)
		}
	}

	t.Run("currentPassword refused", func(t *testing.T) {
		out := post(t, &apiclient.APIError{
			Code: "AUTHENTICATION_FAILED", Message: "Senha incorreta.", StatusCode: http.StatusBadRequest,
		}, url.Values{"currentPassword": {"wrong"}, "newPassword": {"a-long-new-password"}, "newPasswordConfirmation": {"a-long-new-password"}})

		assert.NotContains(t, out, `id="password-error"`)
		assert.NotContains(t, out, `notice-danger`)
		assert.Regexp(t, `<input [^>]*id="currentPassword"[^>]* aria-invalid="true" aria-describedby="currentPassword-error" autofocus>\s*<button [^>]*aria-controls="currentPassword"[^>]*>[^<]*</button>\s*</div>\s*<p class="field-error" id="currentPassword-error">Senha incorreta\.</p>`, out)
		assertPasswordsEmpty(t, out)
		assert.Equal(t, 1, strings.Count(out, "Senha incorreta."))
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	t.Run("newPassword refused with password rules", func(t *testing.T) {
		out := post(t, &apiclient.APIError{
			Code: i18n.ErrCodePasswordTooShort, Message: "Use at least 15 characters.", StatusCode: http.StatusBadRequest,
		}, url.Values{"currentPassword": {"old"}, "newPassword": {"abc"}, "newPasswordConfirmation": {"abc"}},
			handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test", PasswordRules: nistRules}))

		assert.NotContains(t, out, `id="password-error"`)
		assert.NotContains(t, out, `notice-danger`)
		assert.Regexp(t, `<input [^>]*id="newPassword"[^>]* aria-invalid="true" autofocus aria-describedby="newPassword-error password-rules">\s*<button [^>]*aria-controls="newPassword"[^>]*>[^<]*</button>\s*</div>\s*<p class="field-error" id="newPassword-error">Use at least 15 characters\.</p>\s*<p class="field-hint" id="password-rules">`, out)
		assert.NotContains(t, inputRe("currentPassword").FindString(out), `autofocus`)
		assertPasswordsEmpty(t, out)
		assert.Equal(t, 1, strings.Count(out, "Use at least 15 characters."))
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	t.Run("newPassword refused without password rules", func(t *testing.T) {
		out := post(t, validationError("Informe a nova senha."),
			url.Values{"currentPassword": {"old"}, "newPassword": {""}, "newPasswordConfirmation": {""}},
			handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test", PasswordRules: api.PasswordRulesResponse{MinLength: 1}}))

		assert.NotContains(t, out, `id="password-error"`)
		assert.NotContains(t, out, `notice-danger`)
		assert.Regexp(t, `<input [^>]*id="newPassword"[^>]* aria-invalid="true" autofocus aria-describedby="newPassword-error">\s*<button [^>]*aria-controls="newPassword"[^>]*>[^<]*</button>\s*</div>\s*<p class="field-error" id="newPassword-error">Informe a nova senha\.</p>`, out)
		assert.NotContains(t, out, `id="password-rules"`)
		assert.NotContains(t, inputRe("currentPassword").FindString(out), `autofocus`)
		assertPasswordsEmpty(t, out)
		assert.Equal(t, 1, strings.Count(out, "Informe a nova senha."))
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	t.Run("newPasswordConfirmation mismatch focuses confirmation", func(t *testing.T) {
		out := post(t, nil, url.Values{"currentPassword": {"old"}, "newPassword": {"a-long-new-password"}, "newPasswordConfirmation": {"different"}})

		assert.NotContains(t, out, `id="password-error"`)
		assert.NotContains(t, out, `notice-danger`)
		m := regexp.MustCompile(`<input [^>]*id="newPasswordConfirmation"[^>]* aria-invalid="true" aria-describedby="newPasswordConfirmation-error" autofocus>\s*<button [^>]*aria-controls="newPasswordConfirmation"[^>]*>[^<]*</button>\s*</div>\s*<p class="field-error" id="newPasswordConfirmation-error">([^<]+)</p>`).FindStringSubmatch(out)
		require.Len(t, m, 2)
		assert.NotContains(t, inputRe("currentPassword").FindString(out), `autofocus`)
		assertPasswordsEmpty(t, out)
		assert.Equal(t, 1, strings.Count(out, m[1]))
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	t.Run("no field keeps password-error notice and focuses currentPassword", func(t *testing.T) {
		out := post(t, tooManyRequests, url.Values{"currentPassword": {"old"}, "newPassword": {"a-long-new-password"}, "newPasswordConfirmation": {"a-long-new-password"}})

		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="password-error">`)
		assert.NotContains(t, out, `class="field-error"`)
		assert.NotContains(t, out, `aria-invalid="true"`)
		assert.Contains(t, inputRe("currentPassword").FindString(out), `autofocus`)
		assertPasswordsEmpty(t, out)
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})
}

// ---- Account > Two-factor authentication ----

type accountOTPRefusalAPI struct {
	updateErr        error
	recoveryCodesErr error
}

func (*accountOTPRefusalAPI) GetAccountOTPEnrollment(context.Context, string) (*api.AccountOTPEnrollmentResponse, error) {
	return &api.AccountOTPEnrollmentResponse{Base64Image: "AAAA", SecretKey: "SECRETKEY"}, nil
}

func (*accountOTPRefusalAPI) GetAccountProfile(context.Context, string) (*api.UserResponse, error) {
	return &api.UserResponse{ID: 7, Email: "ada@example.com"}, nil
}

func (a *accountOTPRefusalAPI) UpdateAccountOTP(context.Context, string, *api.UpdateAccountOTPRequest) (*api.UpdateAccountOTPResponse, error) {
	return nil, a.updateErr
}

func (*accountOTPRefusalAPI) GetAccountRecoveryCodes(context.Context, string) (*api.AccountRecoveryCodesResponse, error) {
	return &api.AccountRecoveryCodesResponse{Eligible: true, Total: 10, Remaining: 8}, nil
}

func (a *accountOTPRefusalAPI) DeleteAccountRecoveryCodes(context.Context, string, *api.ChangeAccountRecoveryCodesRequest) error {
	return a.recoveryCodesErr
}

func (a *accountOTPRefusalAPI) CreateAccountRecoveryCodes(context.Context, string, *api.ChangeAccountRecoveryCodesRequest) (*api.CreateAccountRecoveryCodesResponse, error) {
	return nil, a.recoveryCodesErr
}

// On Account > Two-factor authentication:
//   - Enrollment focuses the refused field (#otp or #password) with #password empty, keeps focus
//     on #password for a no-field refusal (decision 10), and draws one element with the shared
//     id="otp-error" per state (field-error for #otp, notice-danger for no-field).
//   - Disable draws #password-error under #password or #otp-error notice for no-field.
//   - Recovery codes attributes every refusal of its one-field form to #recovery-codes-password,
//     drawing #recovery-codes-password-error under it with no top notice (#845).
func TestRender_AccountOTP_RefusedFieldsSharedIDFocusAndRecoveryCodes(t *testing.T) {
	post := func(t *testing.T, apiClient *accountOTPRefusalAPI, form url.Values) string {
		t.Helper()
		return serveRefusal(t,
			accounthandlers.HandleOTPPost(render.New(web.TemplateFS(), web.StaticFS()), apiClient, nil, "https://console.example"),
			"/account/otp", form)
	}

	t.Run("enrollment: otp refused uses shared id as field-error and focuses otp", func(t *testing.T) {
		out := post(t, &accountOTPRefusalAPI{
			updateErr: &apiclient.APIError{Code: "INVALID_OTP_CODE", Message: "Código inválido.", StatusCode: http.StatusBadRequest},
		}, url.Values{"otpAction": {"enable"}, "password": {"secret"}, "otp": {"000000"}})

		assert.Equal(t, 1, strings.Count(out, `id="otp-error"`), "exactly one element carries the shared id")
		assert.NotContains(t, out, `notice-danger`)
		assert.Regexp(t, `<input [^>]*id="otp"[^>]* aria-invalid="true" aria-describedby="otp-error" autofocus>\s*<p class="field-error" id="otp-error">Código inválido\.</p>`, out)
		assert.NotContains(t, inputRe("password").FindString(out), `autofocus`)
		assert.NotContains(t, inputRe("password").FindString(out), `value=`)
		assert.Equal(t, 1, strings.Count(out, "Código inválido."))
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	t.Run("enrollment: password refused focuses password", func(t *testing.T) {
		out := post(t, &accountOTPRefusalAPI{
			updateErr: &apiclient.APIError{Code: "AUTHENTICATION_FAILED", Message: "Senha incorreta.", StatusCode: http.StatusUnauthorized},
		}, url.Values{"otpAction": {"enable"}, "password": {"wrong"}, "otp": {"123456"}})

		assert.NotContains(t, out, `id="otp-error"`)
		assert.NotContains(t, out, `notice-danger`)
		assert.Regexp(t, `<input [^>]*id="password"[^>]* aria-invalid="true" aria-describedby="password-error" autofocus>\s*<button [^>]*aria-controls="password"[^>]*>[^<]*</button>\s*</div>\s*<p class="field-error" id="password-error">Senha incorreta\.</p>`, out)
		assert.NotContains(t, inputRe("password").FindString(out), `value=`)
		assert.NotContains(t, inputRe("otp").FindString(out), `autofocus`)
		assert.Equal(t, 1, strings.Count(out, "Senha incorreta."))
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	t.Run("enrollment: no field uses shared id as notice-danger and focuses password", func(t *testing.T) {
		out := post(t, &accountOTPRefusalAPI{updateErr: tooManyRequests},
			url.Values{"otpAction": {"enable"}, "password": {"secret"}, "otp": {"123456"}})

		assert.Equal(t, 1, strings.Count(out, `id="otp-error"`), "exactly one element carries the shared id")
		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="otp-error">`)
		assert.NotContains(t, out, `class="field-error"`)
		assert.NotContains(t, out, `aria-invalid="true"`)
		assert.Contains(t, inputRe("password").FindString(out), `autofocus`)
		assert.NotContains(t, inputRe("password").FindString(out), `value=`)
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	t.Run("disable: password refused", func(t *testing.T) {
		out := post(t, &accountOTPRefusalAPI{
			updateErr: &apiclient.APIError{Code: "AUTHENTICATION_FAILED", Message: "Senha incorreta.", StatusCode: http.StatusUnauthorized},
		}, url.Values{"otpAction": {"disable"}, "password": {"wrong"}})

		assert.NotContains(t, out, `id="otp-error"`)
		assert.NotContains(t, out, `notice-danger`)
		assert.Regexp(t, `<input [^>]*id="password"[^>]* aria-invalid="true" aria-describedby="password-error" autofocus>\s*<button [^>]*aria-controls="password"[^>]*>[^<]*</button>\s*</div>\s*<p class="field-error" id="password-error">Senha incorreta\.</p>`, out)
		assert.Equal(t, 1, strings.Count(out, "Senha incorreta."))
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	t.Run("disable: no field keeps otp-error notice and focuses password", func(t *testing.T) {
		out := post(t, &accountOTPRefusalAPI{updateErr: tooManyRequests},
			url.Values{"otpAction": {"disable"}, "password": {"secret"}})

		assert.Equal(t, 1, strings.Count(out, `id="otp-error"`))
		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="otp-error">`)
		assert.NotContains(t, out, `class="field-error"`)
		assert.NotContains(t, out, `aria-invalid="true"`)
		assert.Contains(t, inputRe("password").FindString(out), `autofocus`)
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	t.Run("recovery codes: password refused draws under recovery-codes-password", func(t *testing.T) {
		out := serveRefusal(t, accounthandlers.HandleRecoveryCodesPost(render.New(web.TemplateFS(), web.StaticFS()), &accountOTPRefusalAPI{
			recoveryCodesErr: &apiclient.APIError{Code: "AUTHENTICATION_FAILED", Message: "Senha incorreta.", StatusCode: http.StatusUnauthorized},
		}, nil, "https://console.example"), "/account/recovery-codes", url.Values{"action": {"generate"}, "password": {"wrong"}})

		assert.NotContains(t, out, `id="otp-error"`)
		assert.NotContains(t, out, `id="recovery-codes-error"`)
		assert.NotContains(t, out, `notice-danger`)
		assert.Regexp(t, `<input [^>]*id="recovery-codes-password"[^>]* aria-invalid="true" aria-describedby="recovery-codes-password-error" autofocus>\s*<button [^>]*aria-controls="recovery-codes-password"[^>]*>[^<]*</button>\s*</div>\s*<p class="field-error" id="recovery-codes-password-error">Senha incorreta\.</p>`, out)
		assert.NotContains(t, inputRe("delete-codes-password").FindString(out), `aria-invalid`)
		assert.NotContains(t, inputRe("delete-codes-password").FindString(out), `autofocus`)
		assert.Equal(t, 1, strings.Count(out, "Senha incorreta."))
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})
}

// ---- Account > Delete account ----

type accountDeleteRefusalAPI struct {
	otpEnabled bool
	err        error
}

func (a *accountDeleteRefusalAPI) GetAccountRecoveryCodes(context.Context, string) (*api.AccountRecoveryCodesResponse, error) {
	return &api.AccountRecoveryCodesResponse{Eligible: a.otpEnabled, Total: 10, Remaining: 7}, nil
}

func (a *accountDeleteRefusalAPI) DeleteAccount(context.Context, string, *api.DeleteAccountRequest) error {
	return a.err
}

// On Account > Delete account, a refusal about password, otp or recoveryCode draws under that field
// and focuses it (decision 10) while keeping password empty; a refusal about no field keeps
// #delete-error at the top and focuses #password (#845).
func TestRender_AccountDelete_FocusesRefusedFieldAndKeepsNoFieldFocus(t *testing.T) {
	post := func(t *testing.T, otpEnabled bool, err error, form url.Values) string {
		t.Helper()
		return serveRefusal(t,
			accounthandlers.HandleDeleteAccountPost(render.New(web.TemplateFS(), web.StaticFS()), nil,
				&accountDeleteRefusalAPI{otpEnabled: otpEnabled, err: err}, nil, "https://console.example"),
			"/account/delete", form,
			handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test", AccountDeletionEnabled: true}))
	}

	t.Run("password refused", func(t *testing.T) {
		out := post(t, true, &apiclient.APIError{
			Code: "AUTHENTICATION_FAILED", Message: "Senha incorreta.", StatusCode: http.StatusBadRequest,
		}, url.Values{"password": {"wrong"}, "otp": {"123456"}})

		assert.NotContains(t, out, `id="delete-error"`)
		assert.NotContains(t, out, `notice-danger`)
		assert.Regexp(t, `<input [^>]*id="password"[^>]* aria-invalid="true" aria-describedby="password-error" autofocus>\s*<button [^>]*aria-controls="password"[^>]*>[^<]*</button>\s*</div>\s*<p class="field-error" id="password-error">Senha incorreta\.</p>`, out)
		assert.NotContains(t, inputRe("password").FindString(out), `value=`)
		assert.Equal(t, 1, strings.Count(out, "Senha incorreta."))
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	t.Run("otp refused focuses otp and leaves password empty", func(t *testing.T) {
		out := post(t, true, &apiclient.APIError{
			Code: "INVALID_OTP_CODE", Message: "Código inválido.", StatusCode: http.StatusBadRequest,
		}, url.Values{"password": {"secret"}, "otp": {"000000"}})

		assert.NotContains(t, out, `id="delete-error"`)
		assert.NotContains(t, out, `notice-danger`)
		assert.Regexp(t, `<input [^>]*id="otp"[^>]* aria-invalid="true" aria-describedby="otp-error" autofocus>\s*<p class="field-error" id="otp-error">Código inválido\.</p>`, out)
		require.NotEmpty(t, inputRe("password").FindString(out))
		assert.NotContains(t, inputRe("password").FindString(out), `autofocus`)
		assert.NotContains(t, inputRe("password").FindString(out), `value=`)
		assert.Equal(t, 1, strings.Count(out, "Código inválido."))
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	t.Run("recoveryCode refused focuses recoveryCode and leaves password empty", func(t *testing.T) {
		out := post(t, true, &apiclient.APIError{
			Code: "INVALID_RECOVERY_CODE", Message: "Código de recuperação inválido.", StatusCode: http.StatusBadRequest,
		}, url.Values{"password": {"secret"}, "recoveryCode": {"0000-0000-0000-0000-0000-0000"}})

		assert.NotContains(t, out, `id="delete-error"`)
		assert.NotContains(t, out, `notice-danger`)
		assert.Regexp(t, `<input [^>]*id="recoveryCode"[^>]* aria-invalid="true" aria-describedby="recoveryCode-error" autofocus>\s*<p class="field-error" id="recoveryCode-error">Código de recuperação inválido\.</p>`, out)
		assert.NotContains(t, inputRe("password").FindString(out), `autofocus`)
		assert.NotContains(t, inputRe("password").FindString(out), `value=`)
		assert.Equal(t, 1, strings.Count(out, "Código de recuperação inválido."))
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	t.Run("no field keeps delete-error notice and focuses password", func(t *testing.T) {
		out := post(t, false, &apiclient.APIError{
			Code: "LAST_ADMINISTRATOR", Message: "Você é o último administrador.", StatusCode: http.StatusConflict,
		}, url.Values{"password": {"secret"}})

		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="delete-error">`)
		assert.Contains(t, out, `<p>Você é o último administrador.</p>`)
		assert.NotContains(t, out, `class="field-error"`)
		assert.NotContains(t, out, `aria-invalid="true"`)
		assert.Contains(t, inputRe("password").FindString(out), `autofocus`)
		assert.NotContains(t, inputRe("password").FindString(out), `value=`)
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	t.Run("otp refused after two-factor turned off draws top notice and focuses password", func(t *testing.T) {
		out := post(t, false, &apiclient.APIError{
			Code: "INVALID_OTP_CODE", Message: "Código inválido.", StatusCode: http.StatusBadRequest,
		}, url.Values{"password": {"secret"}, "otp": {"000000"}})

		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="delete-error">`)
		assert.Contains(t, out, `<p>Código inválido.</p>`)
		assert.Equal(t, 1, strings.Count(out, `Código inválido.`))
		assert.NotContains(t, out, `id="otp"`)
		assert.NotContains(t, out, `class="field-error"`)
		assert.NotContains(t, out, `aria-invalid="true"`)
		assert.Contains(t, inputRe("password").FindString(out), `autofocus`)
		assert.NotContains(t, inputRe("password").FindString(out), `value=`)
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	t.Run("recoveryCode refused after two-factor turned off draws top notice and focuses password", func(t *testing.T) {
		out := post(t, false, &apiclient.APIError{
			Code: "INVALID_RECOVERY_CODE", Message: "Código de recuperação inválido.", StatusCode: http.StatusBadRequest,
		}, url.Values{"password": {"secret"}, "recoveryCode": {"0000-0000-0000-0000-0000-0000"}})

		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="delete-error">`)
		assert.Contains(t, out, `<p>Código de recuperação inválido.</p>`)
		assert.Equal(t, 1, strings.Count(out, `Código de recuperação inválido.`))
		assert.NotContains(t, out, `id="recoveryCode"`)
		assert.NotContains(t, out, `class="field-error"`)
		assert.NotContains(t, out, `aria-invalid="true"`)
		assert.Contains(t, inputRe("password").FindString(out), `autofocus`)
		assert.NotContains(t, inputRe("password").FindString(out), `value=`)
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})
}
