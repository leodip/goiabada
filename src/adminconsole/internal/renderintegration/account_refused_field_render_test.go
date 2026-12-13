package renderintegration

import (
	"context"
	"net/http"
	"net/url"
	"testing"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/accounthandlers"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	web "github.com/leodip/goiabada/adminconsole/web"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A refusal marks the field it is about, invalid, focused and naming its field-error under the
// field, through the handler and the real renderer: a required field sent empty, which the admin
// API answers as VALIDATION_ERROR and names no field, and an address another account took at the
// write, which it answers as EMAIL_ALREADY_EXISTS (#617, #845).

// refusingPasswordAPI is the auth server as the change-password page reaches it: a change it refuses.
type refusingPasswordAPI struct {
	refusal error
}

func (a *refusingPasswordAPI) UpdateAccountPassword(context.Context, string, *api.UpdateAccountPasswordRequest) (*api.UserResponse, error) {
	return nil, a.refusal
}

// refusingEmailAPI is the auth server as the email page reaches it: the profile, and a change it
// refuses.
type refusingEmailAPI struct {
	refusal error
}

func (*refusingEmailAPI) GetAccountProfile(context.Context, string) (*api.UserResponse, error) {
	return &api.UserResponse{ID: 7, Email: "someone@example.com"}, nil
}

func (a *refusingEmailAPI) UpdateAccountEmail(context.Context, string, *api.UpdateAccountEmailRequest) (*api.UserResponse, error) {
	return nil, a.refusal
}

func validationError(message string) error {
	return &apiclient.APIError{Code: "VALIDATION_ERROR", Message: message, StatusCode: http.StatusBadRequest}
}

// assertMarked holds the input with id to being the refused one (invalid, focused and naming its
// field-error), and every other input of ids to being unmarked.
func assertMarked(t *testing.T, out, id string, ids ...string) {
	t.Helper()
	assert.NotContains(t, out, `notice-danger`, "no top refusal notice when a field is named")
	for _, other := range ids {
		input := inputRe(other).FindString(out)
		require.NotEmpty(t, input, "the %s input is drawn", other)
		if other == id {
			assert.Contains(t, input, `aria-invalid="true"`, "the refused field is marked")
			assert.Contains(t, input, `aria-describedby="`+id+`-error"`, "and names its field-error")
			assert.Contains(t, input, `autofocus`, "and takes the focus")
			assert.Contains(t, out, `<p class="field-error" id="`+id+`-error">`, "and its field-error is drawn")
		} else {
			assert.NotContains(t, input, "aria-invalid", "%s is not the refused field", other)
			assert.NotContains(t, input, "autofocus", "%s does not take focus", other)
		}
	}
}

func TestRender_AccountChangePassword_ABlankFieldIsTheOneMarked(t *testing.T) {
	for _, tc := range []struct {
		name    string
		form    url.Values
		message string
		marked  string
	}{
		{"the current password", url.Values{"newPassword": {"A-new-password-2026!"}, "newPasswordConfirmation": {"A-new-password-2026!"}},
			"Informe sua senha atual.", "currentPassword"},
		{"the new password", url.Values{"currentPassword": {"the-old-one"}}, "Informe a nova senha.", "newPassword"},
		{"the new password when the current password is spaces", url.Values{"currentPassword": {"               "}},
			"Informe a nova senha.", "newPassword"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := serveRefusal(t,
				accounthandlers.HandleChangePasswordPost(render.New(web.TemplateFS(), web.StaticFS()), nil,
					&refusingPasswordAPI{refusal: validationError(tc.message)}, nil, "https://console.example"),
				"/account/change-password", tc.form)

			assert.Contains(t, out, tc.message)
			assertMarked(t, out, tc.marked, "currentPassword", "newPassword", "newPasswordConfirmation")
		})
	}
}

// The nist policy's two refusals are about the new password, so they mark it (#550 decision 10).
func TestRender_AccountChangePassword_TheNistRefusalsMarkTheNewPassword(t *testing.T) {
	form := url.Values{"currentPassword": {"the-old-one"}, "newPassword": {"PasswordPassword"},
		"newPasswordConfirmation": {"PasswordPassword"}}
	for _, code := range []string{"validator.password.too_common", "validator.password.too_close_to_account"} {
		t.Run(code, func(t *testing.T) {
			refusal := &apiclient.APIError{Code: code, Message: "Escolha outra.", StatusCode: http.StatusBadRequest}
			out := serveRefusal(t,
				accounthandlers.HandleChangePasswordPost(render.New(web.TemplateFS(), web.StaticFS()), nil,
					&refusingPasswordAPI{refusal: refusal}, nil, "https://console.example"),
				"/account/change-password", form)

			assertMarked(t, out, "newPassword", "currentPassword", "newPassword", "newPasswordConfirmation")
		})
	}
}

func TestRender_AccountEmail_TheRefusedFieldIsMarked(t *testing.T) {
	for _, tc := range []struct {
		name    string
		form    url.Values
		refusal error
		marked  string
	}{
		{"a blank current password", url.Values{"email": {"new@example.com"}, "emailConfirmation": {"new@example.com"}},
			validationError("Informe sua senha atual."), "currentPassword"},
		{"a malformed email address", url.Values{"email": {"not-an-email"}, "emailConfirmation": {"not-an-email"},
			"currentPassword": {"the-password"}},
			&apiclient.APIError{Code: i18n.ErrCodeEmailInvalidFormat, Message: "Informe um endereço de e-mail válido.", StatusCode: http.StatusBadRequest},
			"email"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := serveRefusal(t,
				accounthandlers.HandleEmailPost(render.New(web.TemplateFS(), web.StaticFS()),
					&refusingEmailAPI{refusal: tc.refusal}, nil, "https://console.example"),
				"/account/email", tc.form,
				handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test", SMTPEnabled: true}))

			assertMarked(t, out, tc.marked, "email", "emailConfirmation", "currentPassword")
		})
	}
}
