package render

import (
	"errors"
	"net/http"
	"testing"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
)

// A refusal names the field its error code maps to, wrapped or not, and no field for a code the map
// does not hold or an error the API did not answer.
func TestErrorField(t *testing.T) {
	refusal := func(code string) error {
		return &apiclient.APIError{Code: code, Message: "refused", StatusCode: http.StatusBadRequest}
	}

	assert.Equal(t, "website", ErrorField(refusal(i18n.ErrCodeProfileWebsiteInvalid), ProfileErrorFields))
	assert.Equal(t, "website", ErrorField(errs.Wrap(refusal(i18n.ErrCodeProfileWebsiteInvalid), "updating the profile"), ProfileErrorFields),
		"a wrapped refusal names its field too")
	for _, code := range []string{
		i18n.ErrCodeProfileUsernameInvalid, i18n.ErrCodeProfileUsernameTaken,
		i18n.ErrCodeUsernameRequired, i18n.ErrCodeUsernameRequiredWithoutEmail,
	} {
		assert.Equal(t, "username", ErrorField(refusal(code), ProfileErrorFields), code)
	}
	for _, code := range []string{
		i18n.ErrCodeProfileNicknameInvalid, i18n.ErrCodeProfileNicknameTooLong, i18n.ErrCodeProfileNicknameAngleBrackets,
	} {
		assert.Equal(t, "nickname", ErrorField(refusal(code), ProfileErrorFields), code)
		assert.Equal(t, "nickname", ErrorField(errs.Wrap(refusal(code), "updating the profile"), ProfileErrorFields),
			"a wrapped %s names the nickname too", code)
	}
	assert.Equal(t, "addressCountry", ErrorField(refusal(i18n.ErrCodeAddressCountryInvalid), AddressErrorFields))
	assert.Equal(t, "phoneNumber", ErrorField(refusal(i18n.ErrCodePhoneNumberTooShort), PhoneErrorFields))

	assert.Empty(t, ErrorField(refusal(i18n.ErrCodeAddressAngleBrackets), AddressErrorFields),
		"angle brackets are refused in whichever field holds them, so the refusal names none")
	assert.Empty(t, ErrorField(refusal("VALIDATION_ERROR"), ProfileErrorFields), "a code the map does not hold")
	assert.Empty(t, ErrorField(errors.New("connection refused"), ProfileErrorFields), "an error the API did not answer")
	assert.Empty(t, ErrorField(nil, ProfileErrorFields))
}

// A VALIDATION_ERROR, which names no field, is about the first required field sent empty, in the
// order given; a code the map holds still wins, and any other refusal names a field only through it.
// Whitespace alone is not empty, matching how the API reads password fields (#719).
func TestErrorFieldOrBlank(t *testing.T) {
	refusal := func(code string) error {
		return &apiclient.APIError{Code: code, Message: "refused", StatusCode: http.StatusBadRequest}
	}
	fields := map[string]string{"AUTHENTICATION_FAILED": "currentPassword"}
	current := func(value string) RequiredField { return RequiredField{Name: "currentPassword", Value: value} }
	next := func(value string) RequiredField { return RequiredField{Name: "newPassword", Value: value} }

	assert.Equal(t, "currentPassword", ErrorFieldOrBlank(refusal("VALIDATION_ERROR"), fields, current(""), next("")),
		"both empty: the first the API checks")
	assert.Equal(t, "newPassword", ErrorFieldOrBlank(refusal("VALIDATION_ERROR"), fields, current("old"), next("")),
		"second field empty")
	assert.Equal(t, "newPassword", ErrorFieldOrBlank(refusal("VALIDATION_ERROR"), fields, current(" "), next("")),
		"spaces alone are not empty, so the empty second field is marked")
	assert.Empty(t, ErrorFieldOrBlank(refusal("VALIDATION_ERROR"), fields, current("old"), next(" ")),
		"spaces alone are not empty, as the API reads it")
	assert.Empty(t, ErrorFieldOrBlank(refusal("VALIDATION_ERROR"), fields, current("\t"), next("   ")),
		"tabs and spaces are not empty")
	assert.Equal(t, "currentPassword", ErrorFieldOrBlank(refusal("AUTHENTICATION_FAILED"), fields, current("old"), next("new")),
		"a code the map holds")
	assert.Empty(t, ErrorFieldOrBlank(refusal("VALIDATION_ERROR"), fields, current("old"), next("new")),
		"nothing sent empty: the refusal is about something else")
	assert.Empty(t, ErrorFieldOrBlank(refusal("NOT_FOUND"), fields, current("")),
		"another code names no field however the form was sent")
	assert.Empty(t, ErrorFieldOrBlank(errors.New("connection refused"), fields, current("")),
		"an error the API did not answer")
}

// A refusal's error_field is a JSON Pointer into the body sent, read as its reference tokens, each
// unescaped as RFC 6901 section 4 says: "~1" is "/" and "~0" is "~", the first applied first. A
// refusal without one, an empty one, the pointer to the whole body, and one not starting with "/",
// which RFC 6901 section 3 does not allow, name no member.
func TestErrorPointer(t *testing.T) {
	refusalAt := func(field string) error {
		return &apiclient.APIError{Code: "handler.brand.footer_link_url_invalid", Message: "refused", Field: field, StatusCode: http.StatusBadRequest}
	}

	assert.Equal(t, []string{"footerLinks", "1", "url"}, ErrorPointer(refusalAt("/footerLinks/1/url")))
	assert.Equal(t, []string{"footerLinks", "0", "labels", "pt-BR"}, ErrorPointer(refusalAt("/footerLinks/0/labels/pt-BR")))
	assert.Equal(t, []string{"footerLinks", "3"}, ErrorPointer(errs.Wrap(refusalAt("/footerLinks/3"), "saving the brand")),
		"a wrapped refusal names its member too")
	assert.Equal(t, []string{"a/b", "m~n", "~1"}, ErrorPointer(refusalAt("/a~1b/m~0n/~01")))
	assert.Equal(t, []string{""}, ErrorPointer(refusalAt("/")), "the member named by the empty string")

	assert.Nil(t, ErrorPointer(refusalAt("")))
	assert.Nil(t, ErrorPointer(refusalAt("footerLinks/1/url")))
	assert.Nil(t, ErrorPointer(errors.New("connection refused")))
	assert.Nil(t, ErrorPointer(nil))
}
