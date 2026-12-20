package accountcardhandlers

import (
	"errors"

	"github.com/leodip/goiabada/authserver/internal/accountops"
	"github.com/leodip/goiabada/core/i18n"
)

// profileErrorFields, phoneErrorFields, and addressErrorFields mirror
// adminconsole/internal/render/error_fields.go (ProfileErrorFields,
// PhoneErrorFields, and AddressErrorFields). When adding a validator error
// code, update both files so the auth server account cards and admin console
// stay in sync.
var profileErrorFields = map[string]string{
	i18n.ErrCodeProfileUsernameInvalid:       "username",
	i18n.ErrCodeProfileUsernameTaken:         "username",
	i18n.ErrCodeUsernameRequired:             "username",
	i18n.ErrCodeUsernameRequiredWithoutEmail: "username",
	i18n.ErrCodeProfileGivenNameInvalid:      "givenName",
	i18n.ErrCodeProfileMiddleNameInvalid:     "middleName",
	i18n.ErrCodeProfileFamilyNameInvalid:     "familyName",
	i18n.ErrCodeProfileNicknameInvalid:       "nickname",
	i18n.ErrCodeProfileNicknameTooLong:       "nickname",
	// Nickname is the only profile field guarded by the angle-bracket rule, so
	// its refusal names it, unlike the address family's shared code.
	i18n.ErrCodeProfileNicknameAngleBrackets: "nickname",
	i18n.ErrCodeProfileWebsiteInvalid:        "website",
	i18n.ErrCodeProfileWebsiteTooLong:        "website",
	i18n.ErrCodeProfileGenderInvalid:         "gender",
	i18n.ErrCodeProfileDobInvalidFormat:      "dateOfBirth",
	i18n.ErrCodeProfileDobInFuture:           "dateOfBirth",
	i18n.ErrCodeProfileZoneInfoInvalid:       "zoneInfo",
	i18n.ErrCodeProfileLocaleInvalid:         "locale",
	i18n.ErrCodeProfilePageLanguageInvalid:   "pageLanguage",
}

// phoneErrorFields mirrors adminconsole/internal/render.PhoneErrorFields.
var phoneErrorFields = map[string]string{
	i18n.ErrCodePhoneCountryInvalid:  "phoneCountryUniqueId",
	i18n.ErrCodePhoneCountryRequired: "phoneCountryUniqueId",
	i18n.ErrCodePhoneNumberRequired:  "phoneNumber",
	i18n.ErrCodePhoneNumberTooShort:  "phoneNumber",
	i18n.ErrCodePhoneNumberTooLong:   "phoneNumber",
	i18n.ErrCodePhoneSimplePattern:   "phoneNumber",
	i18n.ErrCodePhoneInvalidFormat:   "phoneNumber",
}

// addressErrorFields mirrors adminconsole/internal/render.AddressErrorFields.
// Angle brackets are refused by one shared code across all five text fields,
// so that refusal names no single field and renders in the top alert.
var addressErrorFields = map[string]string{
	i18n.ErrCodeAddressLine1TooLong:      "addressLine1",
	i18n.ErrCodeAddressLine2TooLong:      "addressLine2",
	i18n.ErrCodeAddressLocalityTooLong:   "addressLocality",
	i18n.ErrCodeAddressRegionTooLong:     "addressRegion",
	i18n.ErrCodeAddressPostalCodeTooLong: "addressPostalCode",
	i18n.ErrCodeAddressCountryInvalid:    "addressCountry",
}

// pictureErrorFields maps imageupload.Validate refusals for profile pictures
// to the "picture" file input.
var pictureErrorFields = map[string]string{
	i18n.ErrCodeImageTooLarge:           "picture",
	i18n.ErrCodeImageEmpty:              "picture",
	i18n.ErrCodeImageUnsupportedType:    "picture",
	i18n.ErrCodeImageUndecodable:        "picture",
	i18n.ErrCodeImageAnimated:           "picture",
	i18n.ErrCodeImageDimensionsTooSmall: "picture",
	i18n.ErrCodeImageDimensionsTooLarge: "picture",
}

func domainErrorCode(err error) string {
	var loc *i18n.LocalizedError
	if errors.As(err, &loc) && loc != nil {
		return loc.Code
	}
	switch {
	case errors.Is(err, accountops.ErrUsernameTaken):
		return i18n.ErrCodeProfileUsernameTaken
	case errors.Is(err, accountops.ErrUsernameInvalid):
		return i18n.ErrCodeProfileUsernameInvalid
	default:
		return ""
	}
}

func domainErrorField(err error, fields map[string]string) string {
	code := domainErrorCode(err)
	if code == "" {
		return ""
	}
	return fields[code]
}
