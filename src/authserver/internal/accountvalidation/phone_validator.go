package accountvalidation

import (
	"regexp"
	"strings"

	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/phonecountries"
)

// MaxE164Digits is the maximum number of digits in an ITU-T E.164 international
// telephone number, including the country calling code (ITU-T E.164 A.3.1.1,
// A.3.1.2, clause 7.2.1).
const MaxE164Digits = 15

// phoneNumberShape is digits in groups separated by at most one space or hyphen.
var phoneNumberShape = regexp.MustCompile(`^[0-9]+([- ]?[0-9]+)*$`)

// e164Shape is an international number as ITU-T E.164 writes it: a "+", then a
// calling code, which never starts with 0, and the rest of the number, 2 to 15
// digits in all.
var e164Shape = regexp.MustCompile(`^\+[1-9][0-9]{1,14}$`)

// phoneSeparatorReplacer strips the spaces and hyphens accepted as separators
// in stored phone numbers.
var phoneSeparatorReplacer = strings.NewReplacer(" ", "", "-", "")

// FormatE164 assembles callingCode and number (with spaces and hyphens removed)
// into a strict ITU-T E.164 international number: a "+", a calling code not
// starting with 0, and at most MaxE164Digits digits in all.
//
// When callingCode is blank, a pre-v0.7 stored number already starting with "+"
// is checked with its spaces and hyphens removed; any other number without a
// calling code carries no known country and returns ("", false).
//
// Both ValidatePhone and userclaims.phoneNumberClaim call this function so a
// saved number with a country can never disagree with the phone_number claim.
func FormatE164(callingCode, number string) (string, bool) {
	cleaned := phoneSeparatorReplacer.Replace(number)
	if cleaned == "" {
		return "", false
	}
	candidate := ""
	if code := strings.TrimSpace(callingCode); code != "" {
		candidate = code + cleaned
	} else if strings.HasPrefix(cleaned, "+") {
		candidate = cleaned
	}
	if !e164Shape.MatchString(candidate) {
		return "", false
	}
	return candidate, true
}

type PhoneValidator struct {
}

func NewPhoneValidator() *PhoneValidator {
	return &PhoneValidator{}
}

type ValidatePhoneInput struct {
	PhoneCountryUniqueID string
	PhoneNumber          string
	PhoneNumberVerified  bool
}

func (val *PhoneValidator) ValidatePhone(input *ValidatePhoneInput) error {
	// i18n surface: C — admin/account API.
	var phoneCountry phonecountries.PhoneCountry
	if len(input.PhoneCountryUniqueID) > 0 {
		var found bool
		phoneCountry, found = phonecountries.ByUniqueID(input.PhoneCountryUniqueID)
		if !found {
			return i18n.NewLocalizedError(i18n.ErrCodePhoneCountryInvalid, nil)
		}

		if len(input.PhoneNumber) == 0 {
			return i18n.NewLocalizedError(i18n.ErrCodePhoneNumberRequired, nil)
		}
	}

	if len(input.PhoneNumber) > 0 {
		if !phoneNumberShape.MatchString(input.PhoneNumber) {
			return i18n.NewLocalizedError(i18n.ErrCodePhoneInvalidFormat, nil)
		}

		if len(input.PhoneCountryUniqueID) == 0 {
			return i18n.NewLocalizedError(i18n.ErrCodePhoneCountryRequired, nil)
		}

		if _, ok := FormatE164(phoneCountry.CallingCode, input.PhoneNumber); !ok {
			digits := len(strings.TrimPrefix(phoneCountry.CallingCode, "+")) +
				len(phoneSeparatorReplacer.Replace(input.PhoneNumber))
			if digits > MaxE164Digits {
				return i18n.NewLocalizedError(i18n.ErrCodePhoneTooManyDigits, map[string]any{
					"callingCode": phoneCountry.CallingCode,
					"digits":      digits,
					"max":         MaxE164Digits,
				})
			}
			return i18n.NewLocalizedError(i18n.ErrCodePhoneInvalidFormat, nil)
		}
	}

	return nil
}
