package accountvalidation

import (
	"errors"
	"strings"
	"testing"

	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/phonecountries"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The two longest sentences validator.phone.* renders, transcribed from
// src/core/i18n/catalogs/active.en.toml; the shorter ones sit on their rows.
// Asserting the code alone cannot tell a correct sentence from one that
// describes a different rule (#230).
const (
	phoneNumberRequiredMessage = "Enter the phone number. To remove it, set the country to Not set."

	phoneInvalidFormatMessage = "Please enter a valid number. Phone numbers can contain only digits, and " +
		"may include single spaces or hyphens as separators."
)

func TestValidatePhone(t *testing.T) {
	validator := NewPhoneValidator()

	tests := []struct {
		name            string
		input           ValidatePhoneInput
		expectedCode    string
		expectedArgs    map[string]any
		expectedMessage string
	}{
		{
			name: "Valid phone number",
			input: ValidatePhoneInput{
				PhoneCountryUniqueID: "USA_0",
				PhoneNumber:          "123-456-7890",
			},
		},
		{
			name: "Portugal 15-digit international total passes",
			input: ValidatePhoneInput{
				PhoneCountryUniqueID: "PRT_0",
				PhoneNumber:          "912 345 678 912",
			},
		},
		{
			name: "Portugal 16-digit total refused for E.164",
			input: ValidatePhoneInput{
				PhoneCountryUniqueID: "PRT_0",
				PhoneNumber:          "9123 4567 89123",
			},
			expectedCode:    i18n.ErrCodePhoneTooManyDigits,
			expectedArgs:    map[string]any{"callingCode": "+351", "digits": 16, "max": 15},
			expectedMessage: "With +351, this number has 16 digits; an international number has at most 15. Check it's entered as dialled from another country.",
		},
		{
			name: "Niue four-digit number accepted",
			input: ValidatePhoneInput{
				PhoneCountryUniqueID: "NIU_0",
				PhoneNumber:          "4123",
			},
		},
		{
			name: "Niue sequential four-digit number accepted",
			input: ValidatePhoneInput{
				PhoneCountryUniqueID: "NIU_0",
				PhoneNumber:          "4567",
			},
		},
		{
			name: "Niue repeated four-digit number accepted",
			input: ValidatePhoneInput{
				PhoneCountryUniqueID: "NIU_0",
				PhoneNumber:          "4444",
			},
		},
		{
			name: "Leading zero kept and accepted",
			input: ValidatePhoneInput{
				PhoneCountryUniqueID: "GBR_0",
				PhoneNumber:          "07911 123456",
			},
		},
		{
			name: "Empty phone clears cleanly",
			input: ValidatePhoneInput{
				PhoneCountryUniqueID: "",
				PhoneNumber:          "",
			},
		},
		{
			name: "Invalid phone country",
			input: ValidatePhoneInput{
				PhoneCountryUniqueID: "INVALID",
				PhoneNumber:          "123-456-7890",
			},
			expectedCode:    i18n.ErrCodePhoneCountryInvalid,
			expectedMessage: "Phone country is invalid.",
		},
		{
			name: "Missing phone number",
			input: ValidatePhoneInput{
				PhoneCountryUniqueID: "USA_0",
				PhoneNumber:          "",
			},
			expectedCode:    i18n.ErrCodePhoneNumberRequired,
			expectedMessage: phoneNumberRequiredMessage,
		},
		{
			name: "Invalid characters in phone number",
			input: ValidatePhoneInput{
				PhoneCountryUniqueID: "USA_0",
				PhoneNumber:          "123-456-7890a",
			},
			expectedCode:    i18n.ErrCodePhoneInvalidFormat,
			expectedMessage: phoneInvalidFormatMessage,
		},
		{
			name: "Phone number over 30 digits refused with E.164 digit limit",
			input: ValidatePhoneInput{
				PhoneCountryUniqueID: "USA_0",
				PhoneNumber:          "123456789012345678901234567890123",
			},
			expectedCode:    i18n.ErrCodePhoneTooManyDigits,
			expectedArgs:    map[string]any{"callingCode": "+1", "digits": 34, "max": 15},
			expectedMessage: "With +1, this number has 34 digits; an international number has at most 15. Check it's entered as dialled from another country.",
		},
		{
			name: "Missing country for phone number",
			input: ValidatePhoneInput{
				PhoneCountryUniqueID: "",
				PhoneNumber:          "123-456-7890",
			},
			expectedCode:    i18n.ErrCodePhoneCountryRequired,
			expectedMessage: "You must select a country for your phone number.",
		},
		{
			name: "Missing country for over-long phone number refuses country first",
			input: ValidatePhoneInput{
				PhoneCountryUniqueID: "",
				PhoneNumber:          "1234567890123456789012345678901",
			},
			expectedCode:    i18n.ErrCodePhoneCountryRequired,
			expectedMessage: "You must select a country for your phone number.",
		},
		// Decision 3 of #275: the digits-and-separators pattern is the only guard
		// against markup in a phone number once nothing sanitizes.
		{
			name: "Pins decision 3 of #275 - no less-than",
			input: ValidatePhoneInput{
				PhoneCountryUniqueID: "USA_0",
				PhoneNumber:          "123<456",
			},
			expectedCode:    i18n.ErrCodePhoneInvalidFormat,
			expectedMessage: phoneInvalidFormatMessage,
		},
		{
			name: "Pins decision 3 of #275 - no greater-than",
			input: ValidatePhoneInput{
				PhoneCountryUniqueID: "USA_0",
				PhoneNumber:          "123>456",
			},
			expectedCode:    i18n.ErrCodePhoneInvalidFormat,
			expectedMessage: phoneInvalidFormatMessage,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validator.ValidatePhone(&tt.input)
			if tt.expectedCode == "" {
				assert.NoError(t, err)
			} else {
				require.Error(t, err)
				var locErr *i18n.LocalizedError
				ok := errors.As(err, &locErr)
				assert.True(t, ok, "expected *i18n.LocalizedError, got %T", err)
				if ok {
					assert.Equal(t, tt.expectedCode, locErr.Code)
					assert.Equal(t, tt.expectedMessage, locErr.EnglishFallback())
					if tt.expectedArgs != nil {
						assert.Equal(t, tt.expectedArgs, locErr.Args)
					}
				}
			}
		})
	}
}

// TestValidatePhone_EveryCountryBoundaryFitsColumnAndEnforcesE164 pins the
// replacement bound for the removed 30-character cap over every entry in
// phonecountries: for each calling code, the longest number the rule accepts
// (15 minus the calling code's digits, with a separator between every two
// digits) passes and is at most 27 characters (under the VARCHAR/NVARCHAR(32)
// column width), and one digit more is refused with ErrCodePhoneTooManyDigits.
func TestValidatePhone_EveryCountryBoundaryFitsColumnAndEnforcesE164(t *testing.T) {
	validator := NewPhoneValidator()
	all := phonecountries.All()
	require.NotEmpty(t, all)

	for _, pc := range all {
		codeDigits := strings.TrimPrefix(pc.CallingCode, "+")
		require.NotEmptyf(t, codeDigits, "%s calling code %q must carry digits", pc.UniqueID, pc.CallingCode)
		require.Truef(t, strings.HasPrefix(pc.CallingCode, "+"), "%s calling code %q must start with +", pc.UniqueID, pc.CallingCode)

		maxLocalDigits := MaxE164Digits - len(codeDigits)
		require.Positivef(t, maxLocalDigits, "%s calling code %q leaves no local digits", pc.UniqueID, pc.CallingCode)

		// Alternating digit and space produces the longest string phoneNumberShape accepts.
		maxFormatted := strings.Join(strings.Split(strings.Repeat("9", maxLocalDigits), ""), " ")
		assert.LessOrEqualf(t, len(maxFormatted), 27, "%s max formatted length must fit well inside VARCHAR(32)", pc.UniqueID)

		err := validator.ValidatePhone(&ValidatePhoneInput{
			PhoneCountryUniqueID: pc.UniqueID,
			PhoneNumber:          maxFormatted,
		})
		require.NoErrorf(t, err, "%s with %d total digits should pass", pc.UniqueID, MaxE164Digits)

		tooLong := strings.Repeat("9", maxLocalDigits+1)
		err = validator.ValidatePhone(&ValidatePhoneInput{
			PhoneCountryUniqueID: pc.UniqueID,
			PhoneNumber:          tooLong,
		})
		require.Errorf(t, err, "%s with %d total digits should be refused", pc.UniqueID, MaxE164Digits+1)
		var locErr *i18n.LocalizedError
		require.ErrorAs(t, err, &locErr)
		assert.Equal(t, i18n.ErrCodePhoneTooManyDigits, locErr.Code)
		assert.Equal(t, map[string]any{
			"callingCode": pc.CallingCode,
			"digits":      MaxE164Digits + 1,
			"max":         MaxE164Digits,
		}, locErr.Args)
	}
}
