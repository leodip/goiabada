package accountvalidation

import (
	"strings"
	"testing"

	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ValidateNoAngleBrackets is the error half of a rule core still owns: it asks
// inputvalidation.ContainsAngleBrackets and turns a true into a localized refusal.
// The exhaustive table for the two characters is core's, beside the predicate;
// what is tested here is the wrapping (#385 decision 17).
func TestValidateNoAngleBrackets_AcceptsAValueWithoutThem(t *testing.T) {
	testCases := []string{"", "Acme Corporation", "Tom & Jerry", "&lt;", "東京"}

	for _, value := range testCases {
		t.Run(value, func(t *testing.T) {
			assert.NoError(t, ValidateNoAngleBrackets(value, i18n.ErrCodeDescriptionAngleBrackets))
		})
	}
}

func TestValidateNoAngleBrackets_RefusesAValueHoldingThem(t *testing.T) {
	testCases := []struct {
		name  string
		value string
	}{
		{"a lone less-than", "<"},
		{"a lone greater-than", ">"},
		{"greater-than used as arithmetic", "x > y"},
		{"an allowlisted tag the old sanitizer let through", "<b>x</b>"},
		{"a script tag", "<script>alert(1)</script>"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateNoAngleBrackets(tc.value, i18n.ErrCodeDescriptionAngleBrackets)

			assertLocalizedError(t, err, i18n.ErrCodeDescriptionAngleBrackets,
				"The description cannot contain the characters < or >.")
		})
	}
}

// The caller chooses the error code so the localized message names the right
// field. ValidateNoAngleBrackets must return whichever code it was given, and
// each code must name its own field: the seven sentences differ only in the
// noun, so a catalog entry copied from its neighbour and left unedited is the
// mistake this table exists to catch. The messages are transcribed from
// src/core/i18n/catalogs/active.en.toml (#230).
func TestValidateNoAngleBrackets_ReturnsTheCallerSuppliedCode(t *testing.T) {
	testCases := []struct {
		code    string
		message string
	}{
		{i18n.ErrCodeDescriptionAngleBrackets, "The description cannot contain the characters < or >."},
		{i18n.ErrCodeDisplayNameAngleBrackets, "The display name cannot contain the characters < or >."},
		{i18n.ErrCodeAttributeValueAngleBrackets, "The attribute value cannot contain the characters < or >."},
		{i18n.ErrCodeAddressAngleBrackets, "Address fields cannot contain the characters < or >."},
		{i18n.ErrCodeSettingsAppNameAngleBrackets, "The app name cannot contain the characters < or >."},
		{i18n.ErrCodeSettingsIssuerAngleBrackets, "The issuer cannot contain the characters < or >."},
		{i18n.ErrCodeSettingsSMTPFromNameAngleBrackets, "The sender name cannot contain the characters < or >."},
	}

	for _, tc := range testCases {
		t.Run(tc.code, func(t *testing.T) {
			err := ValidateNoAngleBrackets("<b>x</b>", tc.code)

			assertLocalizedError(t, err, tc.code, tc.message)
		})
	}
}

func TestValidateAppName(t *testing.T) {
	t.Run("accepts trimmed names up to 30 UTF-16 code units", func(t *testing.T) {
		cases := []struct {
			name string
			in   string
			want string
		}{
			{"plain name", "Goiabada", "Goiabada"},
			{"leading and trailing whitespace trimmed", "  Goiabada Auth  ", "Goiabada Auth"},
			{"exactly 30 ASCII characters", strings.Repeat("a", 30), strings.Repeat("a", 30)},
			{"30 characters padded with spaces", "  " + strings.Repeat("a", 30) + "  ", strings.Repeat("a", 30)},
			{"15 astral characters equals 30 UTF-16 code units", strings.Repeat("😀", 15), strings.Repeat("😀", 15)},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got, err := ValidateAppName(tc.in)
				require.NoError(t, err)
				assert.Equal(t, tc.want, got)
			})
		}
	})

	t.Run("refuses empty, overlong, or angle-bracket names", func(t *testing.T) {
		cases := []struct {
			name        string
			in          string
			wantCode    string
			wantMessage string
		}{
			{"empty", "", i18n.ErrCodeSettingsGeneralAppNameRequired, "App name is required."},
			{"whitespace only", "   \t\n  ", i18n.ErrCodeSettingsGeneralAppNameRequired, "App name is required."},
			{"31 ASCII characters", strings.Repeat("a", 31), i18n.ErrCodeSettingsGeneralAppNameTooLong, "App name is too long. The maximum length is 30 characters."},
			{"16 astral characters exceeds 30 UTF-16 code units", strings.Repeat("😀", 16), i18n.ErrCodeSettingsGeneralAppNameTooLong, "App name is too long. The maximum length is 30 characters."},
			{"angle bracket", "My <App>", i18n.ErrCodeSettingsAppNameAngleBrackets, "The app name cannot contain the characters < or >."},
			{"overlong with angle bracket reports too long first", strings.Repeat("<", 31), i18n.ErrCodeSettingsGeneralAppNameTooLong, "App name is too long. The maximum length is 30 characters."},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got, err := ValidateAppName(tc.in)
				assert.Empty(t, got)
				assertLocalizedError(t, err, tc.wantCode, tc.wantMessage)
			})
		}
	})
}
