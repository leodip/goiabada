package render

import (
	"encoding/base64"
	"testing"

	"github.com/leodip/goiabada/core/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExpectedGroupSettingsCodec_RoundTripAndStrictRejection(t *testing.T) {
	t.Run("round trips empty, false, CR/LF/mixed endings and non-ASCII text verbatim", func(t *testing.T) {
		cases := []api.ExpectedGroupSettings{
			{
				GroupIdentifier:      "empty-group",
				Description:          "",
				IncludeInIDToken:     false,
				IncludeInAccessToken: false,
			},
			{
				GroupIdentifier:      "sales-team",
				Description:          "\n  Sales\r\nSupport\rOps — 日本語 & العربية 🚀 <b>raw</b>  \n",
				IncludeInIDToken:     true,
				IncludeInAccessToken: false,
			},
		}
		for _, want := range cases {
			encoded, err := EncodeExpectedSettings(want)
			require.NoError(t, err)
			assert.NotContains(t, encoded, "=")
			assert.NotContains(t, encoded, "+")
			assert.NotContains(t, encoded, "/")

			got, ok := DecodeExpectedGroupSettings([]string{encoded})
			require.True(t, ok)
			assert.Equal(t, want, got)
		}
	})

	t.Run("rejects malformed encoding, invalid UTF-8, bad shapes and duplicate fields", func(t *testing.T) {
		validJSON := `{"groupIdentifier":"sales","description":"Sales!","includeInIdToken":true,"includeInAccessToken":false}`
		validEncoded := base64.RawURLEncoding.EncodeToString([]byte(validJSON))
		paddedEncoded := base64.URLEncoding.EncodeToString([]byte(validJSON))
		require.Contains(t, paddedEncoded, "=", "fixture must have padding to test rejection")

		cases := []struct {
			name   string
			values []string
		}{
			{"missing", nil},
			{"empty slice", []string{}},
			{"empty string", []string{""}},
			{"repeated form values", []string{validEncoded, validEncoded}},
			{"padded base64url", []string{paddedEncoded}},
			{"standard base64 with + or /", []string{base64.RawStdEncoding.EncodeToString([]byte(`{"groupIdentifier":">>>???"}`))}},
			{"embedded newline whitespace", []string{validEncoded[:10] + "\n" + validEncoded[10:]}},
			{"embedded CR whitespace", []string{validEncoded[:10] + "\r" + validEncoded[10:]}},
			{"non-canonical trailing pad bits", []string{"e30"}}, // "{}" is "e30"; flip trailing pad bits below
			{"invalid UTF-8 bytes", []string{base64.RawURLEncoding.EncodeToString([]byte{0xff, 0xfe, 0xfd})}},
			{"malformed JSON", []string{base64.RawURLEncoding.EncodeToString([]byte(`{"groupIdentifier":`))}},
			{"JSON null", []string{base64.RawURLEncoding.EncodeToString([]byte(`null`))}},
			{"JSON array", []string{base64.RawURLEncoding.EncodeToString([]byte(`[]`))}},
			{"trailing JSON", []string{base64.RawURLEncoding.EncodeToString([]byte(validJSON + `{}`))}},
			{"missing field", []string{base64.RawURLEncoding.EncodeToString([]byte(`{"groupIdentifier":"sales","includeInIdToken":true,"includeInAccessToken":false}`))}},
			{"extra field", []string{base64.RawURLEncoding.EncodeToString([]byte(`{"groupIdentifier":"sales","description":"Sales","includeInIdToken":true,"includeInAccessToken":false,"id":5}`))}},
			{"duplicate JSON key", []string{base64.RawURLEncoding.EncodeToString([]byte(`{"groupIdentifier":"sales","description":"a","description":"b","includeInIdToken":true,"includeInAccessToken":false}`))}},
			{"wrong key casing", []string{base64.RawURLEncoding.EncodeToString([]byte(`{"GroupIdentifier":"sales","description":"Sales","includeInIdToken":true,"includeInAccessToken":false}`))}},
			{"null string field", []string{base64.RawURLEncoding.EncodeToString([]byte(`{"groupIdentifier":"sales","description":null,"includeInIdToken":true,"includeInAccessToken":false}`))}},
			{"wrong string type", []string{base64.RawURLEncoding.EncodeToString([]byte(`{"groupIdentifier":123,"description":"Sales","includeInIdToken":true,"includeInAccessToken":false}`))}},
			{"null bool field", []string{base64.RawURLEncoding.EncodeToString([]byte(`{"groupIdentifier":"sales","description":"Sales","includeInIdToken":null,"includeInAccessToken":false}`))}},
			{"wrong bool type", []string{base64.RawURLEncoding.EncodeToString([]byte(`{"groupIdentifier":"sales","description":"Sales","includeInIdToken":"true","includeInAccessToken":false}`))}},
		}

		// Ensure non-canonical trailing pad bit fixture actually exercises Strict() bit check:
		// "{" (0x7b) + "}" (0x7d) = 011110 110111 110100 -> canonical "e30"; setting low 2 bits gives "e33".
		cases[8].values = []string{"e33"}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, ok := DecodeExpectedGroupSettings(tc.values)
				assert.False(t, ok)
			})
		}
	})
}

func TestExpectedResourceSettingsCodec_RoundTripAndStrictRejection(t *testing.T) {
	t.Run("round trips empty, CR/LF/mixed endings and non-ASCII text verbatim", func(t *testing.T) {
		cases := []api.ExpectedResourceSettings{
			{
				ResourceIdentifier: "empty-resource",
				Description:        "",
			},
			{
				ResourceIdentifier: "orders-api",
				Description:        "\n  Orders\r\nBilling\rOps — 日本語 & العربية 🚀 <b>raw</b>  \n",
			},
		}
		for _, want := range cases {
			encoded, err := EncodeExpectedSettings(want)
			require.NoError(t, err)
			assert.NotContains(t, encoded, "=")
			assert.NotContains(t, encoded, "+")
			assert.NotContains(t, encoded, "/")

			got, ok := DecodeExpectedResourceSettings([]string{encoded})
			require.True(t, ok)
			assert.Equal(t, want, got)
		}
	})

	t.Run("rejects wrong shapes, duplicate keys, wrong casing, null and non-string values", func(t *testing.T) {
		validJSON := `{"resourceIdentifier":"orders-api","description":"Orders"}`
		validEncoded := base64.RawURLEncoding.EncodeToString([]byte(validJSON))
		cases := []struct {
			name   string
			values []string
		}{
			{"missing", nil},
			{"repeated", []string{validEncoded, validEncoded}},
			{"missing description", []string{base64.RawURLEncoding.EncodeToString([]byte(`{"resourceIdentifier":"orders-api"}`))}},
			{"missing resourceIdentifier", []string{base64.RawURLEncoding.EncodeToString([]byte(`{"description":"Orders"}`))}},
			{"extra field isSystemLevelResource", []string{base64.RawURLEncoding.EncodeToString([]byte(`{"resourceIdentifier":"orders-api","description":"Orders","isSystemLevelResource":false}`))}},
			{"duplicate key", []string{base64.RawURLEncoding.EncodeToString([]byte(`{"resourceIdentifier":"orders-api","description":"a","description":"b"}`))}},
			{"wrong key casing", []string{base64.RawURLEncoding.EncodeToString([]byte(`{"ResourceIdentifier":"orders-api","description":"Orders"}`))}},
			{"null description", []string{base64.RawURLEncoding.EncodeToString([]byte(`{"resourceIdentifier":"orders-api","description":null}`))}},
			{"wrong type resourceIdentifier", []string{base64.RawURLEncoding.EncodeToString([]byte(`{"resourceIdentifier":123,"description":"Orders"}`))}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, ok := DecodeExpectedResourceSettings(tc.values)
				assert.False(t, ok)
			})
		}
	})
}
