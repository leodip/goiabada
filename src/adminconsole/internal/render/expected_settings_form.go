package render

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"unicode/utf8"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
)

// EncodeExpectedSettings encodes a settings snapshot as canonical unpadded base64url of compact
// UTF-8 JSON (RFC 4648 §§3.2, 3.5 and 5), preserving CR, LF, empty strings and false booleans
// verbatim (#1202 decision 7).
func EncodeExpectedSettings(v any) (string, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return "", errs.Wrap(err, "unable to encode expectedSettings")
	}
	return base64.RawURLEncoding.EncodeToString(data), nil
}

// ExpectedSettingsJSON holds a strictly decoded JSON object from a posted expectedSettings form
// value, rejecting missing/repeated form fields, non-canonical base64url, invalid UTF-8, duplicate
// JSON keys, non-objects, and trailing tokens (#1202 decision 7).
type ExpectedSettingsJSON struct {
	fields map[string]json.RawMessage
}

// DecodeExpectedSettingsJSON strictly decodes exactly one posted expectedSettings form value.
func DecodeExpectedSettingsJSON(values []string) (*ExpectedSettingsJSON, bool) {
	if len(values) != 1 || values[0] == "" {
		return nil, false
	}
	raw := values[0]
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(raw)
	if err != nil {
		return nil, false
	}
	// Re-encoding rejects whitespace (including \r and \n ignored by encoding/base64), padding,
	// non-zero trailing pad bits, and any non-canonical base64url form (RFC 4648 §§3.2, 3.5 and 5).
	if base64.RawURLEncoding.EncodeToString(decoded) != raw {
		return nil, false
	}
	if !utf8.Valid(decoded) {
		return nil, false
	}

	dec := json.NewDecoder(bytes.NewReader(decoded))
	tok, err := dec.Token()
	if err != nil {
		return nil, false
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, false
	}

	fields := make(map[string]json.RawMessage)
	for dec.More() {
		keyTok, keyErr := dec.Token()
		if keyErr != nil {
			return nil, false
		}
		key, keyOK := keyTok.(string)
		if !keyOK {
			return nil, false
		}
		if _, exists := fields[key]; exists {
			return nil, false
		}
		var val json.RawMessage
		if valErr := dec.Decode(&val); valErr != nil {
			return nil, false
		}
		fields[key] = val
	}

	endTok, err := dec.Token()
	if err != nil {
		return nil, false
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	return &ExpectedSettingsJSON{fields: fields}, true
}

// String reads a required exact-key JSON string value (distinguishing "" from missing or null).
func (j *ExpectedSettingsJSON) String(key string) (string, bool) {
	raw, ok := j.fields[key]
	if !ok {
		return "", false
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '"' {
		return "", false
	}
	var out string
	if err := json.Unmarshal(trimmed, &out); err != nil {
		return "", false
	}
	return out, true
}

// Bool reads a required exact-key JSON boolean value (distinguishing false from missing or null).
func (j *ExpectedSettingsJSON) Bool(key string) (bool, bool) {
	raw, ok := j.fields[key]
	if !ok {
		return false, false
	}
	switch string(bytes.TrimSpace(raw)) {
	case "true":
		return true, true
	case "false":
		return false, true
	default:
		return false, false
	}
}

// NullablePositiveInt64 reads a required exact-key JSON field that is either null or a canonical
// positive base-10 integer (e.g., a client's optional brandId).
func (j *ExpectedSettingsJSON) NullablePositiveInt64(key string) (*int64, bool) {
	raw, ok := j.fields[key]
	if !ok {
		return nil, false
	}
	trimmed := bytes.TrimSpace(raw)
	if string(trimmed) == "null" {
		return nil, true
	}
	if len(trimmed) == 0 || trimmed[0] < '1' || trimmed[0] > '9' {
		return nil, false
	}
	for _, b := range trimmed {
		if b < '0' || b > '9' {
			return nil, false
		}
	}
	id, err := strconv.ParseInt(string(trimmed), 10, 64)
	if err != nil || id <= 0 {
		return nil, false
	}
	return &id, true
}

// HasExactFieldCount reports whether the decoded JSON object contained exactly n distinct keys.
func (j *ExpectedSettingsJSON) HasExactFieldCount(n int) bool {
	return len(j.fields) == n
}

// DecodeExpectedGroupSettings strictly decodes a posted group Settings expectedSettings value.
func DecodeExpectedGroupSettings(values []string) (api.ExpectedGroupSettings, bool) {
	obj, ok := DecodeExpectedSettingsJSON(values)
	if !ok || !obj.HasExactFieldCount(4) {
		return api.ExpectedGroupSettings{}, false
	}
	groupIdentifier, ok := obj.String("groupIdentifier")
	if !ok {
		return api.ExpectedGroupSettings{}, false
	}
	description, ok := obj.String("description")
	if !ok {
		return api.ExpectedGroupSettings{}, false
	}
	includeInIDToken, ok := obj.Bool("includeInIdToken")
	if !ok {
		return api.ExpectedGroupSettings{}, false
	}
	includeInAccessToken, ok := obj.Bool("includeInAccessToken")
	if !ok {
		return api.ExpectedGroupSettings{}, false
	}
	return api.ExpectedGroupSettings{
		GroupIdentifier:      groupIdentifier,
		Description:          description,
		IncludeInIDToken:     includeInIDToken,
		IncludeInAccessToken: includeInAccessToken,
	}, true
}

// DecodeExpectedResourceSettings strictly decodes a posted resource Settings expectedSettings value.
func DecodeExpectedResourceSettings(values []string) (api.ExpectedResourceSettings, bool) {
	obj, ok := DecodeExpectedSettingsJSON(values)
	if !ok || !obj.HasExactFieldCount(2) {
		return api.ExpectedResourceSettings{}, false
	}
	resourceIdentifier, ok := obj.String("resourceIdentifier")
	if !ok {
		return api.ExpectedResourceSettings{}, false
	}
	description, ok := obj.String("description")
	if !ok {
		return api.ExpectedResourceSettings{}, false
	}
	return api.ExpectedResourceSettings{
		ResourceIdentifier: resourceIdentifier,
		Description:        description,
	}, true
}

// ExpectedClientSettingsForm carries the client's page-load snapshot in the single hidden
// expectedSettings form field on Client Settings: the 18 fields sent to PUT /api/v1/admin/clients/{id}
// plus the console-only page-load administrativeScopesAllowed, trustedFirstParty and brandId
// choices used to tell deliberate sub-operation changes apart from concurrent updates without
// adding those fields to the main API expectation (#1202 decisions 5 and 7, #1278).
type ExpectedClientSettingsForm struct {
	api.ExpectedClientSettings
	AdministrativeScopesAllowed bool   `json:"administrativeScopesAllowed"`
	TrustedFirstParty           bool   `json:"trustedFirstParty"`
	BrandID                     *int64 `json:"brandId"`
}

// DecodeExpectedClientSettingsForm strictly decodes a posted client Settings expectedSettings value.
func DecodeExpectedClientSettingsForm(values []string) (ExpectedClientSettingsForm, bool) {
	obj, ok := DecodeExpectedSettingsJSON(values)
	if !ok || !obj.HasExactFieldCount(21) {
		return ExpectedClientSettingsForm{}, false
	}
	clientIdentifier, ok := obj.String("clientIdentifier")
	if !ok {
		return ExpectedClientSettingsForm{}, false
	}
	description, ok := obj.String("description")
	if !ok {
		return ExpectedClientSettingsForm{}, false
	}
	websiteURL, ok := obj.String("websiteUrl")
	if !ok {
		return ExpectedClientSettingsForm{}, false
	}
	privacyPolicyURL, ok := obj.String("privacyPolicyUrl")
	if !ok {
		return ExpectedClientSettingsForm{}, false
	}
	termsOfServiceURL, ok := obj.String("termsOfServiceUrl")
	if !ok {
		return ExpectedClientSettingsForm{}, false
	}
	displayName, ok := obj.String("displayName")
	if !ok {
		return ExpectedClientSettingsForm{}, false
	}
	enabled, ok := obj.Bool("enabled")
	if !ok {
		return ExpectedClientSettingsForm{}, false
	}
	consentRequired, ok := obj.Bool("consentRequired")
	if !ok {
		return ExpectedClientSettingsForm{}, false
	}
	rememberConsent, ok := obj.Bool("rememberConsent")
	if !ok {
		return ExpectedClientSettingsForm{}, false
	}
	showLogo, ok := obj.Bool("showLogo")
	if !ok {
		return ExpectedClientSettingsForm{}, false
	}
	showDisplayName, ok := obj.Bool("showDisplayName")
	if !ok {
		return ExpectedClientSettingsForm{}, false
	}
	showDescription, ok := obj.Bool("showDescription")
	if !ok {
		return ExpectedClientSettingsForm{}, false
	}
	showWebsiteURL, ok := obj.Bool("showWebsiteUrl")
	if !ok {
		return ExpectedClientSettingsForm{}, false
	}
	defaultACRLevel, ok := obj.String("defaultAcrLevel")
	if !ok {
		return ExpectedClientSettingsForm{}, false
	}
	var disabled []string
	if json.Unmarshal(obj.fields["disabledSignInMethods"], &disabled) != nil || disabled == nil || slices.Contains(disabled, "") {
		return ExpectedClientSettingsForm{}, false
	}
	allowRememberedBrowser, ok := obj.Bool("allowRememberedBrowser")
	if !ok {
		return ExpectedClientSettingsForm{}, false
	}
	isPublic, ok := obj.Bool("isPublic")
	if !ok {
		return ExpectedClientSettingsForm{}, false
	}
	authorizationCodeEnabled, ok := obj.Bool("authorizationCodeEnabled")
	if !ok {
		return ExpectedClientSettingsForm{}, false
	}
	administrativeScopesAllowed, ok := obj.Bool("administrativeScopesAllowed")
	if !ok {
		return ExpectedClientSettingsForm{}, false
	}
	trustedFirstParty, ok := obj.Bool("trustedFirstParty")
	if !ok {
		return ExpectedClientSettingsForm{}, false
	}
	brandID, ok := obj.NullablePositiveInt64("brandId")
	if !ok {
		return ExpectedClientSettingsForm{}, false
	}
	return ExpectedClientSettingsForm{
		ExpectedClientSettings: api.ExpectedClientSettings{
			ClientIdentifier:         clientIdentifier,
			Description:              description,
			WebsiteURL:               websiteURL,
			PrivacyPolicyURL:         privacyPolicyURL,
			TermsOfServiceURL:        termsOfServiceURL,
			DisplayName:              displayName,
			Enabled:                  enabled,
			ConsentRequired:          consentRequired,
			RememberConsent:          rememberConsent,
			ShowLogo:                 showLogo,
			ShowDisplayName:          showDisplayName,
			ShowDescription:          showDescription,
			ShowWebsiteURL:           showWebsiteURL,
			DefaultACRLevel:          defaultACRLevel,
			AllowRememberedBrowser:   allowRememberedBrowser,
			DisabledSignInMethods:    disabled,
			IsPublic:                 isPublic,
			AuthorizationCodeEnabled: authorizationCodeEnabled,
		},
		AdministrativeScopesAllowed: administrativeScopesAllowed,
		TrustedFirstParty:           trustedFirstParty,
		BrandID:                     brandID,
	}, true
}

// IsConcurrentUpdate reports whether the Admin API refused the write with 409 CONCURRENT_UPDATE.
func IsConcurrentUpdate(err error) bool {
	var apiErr *apiclient.APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusConflict && apiErr.Code == "CONCURRENT_UPDATE"
}

// StaleSettingsFormMessage returns the localized alert shown when a settings form arrives with
// missing, repeated, malformed, or pre-upgrade expectation fields (#1202 decision 7).
func StaleSettingsFormMessage(ctx context.Context) string {
	return i18n.T(ctx, "adminconsole.refusal.stale_settings_form")
}
