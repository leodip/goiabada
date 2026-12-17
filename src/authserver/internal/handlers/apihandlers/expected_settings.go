package apihandlers

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/leodip/goiabada/authserver/internal/apiresponse"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
)

type strictJSONField struct {
	key string
	raw json.RawMessage
}

type strictJSONObject struct {
	fields []strictJSONField
}

type expectedFieldError struct {
	fieldPointer string
	message      string
}

func writeExpectedFieldError(w http.ResponseWriter, err *expectedFieldError) {
	apiresponse.WriteErrorAt(w, err.message, "VALIDATION_ERROR", err.fieldPointer, http.StatusBadRequest)
}

func jsonPointer(tokens ...string) string {
	var b strings.Builder
	for _, token := range tokens {
		b.WriteByte('/')
		b.WriteString(strings.ReplaceAll(strings.ReplaceAll(token, "~", "~0"), "/", "~1"))
	}
	return b.String()
}

// parseStrictJSONObject parses raw as a single JSON object, preserving every key-value pair in
// wire order (including duplicates and case variants) and rejecting non-objects, syntax errors, and
// trailing tokens (RFC 8259 §4).
func parseStrictJSONObject(raw []byte) (*strictJSONObject, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return nil, errs.Wrap(err, "invalid JSON body")
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, errs.New("request body must be a JSON object")
	}

	var fields []strictJSONField
	for dec.More() {
		keyTok, keyErr := dec.Token()
		if keyErr != nil {
			return nil, errs.Wrap(keyErr, "invalid JSON object key")
		}
		key, keyOK := keyTok.(string)
		if !keyOK {
			return nil, errs.New("JSON object key must be a string")
		}
		var val json.RawMessage
		if valErr := dec.Decode(&val); valErr != nil {
			return nil, errs.Wrap(valErr, "invalid JSON object value")
		}
		fields = append(fields, strictJSONField{key: key, raw: val})
	}

	endTok, err := dec.Token()
	if err != nil {
		return nil, errs.Wrap(err, "invalid JSON object end")
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
		return nil, errs.New("expected end of JSON object")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errs.New("unexpected trailing JSON data")
	}

	return &strictJSONObject{fields: fields}, nil
}

// decodeStrictJSONBody reads r.Body once, validates it as a single JSON object preserving every
// key occurrence, and unmarshals desired fields into dst. Callers that strictly validate
// expectedSettings shadow that field with json.RawMessage on dst so wrong types inside
// expectedSettings surface as 400 VALIDATION_ERROR rather than INVALID_REQUEST_BODY (#1202
// decision 6).
func decodeStrictJSONBody(r *http.Request, dst any) (*strictJSONObject, error) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, errs.Wrap(err, "unable to read request body")
	}
	obj, err := parseStrictJSONObject(body)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(body, dst); err != nil {
		return nil, errs.Wrap(err, "invalid request body")
	}
	return obj, nil
}

func (o *strictJSONObject) rawKeyMap() map[string]json.RawMessage {
	keys := make(map[string]json.RawMessage, len(o.fields))
	for _, f := range o.fields {
		keys[f.key] = f.raw
	}
	return keys
}

func parseStrictJSONBool(raw json.RawMessage) (bool, bool) {
	switch string(bytes.TrimSpace(raw)) {
	case "true":
		return true, true
	case "false":
		return false, true
	default:
		return false, false
	}
}

func (o *strictJSONObject) lookupKey(exactName, displayPath, pointer string) (json.RawMessage, bool, *expectedFieldError) {
	var matched json.RawMessage
	exactCount := 0
	foldedCount := 0
	for _, f := range o.fields {
		if f.key == exactName {
			exactCount++
			matched = f.raw
		} else if strings.EqualFold(f.key, exactName) {
			foldedCount++
		}
	}
	if foldedCount > 0 {
		return nil, false, &expectedFieldError{
			fieldPointer: pointer,
			message:      fmt.Sprintf("%s must use the exact key name %s.", displayPath, exactName),
		}
	}
	if exactCount > 1 {
		return nil, false, &expectedFieldError{
			fieldPointer: pointer,
			message:      fmt.Sprintf("%s must not be repeated.", displayPath),
		}
	}
	if exactCount == 0 {
		return nil, false, nil
	}
	return matched, true, nil
}

type expectedSettingsObject struct {
	obj *strictJSONObject
}

func requireExpectedSettingsObject(root *strictJSONObject) (*expectedSettingsObject, *expectedFieldError) {
	const name = "expectedSettings"
	pointer := jsonPointer(name)
	raw, present, fieldErr := root.lookupKey(name, name, pointer)
	if fieldErr != nil {
		return nil, fieldErr
	}
	if !present {
		return nil, &expectedFieldError{
			fieldPointer: pointer,
			message:      "expectedSettings is required and must be a JSON object.",
		}
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, &expectedFieldError{
			fieldPointer: pointer,
			message:      "expectedSettings must be a JSON object.",
		}
	}
	nested, err := parseStrictJSONObject(trimmed)
	if err != nil {
		return nil, &expectedFieldError{
			fieldPointer: pointer,
			message:      "expectedSettings must be a JSON object.",
		}
	}
	return &expectedSettingsObject{obj: nested}, nil
}

func (e *expectedSettingsObject) requireString(name string) (string, *expectedFieldError) {
	displayPath := "expectedSettings." + name
	pointer := jsonPointer("expectedSettings", name)
	raw, present, fieldErr := e.obj.lookupKey(name, displayPath, pointer)
	if fieldErr != nil {
		return "", fieldErr
	}
	if !present {
		return "", &expectedFieldError{
			fieldPointer: pointer,
			message:      fmt.Sprintf("%s is required and must be a string.", displayPath),
		}
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '"' {
		return "", &expectedFieldError{
			fieldPointer: pointer,
			message:      fmt.Sprintf("%s must be a string.", displayPath),
		}
	}
	var value string
	if err := json.Unmarshal(trimmed, &value); err != nil {
		return "", &expectedFieldError{
			fieldPointer: pointer,
			message:      fmt.Sprintf("%s must be a string.", displayPath),
		}
	}
	return value, nil
}

func (e *expectedSettingsObject) requireBool(name string) (bool, *expectedFieldError) {
	displayPath := "expectedSettings." + name
	pointer := jsonPointer("expectedSettings", name)
	raw, present, fieldErr := e.obj.lookupKey(name, displayPath, pointer)
	if fieldErr != nil {
		return false, fieldErr
	}
	if !present {
		return false, &expectedFieldError{
			fieldPointer: pointer,
			message:      fmt.Sprintf("%s is required and must be a boolean.", displayPath),
		}
	}
	value, ok := parseStrictJSONBool(raw)
	if !ok {
		return false, &expectedFieldError{
			fieldPointer: pointer,
			message:      fmt.Sprintf("%s must be a boolean.", displayPath),
		}
	}
	return value, nil
}

func (e *expectedSettingsObject) rejectUnknownKeys(allowed map[string]struct{}) *expectedFieldError {
	for _, f := range e.obj.fields {
		if _, ok := allowed[f.key]; !ok {
			return &expectedFieldError{
				fieldPointer: jsonPointer("expectedSettings", f.key),
				message:      "expectedSettings contains an unsupported field.",
			}
		}
	}
	return nil
}

var expectedGroupSettingsKeys = map[string]struct{}{
	"groupIdentifier":      {},
	"description":          {},
	"includeInIdToken":     {},
	"includeInAccessToken": {},
}

func parseExpectedGroupSettings(root *strictJSONObject) (api.ExpectedGroupSettings, *expectedFieldError) {
	expObj, fieldErr := requireExpectedSettingsObject(root)
	if fieldErr != nil {
		return api.ExpectedGroupSettings{}, fieldErr
	}
	groupIdentifier, fieldErr := expObj.requireString("groupIdentifier")
	if fieldErr != nil {
		return api.ExpectedGroupSettings{}, fieldErr
	}
	description, fieldErr := expObj.requireString("description")
	if fieldErr != nil {
		return api.ExpectedGroupSettings{}, fieldErr
	}
	includeInIDToken, fieldErr := expObj.requireBool("includeInIdToken")
	if fieldErr != nil {
		return api.ExpectedGroupSettings{}, fieldErr
	}
	includeInAccessToken, fieldErr := expObj.requireBool("includeInAccessToken")
	if fieldErr != nil {
		return api.ExpectedGroupSettings{}, fieldErr
	}
	if fieldErr := expObj.rejectUnknownKeys(expectedGroupSettingsKeys); fieldErr != nil {
		return api.ExpectedGroupSettings{}, fieldErr
	}
	return api.ExpectedGroupSettings{
		GroupIdentifier:      groupIdentifier,
		Description:          description,
		IncludeInIDToken:     includeInIDToken,
		IncludeInAccessToken: includeInAccessToken,
	}, nil
}

var expectedResourceSettingsKeys = map[string]struct{}{
	"resourceIdentifier": {},
	"description":        {},
}

func parseExpectedResourceSettings(root *strictJSONObject) (api.ExpectedResourceSettings, *expectedFieldError) {
	expObj, fieldErr := requireExpectedSettingsObject(root)
	if fieldErr != nil {
		return api.ExpectedResourceSettings{}, fieldErr
	}
	resourceIdentifier, fieldErr := expObj.requireString("resourceIdentifier")
	if fieldErr != nil {
		return api.ExpectedResourceSettings{}, fieldErr
	}
	description, fieldErr := expObj.requireString("description")
	if fieldErr != nil {
		return api.ExpectedResourceSettings{}, fieldErr
	}
	if fieldErr := expObj.rejectUnknownKeys(expectedResourceSettingsKeys); fieldErr != nil {
		return api.ExpectedResourceSettings{}, fieldErr
	}
	return api.ExpectedResourceSettings{
		ResourceIdentifier: resourceIdentifier,
		Description:        description,
	}, nil
}

var expectedClientSettingsKeys = map[string]struct{}{
	"clientIdentifier":         {},
	"description":              {},
	"websiteUrl":               {},
	"privacyPolicyUrl":         {},
	"termsOfServiceUrl":        {},
	"displayName":              {},
	"enabled":                  {},
	"consentRequired":          {},
	"rememberConsent":          {},
	"showLogo":                 {},
	"showDisplayName":          {},
	"showDescription":          {},
	"showWebsiteUrl":           {},
	"defaultAcrLevel":          {},
	"allowRememberedBrowser":   {},
	"disabledSignInMethods":    {},
	"isPublic":                 {},
	"authorizationCodeEnabled": {},
}

func parseExpectedClientSettings(root *strictJSONObject, replacingMethods bool) (api.ExpectedClientSettings, *expectedFieldError) {
	expObj, fieldErr := requireExpectedSettingsObject(root)
	if fieldErr != nil {
		return api.ExpectedClientSettings{}, fieldErr
	}
	clientIdentifier, fieldErr := expObj.requireString("clientIdentifier")
	if fieldErr != nil {
		return api.ExpectedClientSettings{}, fieldErr
	}
	description, fieldErr := expObj.requireString("description")
	if fieldErr != nil {
		return api.ExpectedClientSettings{}, fieldErr
	}
	websiteURL, fieldErr := expObj.requireString("websiteUrl")
	if fieldErr != nil {
		return api.ExpectedClientSettings{}, fieldErr
	}
	privacyPolicyURL, fieldErr := expObj.requireString("privacyPolicyUrl")
	if fieldErr != nil {
		return api.ExpectedClientSettings{}, fieldErr
	}
	termsOfServiceURL, fieldErr := expObj.requireString("termsOfServiceUrl")
	if fieldErr != nil {
		return api.ExpectedClientSettings{}, fieldErr
	}
	displayName, fieldErr := expObj.requireString("displayName")
	if fieldErr != nil {
		return api.ExpectedClientSettings{}, fieldErr
	}
	enabled, fieldErr := expObj.requireBool("enabled")
	if fieldErr != nil {
		return api.ExpectedClientSettings{}, fieldErr
	}
	consentRequired, fieldErr := expObj.requireBool("consentRequired")
	if fieldErr != nil {
		return api.ExpectedClientSettings{}, fieldErr
	}
	rememberConsent, fieldErr := expObj.requireBool("rememberConsent")
	if fieldErr != nil {
		return api.ExpectedClientSettings{}, fieldErr
	}
	showLogo, fieldErr := expObj.requireBool("showLogo")
	if fieldErr != nil {
		return api.ExpectedClientSettings{}, fieldErr
	}
	showDisplayName, fieldErr := expObj.requireBool("showDisplayName")
	if fieldErr != nil {
		return api.ExpectedClientSettings{}, fieldErr
	}
	showDescription, fieldErr := expObj.requireBool("showDescription")
	if fieldErr != nil {
		return api.ExpectedClientSettings{}, fieldErr
	}
	showWebsiteURL, fieldErr := expObj.requireBool("showWebsiteUrl")
	if fieldErr != nil {
		return api.ExpectedClientSettings{}, fieldErr
	}
	defaultACRLevel, fieldErr := expObj.requireString("defaultAcrLevel")
	if fieldErr != nil {
		return api.ExpectedClientSettings{}, fieldErr
	}
	allowRememberedBrowser, fieldErr := expObj.requireBool("allowRememberedBrowser")
	if fieldErr != nil {
		return api.ExpectedClientSettings{}, fieldErr
	}
	raw, present, fieldErr := expObj.obj.lookupKey("disabledSignInMethods", "expectedSettings.disabledSignInMethods", "/expectedSettings/disabledSignInMethods")
	if fieldErr != nil {
		return api.ExpectedClientSettings{}, fieldErr
	}
	// Older callers omit both lists. Expect the migration default so the
	// locked comparison still detects any exclusions added since their read.
	disabled := []string{}
	if !present && replacingMethods {
		return api.ExpectedClientSettings{}, &expectedFieldError{fieldPointer: "/expectedSettings/disabledSignInMethods", message: "expectedSettings.disabledSignInMethods is required when replacing disabledSignInMethods."}
	}
	if present && (json.Unmarshal(raw, &disabled) != nil || disabled == nil || slices.Contains(disabled, "")) {
		return api.ExpectedClientSettings{}, &expectedFieldError{fieldPointer: "/expectedSettings/disabledSignInMethods", message: "expectedSettings.disabledSignInMethods must be an array of method IDs."}
	}
	isPublic, fieldErr := expObj.requireBool("isPublic")
	if fieldErr != nil {
		return api.ExpectedClientSettings{}, fieldErr
	}
	authorizationCodeEnabled, fieldErr := expObj.requireBool("authorizationCodeEnabled")
	if fieldErr != nil {
		return api.ExpectedClientSettings{}, fieldErr
	}
	if fieldErr := expObj.rejectUnknownKeys(expectedClientSettingsKeys); fieldErr != nil {
		return api.ExpectedClientSettings{}, fieldErr
	}
	return api.ExpectedClientSettings{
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
	}, nil
}

type roleTokenSwitchUpdates struct {
	replaceID      bool
	desiredID      bool
	expectedID     bool
	replaceAccess  bool
	desiredAccess  bool
	expectedAccess bool
}

func parseRoleTokenSwitchPair(
	root *strictJSONObject,
	desiredName, expectedName string,
) (replace, desired, expected bool, fieldErr *expectedFieldError) {
	desiredPointer := jsonPointer(desiredName)
	desiredRaw, hasDesired, fieldErr := root.lookupKey(desiredName, desiredName, desiredPointer)
	if fieldErr != nil {
		return false, false, false, fieldErr
	}
	expectedPointer := jsonPointer(expectedName)
	expectedRaw, hasExpected, fieldErr := root.lookupKey(expectedName, expectedName, expectedPointer)
	if fieldErr != nil {
		return false, false, false, fieldErr
	}
	if !hasDesired && !hasExpected {
		return false, false, false, nil
	}
	if hasDesired {
		var ok bool
		desired, ok = parseStrictJSONBool(desiredRaw)
		if !ok {
			return false, false, false, &expectedFieldError{
				fieldPointer: desiredPointer,
				message:      fmt.Sprintf("%s must be a boolean.", desiredName),
			}
		}
	}
	if hasExpected {
		var ok bool
		expected, ok = parseStrictJSONBool(expectedRaw)
		if !ok {
			return false, false, false, &expectedFieldError{
				fieldPointer: expectedPointer,
				message:      fmt.Sprintf("%s must be a boolean.", expectedName),
			}
		}
	}
	if !hasDesired {
		return false, false, false, &expectedFieldError{
			fieldPointer: desiredPointer,
			message:      fmt.Sprintf("%s is required when %s is provided and must be a boolean.", desiredName, expectedName),
		}
	}
	if !hasExpected {
		return false, false, false, &expectedFieldError{
			fieldPointer: expectedPointer,
			message:      fmt.Sprintf("%s is required when updating %s and must be a boolean.", expectedName, desiredName),
		}
	}
	return true, desired, expected, nil
}

func parseRoleTokenSwitchUpdates(root *strictJSONObject) (roleTokenSwitchUpdates, *expectedFieldError) {
	replaceID, desiredID, expectedID, fieldErr := parseRoleTokenSwitchPair(root, "includeInIdToken", "expectedIncludeInIdToken")
	if fieldErr != nil {
		return roleTokenSwitchUpdates{}, fieldErr
	}
	replaceAccess, desiredAccess, expectedAccess, fieldErr := parseRoleTokenSwitchPair(root, "includeInAccessToken", "expectedIncludeInAccessToken")
	if fieldErr != nil {
		return roleTokenSwitchUpdates{}, fieldErr
	}
	return roleTokenSwitchUpdates{
		replaceID:      replaceID,
		desiredID:      desiredID,
		expectedID:     expectedID,
		replaceAccess:  replaceAccess,
		desiredAccess:  desiredAccess,
		expectedAccess: expectedAccess,
	}, nil
}
