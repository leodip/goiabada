package adminresourcehandlers

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	handlersmocks "github.com/leodip/goiabada/adminconsole/internal/handlers/mocks"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/inputvalidation"
	"github.com/leodip/goiabada/core/oauth"
)

// The permission form asks this endpoint whether a value is acceptable before it saves, and the
// save goes to PUT /api/v1/admin/resources/{id}/permissions, which refuses angle brackets. The two
// therefore have to answer the same way, and before #275 they did not: the pre-check detected
// markup by sanitizing and comparing, so every tag on the sanitizer's allowlist passed here and was
// refused on save.
//
// Both dependencies are the real implementations rather than mocks. Neither reaches a database or
// a template: HTTPHelper only encodes JSON on these paths, and IdentifierValidator is a regex. A
// mocked IdentifierValidator in particular would prove nothing about the identifier case below,
// which is entirely about what the handler hands it.
func validatePermissionWire(t *testing.T, payload map[string]any) (ValidatePermissionResult, map[string]any) {
	t.Helper()

	body, err := json.Marshal(payload)
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodPost, "/admin/resources/validate-permission", bytes.NewReader(body))
	rec := httptest.NewRecorder()

	handler := HandleValidatePermissionPost(
		render.New(nil, nil),
		inputvalidation.NewIdentifierValidator(),
	)
	handler.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)

	var result ValidatePermissionResult
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &result))

	var raw map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &raw))
	return result, raw
}

func validatePermissionResponse(t *testing.T, identifier string, description string) ValidatePermissionResult {
	t.Helper()
	result, _ := validatePermissionWire(t, map[string]any{
		"permissionIdentifier": identifier,
		"description":          description,
	})
	return result
}

func TestValidatePermissionPost_DescriptionAngleBrackets(t *testing.T) {
	const htmlNotAllowed = "The description contains invalid characters, as we do not permit the use of HTML in the description."

	testCases := []struct {
		name        string
		description string
		valid       bool
	}{
		// The case the compare used to accept: the sanitizer's allowlist kept <b> intact, so the
		// value came back unchanged and this endpoint said yes to what the API says no to.
		{name: "an allowlisted tag is refused", description: "<b>x</b>", valid: false},
		{name: "an opening bracket is refused", description: "a < b", valid: false},
		// The character the sanitizer rewrote to "&gt;" rather than dropping.
		{name: "a bare closing bracket is refused", description: "x > y", valid: false},
		{name: "plain text is accepted", description: "Reads the audit log", valid: true},
		// Ampersands are ordinary text and stay accepted (decision 2).
		{name: "an ampersand is accepted", description: "Tom & Jerry", valid: true},
		{name: "an empty description is accepted", description: "", valid: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			result := validatePermissionResponse(t, "some-permission", tc.description)

			assert.Equal(t, tc.valid, result.Valid)
			if tc.valid {
				assert.Empty(t, result.Error)
			} else {
				assert.Equal(t, htmlNotAllowed, result.Error)
			}
		})
	}

	t.Run("a supplied matching original with angle brackets cannot bypass validation", func(t *testing.T) {
		result, _ := validatePermissionWire(t, map[string]any{
			"permissionIdentifier": "some-permission",
			"description":          "<b>North\nSouth</b>",
			"originalDescription":  "<b>North\r\nSouth</b>",
		})
		assert.False(t, result.Valid)
		assert.Equal(t, "description", result.Field)
		assert.Equal(t, htmlNotAllowed, result.Error)
	})
}

// The identifier reached IdentifierValidator.Validate sanitized, so "valid<b" arrived as "valid" and this
// endpoint reported a well-formed identifier the user had not typed. It is now checked raw.
func TestValidatePermissionPost_TheIdentifierIsValidatedRaw(t *testing.T) {
	const invalidFormat = "Invalid identifier format. It must start with a letter, can include letters, numbers, dashes, and underscores, but cannot end with a dash or underscore, or have two consecutive dashes or underscores."

	result := validatePermissionResponse(t, "valid<b", "")
	assert.False(t, result.Valid, "the identifier the user typed is what gets validated")
	assert.Equal(t, invalidFormat, result.Error)

	result = validatePermissionResponse(t, "valid", "")
	assert.True(t, result.Valid)
}

// wrappingIdentifierValidator returns the refusal a real validator would, with one errs.Wrap over
// it, which is the one thing the type switch this replaced could not see through.
type wrappingIdentifierValidator struct{ err error }

func (v *wrappingIdentifierValidator) Validate(identifier string, enforceMinLength bool) error {
	return v.err
}

// Decision 6: a wire-meaning error is matched with errors.As, never a bare assertion, and a type
// switch is a bare assertion wearing different syntax -- both read the dynamic type and both miss a
// wrapped value. This endpoint used a type switch, so anything that wrapped the validator's refusal
// on the way here fell to the default arm and answered a 500 with the administrator's own reason in
// the log instead of in the form. Nothing wraps it today; the rule exists so that staying true is
// not a property of every future caller remembering not to.
func TestValidatePermissionPost_AWrappedRefusalStillReachesTheForm(t *testing.T) {
	testCases := []struct {
		name string
		err  error
		want string
	}{
		{
			name: "a wrapped LocalizedError",
			err:  errs.Wrap(i18n.NewLocalizedError(i18n.ErrCodeIdentifierInvalidFormat, nil), "validating"),
			want: "Invalid identifier format. It must start with a letter, can include letters, numbers, dashes, and underscores, but cannot end with a dash or underscore, or have two consecutive dashes or underscores.",
		},
		{
			name: "a wrapped ErrorDetail",
			err:  errs.Wrap(oauth.NewErrorDetail("invalid", "That identifier is taken."), "validating"),
			want: "That identifier is taken.",
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			body, err := json.Marshal(map[string]string{
				"permissionIdentifier": "some-permission",
				"description":          "",
			})
			require.NoError(t, err)

			req := httptest.NewRequest(http.MethodPost, "/admin/resources/validate-permission", bytes.NewReader(body))
			rec := httptest.NewRecorder()

			handler := HandleValidatePermissionPost(
				render.New(nil, nil),
				&wrappingIdentifierValidator{err: testCase.err},
			)
			handler.ServeHTTP(rec, req)

			require.Equal(t, http.StatusOK, rec.Code,
				"a rejected value is the form's answer, not a server fault")

			var result ValidatePermissionResult
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &result))
			assert.False(t, result.Valid)
			assert.Equal(t, testCase.want, result.Error,
				"the reason has to reach the form; a type switch loses it to the 500 arm")
		})
	}
}

// Every refusal names the field it is about, which the page marks invalid and focuses: the
// description for markup and length, the identifier for a blank one and the validator's refusals,
// and none when the permission may be saved (#617).
func TestValidatePermissionPost_NamesTheRefusedField(t *testing.T) {
	for _, tc := range []struct {
		name, identifier, description, field string
		original                             *string
	}{
		{name: "markup in the description", identifier: "a-permission", description: "<b>x</b>", field: "description"},
		{name: "a description past the bound", identifier: "a-permission", description: strings.Repeat("d", 101), field: "description"},
		{name: "101 UTF-16 units after CRLF conversion", identifier: "a-permission", description: strings.Repeat("a", 99) + "\r\nb", field: "description"},
		{name: "supplementary character past 100 UTF-16 units", identifier: "a-permission", description: strings.Repeat("a", 98) + "\n😀", field: "description"},
		{name: "no identifier", identifier: "", description: "Reads", field: "permissionIdentifier"},
		{name: "an identifier the validator refuses", identifier: "9 not valid", description: "", field: "permissionIdentifier"},
		{name: "a permission that may be saved", identifier: "a-permission", description: "Reads", field: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload := map[string]any{
				"permissionIdentifier": tc.identifier,
				"description":          tc.description,
			}
			if tc.original != nil {
				payload["originalDescription"] = *tc.original
			}
			result, _ := validatePermissionWire(t, payload)
			assert.Equal(t, tc.field == "", result.Valid)
			assert.Equal(t, tc.field, result.Field)
		})
	}
}

func TestValidatePermissionPost_ResolvesMultilineDescription(t *testing.T) {
	strPtr := func(s string) *string { return &s }

	validCRLF100 := strings.Repeat("a", 97) + "\r\nb"
	validLF100 := strings.Repeat("a", 98) + "\nb"
	changedCRLFTo100LF := strings.Repeat("a", 98) + "\r\nb"
	changedCRLFWithEmoji100 := strings.Repeat("a", 97) + "\r\n😀"
	changedLFWithEmoji100 := strings.Repeat("a", 97) + "\n😀"
	invalidCRLF101 := strings.Repeat("a", 98) + "\r\nb"

	testCases := []struct {
		name        string
		description string
		original    *string
		wantValid   bool
		wantField   string
		wantDesc    string
	}{
		{
			name:        "unchanged LF preserves LF",
			description: "North\nSouth",
			original:    strPtr("North\nSouth"),
			wantValid:   true,
			wantDesc:    "North\nSouth",
		},
		{
			name:        "unchanged CRLF against LF input preserves CRLF",
			description: "North\nSouth",
			original:    strPtr("North\r\nSouth"),
			wantValid:   true,
			wantDesc:    "North\r\nSouth",
		},
		{
			name:        "unchanged lone CR against LF input preserves lone CR",
			description: "North\nSouth",
			original:    strPtr("North\rSouth"),
			wantValid:   true,
			wantDesc:    "North\rSouth",
		},
		{
			name:        "unchanged mixed line endings against LF input preserves exact original",
			description: "North\nSouth\nEast\nWest",
			original:    strPtr("North\nSouth\r\nEast\rWest"),
			wantValid:   true,
			wantDesc:    "North\nSouth\r\nEast\rWest",
		},
		{
			name:        "unchanged valid 100-unit CRLF original is preserved",
			description: strings.Repeat("a", 97) + "\nb",
			original:    strPtr(validCRLF100),
			wantValid:   true,
			wantDesc:    validCRLF100,
		},
		{
			name:        "comparison happens before trimming when outer whitespace matches",
			description: " North\nSouth ",
			original:    strPtr(" North\r\nSouth "),
			wantValid:   true,
			wantDesc:    " North\r\nSouth ",
		},
		{
			name:        "adding outer whitespace is a change that trims and normalizes to LF",
			description: " North\nSouth ",
			original:    strPtr("North\r\nSouth"),
			wantValid:   true,
			wantDesc:    "North\nSouth",
		},
		{
			name:        "genuine change normalizes CRLF and lone CR to LF with outer trimming",
			description: "  North\r\nEast\rWest  ",
			original:    strPtr("North\r\nSouth"),
			wantValid:   true,
			wantDesc:    "North\nEast\nWest",
		},
		{
			name:        "deleting a line break is a real edit",
			description: "NorthSouth",
			original:    strPtr("North\r\nSouth"),
			wantValid:   true,
			wantDesc:    "NorthSouth",
		},
		{
			name:        "clearing a multiline description returns an empty string",
			description: "",
			original:    strPtr("North\r\nSouth"),
			wantValid:   true,
			wantDesc:    "",
		},
		{
			name:        "whitespace-only draft clears to an empty string",
			description: " \n\t ",
			original:    strPtr("North\r\nSouth"),
			wantValid:   true,
			wantDesc:    "",
		},
		{
			name:        "adding without an original trims and normalizes to LF",
			description: "  North\r\nSouth\rEast  ",
			original:    nil,
			wantValid:   true,
			wantDesc:    "North\nSouth\nEast",
		},
		{
			name:        "request from an older page without originalDescription succeeds",
			description: "Reads invoices",
			original:    nil,
			wantValid:   true,
			wantDesc:    "Reads invoices",
		},
		{
			name:        "changed draft of 98 ASCII letters, CRLF and 1 letter resolves to 100 UTF-16 units with LF",
			description: changedCRLFTo100LF,
			original:    strPtr("Old"),
			wantValid:   true,
			wantDesc:    validLF100,
		},
		{
			name:        "supplementary character at 100 UTF-16 units after CRLF conversion is accepted",
			description: changedCRLFWithEmoji100,
			original:    strPtr("Old"),
			wantValid:   true,
			wantDesc:    changedLFWithEmoji100,
		},
		{
			name:        "changed draft of 101 UTF-16 units after CRLF conversion is refused at description",
			description: strings.Repeat("a", 99) + "\r\nb",
			original:    strPtr("Old"),
			wantValid:   false,
			wantField:   "description",
		},
		{
			name:        "supplementary character pushing 100 runes to 101 UTF-16 units is refused at description",
			description: strings.Repeat("a", 98) + "\n😀",
			original:    strPtr("Old"),
			wantValid:   false,
			wantField:   "description",
		},
		{
			name:        "supplied matching original exceeding 100 raw UTF-16 units cannot excuse invalid text",
			description: validLF100,
			original:    strPtr(invalidCRLF101),
			wantValid:   false,
			wantField:   "description",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			payload := map[string]any{
				"permissionIdentifier": "a-permission",
				"description":          tc.description,
			}
			if tc.original != nil {
				payload["originalDescription"] = *tc.original
			}
			result, raw := validatePermissionWire(t, payload)
			assert.Equal(t, tc.wantValid, result.Valid)
			assert.Equal(t, tc.wantField, result.Field)
			if tc.wantValid {
				assert.Empty(t, result.Error)
				gotDesc, hasDesc := raw["Description"]
				require.True(t, hasDesc, "a valid response must carry a Description string, even when empty")
				assert.Equal(t, tc.wantDesc, gotDesc)
			} else {
				assert.NotEmpty(t, result.Error)
			}
		})
	}
}

type permissionsGetAPIClient struct {
	resource    *api.ResourceResponse
	permissions []api.ResourcePermissionResponse
}

func (c *permissionsGetAPIClient) GetResourceByID(_ context.Context, _ string, _ int64) (*api.ResourceResponse, error) {
	return c.resource, nil
}

func (c *permissionsGetAPIClient) GetPermissionsByResource(_ context.Context, _ string, _ int64) ([]api.ResourcePermissionResponse, error) {
	return c.permissions, nil
}

func (*permissionsGetAPIClient) UpdateResourcePermissions(context.Context, string, int64, *api.UpdateResourcePermissionsRequest) error {
	panic("unexpected call to UpdateResourcePermissions")
}

// HandlePermissionsGet marks every authserver built-in permission and forwards each renamed
// permission's RenamedFrom and RenamedAt into the bound entries (#1126 decision 21).
func TestHandlePermissionsGet_PopulatesBuiltInAndRenameFields(t *testing.T) {
	renamedAt := time.Date(2026, time.December, 10, 12, 0, 0, 0, time.UTC)

	t.Run("authserver marks built-ins and carries rename metadata", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_resources_permissions.html").Once()

		apiClient := &permissionsGetAPIClient{
			resource: &api.ResourceResponse{ID: 1, ResourceIdentifier: "authserver", IsSystemLevelResource: true},
			permissions: []api.ResourcePermissionResponse{
				{PermissionResponse: api.PermissionResponse{ID: 1, PermissionIdentifier: "read-users", Description: "Read users"}},
				{PermissionResponse: api.PermissionResponse{ID: 20, PermissionIdentifier: "custom-ops", Description: "Custom"}},
				{
					PermissionResponse: api.PermissionResponse{ID: 21, PermissionIdentifier: "read-users-custom", Description: "Legacy"},
					RenamedFrom:        "read-users",
					RenamedAt:          &renamedAt,
				},
			},
		}

		req := handlertest.Request(http.MethodGet, "/admin/resources/1/permissions",
			handlertest.WithAccessToken(), handlertest.WithPathValue("resourceId", "1"))
		HandlePermissionsGet(httpHelper, testStore(), apiClient).ServeHTTP(httptest.NewRecorder(), req)

		bind := handlertest.Bind(t, httpHelper)
		entries, ok := bind["entries"].([]permissionEntry)
		require.True(t, ok)
		assert.Equal(t, []permissionEntry{
			{ID: 1, Identifier: "read-users", Description: "Read users", BuiltIn: true},
			{ID: 20, Identifier: "custom-ops", Description: "Custom", BuiltIn: false},
			{ID: 21, Identifier: "read-users-custom", Description: "Legacy", BuiltIn: false, RenamedFrom: "read-users", RenamedAt: &renamedAt},
		}, entries)
	})

	t.Run("custom resource leaves all permissions non-built-in", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/menu_layout.html", "/admin_resources_permissions.html").Once()

		apiClient := &permissionsGetAPIClient{
			resource: &api.ResourceResponse{ID: 2, ResourceIdentifier: "billing", IsSystemLevelResource: false},
			permissions: []api.ResourcePermissionResponse{
				{PermissionResponse: api.PermissionResponse{ID: 9, PermissionIdentifier: "read-users", Description: "Read billing users"}},
			},
		}

		req := handlertest.Request(http.MethodGet, "/admin/resources/2/permissions",
			handlertest.WithAccessToken(), handlertest.WithPathValue("resourceId", "2"))
		HandlePermissionsGet(httpHelper, testStore(), apiClient).ServeHTTP(httptest.NewRecorder(), req)

		bind := handlertest.Bind(t, httpHelper)
		entries, ok := bind["entries"].([]permissionEntry)
		require.True(t, ok)
		assert.Equal(t, []permissionEntry{
			{ID: 9, Identifier: "read-users", Description: "Read billing users", BuiltIn: false},
		}, entries)
	})
}
