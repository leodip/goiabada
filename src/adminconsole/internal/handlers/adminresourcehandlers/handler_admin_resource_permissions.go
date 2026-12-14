package adminresourcehandlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/inputvalidation"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/leodip/goiabada/core/sessionstore"
)

// resourcePermissionsGetAPI is what the resource permissions page GET needs: the resource and
// its permissions.
type resourcePermissionsGetAPI interface {
	GetPermissionsByResource(ctx context.Context, accessToken string, resourceID int64) ([]api.ResourcePermissionResponse, error)
	GetResourceByID(ctx context.Context, accessToken string, resourceID int64) (*api.ResourceResponse, error)
}

// resourcePermissionsPostAPI is what the resource permissions page POST needs: the resource, and
// the write.
type resourcePermissionsPostAPI interface {
	GetResourceByID(ctx context.Context, accessToken string, resourceID int64) (*api.ResourceResponse, error)
	UpdateResourcePermissions(ctx context.Context, accessToken string, resourceID int64, request *api.UpdateResourcePermissionsRequest) error
}

func HandlePermissionsGet(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient resourcePermissionsGetAPI,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		idStr := r.PathValue("resourceId")
		if len(idStr) == 0 {
			httpHelper.NotFound(w, r)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			httpHelper.NotFound(w, r)
			return
		}
		// Get JWT info from context to extract access token
		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.InternalServerError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		resource, err := apiClient.GetResourceByID(r.Context(), jwtInfo.TokenResponse.AccessToken, id)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if resource == nil {
			httpHelper.NotFound(w, r)
			return
		}

		sess, err := httpSession.Get(r, builtin.AdminConsoleSessionName)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		_, savedSuccessfully := sess.TakeFlash(r.URL.Path, "savedSuccessfully")
		if savedSuccessfully {
			err = httpSession.Save(r, w, sess)
			if err != nil {
				httpHelper.InternalServerError(w, r, err)
				return
			}
		}

		permissions, err := apiClient.GetPermissionsByResource(r.Context(), jwtInfo.TokenResponse.AccessToken, resource.ID)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}

		// On the authserver resource, built-in permissions are read-only while operator-owned
		// permissions keep an editable description, Remove, and any upgrade-rename note (#1126).
		var builtInPermissionIdentifiers []string
		if resource.ResourceIdentifier == builtin.AuthServerResourceIdentifier {
			builtInPermissionIdentifiers = builtin.AuthServerPermissionIdentifiers()
		}
		entries := make([]permissionEntry, 0, len(permissions))
		for _, permission := range permissions {
			entries = append(entries, permissionEntry{
				ID:          permission.ID,
				Identifier:  permission.PermissionIdentifier,
				Description: permission.Description,
				BuiltIn:     slices.Contains(builtInPermissionIdentifiers, permission.PermissionIdentifier),
				RenamedFrom: permission.RenamedFrom,
				RenamedAt:   permission.RenamedAt,
			})
		}

		bind := map[string]interface{}{
			"resourceId":            resource.ID,
			"resourceIdentifier":    resource.ResourceIdentifier,
			"isSystemLevelResource": resource.IsSystemLevelResource,
			"savedSuccessfully":     savedSuccessfully,
			"entries":               entries,
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_resources_permissions.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

func HandlePermissionsPost(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient resourcePermissionsPostAPI,
	signIn render.StepUpPreparer,
	baseURL string,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		result := SavePermissionsResult{}

		idStr := r.PathValue("resourceId")
		if len(idStr) == 0 {
			render.JSONNotFound(httpHelper, w, r)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			render.JSONNotFound(httpHelper, w, r)
			return
		}
		// Get JWT info
		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.JSONError(w, r, reqctx.ErrNoJWTInfo)
			return
		}
		resource, err := apiClient.GetResourceByID(r.Context(), jwtInfo.TokenResponse.AccessToken, id)
		if err != nil {
			render.HandleAPIErrorJSON(httpHelper, w, r, err)
			return
		}
		if resource == nil {
			render.JSONNotFound(httpHelper, w, r)
			return
		}

		var data SavePermissionsInput
		err = json.NewDecoder(r.Body).Decode(&data)
		if err != nil {
			render.JSONBadRequestBody(httpHelper, w, r)
			return
		}

		if data.ResourceID != resource.ID {
			render.JSONBadRequestBody(httpHelper, w, r)
			return
		}

		// Build request for auth server
		upserts := make([]api.ResourcePermissionUpsert, 0, len(data.Permissions))
		for _, p := range data.Permissions {
			upserts = append(upserts, api.ResourcePermissionUpsert{
				ID:                   p.ID,
				PermissionIdentifier: strings.TrimSpace(p.Identifier),
				Description:          strings.TrimSpace(p.Description),
			})
		}
		// The loaded list goes as the page sent it, untrimmed, since the auth server compares it
		// with the stored entries exactly; and an absent one stays nil, which the API refuses,
		// rather than become a list that would pass (#428).
		var expected []api.ResourcePermissionUpsert
		if data.ExpectedPermissions != nil {
			expected = make([]api.ResourcePermissionUpsert, 0, len(data.ExpectedPermissions))
			for _, p := range data.ExpectedPermissions {
				expected = append(expected, api.ResourcePermissionUpsert{
					ID:                   p.ID,
					PermissionIdentifier: p.Identifier,
					Description:          p.Description,
				})
			}
		}
		updateReq := &api.UpdateResourcePermissionsRequest{Permissions: upserts, ExpectedPermissions: expected}
		if updateResourcePermissionsErr := apiClient.UpdateResourcePermissions(r.Context(), jwtInfo.TokenResponse.AccessToken, resource.ID, updateReq); updateResourcePermissionsErr != nil {
			if render.IsStepUpRequired(updateResourcePermissionsErr) {
				render.HandleStepUpJSON(httpHelper, w, r, signIn, baseURL, fmt.Sprintf("/admin/resources/%d/permissions", resource.ID))
				return
			}
			// Forward the API's status rather than dressing a 400 as a 200 carrying result.Error.
			// The administrator still reads the API's sentence either way: sendAjaxRequest draws
			// error_description from any non-2xx into this same modal, which shows it as text
			// (#120). Answering 200 also reported a save that had not happened to anything
			// reading the status rather than the body (#279 decision 13).
			render.HandleAPIErrorJSON(httpHelper, w, r, updateResourcePermissionsErr)
			return
		}

		sess, err := httpSession.Get(r, builtin.AdminConsoleSessionName)
		if err != nil {
			httpHelper.JSONError(w, r, err)
			return
		}

		// For the page this was posted from, which its script reloads on success.
		sess.SetFlash(r.URL.Path, "savedSuccessfully", "true")
		err = httpSession.Save(r, w, sess)
		if err != nil {
			httpHelper.JSONError(w, r, err)
			return
		}

		result.Success = true
		httpHelper.EncodeJSON(w, r, result)
	}
}

// IdentifierValidator is the one check the permission form's pre-save asks, the same one the API
// asks before the save (#275). It lives beside its one consumer (#440).
type IdentifierValidator interface {
	Validate(identifier string, enforceMinLength bool) error
}

// HandleValidatePermissionPost answers the permission form's pre-save check, and it
// has to agree with the API's own refusal at PUT .../permissions: whatever this accepts, the save
// that follows must accept too.
//
// It resolves the submitted description through render.ResolveSubmittedDescription against any
// page-load originalDescription so an unchanged edit preserves exact stored line endings while a
// genuine edit normalizes to LF with outer trimming, validates the resolved string under the same
// angle-bracket and 100 UTF-16 code unit rules as the API (#275, #1197), and returns it on
// success. The identifier is checked raw so invalid characters are refused rather than stripped.
func HandleValidatePermissionPost(
	httpHelper HTTPHelper,
	identifierValidator IdentifierValidator,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		result := ValidatePermissionResult{}

		var data ValidatePermissionInput
		err := json.NewDecoder(r.Body).Decode(&data)
		if err != nil {
			render.JSONBadRequestBody(httpHelper, w, r)
			return
		}

		permissionIdentifier := strings.TrimSpace(data.PermissionIdentifier)
		originalDescription := ""
		if data.OriginalDescription != nil {
			originalDescription = *data.OriginalDescription
		}
		description, _ := render.ResolveSubmittedDescription(originalDescription, data.Description)

		// i18n surface: A — admin browser-flow, JSON to in-page handler.
		if inputvalidation.ContainsAngleBrackets(description) {
			result.Error = i18n.NewLocalizedError(i18n.ErrCodeAdminResourcePermissionsDescriptionHTMLNotAllowed, nil).Localize(r.Context())
			result.Field = "description"
			httpHelper.EncodeJSON(w, r, result)
			return
		}

		if len(permissionIdentifier) == 0 {
			result.Error = i18n.NewLocalizedError(i18n.ErrCodeAdminResourcePermissionsIdentifierRequired, nil).Localize(r.Context())
			result.Field = "permissionIdentifier"
			httpHelper.EncodeJSON(w, r, result)
			return
		}

		err = identifierValidator.Validate(permissionIdentifier, true)
		if err != nil {
			// i18n surface: A — admin browser-flow, JSON to in-page handler.
			// errors.As in the switch's own order, not a type switch: both read the dynamic type,
			// so anything that wrapped the validator's result on the way here would fall through
			// to default and answer a 500 with the sentence in the log rather than in the form
			// (#279 decision 6).
			var localizedErr *i18n.LocalizedError
			var errorDetail *oauth.ErrorDetail
			switch {
			case errors.As(err, &localizedErr):
				result.Error = localizedErr.Localize(r.Context())
				result.Field = "permissionIdentifier"
				httpHelper.EncodeJSON(w, r, result)
			case errors.As(err, &errorDetail):
				result.Error = errorDetail.Description()
				result.Field = "permissionIdentifier"
				httpHelper.EncodeJSON(w, r, result)
			default:
				httpHelper.JSONError(w, r, err)
			}
			return
		}

		const maxLengthDescription = 100
		if inputvalidation.TextLength(description) > maxLengthDescription {
			// i18n surface: A — admin browser-flow, JSON to in-page handler.
			result.Error = i18n.NewLocalizedError(i18n.ErrCodeAdminResourcePermissionsDescriptionTooLong, map[string]any{"max": maxLengthDescription}).Localize(r.Context())
			result.Field = "description"
			httpHelper.EncodeJSON(w, r, result)
			return
		}

		result.Valid = true
		result.Description = description
		httpHelper.EncodeJSON(w, r, result)
	}
}
