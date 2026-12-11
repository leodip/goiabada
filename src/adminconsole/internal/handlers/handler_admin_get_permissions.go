package handlers

import (
	"context"
	"net/http"
	"strconv"

	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/errs"
)

// permissionsAPI is what the permissions lookup needs: the lookup reads it answers and filters
// administrative permissions with (#1127 decision 14).
type permissionsAPI interface {
	GetLookupResources(ctx context.Context, accessToken string) ([]api.LookupResourceResponse, error)
	GetLookupResourcePermissions(ctx context.Context, accessToken string, resourceID int64) ([]api.LookupPermissionResponse, error)
}

func HandleAdminGetPermissionsGet(
	httpHelper HTTPHelper,
	apiClient permissionsAPI,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		// Get JWT info from context to extract access token
		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.JSONError(w, r, reqctx.ErrNoJWTInfo)
			return
		}
		accessToken := jwtInfo.TokenResponse.AccessToken

		result := GetPermissionsResult{
			Permissions: []api.LookupPermissionResponse{}, // Initialize with empty slice to avoid null
		}

		resourceIDStr := r.URL.Query().Get("resourceId")
		resourceID, err := strconv.ParseInt(resourceIDStr, 10, 64)
		if err != nil {
			render.JSONNotFound(httpHelper, w, r)
			return
		}

		// Get permissions via the narrow lookup endpoint
		permissions, err := apiClient.GetLookupResourcePermissions(r.Context(), accessToken, resourceID)
		if err != nil {
			// The resource id goes into the message rather than into a record of its own. This
			// was the console's one caller-side error log, and it ran before the classifier: an
			// upstream 500 was written twice, and a 400, 404 or 409 that the classifier forwards
			// silently on purpose was still announced at ERROR. errors.As sees the
			// *apiclient.APIError through this wrap, so the forwarding is unaffected (#279).
			render.HandleAPIErrorJSON(httpHelper, w, r,
				errs.Wrapf(err, "unable to get the permissions of resource %d", resourceID))
			return
		}

		if permissions != nil {
			// Administrative permissions on the authserver resource are offered as choices only to
			// full-administrator; anyone else's change to them is refused by the Admin API (#1127
			// decision 14).
			if len(permissions) > 0 && !jwtInfo.HasAbility(abilities.FullAdministrator) {
				resources, resErr := apiClient.GetLookupResources(r.Context(), accessToken)
				if resErr != nil {
					render.HandleAPIErrorJSON(httpHelper, w, r, resErr)
					return
				}
				isAuthServer := false
				for _, res := range resources {
					if res.ID == resourceID {
						isAuthServer = res.ResourceIdentifier == builtin.AuthServerResourceIdentifier
						break
					}
				}
				if isAuthServer {
					filtered := make([]api.LookupPermissionResponse, 0, len(permissions))
					for _, p := range permissions {
						if !builtin.IsAdministrativePermission(builtin.AuthServerResourceIdentifier, p.PermissionIdentifier) {
							filtered = append(filtered, p)
						}
					}
					permissions = filtered
				}
			}
			result.Permissions = permissions
		}
		httpHelper.EncodeJSON(w, r, result)
	}
}
