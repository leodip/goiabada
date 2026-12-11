package adminclienthandlers

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"sort"
	"strconv"

	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/sessionstore"
)

// clientPermissionsGetAPI is what the client permissions page needs on GET: the resources to
// choose from, and the client's own set.
type clientPermissionsGetAPI interface {
	GetAllResources(ctx context.Context, accessToken string) ([]api.ResourceResponse, error)
	GetClientPermissions(ctx context.Context, accessToken string, clientID int64) (*api.ClientResponse, []api.PermissionResponse, error)
}

// clientPermissionsPostAPI is what the client permissions save needs: the client's stored set,
// updating it, and resolving authserver:browser-sessions when it is absent from a broken console
// client row (#1033 decisions 5 and 11).
type clientPermissionsPostAPI interface {
	GetAllResources(ctx context.Context, accessToken string) ([]api.ResourceResponse, error)
	GetPermissionsByResource(ctx context.Context, accessToken string, resourceID int64) ([]api.ResourcePermissionResponse, error)
	GetClientPermissions(ctx context.Context, accessToken string, clientID int64) (*api.ClientResponse, []api.PermissionResponse, error)
	UpdateClientPermissions(ctx context.Context, accessToken string, clientID int64, request *api.UpdateClientPermissionsRequest) error
}

func isAdminConsoleBrowserSessions(p api.PermissionResponse) bool {
	return p.Resource.ResourceIdentifier == builtin.AuthServerResourceIdentifier &&
		p.PermissionIdentifier == builtin.BrowserSessionsPermissionIdentifier
}

func lookupBrowserSessionsPermissionID(ctx context.Context, apiClient clientPermissionsPostAPI, accessToken string) (int64, error) {
	resources, err := apiClient.GetAllResources(ctx, accessToken)
	if err != nil {
		return 0, err
	}
	for _, res := range resources {
		if res.ResourceIdentifier != builtin.AuthServerResourceIdentifier {
			continue
		}
		perms, err := apiClient.GetPermissionsByResource(ctx, accessToken, res.ID)
		if err != nil {
			return 0, err
		}
		for _, perm := range perms {
			if perm.PermissionIdentifier == builtin.BrowserSessionsPermissionIdentifier {
				return perm.ID, nil
			}
		}
		return 0, nil
	}
	return 0, nil
}

func HandlePermissionsGet(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient clientPermissionsGetAPI,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		idStr := r.PathValue("clientId")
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

		clientResp, perms, err := apiClient.GetClientPermissions(r.Context(), jwtInfo.TokenResponse.AccessToken, id)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if clientResp == nil {
			httpHelper.NotFound(w, r)
			return
		}

		adminClientPermissions := ClientPermissions{
			ClientID:                 clientResp.ID,
			ClientIdentifier:         clientResp.ClientIdentifier,
			ClientCredentialsEnabled: clientResp.ClientCredentialsEnabled,
			Permissions:              make([]GrantedPermission, 0, len(perms)),
			IsSystemLevelClient:      clientResp.IsSystemLevelClient,
			IsPublic:                 clientResp.IsPublic,
		}
		hasBrowserSessions := false
		for _, permission := range perms {
			browserSessions := isAdminConsoleBrowserSessions(permission)
			if browserSessions {
				hasBrowserSessions = true
			}
			adminClientPermissions.Permissions = append(adminClientPermissions.Permissions, GrantedPermission{
				ID:       permission.ID,
				Scope:    permission.Resource.ResourceIdentifier + ":" + permission.PermissionIdentifier,
				Required: clientResp.IsSystemLevelClient && browserSessions,
			})
		}
		adminClientPermissions.MissingBrowserSessions = clientResp.IsSystemLevelClient && !hasBrowserSessions
		sort.Slice(adminClientPermissions.Permissions, func(i, j int) bool {
			return adminClientPermissions.Permissions[i].Scope < adminClientPermissions.Permissions[j].Scope
		})

		resources, err := apiClient.GetAllResources(r.Context(), jwtInfo.TokenResponse.AccessToken)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}

		sort.Slice(resources, func(i, j int) bool {
			return resources[i].ResourceIdentifier < resources[j].ResourceIdentifier
		})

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

		bind := map[string]interface{}{
			"client":            adminClientPermissions,
			"resources":         render.ResourceChoices(resources),
			"savedSuccessfully": savedSuccessfully,
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_clients_permissions.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

func HandlePermissionsPost(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient clientPermissionsPostAPI,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		body, err := io.ReadAll(r.Body)
		if err != nil {
			render.JSONBadRequestBody(httpHelper, w, r)
			return
		}

		var data PermissionsPostInput
		err = json.Unmarshal(body, &data)
		if err != nil {
			render.JSONBadRequestBody(httpHelper, w, r)
			return
		}

		// Get JWT info from context to extract access token
		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.JSONError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		// On the admin console's own client, authserver:browser-sessions's stored membership is
		// preserved in both directions (#1033 decisions 5 and 11): a healthy row keeps the grant
		// even if a crafted request omits it, and a broken row missing the grant does not add it
		// even if submitted, so the API continues to refuse the save.
		clientResp, storedPerms, err := apiClient.GetClientPermissions(r.Context(), jwtInfo.TokenResponse.AccessToken, data.ClientID)
		if err != nil {
			render.HandleAPIErrorJSON(httpHelper, w, r, err)
			return
		}
		if clientResp == nil {
			render.JSONNotFound(httpHelper, w, r)
			return
		}

		permissionIDs := data.AssignedPermissionsIDs
		if clientResp.IsSystemLevelClient {
			var storedBrowserSessionsID int64
			for _, perm := range storedPerms {
				if isAdminConsoleBrowserSessions(perm) {
					storedBrowserSessionsID = perm.ID
					break
				}
			}
			if storedBrowserSessionsID != 0 {
				if !slices.Contains(permissionIDs, storedBrowserSessionsID) {
					permissionIDs = append(permissionIDs, storedBrowserSessionsID)
				}
			} else if len(permissionIDs) > 0 {
				browserSessionsID, lookupErr := lookupBrowserSessionsPermissionID(r.Context(), apiClient, jwtInfo.TokenResponse.AccessToken)
				if lookupErr != nil {
					render.HandleAPIErrorJSON(httpHelper, w, r, lookupErr)
					return
				}
				if browserSessionsID != 0 {
					permissionIDs = slices.DeleteFunc(slices.Clone(permissionIDs), func(id int64) bool {
						return id == browserSessionsID
					})
				}
			}
		}

		// Call Auth Server API to update client permissions
		req := &api.UpdateClientPermissionsRequest{
			PermissionIDs:         permissionIDs,
			ExpectedPermissionIDs: data.ExpectedPermissionIDs,
		}
		if updateClientPermissionsErr := apiClient.UpdateClientPermissions(r.Context(), jwtInfo.TokenResponse.AccessToken, data.ClientID, req); updateClientPermissionsErr != nil {
			render.HandleAPIErrorJSON(httpHelper, w, r, updateClientPermissionsErr)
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

		result := struct {
			Success bool
		}{
			Success: true,
		}
		httpHelper.EncodeJSON(w, r, result)
	}
}
