package adminclienthandlers

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"sort"
	"strconv"

	"github.com/leodip/goiabada/adminconsole/internal/pagination"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/sessionstore"
)

// clientPermissionsGetAPI is what the client permissions page needs on GET: the client envelope
// with callerCan, the client's direct and effective permissions, and the names-only resource lookup
// when held (#1127 decisions 13 and 14, #1121).
type clientPermissionsGetAPI interface {
	GetClient(ctx context.Context, accessToken string, clientID int64) (*api.GetClientResponse, error)
	GetClientEffectivePermissions(ctx context.Context, accessToken string, clientID int64, page, size int) (*api.GetEffectivePermissionsResponse, error)
	GetClientPermissions(ctx context.Context, accessToken string, clientID int64) (*api.ClientResponse, []api.PermissionResponse, error)
	GetLookupResources(ctx context.Context, accessToken string) ([]api.LookupResourceResponse, error)
}

// clientPermissionsPostAPI is what the client permissions save needs: the client's stored set,
// updating it, and resolving authserver:browser-sessions through the names-only lookups when it is
// absent from a broken console client row (#1033 decisions 5 and 11, #1127 decision 14).
type clientPermissionsPostAPI interface {
	GetLookupResources(ctx context.Context, accessToken string) ([]api.LookupResourceResponse, error)
	GetLookupResourcePermissions(ctx context.Context, accessToken string, resourceID int64) ([]api.LookupPermissionResponse, error)
	GetClientPermissions(ctx context.Context, accessToken string, clientID int64) (*api.ClientResponse, []api.PermissionResponse, error)
	UpdateClientPermissions(ctx context.Context, accessToken string, clientID int64, request *api.UpdateClientPermissionsRequest) error
}

func isAdminConsoleBrowserSessions(p api.PermissionResponse) bool {
	return p.Resource.ResourceIdentifier == builtin.AuthServerResourceIdentifier &&
		p.PermissionIdentifier == builtin.BrowserSessionsPermissionIdentifier
}

func lookupBrowserSessionsPermissionID(ctx context.Context, apiClient clientPermissionsPostAPI, accessToken string) (int64, error) {
	resources, err := apiClient.GetLookupResources(ctx, accessToken)
	if err != nil {
		return 0, err
	}
	for _, res := range resources {
		if res.ResourceIdentifier != builtin.AuthServerResourceIdentifier {
			continue
		}
		perms, err := apiClient.GetLookupResourcePermissions(ctx, accessToken, res.ID)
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

		// Read the client's own envelope for callerCan beside the permissions read (#1127 decision 13).
		clientEnvelope, err := apiClient.GetClient(r.Context(), jwtInfo.TokenResponse.AccessToken, id)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if clientEnvelope == nil {
			httpHelper.NotFound(w, r)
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

		const effectivePageSize = 10
		effectivePage := pagination.ParsePage(r.URL.Query().Get("effectivePage"))
		effectivePermissions, err := apiClient.GetClientEffectivePermissions(r.Context(), jwtInfo.TokenResponse.AccessToken, id, effectivePage, effectivePageSize)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if clamped := pagination.ClampPage(effectivePermissions.Total, effectivePageSize, effectivePage); clamped != effectivePage {
			effectivePage = clamped
			effectivePermissions, err = apiClient.GetClientEffectivePermissions(r.Context(), jwtInfo.TokenResponse.AccessToken, id, effectivePage, effectivePageSize)
			if err != nil {
				render.HandleAPIError(httpHelper, w, r, err)
				return
			}
		}

		adminClientPermissions := ClientPermissions{
			ClientID:                 clientResp.ID,
			ClientIdentifier:         clientResp.ClientIdentifier,
			Enabled:                  clientResp.Enabled,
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
				ID:               permission.ID,
				Scope:            permission.Resource.ResourceIdentifier + ":" + permission.PermissionIdentifier,
				Required:         clientResp.IsSystemLevelClient && browserSessions,
				IsAdministrative: builtin.IsAdministrativePermission(permission.Resource.ResourceIdentifier, permission.PermissionIdentifier),
			})
		}
		adminClientPermissions.MissingBrowserSessions = clientResp.IsSystemLevelClient && !hasBrowserSessions
		sort.Slice(adminClientPermissions.Permissions, func(i, j int) bool {
			return adminClientPermissions.Permissions[i].Scope < adminClientPermissions.Permissions[j].Scope
		})

		// Read the names-only resource lookup only when lookup.permissions is held and the picker
		// will be drawn (#1127 decision 14).
		resourceChoices := []render.Choice{}
		if jwtInfo.HasAbility(abilities.LookupPermissions) && jwtInfo.HasAbility(abilities.ClientsWrite) && clientEnvelope.CallerCan.Change {
			resources, resourcesErr := apiClient.GetLookupResources(r.Context(), jwtInfo.TokenResponse.AccessToken)
			if resourcesErr != nil {
				render.HandleAPIError(httpHelper, w, r, resourcesErr)
				return
			}
			resourceChoices = render.LookupResourceChoices(resources)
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

		bind := map[string]interface{}{
			"client":                 adminClientPermissions,
			"callerCan":              clientEnvelope.CallerCan,
			"effectivePermissions":   effectivePermissions,
			"effectivePaginator":     pagination.New(effectivePermissions.Total, effectivePageSize, effectivePage, 5),
			"effectivePaginatorLink": "/admin/clients/" + strconv.FormatInt(clientResp.ID, 10) + "/permissions",
			"resources":              resourceChoices,
			"savedSuccessfully":      savedSuccessfully,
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
	signIn render.StepUpPreparer,
	baseURL string,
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
			} else if len(permissionIDs) > 0 && jwtInfo.HasAbility(abilities.LookupPermissions) {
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
			if render.IsStepUpRequired(updateClientPermissionsErr) {
				render.HandleStepUpJSON(httpHelper, w, r, signIn, baseURL, clientTabReturnPath(r, "permissions"))
				return
			}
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
