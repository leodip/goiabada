package adminclienthandlers

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"

	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/sessionstore"
)

// A client's introspection resources are the resources whose tokens it may introspect (#676
// decisions 5 and 14). The Introspection tab edits them as the Permissions tab edits a client's
// permissions: drawn as stored, changed in the page, and saved whole beside the list as drawn. A
// public client cannot authenticate, so it never introspects: its tab is left out of the tab bar,
// and reached by its address it says why and offers nothing to edit.

// clientIntrospectionGetAPI is what the Introspection tab GET needs: the client envelope with
// callerCan, the client's own list, and the names-only resource lookup when held (#1127 decisions
// 13 and 14).
type clientIntrospectionGetAPI interface {
	GetClient(ctx context.Context, accessToken string, clientID int64) (*api.GetClientResponse, error)
	GetClientIntrospectionResources(ctx context.Context, accessToken string, clientID int64) (*api.ClientResponse, []api.ResourceResponse, error)
	GetLookupResources(ctx context.Context, accessToken string) ([]api.LookupResourceResponse, error)
}

// clientIntrospectionPostAPI is what the Introspection tab save POST needs.
type clientIntrospectionPostAPI interface {
	UpdateClientIntrospectionResources(ctx context.Context, accessToken string, clientID int64, request *api.UpdateClientIntrospectionResourcesRequest) error
}

func HandleIntrospectionGet(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient clientIntrospectionGetAPI,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		id, err := strconv.ParseInt(r.PathValue("clientId"), 10, 64)
		if err != nil {
			httpHelper.NotFound(w, r)
			return
		}
		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.InternalServerError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		// Read the client's own envelope for callerCan beside the introspection list read (#1127 decision 13).
		clientEnvelope, err := apiClient.GetClient(r.Context(), jwtInfo.TokenResponse.AccessToken, id)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if clientEnvelope == nil {
			httpHelper.NotFound(w, r)
			return
		}

		clientResp, listed, err := apiClient.GetClientIntrospectionResources(r.Context(), jwtInfo.TokenResponse.AccessToken, id)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if clientResp == nil {
			httpHelper.NotFound(w, r)
			return
		}

		adminClientIntrospection := struct {
			ClientID            int64
			ClientIdentifier    string
			IsPublic            bool
			IsSystemLevelClient bool
			Resources           []listedResource
		}{
			ClientID:            clientResp.ID,
			ClientIdentifier:    clientResp.ClientIdentifier,
			IsPublic:            clientResp.IsPublic,
			IsSystemLevelClient: clientResp.IsSystemLevelClient,
			Resources:           make([]listedResource, 0, len(listed)),
		}
		for _, resource := range listed {
			adminClientIntrospection.Resources = append(adminClientIntrospection.Resources, listedResource{
				ID:         resource.ID,
				Identifier: resource.ResourceIdentifier,
			})
		}
		sort.Slice(adminClientIntrospection.Resources, func(i, j int) bool {
			return adminClientIntrospection.Resources[i].Identifier < adminClientIntrospection.Resources[j].Identifier
		})

		// Read the names-only resource lookup only when the client is confidential,
		// lookup.permissions is held, and the picker will be drawn (#1127 decision 14). Adding
		// authserver is offered only to full-administrator with callerCan.addAuthServerToIntrospection.
		choices := []render.Choice{}
		if !clientResp.IsPublic && jwtInfo.HasAbility(abilities.LookupPermissions) && jwtInfo.HasAbility(abilities.ClientsWrite) && clientEnvelope.CallerCan.Change {
			resources, getErr := apiClient.GetLookupResources(r.Context(), jwtInfo.TokenResponse.AccessToken)
			if getErr != nil {
				render.HandleAPIError(httpHelper, w, r, getErr)
				return
			}
			canAddAuthServer := jwtInfo.HasAbility(abilities.FullAdministrator) && clientEnvelope.CallerCan.AddAuthServerToIntrospection
			if !canAddAuthServer {
				filtered := make([]api.LookupResourceResponse, 0, len(resources))
				for _, res := range resources {
					if res.ResourceIdentifier != builtin.AuthServerResourceIdentifier {
						filtered = append(filtered, res)
					}
				}
				resources = filtered
			}
			choices = render.LookupResourceChoices(resources)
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
			"client":            adminClientIntrospection,
			"callerCan":         clientEnvelope.CallerCan,
			"resources":         choices,
			"savedSuccessfully": savedSuccessfully,
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_clients_introspection.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

func HandleIntrospectionPost(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient clientIntrospectionPostAPI,
	signIn render.StepUpPreparer,
	baseURL string,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		id, err := strconv.ParseInt(r.PathValue("clientId"), 10, 64)
		if err != nil {
			render.JSONNotFound(httpHelper, w, r)
			return
		}

		body, err := io.ReadAll(r.Body)
		if err != nil {
			render.JSONBadRequestBody(httpHelper, w, r)
			return
		}

		var data IntrospectionPostInput
		err = json.Unmarshal(body, &data)
		if err != nil {
			render.JSONBadRequestBody(httpHelper, w, r)
			return
		}

		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.JSONError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		// Both lists pass through unchanged, the loaded one included, so the auth server refuses a
		// save from an outdated page and a list for a client made public since the page loaded.
		req := &api.UpdateClientIntrospectionResourcesRequest{
			ResourceIDs:         data.ResourceIDs,
			ExpectedResourceIDs: data.ExpectedResourceIDs,
		}
		if updateErr := apiClient.UpdateClientIntrospectionResources(r.Context(), jwtInfo.TokenResponse.AccessToken, id, req); updateErr != nil {
			if render.IsStepUpRequired(updateErr) {
				render.HandleStepUpJSON(httpHelper, w, r, signIn, baseURL, fmt.Sprintf("/admin/clients/%d/introspection", id))
				return
			}
			render.HandleAPIErrorJSON(httpHelper, w, r, updateErr)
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
