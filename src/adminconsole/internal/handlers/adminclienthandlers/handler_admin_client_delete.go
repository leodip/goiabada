package adminclienthandlers

import (
	"context"
	"fmt"
	"net/http"
	"strconv"

	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
)

// clientDeleteGetAPI is what the client delete page GET needs: the client envelope with callerCan
// and the permissions it warns about (#1127 decision 13).
type clientDeleteGetAPI interface {
	GetClient(ctx context.Context, accessToken string, clientID int64) (*api.GetClientResponse, error)
	GetClientPermissions(ctx context.Context, accessToken string, clientID int64) (*api.ClientResponse, []api.PermissionResponse, error)
}

// clientDeletePostAPI is what the client delete page POST needs.
type clientDeletePostAPI interface {
	DeleteClient(ctx context.Context, accessToken string, clientID int64) error
	GetClient(ctx context.Context, accessToken string, clientID int64) (*api.GetClientResponse, error)
	GetClientPermissions(ctx context.Context, accessToken string, clientID int64) (*api.ClientResponse, []api.PermissionResponse, error)
}

// clientDeleteView is what the delete page draws: the client, and the permissions it warns about.
type clientDeleteView struct {
	ID                       int64
	ClientIdentifier         string
	Description              string
	Enabled                  bool
	ConsentRequired          bool
	IsPublic                 bool
	IsSystemLevelClient      bool
	AuthorizationCodeEnabled bool
	ClientCredentialsEnabled bool
	Permissions              []api.PermissionResponse
}

func newClientDeleteView(client *api.ClientResponse, perms []api.PermissionResponse) clientDeleteView {
	return clientDeleteView{
		ID:                       client.ID,
		ClientIdentifier:         client.ClientIdentifier,
		Description:              client.Description,
		Enabled:                  client.Enabled,
		ConsentRequired:          client.ConsentRequired,
		IsPublic:                 client.IsPublic,
		IsSystemLevelClient:      client.IsSystemLevelClient,
		AuthorizationCodeEnabled: client.AuthorizationCodeEnabled,
		ClientCredentialsEnabled: client.ClientCredentialsEnabled,
		Permissions:              perms,
	}
}

func HandleDeleteGet(
	httpHelper HTTPHelper,
	apiClient clientDeleteGetAPI,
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

		client, perms, err := apiClient.GetClientPermissions(r.Context(), jwtInfo.TokenResponse.AccessToken, id)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if client == nil {
			httpHelper.NotFound(w, r)
			return
		}

		bind := map[string]interface{}{
			"client":    newClientDeleteView(client, perms),
			"callerCan": clientEnvelope.CallerCan,
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_clients_delete.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

func HandleDeletePost(
	httpHelper HTTPHelper,
	apiClient clientDeletePostAPI,
	signIn render.StepUpPreparer,
	baseURL string,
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

		clientEnvelope, err := apiClient.GetClient(r.Context(), jwtInfo.TokenResponse.AccessToken, id)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if clientEnvelope == nil {
			httpHelper.NotFound(w, r)
			return
		}

		client, perms, err := apiClient.GetClientPermissions(r.Context(), jwtInfo.TokenResponse.AccessToken, id)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if client == nil {
			httpHelper.NotFound(w, r)
			return
		}

		// A refusal draws the page again from the view its first draw binds: the template reads the
		// permissions, which the API's client alone does not carry (#562).
		renderError := func(message, errorField string) {
			bind := map[string]interface{}{
				"client":     newClientDeleteView(client, perms),
				"callerCan":  clientEnvelope.CallerCan,
				"error":      message,
				"errorField": errorField,
			}

			renderErr := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_clients_delete.html", bind)
			if renderErr != nil {
				httpHelper.InternalServerError(w, r, renderErr)
			}
		}

		// The page offers no delete of the admin console's own client, so only a hand-made request
		// reaches this; it is refused first, before the identifier, as the resource page refuses
		// the auth server's own resource (#632).
		if client.IsSystemLevelClient {
			renderError(i18n.T(r.Context(), "adminconsole.refusal.client_delete.system_level"), "")
			return
		}

		clientIdentifier := r.FormValue("clientIdentifier")
		if len(clientIdentifier) == 0 {
			renderError(i18n.NewLocalizedError(i18n.ErrCodeClientIdentifierRequired, nil).Localize(r.Context()), "clientIdentifier")
			return
		}

		if client.ClientIdentifier != clientIdentifier {
			renderError(i18n.T(r.Context(), "adminconsole.refusal.client_delete.identifier_mismatch"), "clientIdentifier")
			return
		}

		err = apiClient.DeleteClient(r.Context(), jwtInfo.TokenResponse.AccessToken, client.ID)
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, fmt.Sprintf("/admin/clients/%v/delete", client.ID))
				return
			}
			render.HandleAPIErrorWithCallback(httpHelper, w, r, err, func(message string) {
				renderError(message, "")
			})
			return
		}

		http.Redirect(w, r, fmt.Sprintf("%v/admin/clients", baseURL), http.StatusFound)
	}
}
