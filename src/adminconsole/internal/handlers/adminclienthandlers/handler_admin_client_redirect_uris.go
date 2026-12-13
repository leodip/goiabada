package adminclienthandlers

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"sort"
	"strconv"

	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/sessionstore"
)

// clientRedirectURIsGetAPI is what the redirect URIs page GET needs: the client envelope, which
// carries globalSettings and callerCan beside the client (#1127 decisions 13 and 14).
type clientRedirectURIsGetAPI interface {
	GetClient(ctx context.Context, accessToken string, clientID int64) (*api.GetClientResponse, error)
}

// clientRedirectURIsPostAPI is what the redirect URIs save POST needs.
type clientRedirectURIsPostAPI interface {
	UpdateClientRedirectURIs(ctx context.Context, accessToken string, clientID int64, request *api.UpdateClientRedirectURIsRequest) (*api.ClientResponse, error)
}

// usesARedirectFlow says whether the client signs users in through a redirect: the authorization
// code flow, or the implicit flow, a per-client override over the global default. The Redirect URIs,
// Sign-out redirect URIs and Back-channel logout tabs are gated on it, as the auth server's saves
// are.
func usesARedirectFlow(client *api.ClientResponse, global api.ClientGlobalSettingsResponse) bool {
	implicitEnabled := global.ImplicitFlowEnabled
	if client.ImplicitGrantEnabled != nil {
		implicitEnabled = *client.ImplicitGrantEnabled
	}
	return client.AuthorizationCodeEnabled || implicitEnabled
}

func HandleRedirectURIsGet(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient clientRedirectURIsGetAPI,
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
		clientResp := &clientEnvelope.Client

		// The page is gated on whether the client redirects at all, not on the authorization
		// code flow alone, so an implicit-only client can manage the one setting that makes it
		// work (#250). Implicit is a three-state setting, per-client over the installation's
		// globalSettings answered beside the client (#1127 decision 14).
		adminClientRedirectURIs := struct {
			ClientID              int64
			ClientIdentifier      string
			CanManageRedirectURIs bool
			RedirectURIs          []RedirectURIRow
			IsSystemLevelClient   bool
			IsPublic              bool
		}{
			ClientID:              clientResp.ID,
			ClientIdentifier:      clientResp.ClientIdentifier,
			CanManageRedirectURIs: usesARedirectFlow(clientResp, clientEnvelope.GlobalSettings),
			IsSystemLevelClient:   clientResp.IsSystemLevelClient,
			IsPublic:              clientResp.IsPublic,
		}

		// A slice, sorted by URI: the page lists them alphabetically and carries each row's
		// admin API problems beside it (#712 decision 4).
		rows := make([]RedirectURIRow, 0, len(clientResp.RedirectURIs))
		for _, redirectURI := range clientResp.RedirectURIs {
			rows = append(rows, RedirectURIRow{
				URI:      redirectURI.URI,
				Problems: redirectURI.Problems,
			})
		}
		sort.Slice(rows, func(i, j int) bool {
			return rows[i].URI < rows[j].URI
		})
		adminClientRedirectURIs.RedirectURIs = rows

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
			"client":            adminClientRedirectURIs,
			"callerCan":         clientEnvelope.CallerCan,
			"savedSuccessfully": savedSuccessfully,
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_clients_redirect_uris.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

func HandleRedirectURIsPost(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient clientRedirectURIsPostAPI,
	signIn render.StepUpPreparer,
	baseURL string,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		body, err := io.ReadAll(r.Body)
		if err != nil {
			render.JSONBadRequestBody(httpHelper, w, r)
			return
		}

		var data RedirectURIsPostInput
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

		// Build API request and call auth server
		req := &api.UpdateClientRedirectURIsRequest{
			RedirectURIs:         data.RedirectURIs,
			ExpectedRedirectURIs: data.ExpectedRedirectURIs,
		}
		_, err = apiClient.UpdateClientRedirectURIs(r.Context(), jwtInfo.TokenResponse.AccessToken, data.ClientID, req)
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpJSON(httpHelper, w, r, signIn, baseURL, clientTabReturnPath(r, "redirect-uris"))
				return
			}
			// Not JSONError directly: the API refuses a redirect URI with a 400 whose
			// description names the offending value, and that sentence is the only thing
			// telling the administrator which of their URIs was rejected and why. Handed
			// to JSONError as a plain error it becomes a generic 500 and the sentence goes
			// to the log instead of the screen (#122).
			render.HandleAPIErrorJSON(httpHelper, w, r, err)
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
