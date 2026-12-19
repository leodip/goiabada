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

// clientAccountReturnURIsGetAPI is what the Account return URIs page GET needs: the client
// envelope, which carries globalSettings and callerCan beside the client.
type clientAccountReturnURIsGetAPI interface {
	GetClient(ctx context.Context, accessToken string, clientID int64) (*api.GetClientResponse, error)
}

// clientAccountReturnURIsPostAPI is what the Account return URIs save POST needs.
type clientAccountReturnURIsPostAPI interface {
	UpdateClientAccountReturnURIs(ctx context.Context, accessToken string, clientID int64, request *api.UpdateClientAccountReturnURIsRequest) (*api.ClientResponse, error)
}

// HandleAccountReturnURIsGet draws a client's Account return URIs tab: the addresses an
// authserver account-management card may send the user back to, kept apart from redirect URIs and
// sign-out redirect URIs (#1275). It is gated as the Redirect URIs tab is, since a client that
// signs nobody in through a browser has no browser account screen to return from.
func HandleAccountReturnURIsGet(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient clientAccountReturnURIsGetAPI,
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

		rows := make([]RedirectURIRow, 0, len(clientResp.AccountReturnURIs))
		for _, uri := range clientResp.AccountReturnURIs {
			rows = append(rows, RedirectURIRow{
				URI:      uri.URI,
				Problems: uri.Problems,
			})
		}
		sort.Slice(rows, func(i, j int) bool {
			return rows[i].URI < rows[j].URI
		})

		client := struct {
			ClientID                   int64
			ClientIdentifier           string
			CanManageAccountReturnURIs bool
			AccountReturnURIs          []RedirectURIRow
			IsSystemLevelClient        bool
			IsPublic                   bool
		}{
			ClientID:                   clientResp.ID,
			ClientIdentifier:           clientResp.ClientIdentifier,
			CanManageAccountReturnURIs: usesARedirectFlow(clientResp, clientEnvelope.GlobalSettings),
			AccountReturnURIs:          rows,
			IsSystemLevelClient:        clientResp.IsSystemLevelClient,
			IsPublic:                   clientResp.IsPublic,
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
			"client":            client,
			"callerCan":         clientEnvelope.CallerCan,
			"savedSuccessfully": savedSuccessfully,
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_clients_account_return_uris.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

// HandleAccountReturnURIsPost saves the list the page sends, beside the list as the page loaded
// it, through the admin API, which refuses a save from an outdated page (#428, #1275).
func HandleAccountReturnURIsPost(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient clientAccountReturnURIsPostAPI,
	signIn render.StepUpPreparer,
	baseURL string,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		body, err := io.ReadAll(r.Body)
		if err != nil {
			render.JSONBadRequestBody(httpHelper, w, r)
			return
		}

		var data AccountReturnURIsPostInput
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

		req := &api.UpdateClientAccountReturnURIsRequest{
			AccountReturnURIs:         data.AccountReturnURIs,
			ExpectedAccountReturnURIs: data.ExpectedAccountReturnURIs,
		}
		_, err = apiClient.UpdateClientAccountReturnURIs(r.Context(), jwtInfo.TokenResponse.AccessToken, data.ClientID, req)
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpJSON(httpHelper, w, r, signIn, baseURL, clientTabReturnPath(r, "account-return-uris"))
				return
			}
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

		httpHelper.EncodeJSON(w, r, struct{ Success bool }{Success: true})
	}
}
