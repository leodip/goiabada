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

// effectiveWebOrigin is one row of the server-wide list the page renders beside the client's own.
// ClientIdentifier is a label saying which app the origin was registered for, not a boundary:
// every row in the list is honoured for every client.
type effectiveWebOrigin struct {
	Origin           string
	ClientIdentifier string
}

// clientWebOriginsGetAPI is what the web origins page GET needs: the client envelope with
// callerCan, and every other client it lists effective origins from.
type clientWebOriginsGetAPI interface {
	GetAllClients(ctx context.Context, accessToken string) ([]api.ClientResponse, error)
	GetClient(ctx context.Context, accessToken string, clientID int64) (*api.GetClientResponse, error)
}

// clientWebOriginsPostAPI is what the web origins save POST needs.
type clientWebOriginsPostAPI interface {
	UpdateClientWebOrigins(ctx context.Context, accessToken string, clientID int64, request *api.UpdateClientWebOriginsRequest) (*api.ClientResponse, error)
}

func HandleWebOriginsGet(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient clientWebOriginsGetAPI,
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

		// The effective list, which is the page's honest answer to "what may call these
		// endpoints from a browser today". middleware.CORS checks an incoming Origin against
		// every row in the table regardless of which client it was registered against, because
		// a CORS preflight carries no client identity, so an origin listed on the least-trusted
		// client is permitted for every client. The page used to show only this client's rows,
		// which implied a scoping the server does not honour, and an administrator could not
		// answer the question without opening every client in turn (#250).
		//
		// This needs no new endpoint: GET /api/v1/admin/clients already loads WebOrigins for
		// every client it returns. Assembled here rather than in the template, so the template
		// displays a list it is handed and holds no rule.
		allClients, err := apiClient.GetAllClients(r.Context(), jwtInfo.TokenResponse.AccessToken)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}

		effectiveWebOrigins := make([]effectiveWebOrigin, 0)
		for _, c := range allClients {
			for _, origin := range c.WebOrigins {
				effectiveWebOrigins = append(effectiveWebOrigins, effectiveWebOrigin{
					Origin:           origin.Origin,
					ClientIdentifier: c.ClientIdentifier,
				})
			}
		}
		sort.Slice(effectiveWebOrigins, func(i, j int) bool {
			if effectiveWebOrigins[i].Origin != effectiveWebOrigins[j].Origin {
				return effectiveWebOrigins[i].Origin < effectiveWebOrigins[j].Origin
			}
			return effectiveWebOrigins[i].ClientIdentifier < effectiveWebOrigins[j].ClientIdentifier
		})

		// No AuthorizationCodeEnabled in this bind. The page no longer gates on it: a web origin
		// is needed when the client's app is JavaScript in a browser, which no flow flag
		// expresses, and the auth server's own endpoint stopped asking too (#250).
		adminClientWebOrigins := struct {
			ClientID            int64
			ClientIdentifier    string
			WebOrigins          []string
			EffectiveWebOrigins []effectiveWebOrigin
			IsSystemLevelClient bool
			IsPublic            bool
		}{
			ClientID:            clientResp.ID,
			ClientIdentifier:    clientResp.ClientIdentifier,
			EffectiveWebOrigins: effectiveWebOrigins,
			IsSystemLevelClient: clientResp.IsSystemLevelClient,
			IsPublic:            clientResp.IsPublic,
		}

		sort.Slice(clientResp.WebOrigins, func(i, j int) bool {
			return clientResp.WebOrigins[i].Origin < clientResp.WebOrigins[j].Origin
		})

		// A slice, in the order just sorted, for the reason the redirect URIs page gives.
		adminClientWebOrigins.WebOrigins = make([]string, 0, len(clientResp.WebOrigins))
		for _, origin := range clientResp.WebOrigins {
			adminClientWebOrigins.WebOrigins = append(adminClientWebOrigins.WebOrigins, origin.Origin)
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
			"client":            adminClientWebOrigins,
			"callerCan":         clientEnvelope.CallerCan,
			"savedSuccessfully": savedSuccessfully,
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_clients_web_origins.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

func HandleWebOriginsPost(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient clientWebOriginsPostAPI,
	signIn render.StepUpPreparer,
	baseURL string,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		body, err := io.ReadAll(r.Body)
		if err != nil {
			render.JSONBadRequestBody(httpHelper, w, r)
			return
		}

		var data WebOriginsPostInput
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
		req := &api.UpdateClientWebOriginsRequest{
			WebOrigins:         data.WebOrigins,
			ExpectedWebOrigins: data.ExpectedWebOrigins,
		}
		_, err = apiClient.UpdateClientWebOrigins(r.Context(), jwtInfo.TokenResponse.AccessToken, data.ClientID, req)
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpJSON(httpHelper, w, r, signIn, baseURL, clientTabReturnPath(r, "web-origins"))
				return
			}
			// Not JSONError directly: the API refuses a web origin with a 400 whose description
			// names the offending value and says what an origin should look like, and that
			// sentence is the only thing telling the administrator what to type instead. Handed
			// to JSONError as a plain error it becomes a generic 500 and the sentence goes to
			// the log. This is the same defect #122 fixed on the Redirect URIs page, and it
			// bites here now that the API refuses shapes this page's own new URL().origin
			// happily produces, such as a non-ASCII host or an IPv6 literal (#250).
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
