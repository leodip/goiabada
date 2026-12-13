package adminclienthandlers

import (
	"context"
	"fmt"
	"net/http"
	"strconv"

	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/securerandom"
	"github.com/leodip/goiabada/core/sessionstore"
)

// clientAuthenticationGetAPI is what the client authentication page GET needs: the client with
// callerCan, and its secret only when the caller holds clients.secret and
// callerCan.readOrReplaceSecret (#403, #1127 decision 15).
type clientAuthenticationGetAPI interface {
	GetClient(ctx context.Context, accessToken string, clientID int64) (*api.GetClientResponse, error)
	GetClientSecret(ctx context.Context, accessToken string, clientID int64) (string, error)
}

// clientAuthenticationPostAPI is what the client authentication page POST needs.
type clientAuthenticationPostAPI interface {
	GetClient(ctx context.Context, accessToken string, clientID int64) (*api.GetClientResponse, error)
	GetClientSecret(ctx context.Context, accessToken string, clientID int64) (string, error)
	UpdateClientAuthentication(ctx context.Context, accessToken string, clientID int64, request *api.UpdateClientAuthenticationRequest) (*api.ClientResponse, error)
}

// ClientAuthentication is what the Authentication tab is drawn from. The tab binds two: "client",
// the values its inputs show, and "storedClient", the client as the auth server holds it, which the
// page title and the original state and secret its confirmation dialogs compare against are drawn
// from. They differ only when a refused save is drawn again, with the inputs keeping what was
// submitted, so the same change attempted again is asked again (#562 decision 6).
type ClientAuthentication struct {
	ClientID            int64
	ClientIdentifier    string
	IsPublic            bool
	ClientSecret        string
	IsSystemLevelClient bool
	// TokenEndpointAuthMethod is the method a self-registered confidential client is held to,
	// client_secret_basic or client_secret_post, which the tab names with the other one refused,
	// and empty for a client not held to one, for which it shows nothing (#708 decision 5). The
	// tab only shows it: nothing the tab saves sets it.
	TokenEndpointAuthMethod string
	// SecretRotation is non-nil only on admin-console-client when a staged secret rotation is
	// pending (#1033). Never carries secret values.
	SecretRotation *api.ClientSecretRotationStatusResponse
}

// clientAuthenticationFrom draws the Authentication tab from the client and its secret as the auth
// server answers them.
func clientAuthenticationFrom(c *api.ClientResponse, clientSecret string) ClientAuthentication {
	return ClientAuthentication{
		ClientID:                c.ID,
		ClientIdentifier:        c.ClientIdentifier,
		IsPublic:                c.IsPublic,
		ClientSecret:            clientSecret,
		IsSystemLevelClient:     c.IsSystemLevelClient,
		TokenEndpointAuthMethod: c.TokenEndpointAuthMethod,
		SecretRotation:          c.SecretRotation,
	}
}

func HandleAuthenticationGet(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient clientAuthenticationGetAPI,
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
		client := &clientEnvelope.Client

		// Read the secret only on a confidential client for a caller holding clients.secret whose
		// callerCan.readOrReplaceSecret is true (#1127 decision 15). Each read is audited as
		// viewed_client_secret.
		clientSecret := ""
		if !client.IsPublic && jwtInfo.HasAbility(abilities.ClientsSecret) && clientEnvelope.CallerCan.ReadOrReplaceSecret {
			clientSecret, err = apiClient.GetClientSecret(r.Context(), jwtInfo.TokenResponse.AccessToken, id)
			if err != nil {
				if render.IsStepUpRequired(err) {
					render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, fmt.Sprintf("/admin/clients/%v/authentication", id))
					return
				}
				render.HandleAPIError(httpHelper, w, r, err)
				return
			}
		}

		adminClientAuthentication := clientAuthenticationFrom(client, clientSecret)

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
			"client":            adminClientAuthentication,
			"storedClient":      adminClientAuthentication,
			"callerCan":         clientEnvelope.CallerCan,
			"savedSuccessfully": savedSuccessfully,
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_clients_authentication.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

func HandleAuthenticationPost(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient clientAuthenticationPostAPI,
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
		client := &clientEnvelope.Client
		canReadOrReplaceSecret := jwtInfo.HasAbility(abilities.ClientsSecret) && clientEnvelope.CallerCan.ReadOrReplaceSecret

		pagePath := fmt.Sprintf("/admin/clients/%v/authentication", client.ID)

		// The stored secret is read only for a refusal and only when the caller may read it, so a
		// save that succeeds records no viewed_client_secret of its own (#1127 decision 15).
		renderPage := func(submitted *ClientAuthentication, message, errorField string) {
			storedSecret := ""
			if !client.IsPublic && canReadOrReplaceSecret {
				var secretErr error
				storedSecret, secretErr = apiClient.GetClientSecret(r.Context(), jwtInfo.TokenResponse.AccessToken, client.ID)
				if secretErr != nil {
					if render.IsStepUpRequired(secretErr) {
						render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, pagePath)
						return
					}
					render.HandleAPIError(httpHelper, w, r, secretErr)
					return
				}
			}
			storedClient := clientAuthenticationFrom(client, storedSecret)
			shown := storedClient
			if submitted != nil {
				shown = *submitted
			}

			bind := map[string]interface{}{
				"client":       shown,
				"storedClient": storedClient,
				"callerCan":    clientEnvelope.CallerCan,
				"error":        message,
				"errorField":   errorField,
			}

			renderErr := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_clients_authentication.html", bind)
			if renderErr != nil {
				httpHelper.InternalServerError(w, r, renderErr)
			}
		}

		// The page's radios always send one of the two types, except on the admin console's own
		// client where Public is drawn disabled (#1033 decisions 5 and 11). On a healthy console
		// client, the stored confidential mode stands whatever the form posts; on a broken public
		// console client, the stored public mode stands unless the administrator explicitly picks
		// Confidential. For any other client, only a hand-made request reaches the default: with
		// no type to draw the submission under, the tab is drawn as stored, and the refusal marks
		// no field (#632).
		publicConfidential := r.FormValue("publicConfidential")
		var isPublic bool
		if client.IsSystemLevelClient {
			if client.IsPublic && publicConfidential == "confidential" {
				isPublic = false
			} else {
				isPublic = client.IsPublic
			}
		} else {
			switch publicConfidential {
			case "public":
				isPublic = true
			case "confidential":
				isPublic = false
			default:
				renderPage(nil, i18n.T(r.Context(), "adminconsole.refusal.client_authentication.type_required"), "")
				return
			}
		}

		// ClientSecret reads with r.PostFormValue rather than r.FormValue: r.Form merges the URL
		// query behind the request body, so
		// /admin/clients/{clientId}/authentication?clientSecret=... would have set a client
		// credential, leaving it in the browser's history, in the Referer of anything the page loads,
		// and in the access log of every proxy in front of the deployment. This route is POST-only
		// with a separate GET handler rendering the form, so the query was never a submission (#202).
		adminClientAuthentication := ClientAuthentication{
			ClientID:            client.ID,
			ClientIdentifier:    client.ClientIdentifier,
			IsPublic:            isPublic,
			ClientSecret:        r.PostFormValue("clientSecret"),
			IsSystemLevelClient: client.IsSystemLevelClient,
		}

		// A refusal of the save keeps what was submitted in the inputs.
		renderError := func(message, errorField string) {
			renderPage(&adminClientAuthentication, message, errorField)
		}

		// On a confidential client whose secret this caller may not read or replace, no secret
		// control was drawn; a save that keeps the client confidential sends nothing, since the
		// Admin API requires a secret for a confidential save and nothing changes (#1127 decision 15).
		if !client.IsPublic && !isPublic && !canReadOrReplaceSecret {
			http.Redirect(w, r, baseURL+pagePath, http.StatusFound)
			return
		}

		// Build API request
		req := &api.UpdateClientAuthenticationRequest{
			IsPublic:     adminClientAuthentication.IsPublic,
			ClientSecret: adminClientAuthentication.ClientSecret,
		}

		_, err = apiClient.UpdateClientAuthentication(r.Context(), jwtInfo.TokenResponse.AccessToken, client.ID, req)
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, pagePath)
				return
			}
			render.HandleAPIErrorWithCallback(httpHelper, w, r, err, func(message string) {
				renderError(message, render.ErrorField(err, clientAuthenticationErrorFields))
			})
			return
		}

		sess, err := httpSession.Get(r, builtin.AdminConsoleSessionName)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		sess.SetFlash(pagePath, "savedSuccessfully", "true")
		err = httpSession.Save(r, w, sess)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		http.Redirect(w, r, baseURL+pagePath, http.StatusFound)
	}
}

func HandleGenerateNewSecretGet(httpHelper HTTPHelper) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		newSecret := securerandom.String(60)

		result := map[string]string{
			"NewSecret": newSecret,
		}

		httpHelper.EncodeJSON(w, r, result)
	}
}
