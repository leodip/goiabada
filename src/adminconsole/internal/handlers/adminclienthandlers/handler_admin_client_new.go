package adminclienthandlers

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
)

func HandleNewGet(
	httpHelper HTTPHelper,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		bind := map[string]interface{}{
			"authorizationCodeEnabled": true,
			"allowRememberedBrowser":   true,
		}

		err := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_clients_new.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

// clientNewAPI is what the new client page needs: the one write it makes.
type clientNewAPI interface {
	CreateClient(ctx context.Context, accessToken string, request *api.CreateClientRequest) (*api.ClientResponse, error)
}

func HandleNewPost(
	httpHelper HTTPHelper,
	apiClient clientNewAPI,
	signIn render.StepUpPreparer,
	baseURL string,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		allowRememberedBrowser, sentAllowRememberedBrowser := submittedAllowRememberedBrowser(r, true)

		renderError := func(message, errorField string) {
			bind := map[string]interface{}{
				"error":                    message,
				"errorField":               errorField,
				"clientIdentifier":         r.FormValue("clientIdentifier"),
				"displayName":              r.FormValue("displayName"),
				"authorizationCodeEnabled": r.FormValue("authorizationCodeEnabled") == "on",
				"clientCredentialsEnabled": r.FormValue("clientCredentialsEnabled") == "on",
				"allowRememberedBrowser":   allowRememberedBrowser,
			}

			err := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_clients_new.html", bind)
			if err != nil {
				httpHelper.InternalServerError(w, r, err)
			}
		}

		// Get JWT info from context to extract access token
		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.InternalServerError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		clientIdentifier := r.FormValue("clientIdentifier")
		displayName := r.FormValue("displayName")

		if strings.TrimSpace(clientIdentifier) == "" {
			renderError(i18n.NewLocalizedError(i18n.ErrCodeClientIdentifierRequired, nil).Localize(r.Context()), "clientIdentifier")
			return
		}

		authorizationCodeEnabled := r.FormValue("authorizationCodeEnabled") == "on"
		clientCredentialsEnabled := r.FormValue("clientCredentialsEnabled") == "on"

		// Call AuthServer API to create client
		_, err := apiClient.CreateClient(r.Context(), jwtInfo.TokenResponse.AccessToken, &api.CreateClientRequest{
			ClientIdentifier:         strings.TrimSpace(clientIdentifier),
			DisplayName:              strings.TrimSpace(displayName),
			AuthorizationCodeEnabled: authorizationCodeEnabled,
			ClientCredentialsEnabled: clientCredentialsEnabled,
			AllowRememberedBrowser:   sentAllowRememberedBrowser,
		})
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, "/admin/clients/new")
				return
			}
			render.HandleAPIErrorWithCallback(httpHelper, w, r, err, func(message string) {
				renderError(message, render.ErrorField(err, clientErrorFields))
			})
			return
		}

		http.Redirect(w, r, fmt.Sprintf("%v/admin/clients", baseURL), http.StatusFound)
	}
}
