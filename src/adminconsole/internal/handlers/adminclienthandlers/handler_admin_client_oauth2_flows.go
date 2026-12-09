package adminclienthandlers

import (
	"context"
	"fmt"
	"net/http"
	"strconv"

	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/sessionstore"
)

// clientOAuth2FlowsAPI is what the OAuth2 flows page needs: the client, the global switches it
// reads against, and the write.
type clientOAuth2FlowsAPI interface {
	GetClientByID(ctx context.Context, accessToken string, clientID int64) (*api.ClientResponse, error)
	GetSettingsGeneral(ctx context.Context, accessToken string) (*api.SettingsGeneralResponse, error)
	UpdateClientOAuth2Flows(ctx context.Context, accessToken string, clientID int64, request *api.UpdateClientOAuth2FlowsRequest) (*api.ClientResponse, error)
}

// ClientOAuth2Flows is what the OAuth2 flows tab is drawn from.
type ClientOAuth2Flows struct {
	ClientID                                      int64
	ClientIdentifier                              string
	IsPublic                                      bool
	AuthorizationCodeEnabled                      bool
	ClientCredentialsEnabled                      bool
	IsSystemLevelClient                           bool
	PKCERequired                                  *bool
	GlobalPKCERequired                            bool
	ImplicitGrantEnabled                          *bool
	GlobalImplicitFlowEnabled                     bool
	ResourceOwnerPasswordCredentialsEnabled       *bool
	GlobalResourceOwnerPasswordCredentialsEnabled bool
}

func clientOAuth2FlowsFrom(client *api.ClientResponse, settingsResp *api.SettingsGeneralResponse) ClientOAuth2Flows {
	return ClientOAuth2Flows{
		ClientID:                                client.ID,
		ClientIdentifier:                        client.ClientIdentifier,
		IsPublic:                                client.IsPublic,
		AuthorizationCodeEnabled:                client.AuthorizationCodeEnabled,
		ClientCredentialsEnabled:                client.ClientCredentialsEnabled,
		IsSystemLevelClient:                     client.IsSystemLevelClient,
		PKCERequired:                            client.PKCERequired,
		GlobalPKCERequired:                      settingsResp.PKCERequired,
		ImplicitGrantEnabled:                    client.ImplicitGrantEnabled,
		GlobalImplicitFlowEnabled:               settingsResp.ImplicitFlowEnabled,
		ResourceOwnerPasswordCredentialsEnabled: client.ResourceOwnerPasswordCredentialsEnabled,
		GlobalResourceOwnerPasswordCredentialsEnabled: settingsResp.ResourceOwnerPasswordCredentialsEnabled,
	}
}

func HandleOAuth2FlowsGet(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient clientOAuth2FlowsAPI,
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
		client, err := apiClient.GetClientByID(r.Context(), jwtInfo.TokenResponse.AccessToken, id)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if client == nil {
			httpHelper.NotFound(w, r)
			return
		}

		// Fetch global settings to get the global PKCE setting
		settingsResp, err := apiClient.GetSettingsGeneral(r.Context(), jwtInfo.TokenResponse.AccessToken)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}

		adminClientOAuth2Flows := clientOAuth2FlowsFrom(client, settingsResp)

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
			"client":            adminClientOAuth2Flows,
			"savedSuccessfully": savedSuccessfully,
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_clients_oauth2_flows.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

func HandleOAuth2FlowsPost(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient clientOAuth2FlowsAPI,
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
		client, err := apiClient.GetClientByID(r.Context(), jwtInfo.TokenResponse.AccessToken, id)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if client == nil {
			httpHelper.NotFound(w, r)
			return
		}

		authCodeEnabled := r.FormValue("authCodeEnabled") == "on"
		clientCredentialsEnabled := r.FormValue("clientCredentialsEnabled") == "on"

		// Handle tri-state PKCE: "global" = nil (use global), "on" = true (required), "off" = false (optional)
		pkceRequiredValue := r.FormValue("pkceRequired")
		var pkceRequired *bool
		switch pkceRequiredValue {
		case "on":
			t := true
			pkceRequired = &t
		case "off":
			f := false
			pkceRequired = &f
		default:
			// "global" or empty - use nil to inherit global setting
			pkceRequired = nil
		}

		// Handle tri-state implicit flow: "global" = nil (use global), "on" = true (enabled), "off" = false (disabled)
		implicitGrantEnabledValue := r.FormValue("implicitGrantEnabled")
		var implicitGrantEnabled *bool
		switch implicitGrantEnabledValue {
		case "on":
			t := true
			implicitGrantEnabled = &t
		case "off":
			f := false
			implicitGrantEnabled = &f
		default:
			// "global" or empty - use nil to inherit global setting
			implicitGrantEnabled = nil
		}

		// Handle tri-state ROPC flow: "global" = nil (use global), "on" = true (enabled), "off" = false (disabled)
		// RFC 6749 Section 4.3
		// SECURITY NOTE: ROPC is deprecated in OAuth 2.1 due to credential exposure risks
		ropcEnabledValue := r.FormValue("ropcEnabled")
		var ropcEnabled *bool
		switch ropcEnabledValue {
		case "on":
			t := true
			ropcEnabled = &t
		case "off":
			f := false
			ropcEnabled = &f
		default:
			// "global" or empty - use nil to inherit global setting
			ropcEnabled = nil
		}

		// On the admin console's own client, both recommended flows are drawn disabled and never
		// submitted by a browser, so their stored values stand whatever the form posted (#1033
		// decisions 5 and 11).
		if client.IsSystemLevelClient {
			authCodeEnabled = client.AuthorizationCodeEnabled
			clientCredentialsEnabled = client.ClientCredentialsEnabled
		}
		if client.IsPublic {
			clientCredentialsEnabled = false
		}

		// Build API request and update via auth server
		req := &api.UpdateClientOAuth2FlowsRequest{
			AuthorizationCodeEnabled:                authCodeEnabled,
			ClientCredentialsEnabled:                clientCredentialsEnabled,
			PKCERequired:                            pkceRequired,
			ImplicitGrantEnabled:                    implicitGrantEnabled,
			ResourceOwnerPasswordCredentialsEnabled: ropcEnabled,
		}
		_, err = apiClient.UpdateClientOAuth2Flows(r.Context(), jwtInfo.TokenResponse.AccessToken, client.ID, req)
		if err != nil {
			render.HandleAPIErrorWithCallback(httpHelper, w, r, err, func(message string) {
				settingsResp, settingsErr := apiClient.GetSettingsGeneral(r.Context(), jwtInfo.TokenResponse.AccessToken)
				if settingsErr != nil {
					render.HandleAPIError(httpHelper, w, r, settingsErr)
					return
				}
				shown := clientOAuth2FlowsFrom(client, settingsResp)
				shown.AuthorizationCodeEnabled = authCodeEnabled
				shown.ClientCredentialsEnabled = clientCredentialsEnabled
				shown.PKCERequired = pkceRequired
				shown.ImplicitGrantEnabled = implicitGrantEnabled
				shown.ResourceOwnerPasswordCredentialsEnabled = ropcEnabled
				bind := map[string]interface{}{
					"client": shown,
					"error":  message,
				}
				if renderErr := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_clients_oauth2_flows.html", bind); renderErr != nil {
					httpHelper.InternalServerError(w, r, renderErr)
				}
			})
			return
		}

		sess, err := httpSession.Get(r, builtin.AdminConsoleSessionName)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		pagePath := fmt.Sprintf("/admin/clients/%v/oauth2-flows", client.ID)
		sess.SetFlash(pagePath, "savedSuccessfully", "true")
		err = httpSession.Save(r, w, sess)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		http.Redirect(w, r, baseURL+pagePath, http.StatusFound)
	}
}
