package adminclienthandlers

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/leodip/goiabada/adminconsole/internal/duration"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/sessionstore"
)

// clientTokensGetAPI is what the client tokens page GET needs: the client envelope, which carries
// globalSettings and callerCan beside the client (#1127 decisions 13 and 14).
type clientTokensGetAPI interface {
	GetClient(ctx context.Context, accessToken string, clientID int64) (*api.GetClientResponse, error)
}

// clientTokensPostAPI is what the client tokens page POST needs: the client envelope, the token
// settings write, and the write of "Require DPoP for token requests".
type clientTokensPostAPI interface {
	GetClient(ctx context.Context, accessToken string, clientID int64) (*api.GetClientResponse, error)
	UpdateClientTokens(ctx context.Context, accessToken string, clientID int64, request *api.UpdateClientTokensRequest) (*api.ClientResponse, error)
	UpdateClientDPoP(ctx context.Context, accessToken string, clientID int64, request *api.UpdateClientDPoPRequest) (*api.ClientResponse, error)
}

// clientTokens is what the Tokens tab's inputs show: the client as stored on a first draw, or as
// submitted when a refused save is drawn again, a duration that is not a number included.
//
// DPoPBoundAccessTokens is "Require DPoP for token requests" (#42 decisions 12 and 13), a switch of
// the tab's one form, saved by its one Save: HandleTokensPost writes it through the auth server's
// route for it, PUT /clients/{id}/dpop, and only when it changed, as the Settings tab writes its
// administrative scopes allowance (#542). The admin console's own client, the system-level one, is
// not offered it: the tab draws no switch for it, and its save never writes it.
type clientTokens struct {
	TokenExpirationInSeconds                string
	RefreshTokenOfflineIdleTimeoutInSeconds string
	RefreshTokenOfflineMaxLifetimeInSeconds string
	IncludeOpenIDConnectClaimsInAccessToken string
	IncludeOpenIDConnectClaimsInIDToken     string
	DPoPBoundAccessTokens                   bool
}

// clientTokensFrom draws the Tokens tab from the client as the auth server answers it.
func clientTokensFrom(c *api.ClientResponse) clientTokens {
	return clientTokens{
		TokenExpirationInSeconds:                strconv.Itoa(c.TokenExpirationInSeconds),
		RefreshTokenOfflineIdleTimeoutInSeconds: strconv.Itoa(c.RefreshTokenOfflineIdleTimeoutInSeconds),
		RefreshTokenOfflineMaxLifetimeInSeconds: strconv.Itoa(c.RefreshTokenOfflineMaxLifetimeInSeconds),
		IncludeOpenIDConnectClaimsInAccessToken: c.IncludeOpenIDConnectClaimsInAccessToken,
		IncludeOpenIDConnectClaimsInIDToken:     c.IncludeOpenIDConnectClaimsInIDToken,
		DPoPBoundAccessTokens:                   c.DPoPBoundAccessTokens,
	}
}

func HandleTokensGet(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient clientTokensGetAPI,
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

		settingsInfo := clientTokensFrom(client)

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
			"settings":          settingsInfo,
			"client":            client,
			"global":            clientEnvelope.GlobalSettings,
			"callerCan":         clientEnvelope.CallerCan,
			"savedSuccessfully": savedSuccessfully,
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_clients_tokens.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

// HandleTokensPost saves the Tokens tab: the token settings through the client's tokens route, then
// "Require DPoP for token requests" through its own route when the switch differs from the stored
// requirement. The claims choices and the switch are read from the body alone: a browser submits an
// unticked checkbox as nothing, so its absence means off, a value in the query is no submission of
// this form, and only the checkbox's own value switches it on. The admin console's own client keeps
// its stored requirement whatever the body says.
//
// The two writes are two requests, so a refused requirement leaves the token settings saved: the tab
// is drawn again from the client as it now stands, saying the settings were saved, with the refusal
// beside the switch.
func HandleTokensPost(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient clientTokensPostAPI,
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

		requireDPoP := r.PostFormValue("dpopBoundAccessTokens") == "on"
		if client.IsSystemLevelClient {
			requireDPoP = client.DPoPBoundAccessTokens
		}

		settingsInfo := clientTokens{
			TokenExpirationInSeconds:                strings.TrimSpace(r.FormValue("tokenExpirationInSeconds")),
			RefreshTokenOfflineIdleTimeoutInSeconds: strings.TrimSpace(r.FormValue("refreshTokenOfflineIdleTimeoutInSeconds")),
			RefreshTokenOfflineMaxLifetimeInSeconds: strings.TrimSpace(r.FormValue("refreshTokenOfflineMaxLifetimeInSeconds")),
			IncludeOpenIDConnectClaimsInAccessToken: strings.TrimSpace(r.PostFormValue("includeOpenIDConnectClaimsInAccessToken")),
			IncludeOpenIDConnectClaimsInIDToken:     strings.TrimSpace(r.PostFormValue("includeOpenIDConnectClaimsInIdToken")),
			DPoPBoundAccessTokens:                   requireDPoP,
		}

		// A refused save draws every input as submitted, a duration that is not a number and both
		// choices included; the title comes from the stored client, and the global values the choices
		// name from the client's globalSettings (#1127 decision 14).
		renderError := func(message, errorField string) {
			bind := map[string]interface{}{
				"settings":   settingsInfo,
				"client":     client,
				"global":     clientEnvelope.GlobalSettings,
				"callerCan":  clientEnvelope.CallerCan,
				"error":      message,
				"errorField": errorField,
			}

			renderErr := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_clients_tokens.html", bind)
			if renderErr != nil {
				httpHelper.InternalServerError(w, r, renderErr)
			}
		}

		// Validate each client override against decision 7's whole-number rules and shared bounds
		// (0 inherits the global setting, including +0 and -0; negative, malformed, above-max and
		// overflowing values are refused here without calling the Admin API; #1204 decision 7).
		bounds := api.AllDurationBounds().ClientTokens
		parseDuration := func(raw string, fieldBounds api.DurationBounds, malformedKey, outOfRangeCode string) (int, string, bool) {
			res := duration.ParseWholeSeconds(raw, fieldBounds)
			switch res.Status {
			case duration.ParseOK:
				return res.Seconds, "", true
			case duration.ParseBelowMin, duration.ParseAboveMax:
				return 0, i18n.NewLocalizedError(outOfRangeCode, map[string]any{"max": fieldBounds.MaxSeconds}).Localize(r.Context()), false
			default:
				return 0, i18n.T(r.Context(), malformedKey), false
			}
		}

		tokenExpirationInSeconds, msg, ok := parseDuration(settingsInfo.TokenExpirationInSeconds, bounds.TokenExpirationInSeconds,
			"adminconsole.refusal.client_tokens.token_expiration_invalid",
			i18n.ErrCodeClientTokensTokenExpirationOutOfRange)
		if !ok {
			renderError(msg, "tokenExpirationInSeconds")
			return
		}

		refreshTokenOfflineIdleTimeoutInSeconds, msg, ok := parseDuration(settingsInfo.RefreshTokenOfflineIdleTimeoutInSeconds, bounds.RefreshTokenOfflineIdleTimeoutInSeconds,
			"adminconsole.refusal.client_tokens.offline_idle_timeout_invalid",
			i18n.ErrCodeClientTokensOfflineIdleTimeoutOutOfRange)
		if !ok {
			renderError(msg, "refreshTokenOfflineIdleTimeoutInSeconds")
			return
		}

		refreshTokenOfflineMaxLifetimeInSeconds, msg, ok := parseDuration(settingsInfo.RefreshTokenOfflineMaxLifetimeInSeconds, bounds.RefreshTokenOfflineMaxLifetimeInSeconds,
			"adminconsole.refusal.client_tokens.offline_max_lifetime_invalid",
			i18n.ErrCodeClientTokensOfflineMaxLifetimeOutOfRange)
		if !ok {
			renderError(msg, "refreshTokenOfflineMaxLifetimeInSeconds")
			return
		}

		updateReq := &api.UpdateClientTokensRequest{
			TokenExpirationInSeconds:                tokenExpirationInSeconds,
			RefreshTokenOfflineIdleTimeoutInSeconds: refreshTokenOfflineIdleTimeoutInSeconds,
			RefreshTokenOfflineMaxLifetimeInSeconds: refreshTokenOfflineMaxLifetimeInSeconds,
			IncludeOpenIDConnectClaimsInAccessToken: settingsInfo.IncludeOpenIDConnectClaimsInAccessToken,
			IncludeOpenIDConnectClaimsInIDToken:     settingsInfo.IncludeOpenIDConnectClaimsInIDToken,
		}

		pagePath := fmt.Sprintf("/admin/clients/%v/tokens", client.ID)

		updated, err := apiClient.UpdateClientTokens(r.Context(), jwtInfo.TokenResponse.AccessToken, id, updateReq)
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, pagePath)
				return
			}
			render.HandleAPIErrorWithCallback(httpHelper, w, r, err, func(message string) {
				renderError(message, render.ErrorField(err, clientTokensErrorFields))
			})
			return
		}

		if requireDPoP != client.DPoPBoundAccessTokens {
			renderDPoPError := func(message string) {
				stored := client
				if updated != nil {
					stored = updated
				}
				bind := map[string]interface{}{
					"settings":          clientTokensFrom(stored),
					"client":            stored,
					"global":            clientEnvelope.GlobalSettings,
					"callerCan":         clientEnvelope.CallerCan,
					"savedSuccessfully": true,
					"dpopError":         message,
				}
				renderErr := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_clients_tokens.html", bind)
				if renderErr != nil {
					httpHelper.InternalServerError(w, r, renderErr)
				}
			}
			_, err = apiClient.UpdateClientDPoP(r.Context(), jwtInfo.TokenResponse.AccessToken, id,
				&api.UpdateClientDPoPRequest{DPoPBoundAccessTokens: &requireDPoP})
			if err != nil {
				if render.IsStepUpRequired(err) {
					render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, pagePath)
					return
				}
				render.HandleAPIErrorWithCallback(httpHelper, w, r, err, renderDPoPError)
				return
			}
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
