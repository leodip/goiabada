package adminsettingshandlers

import (
	"context"
	"net/http"

	"github.com/leodip/goiabada/adminconsole/internal/duration"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/sessionstore"

	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/i18n"
)

// settingsTokensReadAPI is what the token settings page needs to read.
type settingsTokensReadAPI interface {
	GetSettingsTokens(ctx context.Context, accessToken string) (*api.SettingsTokensResponse, error)
}

// settingsTokensWriteAPI is what the token settings save needs.
type settingsTokensWriteAPI interface {
	UpdateSettingsTokens(ctx context.Context, accessToken string, request *api.UpdateSettingsTokensRequest) (*api.SettingsTokensResponse, error)
}

func HandleTokensGet(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient settingsTokensReadAPI,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		// Get access token
		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.InternalServerError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		// Fetch settings from API
		apiResp, err := apiClient.GetSettingsTokens(r.Context(), jwtInfo.TokenResponse.AccessToken)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}

		settingsInfo := SettingsTokenGet{
			TokenExpirationInSeconds:                apiResp.TokenExpirationInSeconds,
			RefreshTokenOfflineIdleTimeoutInSeconds: apiResp.RefreshTokenOfflineIdleTimeoutInSeconds,
			RefreshTokenOfflineMaxLifetimeInSeconds: apiResp.RefreshTokenOfflineMaxLifetimeInSeconds,
			IncludeOpenIDConnectClaimsInAccessToken: apiResp.IncludeOpenIDConnectClaimsInAccessToken,
			IncludeOpenIDConnectClaimsInIDToken:     apiResp.IncludeOpenIDConnectClaimsInIDToken,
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
			"settings":          settingsInfo,
			"savedSuccessfully": savedSuccessfully,
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_settings_tokens.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

func HandleTokensPost(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient settingsTokensWriteAPI,
	signIn render.StepUpPreparer,
	baseURL string,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		// Get access token
		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.InternalServerError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		// Read the claims checkboxes from the POST body only (no URL query fallback).
		settingsInfo := SettingsTokenPost{
			TokenExpirationInSeconds:                r.FormValue("tokenExpirationInSeconds"),
			RefreshTokenOfflineIdleTimeoutInSeconds: r.FormValue("refreshTokenOfflineIdleTimeoutInSeconds"),
			RefreshTokenOfflineMaxLifetimeInSeconds: r.FormValue("refreshTokenOfflineMaxLifetimeInSeconds"),
			IncludeOpenIDConnectClaimsInAccessToken: r.PostFormValue("includeOpenIDConnectClaimsInAccessToken") == "on",
			IncludeOpenIDConnectClaimsInIDToken:     r.PostFormValue("includeOpenIDConnectClaimsInIdToken") == "on",
		}

		renderError := func(message, errorField string) {
			bind := map[string]interface{}{
				"settings":   settingsInfo,
				"error":      message,
				"errorField": errorField,
			}

			err := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_settings_tokens.html", bind)
			if err != nil {
				httpHelper.InternalServerError(w, r, err)
			}
		}

		// Validate each duration against decision 7's whole-number rules and the shared bounds so
		// preview and save agree before anything reaches the Admin API (#1204 decision 7).
		bounds := api.AllDurationBounds().SettingsTokens
		parseDuration := func(raw string, fieldBounds api.DurationBounds, malformedKey, belowMinCode, aboveMaxCode string) (int, string, bool) {
			res := duration.ParseWholeSeconds(raw, fieldBounds)
			switch res.Status {
			case duration.ParseOK:
				return res.Seconds, "", true
			case duration.ParseBelowMin:
				return 0, i18n.NewLocalizedError(belowMinCode, nil).Localize(r.Context()), false
			case duration.ParseAboveMax:
				return 0, i18n.NewLocalizedError(aboveMaxCode, map[string]any{"max": fieldBounds.MaxSeconds}).Localize(r.Context()), false
			default:
				return 0, i18n.T(r.Context(), malformedKey), false
			}
		}

		tokenExp, msg, ok := parseDuration(settingsInfo.TokenExpirationInSeconds, bounds.TokenExpirationInSeconds,
			"adminconsole.refusal.settings_tokens.token_expiration_invalid",
			i18n.ErrCodeSettingsTokensTokenExpirationNotPositive,
			i18n.ErrCodeSettingsTokensTokenExpirationTooLarge)
		if !ok {
			renderError(msg, "tokenExpirationInSeconds")
			return
		}
		idle, msg, ok := parseDuration(settingsInfo.RefreshTokenOfflineIdleTimeoutInSeconds, bounds.RefreshTokenOfflineIdleTimeoutInSeconds,
			"adminconsole.refusal.settings_tokens.offline_idle_timeout_invalid",
			i18n.ErrCodeSettingsTokensOfflineIdleTimeoutNotPositive,
			i18n.ErrCodeSettingsTokensOfflineIdleTimeoutTooLarge)
		if !ok {
			renderError(msg, "refreshTokenOfflineIdleTimeoutInSeconds")
			return
		}
		maxlife, msg, ok := parseDuration(settingsInfo.RefreshTokenOfflineMaxLifetimeInSeconds, bounds.RefreshTokenOfflineMaxLifetimeInSeconds,
			"adminconsole.refusal.settings_tokens.offline_max_lifetime_invalid",
			i18n.ErrCodeSettingsTokensOfflineMaxLifetimeNotPositive,
			i18n.ErrCodeSettingsTokensOfflineMaxLifetimeTooLarge)
		if !ok {
			renderError(msg, "refreshTokenOfflineMaxLifetimeInSeconds")
			return
		}

		updateReq := &api.UpdateSettingsTokensRequest{
			TokenExpirationInSeconds:                tokenExp,
			RefreshTokenOfflineIdleTimeoutInSeconds: idle,
			RefreshTokenOfflineMaxLifetimeInSeconds: maxlife,
			IncludeOpenIDConnectClaimsInAccessToken: settingsInfo.IncludeOpenIDConnectClaimsInAccessToken,
			IncludeOpenIDConnectClaimsInIDToken:     settingsInfo.IncludeOpenIDConnectClaimsInIDToken,
		}

		_, err := apiClient.UpdateSettingsTokens(r.Context(), jwtInfo.TokenResponse.AccessToken, updateReq)
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, "/admin/settings/tokens")
				return
			}
			render.HandleAPIErrorWithCallback(httpHelper, w, r, err, func(message string) {
				renderError(message, render.ErrorField(err, tokensErrorFields))
			})
			return
		}

		sess, err := httpSession.Get(r, builtin.AdminConsoleSessionName)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		pagePath := "/admin/settings/tokens"
		sess.SetFlash(pagePath, "savedSuccessfully", "true")
		err = httpSession.Save(r, w, sess)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		http.Redirect(w, r, baseURL+pagePath, http.StatusFound)
	}
}
