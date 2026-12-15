package adminsettingshandlers

import (
	"context"
	"errors"
	"net/http"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/duration"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/durationbounds"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/sessionstore"
)

// settingsTokensReadAPI is what the token settings page needs to read.
type settingsTokensReadAPI interface {
	GetSettingsTokens(ctx context.Context, accessToken string) (*api.SettingsTokensResponse, error)
}

// settingsTokensWriteAPI is what the token settings save needs: the save itself, plus the ordinary
// read used to redraw current authorized settings when a structurally unusable form arrives (#1204
// decision 6).
type settingsTokensWriteAPI interface {
	GetSettingsTokens(ctx context.Context, accessToken string) (*api.SettingsTokensResponse, error)
	UpdateSettingsTokens(ctx context.Context, accessToken string, request *api.UpdateSettingsTokensRequest) (*api.SettingsTokensResponse, error)
}

func settingsTokenGetFromResponse(apiResp *api.SettingsTokensResponse) SettingsTokenGet {
	return SettingsTokenGet{
		TokenExpirationInSeconds:                apiResp.TokenExpirationInSeconds,
		RefreshTokenOfflineIdleTimeoutInSeconds: apiResp.RefreshTokenOfflineIdleTimeoutInSeconds,
		RefreshTokenOfflineMaxLifetimeInSeconds: apiResp.RefreshTokenOfflineMaxLifetimeInSeconds,
		TokenExpiration:                         duration.FromSeconds(apiResp.TokenExpirationInSeconds),
		RefreshTokenOfflineIdleTimeout:          duration.FromSeconds(apiResp.RefreshTokenOfflineIdleTimeoutInSeconds),
		RefreshTokenOfflineMaxLifetime:          duration.FromSeconds(apiResp.RefreshTokenOfflineMaxLifetimeInSeconds),
		IncludeOpenIDConnectClaimsInAccessToken: apiResp.IncludeOpenIDConnectClaimsInAccessToken,
		IncludeOpenIDConnectClaimsInIDToken:     apiResp.IncludeOpenIDConnectClaimsInIDToken,
	}
}

func globalTokensFieldSpecs(bounds durationbounds.Tokens) []duration.FieldSpec {
	return []duration.FieldSpec{
		{
			Key:        "tokenExpiration",
			AmountName: "tokenExpirationAmount",
			UnitName:   "tokenExpirationUnit",
			Bounds:     bounds.TokenExpirationInSeconds,
		},
		{
			Key:        "refreshTokenOfflineIdleTimeout",
			AmountName: "refreshTokenOfflineIdleTimeoutAmount",
			UnitName:   "refreshTokenOfflineIdleTimeoutUnit",
			Bounds:     bounds.RefreshTokenOfflineIdleTimeoutInSeconds,
		},
		{
			Key:        "refreshTokenOfflineMaxLifetime",
			AmountName: "refreshTokenOfflineMaxLifetimeAmount",
			UnitName:   "refreshTokenOfflineMaxLifetimeUnit",
			Bounds:     bounds.RefreshTokenOfflineMaxLifetimeInSeconds,
		},
	}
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

		settingsInfo := settingsTokenGetFromResponse(apiResp)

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

		if err := r.ParseForm(); err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		bounds := durationbounds.All().SettingsTokens
		specs := globalTokensFieldSpecs(bounds)
		parsedForm := duration.ReadFormBody(
			r.PostForm,
			specs,
			"includeOpenIDConnectClaimsInAccessToken",
			"includeOpenIDConnectClaimsInIdToken",
		)
		if !parsedForm.Usable {
			// Structurally unusable submission (legacy, mixed, missing, duplicate, unknown,
			// query-only, or invalid-unit parts): make no writes, read current authorized stored
			// values, and redraw them with the localized review notice (#1204 decision 6).
			stored, err := apiClient.GetSettingsTokens(r.Context(), jwtInfo.TokenResponse.AccessToken)
			if err != nil {
				if render.IsStepUpRequired(err) {
					render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, "/admin/settings/tokens")
					return
				}
				render.HandleAPIError(httpHelper, w, r, err)
				return
			}
			bind := map[string]interface{}{
				"settings":   settingsTokenGetFromResponse(stored),
				"error":      render.StaleSettingsFormMessage(r.Context()),
				"errorField": "",
			}
			if renderErr := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_settings_tokens.html", bind); renderErr != nil {
				httpHelper.InternalServerError(w, r, renderErr)
			}
			return
		}

		// Read the claims checkboxes from the POST body only (no URL query fallback).
		settingsInfo := SettingsTokenPost{
			TokenExpiration:                         parsedForm.Fields["tokenExpiration"],
			RefreshTokenOfflineIdleTimeout:          parsedForm.Fields["refreshTokenOfflineIdleTimeout"],
			RefreshTokenOfflineMaxLifetime:          parsedForm.Fields["refreshTokenOfflineMaxLifetime"],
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

		// Validate each duration against decisions 4, 6 and 7's whole-number, unit, and shared
		// bounds rules before anything reaches the Admin API.
		secondsByKey := make(map[string]int, len(specs))
		for _, spec := range specs {
			fv := parsedForm.Fields[spec.Key]
			res := duration.ParseAmount(fv.Amount, fv.Unit, spec.Bounds)
			if res.Status != duration.ParseOK {
				renderError(duration.BoundRefusalMessage(r.Context(), res.Status, fv.Unit, spec.Bounds), spec.AmountName)
				return
			}
			secondsByKey[spec.Key] = res.Seconds
		}

		tokenExp := secondsByKey["tokenExpiration"]
		idle := secondsByKey["refreshTokenOfflineIdleTimeout"]
		maxlife := secondsByKey["refreshTokenOfflineMaxLifetime"]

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
				mappedMsg, mappedField := mapGlobalTokensAPIError(r.Context(), err, settingsInfo, bounds, maxlife)
				if mappedMsg != "" {
					renderError(mappedMsg, mappedField)
					return
				}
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

// mapGlobalTokensAPIError maps recognized 400 Admin API duration refusal codes to the right amount
// input with localized chosen-unit guidance without parsing the API's translated prose (#1204
// decision 7).
func mapGlobalTokensAPIError(
	ctx context.Context,
	err error,
	form SettingsTokenPost,
	bounds durationbounds.Tokens,
	maxlifeSeconds int,
) (string, string) {
	var apiErr *apiclient.APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusBadRequest {
		return "", ""
	}
	switch apiErr.Code {
	case i18n.ErrCodeSettingsTokensTokenExpirationNotPositive:
		return duration.BoundRefusalMessage(ctx, duration.ParseBelowMin, form.TokenExpiration.Unit, bounds.TokenExpirationInSeconds), "tokenExpirationAmount"
	case i18n.ErrCodeSettingsTokensTokenExpirationTooLarge:
		return duration.BoundRefusalMessage(ctx, duration.ParseAboveMax, form.TokenExpiration.Unit, bounds.TokenExpirationInSeconds), "tokenExpirationAmount"
	case i18n.ErrCodeSettingsTokensOfflineIdleTimeoutNotPositive:
		return duration.BoundRefusalMessage(ctx, duration.ParseBelowMin, form.RefreshTokenOfflineIdleTimeout.Unit, bounds.RefreshTokenOfflineIdleTimeoutInSeconds), "refreshTokenOfflineIdleTimeoutAmount"
	case i18n.ErrCodeSettingsTokensOfflineIdleTimeoutTooLarge:
		return duration.BoundRefusalMessage(ctx, duration.ParseAboveMax, form.RefreshTokenOfflineIdleTimeout.Unit, bounds.RefreshTokenOfflineIdleTimeoutInSeconds), "refreshTokenOfflineIdleTimeoutAmount"
	case i18n.ErrCodeSettingsTokensOfflineMaxLifetimeNotPositive:
		return duration.BoundRefusalMessage(ctx, duration.ParseBelowMin, form.RefreshTokenOfflineMaxLifetime.Unit, bounds.RefreshTokenOfflineMaxLifetimeInSeconds), "refreshTokenOfflineMaxLifetimeAmount"
	case i18n.ErrCodeSettingsTokensOfflineMaxLifetimeTooLarge:
		return duration.BoundRefusalMessage(ctx, duration.ParseAboveMax, form.RefreshTokenOfflineMaxLifetime.Unit, bounds.RefreshTokenOfflineMaxLifetimeInSeconds), "refreshTokenOfflineMaxLifetimeAmount"
	case i18n.ErrCodeClientTokensOfflineIdleTimeoutAboveMaxLifetime:
		base := i18n.T(ctx, i18n.ErrCodeClientTokensOfflineIdleTimeoutAboveMaxLifetime)
		return duration.UpperLimitRefusalMessage(ctx, base, form.RefreshTokenOfflineIdleTimeout.Unit, maxlifeSeconds, false), "refreshTokenOfflineIdleTimeoutAmount"
	default:
		return "", ""
	}
}
