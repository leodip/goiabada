package adminsettingshandlers

import (
	"context"
	"net/http"
	"strconv"
	"strings"

	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/sessionstore"

	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/i18n"
)

// settingsSessionsReadAPI is what the session settings page needs to read.
type settingsSessionsReadAPI interface {
	GetSettingsSessions(ctx context.Context, accessToken string) (*api.SettingsSessionsResponse, error)
}

// settingsSessionsWriteAPI is what the session settings save needs.
type settingsSessionsWriteAPI interface {
	UpdateSettingsSessions(ctx context.Context, accessToken string, request *api.UpdateSettingsSessionsRequest) (*api.SettingsSessionsResponse, error)
}

func HandleSessionsGet(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient settingsSessionsReadAPI,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		// Get access token
		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.InternalServerError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		// Fetch settings from API
		apiResp, err := apiClient.GetSettingsSessions(r.Context(), jwtInfo.TokenResponse.AccessToken)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}

		settingsInfo := SettingsSessionGet{
			UserSessionIdleTimeoutInSeconds:  apiResp.UserSessionIdleTimeoutInSeconds,
			UserSessionMaxLifetimeInSeconds:  apiResp.UserSessionMaxLifetimeInSeconds,
			MaxUserSessionsPerUser:           apiResp.MaxUserSessionsPerUser,
			KeepSignedIn:                     apiResp.KeepSignedIn,
			KeepSignedInIdleTimeoutInSeconds: apiResp.KeepSignedInIdleTimeoutInSeconds,
			KeepSignedInMaxLifetimeInSeconds: apiResp.KeepSignedInMaxLifetimeInSeconds,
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

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_settings_sessions.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

func HandleSessionsPost(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient settingsSessionsWriteAPI,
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

		// Read the cap and restart choice from the POST body only (no URL query fallback).
		settingsInfo := SettingsSessionPost{
			UserSessionIdleTimeoutInSeconds:  r.FormValue("userSessionIdleTimeoutInSeconds"),
			UserSessionMaxLifetimeInSeconds:  r.FormValue("userSessionMaxLifetimeInSeconds"),
			MaxUserSessionsPerUser:           r.PostFormValue("maxUserSessionsPerUser"),
			KeepSignedIn:                     r.PostFormValue("keepSignedIn"),
			KeepSignedInIdleTimeoutInSeconds: r.FormValue("keepSignedInIdleTimeoutInSeconds"),
			KeepSignedInMaxLifetimeInSeconds: r.FormValue("keepSignedInMaxLifetimeInSeconds"),
		}

		renderError := func(message, errorField string) {
			bind := map[string]interface{}{
				"settings":   settingsInfo,
				"error":      message,
				"errorField": errorField,
			}

			err := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_settings_sessions.html", bind)
			if err != nil {
				httpHelper.InternalServerError(w, r, err)
			}
		}

		// A value that is not a whole number is refused here, at its field. Sent as a number, it
		// would be refused in the words of another rule, or, for the cap, sent as 0, which means no
		// limit (#564 decision 6).
		idleInt, err := strconv.Atoi(strings.TrimSpace(settingsInfo.UserSessionIdleTimeoutInSeconds))
		if err != nil {
			renderError(i18n.T(r.Context(), "adminconsole.refusal.settings_sessions.idle_timeout_invalid"), "userSessionIdleTimeoutInSeconds")
			return
		}
		maxInt, err := strconv.Atoi(strings.TrimSpace(settingsInfo.UserSessionMaxLifetimeInSeconds))
		if err != nil {
			renderError(i18n.T(r.Context(), "adminconsole.refusal.settings_sessions.max_lifetime_invalid"), "userSessionMaxLifetimeInSeconds")
			return
		}
		maxSessionsInt, err := strconv.Atoi(strings.TrimSpace(settingsInfo.MaxUserSessionsPerUser))
		if err != nil {
			renderError(i18n.T(r.Context(), "adminconsole.refusal.settings_sessions.max_sessions_per_user_invalid"), "maxUserSessionsPerUser")
			return
		}
		keepIdleInt, err := strconv.Atoi(strings.TrimSpace(settingsInfo.KeepSignedInIdleTimeoutInSeconds))
		if err != nil {
			renderError(i18n.T(r.Context(), "adminconsole.refusal.settings_sessions.keep_signed_in_idle_timeout_invalid"), "keepSignedInIdleTimeoutInSeconds")
			return
		}
		keepMaxInt, err := strconv.Atoi(strings.TrimSpace(settingsInfo.KeepSignedInMaxLifetimeInSeconds))
		if err != nil {
			renderError(i18n.T(r.Context(), "adminconsole.refusal.settings_sessions.keep_signed_in_max_lifetime_invalid"), "keepSignedInMaxLifetimeInSeconds")
			return
		}

		updateReq := &api.UpdateSettingsSessionsRequest{
			UserSessionIdleTimeoutInSeconds: idleInt,
			UserSessionMaxLifetimeInSeconds: maxInt,
			MaxUserSessionsPerUser:          &maxSessionsInt,
			// Sent as chosen, none included: the auth server refuses a missing or unknown mode, and
			// the refusal comes back at the radio buttons.
			KeepSignedIn:                     settingsInfo.KeepSignedIn,
			KeepSignedInIdleTimeoutInSeconds: &keepIdleInt,
			KeepSignedInMaxLifetimeInSeconds: &keepMaxInt,
		}

		_, err = apiClient.UpdateSettingsSessions(r.Context(), jwtInfo.TokenResponse.AccessToken, updateReq)
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, "/admin/settings/sessions")
				return
			}
			render.HandleAPIErrorWithCallback(httpHelper, w, r, err, func(message string) {
				renderError(message, render.ErrorField(err, sessionsErrorFields))
			})
			return
		}

		sess, err := httpSession.Get(r, builtin.AdminConsoleSessionName)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		pagePath := "/admin/settings/sessions"
		sess.SetFlash(pagePath, "savedSuccessfully", "true")
		err = httpSession.Save(r, w, sess)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		http.Redirect(w, r, baseURL+pagePath, http.StatusFound)
	}
}
