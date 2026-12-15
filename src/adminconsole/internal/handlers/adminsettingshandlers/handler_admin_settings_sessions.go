package adminsettingshandlers

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"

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

// settingsSessionsReadAPI is what the session settings page needs to read.
type settingsSessionsReadAPI interface {
	GetSettingsSessions(ctx context.Context, accessToken string) (*api.SettingsSessionsResponse, error)
}

// settingsSessionsWriteAPI is what the session settings save needs: the save itself, plus the
// ordinary read used to redraw current authorized settings when a structurally unusable form
// arrives (#1204 decision 6).
type settingsSessionsWriteAPI interface {
	GetSettingsSessions(ctx context.Context, accessToken string) (*api.SettingsSessionsResponse, error)
	UpdateSettingsSessions(ctx context.Context, accessToken string, request *api.UpdateSettingsSessionsRequest) (*api.SettingsSessionsResponse, error)
}

func settingsSessionGetFromResponse(apiResp *api.SettingsSessionsResponse) SettingsSessionGet {
	return SettingsSessionGet{
		UserSessionIdleTimeoutInSeconds:  apiResp.UserSessionIdleTimeoutInSeconds,
		UserSessionMaxLifetimeInSeconds:  apiResp.UserSessionMaxLifetimeInSeconds,
		UserSessionIdleTimeout:           duration.FromSeconds(apiResp.UserSessionIdleTimeoutInSeconds),
		UserSessionMaxLifetime:           duration.FromSeconds(apiResp.UserSessionMaxLifetimeInSeconds),
		MaxUserSessionsPerUser:           apiResp.MaxUserSessionsPerUser,
		KeepSignedIn:                     apiResp.KeepSignedIn,
		KeepSignedInIdleTimeoutInSeconds: apiResp.KeepSignedInIdleTimeoutInSeconds,
		KeepSignedInMaxLifetimeInSeconds: apiResp.KeepSignedInMaxLifetimeInSeconds,
		KeepSignedInIdleTimeout:          duration.FromSeconds(apiResp.KeepSignedInIdleTimeoutInSeconds),
		KeepSignedInMaxLifetime:          duration.FromSeconds(apiResp.KeepSignedInMaxLifetimeInSeconds),
	}
}

func sessionsFieldSpecs(bounds durationbounds.Sessions) []duration.FieldSpec {
	return []duration.FieldSpec{
		{
			Key:        "userSessionIdleTimeout",
			AmountName: "userSessionIdleTimeoutAmount",
			UnitName:   "userSessionIdleTimeoutUnit",
			Bounds:     bounds.UserSessionIdleTimeoutInSeconds,
		},
		{
			Key:        "userSessionMaxLifetime",
			AmountName: "userSessionMaxLifetimeAmount",
			UnitName:   "userSessionMaxLifetimeUnit",
			Bounds:     bounds.UserSessionMaxLifetimeInSeconds,
		},
		{
			Key:        "keepSignedInIdleTimeout",
			AmountName: "keepSignedInIdleTimeoutAmount",
			UnitName:   "keepSignedInIdleTimeoutUnit",
			Bounds:     bounds.KeepSignedInIdleTimeoutInSeconds,
		},
		{
			Key:        "keepSignedInMaxLifetime",
			AmountName: "keepSignedInMaxLifetimeAmount",
			UnitName:   "keepSignedInMaxLifetimeUnit",
			Bounds:     bounds.KeepSignedInMaxLifetimeInSeconds,
		},
	}
}

func sessionGroupError(ctx context.Context, groupKey, message string) string {
	return i18n.T(ctx, "adminconsole.refusal.settings_sessions.group_error", map[string]any{
		"group":   i18n.T(ctx, groupKey),
		"message": message,
	})
}

func sessionGroupKeyForField(key string) string {
	switch key {
	case "keepSignedInIdleTimeout", "keepSignedInMaxLifetime":
		return "adminconsole.admin_settings.sessions.group_keep_signed_in"
	default:
		return "adminconsole.admin_settings.sessions.group_regular"
	}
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

		settingsInfo := settingsSessionGetFromResponse(apiResp)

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

		if err := r.ParseForm(); err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		bounds := durationbounds.All().SettingsSessions
		specs := sessionsFieldSpecs(bounds)
		parsedForm := duration.ReadFormBody(
			r.PostForm,
			specs,
			"maxUserSessionsPerUser",
			"keepSignedIn",
		)
		if !parsedForm.Usable {
			// Structurally unusable submission (legacy, mixed, missing, duplicate, unknown,
			// query-only, or invalid-unit parts): make no writes, read current authorized stored
			// values, and redraw them with the localized review notice (#1204 decision 6).
			stored, err := apiClient.GetSettingsSessions(r.Context(), jwtInfo.TokenResponse.AccessToken)
			if err != nil {
				if render.IsStepUpRequired(err) {
					render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, "/admin/settings/sessions")
					return
				}
				render.HandleAPIError(httpHelper, w, r, err)
				return
			}
			bind := map[string]interface{}{
				"settings":   settingsSessionGetFromResponse(stored),
				"error":      render.StaleSettingsFormMessage(r.Context()),
				"errorField": "",
			}
			if renderErr := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_settings_sessions.html", bind); renderErr != nil {
				httpHelper.InternalServerError(w, r, renderErr)
			}
			return
		}

		// Read the cap and restart choice from the POST body only (no URL query fallback).
		settingsInfo := SettingsSessionPost{
			UserSessionIdleTimeout:  parsedForm.Fields["userSessionIdleTimeout"],
			UserSessionMaxLifetime:  parsedForm.Fields["userSessionMaxLifetime"],
			MaxUserSessionsPerUser:  r.PostFormValue("maxUserSessionsPerUser"),
			KeepSignedIn:            r.PostFormValue("keepSignedIn"),
			KeepSignedInIdleTimeout: parsedForm.Fields["keepSignedInIdleTimeout"],
			KeepSignedInMaxLifetime: parsedForm.Fields["keepSignedInMaxLifetime"],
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

		// Validate each duration against decisions 4, 6, 7 and 8's whole-number, unit, shared bounds,
		// and group-identification rules before anything reaches the Admin API. The cap keeps its
		// own whole-number check.
		secondsByKey := make(map[string]int, len(specs))
		for _, spec := range specs {
			fv := parsedForm.Fields[spec.Key]
			res := duration.ParseAmount(fv.Amount, fv.Unit, spec.Bounds)
			if res.Status != duration.ParseOK {
				msg := duration.BoundRefusalMessage(r.Context(), res.Status, fv.Unit, spec.Bounds)
				renderError(sessionGroupError(r.Context(), sessionGroupKeyForField(spec.Key), msg), spec.AmountName)
				return
			}
			secondsByKey[spec.Key] = res.Seconds
		}

		maxSessionsInt, err := strconv.Atoi(strings.TrimSpace(settingsInfo.MaxUserSessionsPerUser))
		if err != nil {
			renderError(i18n.T(r.Context(), "adminconsole.refusal.settings_sessions.max_sessions_per_user_invalid"), "maxUserSessionsPerUser")
			return
		}

		idleInt := secondsByKey["userSessionIdleTimeout"]
		maxInt := secondsByKey["userSessionMaxLifetime"]
		keepIdleInt := secondsByKey["keepSignedInIdleTimeout"]
		keepMaxInt := secondsByKey["keepSignedInMaxLifetime"]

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
				mappedMsg, mappedField := mapSessionsAPIError(r.Context(), err, settingsInfo, bounds, idleInt, maxInt, keepMaxInt)
				if mappedMsg != "" {
					renderError(mappedMsg, mappedField)
					return
				}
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

// mapSessionsAPIError maps recognized 400 Admin API duration refusal codes to the right amount input
// with localized group-identified chosen-unit guidance without parsing the API's translated prose
// (#1204 decisions 7 and 8).
func mapSessionsAPIError(
	ctx context.Context,
	err error,
	form SettingsSessionPost,
	bounds durationbounds.Sessions,
	regularIdleSeconds, regularMaxSeconds, keepMaxSeconds int,
) (string, string) {
	var apiErr *apiclient.APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusBadRequest {
		return "", ""
	}
	const (
		regularGroupKey = "adminconsole.admin_settings.sessions.group_regular"
		keepGroupKey    = "adminconsole.admin_settings.sessions.group_keep_signed_in"
	)
	switch apiErr.Code {
	case i18n.ErrCodeSettingsSessionsIdleTimeoutNotPositive:
		return sessionGroupError(ctx, regularGroupKey, duration.BoundRefusalMessage(ctx, duration.ParseBelowMin, form.UserSessionIdleTimeout.Unit, bounds.UserSessionIdleTimeoutInSeconds)), "userSessionIdleTimeoutAmount"
	case i18n.ErrCodeSettingsSessionsIdleTimeoutTooLarge:
		return sessionGroupError(ctx, regularGroupKey, duration.BoundRefusalMessage(ctx, duration.ParseAboveMax, form.UserSessionIdleTimeout.Unit, bounds.UserSessionIdleTimeoutInSeconds)), "userSessionIdleTimeoutAmount"
	case i18n.ErrCodeSettingsSessionsIdleTimeoutAboveMaxLifetime:
		base := i18n.T(ctx, "adminconsole.refusal.settings_sessions.regular_idle_above_max")
		return duration.UpperLimitRefusalMessage(ctx, base, form.UserSessionIdleTimeout.Unit, regularMaxSeconds, false), "userSessionIdleTimeoutAmount"
	case i18n.ErrCodeSettingsSessionsMaxLifetimeNotPositive:
		return sessionGroupError(ctx, regularGroupKey, duration.BoundRefusalMessage(ctx, duration.ParseBelowMin, form.UserSessionMaxLifetime.Unit, bounds.UserSessionMaxLifetimeInSeconds)), "userSessionMaxLifetimeAmount"
	case i18n.ErrCodeSettingsSessionsMaxLifetimeTooLarge:
		return sessionGroupError(ctx, regularGroupKey, duration.BoundRefusalMessage(ctx, duration.ParseAboveMax, form.UserSessionMaxLifetime.Unit, bounds.UserSessionMaxLifetimeInSeconds)), "userSessionMaxLifetimeAmount"
	case i18n.ErrCodeSettingsSessionsKeepSignedInIdleTimeoutRequired:
		return sessionGroupError(ctx, keepGroupKey, duration.BoundRefusalMessage(ctx, duration.ParseMalformed, form.KeepSignedInIdleTimeout.Unit, bounds.KeepSignedInIdleTimeoutInSeconds)), "keepSignedInIdleTimeoutAmount"
	case i18n.ErrCodeSettingsSessionsKeepSignedInIdleTimeoutNotPositive:
		return sessionGroupError(ctx, keepGroupKey, duration.BoundRefusalMessage(ctx, duration.ParseBelowMin, form.KeepSignedInIdleTimeout.Unit, bounds.KeepSignedInIdleTimeoutInSeconds)), "keepSignedInIdleTimeoutAmount"
	case i18n.ErrCodeSettingsSessionsKeepSignedInIdleTimeoutTooLarge:
		return sessionGroupError(ctx, keepGroupKey, duration.BoundRefusalMessage(ctx, duration.ParseAboveMax, form.KeepSignedInIdleTimeout.Unit, bounds.KeepSignedInIdleTimeoutInSeconds)), "keepSignedInIdleTimeoutAmount"
	case i18n.ErrCodeSettingsSessionsKeepSignedInIdleTimeoutAboveMaxLifetime:
		base := i18n.T(ctx, "adminconsole.refusal.settings_sessions.keep_idle_above_max")
		return duration.UpperLimitRefusalMessage(ctx, base, form.KeepSignedInIdleTimeout.Unit, keepMaxSeconds, false), "keepSignedInIdleTimeoutAmount"
	case i18n.ErrCodeSettingsSessionsKeepSignedInIdleTimeoutBelowRegular:
		base := i18n.T(ctx, "adminconsole.refusal.settings_sessions.keep_idle_below_regular")
		return duration.LowerLimitRefusalMessage(ctx, base, form.KeepSignedInIdleTimeout.Unit, regularIdleSeconds, bounds.KeepSignedInIdleTimeoutInSeconds.MaxSeconds), "keepSignedInIdleTimeoutAmount"
	case i18n.ErrCodeSettingsSessionsKeepSignedInMaxLifetimeRequired:
		return sessionGroupError(ctx, keepGroupKey, duration.BoundRefusalMessage(ctx, duration.ParseMalformed, form.KeepSignedInMaxLifetime.Unit, bounds.KeepSignedInMaxLifetimeInSeconds)), "keepSignedInMaxLifetimeAmount"
	case i18n.ErrCodeSettingsSessionsKeepSignedInMaxLifetimeNotPositive:
		return sessionGroupError(ctx, keepGroupKey, duration.BoundRefusalMessage(ctx, duration.ParseBelowMin, form.KeepSignedInMaxLifetime.Unit, bounds.KeepSignedInMaxLifetimeInSeconds)), "keepSignedInMaxLifetimeAmount"
	case i18n.ErrCodeSettingsSessionsKeepSignedInMaxLifetimeTooLarge:
		return sessionGroupError(ctx, keepGroupKey, duration.BoundRefusalMessage(ctx, duration.ParseAboveMax, form.KeepSignedInMaxLifetime.Unit, bounds.KeepSignedInMaxLifetimeInSeconds)), "keepSignedInMaxLifetimeAmount"
	case i18n.ErrCodeSettingsSessionsKeepSignedInMaxLifetimeBelowRegular:
		base := i18n.T(ctx, "adminconsole.refusal.settings_sessions.keep_max_below_regular")
		return duration.LowerLimitRefusalMessage(ctx, base, form.KeepSignedInMaxLifetime.Unit, regularMaxSeconds, bounds.KeepSignedInMaxLifetimeInSeconds.MaxSeconds), "keepSignedInMaxLifetimeAmount"
	default:
		return "", ""
	}
}
