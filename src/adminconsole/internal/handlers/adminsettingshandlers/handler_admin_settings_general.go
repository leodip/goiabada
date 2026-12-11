package adminsettingshandlers

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/adminconsole/internal/sessionkeys"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/sessionstore"
)

// settingsGeneralReadAPI is what the general settings page needs to read.
type settingsGeneralReadAPI interface {
	GetSettingsGeneral(ctx context.Context, accessToken string) (*api.SettingsGeneralResponse, error)
}

// settingsGeneralAPI is what the general settings save needs: the current settings and the write.
type settingsGeneralAPI interface {
	settingsGeneralReadAPI
	UpdateSettingsGeneral(ctx context.Context, accessToken string, request *api.UpdateSettingsGeneralRequest) (*api.SettingsGeneralResponse, error)
}

// settingsGeneralFrom draws the General page from the settings as the auth server answers them.
//
// The page binds two: "settings", the values its inputs show, and "storedSettings", the settings as
// the auth server holds them, which the original issuer the issuer-change warning compares against
// is drawn from. They differ only when a refused save is drawn again, with the inputs keeping what
// was submitted, so the warning shows again when the same issuer is saved again (#562 decision 6).
func settingsGeneralFrom(s *api.SettingsGeneralResponse) SettingsGeneral {
	return SettingsGeneral{
		AppName:                 s.AppName,
		Issuer:                  s.Issuer,
		SelfRegistrationEnabled: s.SelfRegistrationEnabled,
		SelfRegistrationRequiresEmailVerification: s.SelfRegistrationRequiresEmailVerification,
		DynamicClientRegistrationEnabled:          s.DynamicClientRegistrationEnabled,
		PasswordPolicy:                            s.PasswordPolicy,
		PKCERequired:                              s.PKCERequired,
		ImplicitFlowEnabled:                       s.ImplicitFlowEnabled,
		ResourceOwnerPasswordCredentialsEnabled:   s.ResourceOwnerPasswordCredentialsEnabled,
		AccountDeletionEnabled:                    s.AccountDeletionEnabled,
	}
}

func HandleGeneralGet(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient settingsGeneralReadAPI,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		// Get JWT info from context to extract access token
		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.InternalServerError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		// Fetch settings from API
		apiResp, err := apiClient.GetSettingsGeneral(r.Context(), jwtInfo.TokenResponse.AccessToken)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}

		settingsInfo := settingsGeneralFrom(apiResp)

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
			"storedSettings":    settingsInfo,
			"savedSuccessfully": savedSuccessfully,
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_settings_general.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

func HandleGeneralPost(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient settingsGeneralAPI,
	settingsCache SettingsInvalidator,
	baseURL string,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		// Get JWT info from context to extract access token
		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.InternalServerError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		// Fetch current settings to compare issuer later
		currentSettingsResp, err := apiClient.GetSettingsGeneral(r.Context(), jwtInfo.TokenResponse.AccessToken)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		originalIssuer := currentSettingsResp.Issuer
		rawIssuer := r.FormValue("issuer")
		issuer := rawIssuer
		if rawIssuer != originalIssuer {
			issuer = strings.TrimSpace(rawIssuer)
		}

		settingsInfo := SettingsGeneral{
			AppName:                 strings.TrimSpace(r.FormValue("appName")),
			Issuer:                  issuer,
			SelfRegistrationEnabled: r.FormValue("selfRegistrationEnabled") == "on",
			SelfRegistrationRequiresEmailVerification: r.FormValue("selfRegistrationRequiresEmailVerification") == "on",
			DynamicClientRegistrationEnabled:          r.FormValue("dynamicClientRegistrationEnabled") == "on",
			PasswordPolicy:                            r.FormValue("passwordPolicy"),
			PKCERequired:                              r.FormValue("pkceRequired") == "on",
			ImplicitFlowEnabled:                       r.FormValue("implicitFlowEnabled") == "on",
			ResourceOwnerPasswordCredentialsEnabled:   r.FormValue("ropcFlowEnabled") == "on",
			AccountDeletionEnabled:                    r.FormValue("accountDeletionEnabled") == "on",
		}

		renderError := func(message, errorField string) {
			bind := map[string]interface{}{
				"settings":       settingsInfo,
				"storedSettings": settingsGeneralFrom(currentSettingsResp),
				"error":          message,
				"errorField":     errorField,
			}

			renderErr := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_settings_general.html", bind)
			if renderErr != nil {
				httpHelper.InternalServerError(w, r, renderErr)
			}
		}

		// Build API request
		updateReq := &api.UpdateSettingsGeneralRequest{
			AppName:                 strings.TrimSpace(settingsInfo.AppName),
			Issuer:                  settingsInfo.Issuer,
			SelfRegistrationEnabled: settingsInfo.SelfRegistrationEnabled,
			SelfRegistrationRequiresEmailVerification: settingsInfo.SelfRegistrationRequiresEmailVerification,
			DynamicClientRegistrationEnabled:          settingsInfo.DynamicClientRegistrationEnabled,
			PasswordPolicy:                            strings.TrimSpace(settingsInfo.PasswordPolicy),
			PKCERequired:                              settingsInfo.PKCERequired,
			ImplicitFlowEnabled:                       settingsInfo.ImplicitFlowEnabled,
			ResourceOwnerPasswordCredentialsEnabled:   settingsInfo.ResourceOwnerPasswordCredentialsEnabled,
			// Always sent, the cleared box as false: the admin API requires it (#783 decision 5).
			AccountDeletionEnabled: &settingsInfo.AccountDeletionEnabled,
		}

		updatedResp, err := apiClient.UpdateSettingsGeneral(r.Context(), jwtInfo.TokenResponse.AccessToken, updateReq)
		if err != nil {
			render.HandleAPIErrorWithCallback(httpHelper, w, r, err, func(message string) {
				renderError(message, render.ErrorField(err, generalErrorFields))
			})
			return
		}

		// Invalidate settings cache since we just updated settings
		settingsCache.Invalidate()

		// Check if issuer was changed
		if originalIssuer != updatedResp.Issuer {
			// Clear the session
			sess, sessionErr := httpSession.Get(r, builtin.AdminConsoleSessionName)
			if sessionErr != nil {
				httpHelper.InternalServerError(w, r, sessionErr)
				return
			}

			// Delete the JWT from session, and its recorded expiry with it
			delete(sess.Values, sessionkeys.JWT)
			delete(sess.Values, sessionkeys.JWTExpiresAt)

			sessionErr = httpSession.Save(r, w, sess)
			if sessionErr != nil {
				httpHelper.InternalServerError(w, r, sessionErr)
				return
			}

			// Redirect to the login page
			http.Redirect(w, r, fmt.Sprintf("%v/auth/logout", baseURL), http.StatusFound)
			return
		}

		// Normal flow - set success message and redirect back to settings
		sess, err := httpSession.Get(r, builtin.AdminConsoleSessionName)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		pagePath := "/admin/settings/general"
		sess.SetFlash(pagePath, "savedSuccessfully", "true")
		err = httpSession.Save(r, w, sess)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		http.Redirect(w, r, baseURL+pagePath, http.StatusFound)
	}
}
