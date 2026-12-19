package adminsettingshandlers

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/adminconsole/internal/sessionkeys"
	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/sessionstore"
)

// settingsGeneralReadAPI is what the general settings page needs to read: general settings,
// new-user defaults, and (only for callers holding new-user-defaults.write) the role and group
// lists carrying eligibility (#1122 decision 13).
type settingsGeneralReadAPI interface {
	GetSettingsGeneral(ctx context.Context, accessToken string) (*api.SettingsGeneralResponse, error)
	GetSettingsNewUserDefaults(ctx context.Context, accessToken string) (*api.SettingsNewUserDefaultsResponse, error)
	GetRoles(ctx context.Context, accessToken string) ([]api.RoleListItemResponse, error)
	GetGroups(ctx context.Context, accessToken string) ([]api.GroupListItemResponse, error)
}

// settingsGeneralAPI is what the general settings save needs: the current settings, defaults for
// error redraws, and the write.
type settingsGeneralAPI interface {
	settingsGeneralReadAPI
	UpdateSettingsGeneral(ctx context.Context, accessToken string, request *api.UpdateSettingsGeneralRequest) (*api.SettingsGeneralResponse, error)
}

// settingsNewUserDefaultsAPI is what the new-user defaults save needs: the general read port for
// redraws and the defaults write.
type settingsNewUserDefaultsAPI interface {
	settingsGeneralReadAPI
	UpdateSettingsNewUserDefaults(ctx context.Context, accessToken string, request *api.UpdateSettingsNewUserDefaultsRequest) (*api.SettingsNewUserDefaultsResponse, error)
}

type newUserDefaultsForm struct {
	selectedRoleIDs  map[int64]bool
	selectedGroupIDs map[int64]bool
	expectedRoleIDs  []int64
	expectedGroupIDs []int64
}

type newUserDefaultsView struct {
	storedRoles     []api.NewUserDefaultRoleResponse
	storedGroups    []api.NewUserDefaultGroupResponse
	roleChoices     []NewUserDefaultChoice
	groupChoices    []NewUserDefaultChoice
	expectedRoleIDs []int64
	expectedGroupID []int64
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
		AccountHubEnabled:                         s.AccountHubEnabled,
	}
}

func canWriteNewUserDefaults(jwtInfo oauthclient.JWTInfo) bool {
	return jwtInfo.HasAbility(abilities.NewUserDefaultsWrite) &&
		jwtInfo.HasAbility(abilities.RolesRead) &&
		jwtInfo.HasAbility(abilities.GroupsRead)
}

func sortedNewUserDefaultRoles(roles []api.NewUserDefaultRoleResponse) []api.NewUserDefaultRoleResponse {
	out := make([]api.NewUserDefaultRoleResponse, len(roles))
	copy(out, roles)
	slices.SortFunc(out, func(a, b api.NewUserDefaultRoleResponse) int {
		if c := strings.Compare(a.RoleIdentifier, b.RoleIdentifier); c != 0 {
			return c
		}
		return cmp.Compare(a.ID, b.ID)
	})
	return out
}

func sortedNewUserDefaultGroups(groups []api.NewUserDefaultGroupResponse) []api.NewUserDefaultGroupResponse {
	out := make([]api.NewUserDefaultGroupResponse, len(groups))
	copy(out, groups)
	slices.SortFunc(out, func(a, b api.NewUserDefaultGroupResponse) int {
		if c := strings.Compare(a.GroupIdentifier, b.GroupIdentifier); c != 0 {
			return c
		}
		return cmp.Compare(a.ID, b.ID)
	})
	return out
}

func storedNewUserDefaultsForm(roles []api.NewUserDefaultRoleResponse, groups []api.NewUserDefaultGroupResponse) newUserDefaultsForm {
	selectedRoles := make(map[int64]bool, len(roles))
	expectedRoles := make([]int64, 0, len(roles))
	for _, r := range roles {
		selectedRoles[r.ID] = true
		expectedRoles = append(expectedRoles, r.ID)
	}
	selectedGroups := make(map[int64]bool, len(groups))
	expectedGroups := make([]int64, 0, len(groups))
	for _, g := range groups {
		selectedGroups[g.ID] = true
		expectedGroups = append(expectedGroups, g.ID)
	}
	return newUserDefaultsForm{
		selectedRoleIDs:  selectedRoles,
		selectedGroupIDs: selectedGroups,
		expectedRoleIDs:  expectedRoles,
		expectedGroupIDs: expectedGroups,
	}
}

func loadNewUserDefaultsView(
	ctx context.Context,
	apiClient settingsGeneralReadAPI,
	jwtInfo oauthclient.JWTInfo,
	overrideForm *newUserDefaultsForm,
) (newUserDefaultsView, error) {
	accessToken := jwtInfo.TokenResponse.AccessToken
	defaultsResp, err := apiClient.GetSettingsNewUserDefaults(ctx, accessToken)
	if err != nil {
		return newUserDefaultsView{}, err
	}

	var rawRoles []api.NewUserDefaultRoleResponse
	var rawGroups []api.NewUserDefaultGroupResponse
	if defaultsResp != nil {
		rawRoles = defaultsResp.Roles
		rawGroups = defaultsResp.Groups
	}
	storedRoles := sortedNewUserDefaultRoles(rawRoles)
	storedGroups := sortedNewUserDefaultGroups(rawGroups)

	form := storedNewUserDefaultsForm(storedRoles, storedGroups)
	if overrideForm != nil {
		form = *overrideForm
	}

	roleChoices := []NewUserDefaultChoice{}
	groupChoices := []NewUserDefaultChoice{}
	if canWriteNewUserDefaults(jwtInfo) {
		roles, rolesErr := apiClient.GetRoles(ctx, accessToken)
		if rolesErr != nil {
			return newUserDefaultsView{}, rolesErr
		}
		for _, role := range roles {
			if !role.EligibleForNewUserDefaults {
				continue
			}
			roleChoices = append(roleChoices, NewUserDefaultChoice{
				ID:          role.ID,
				Identifier:  role.RoleIdentifier,
				Description: role.Description,
				Selected:    form.selectedRoleIDs[role.ID],
			})
		}
		slices.SortFunc(roleChoices, func(a, b NewUserDefaultChoice) int {
			if c := strings.Compare(a.Identifier, b.Identifier); c != 0 {
				return c
			}
			return cmp.Compare(a.ID, b.ID)
		})

		groups, groupsErr := apiClient.GetGroups(ctx, accessToken)
		if groupsErr != nil {
			return newUserDefaultsView{}, groupsErr
		}
		for _, group := range groups {
			if !group.EligibleForNewUserDefaults {
				continue
			}
			groupChoices = append(groupChoices, NewUserDefaultChoice{
				ID:          group.ID,
				Identifier:  group.GroupIdentifier,
				Description: group.Description,
				Selected:    form.selectedGroupIDs[group.ID],
			})
		}
		slices.SortFunc(groupChoices, func(a, b NewUserDefaultChoice) int {
			if c := strings.Compare(a.Identifier, b.Identifier); c != 0 {
				return c
			}
			return cmp.Compare(a.ID, b.ID)
		})
	}

	expectedRoles := form.expectedRoleIDs
	if expectedRoles == nil {
		expectedRoles = []int64{}
	}
	expectedGroups := form.expectedGroupIDs
	if expectedGroups == nil {
		expectedGroups = []int64{}
	}

	return newUserDefaultsView{
		storedRoles:     storedRoles,
		storedGroups:    storedGroups,
		roleChoices:     roleChoices,
		groupChoices:    groupChoices,
		expectedRoleIDs: expectedRoles,
		expectedGroupID: expectedGroups,
	}, nil
}

func applyNewUserDefaultsBind(bind map[string]interface{}, view newUserDefaultsView) {
	bind["newUserDefaultRoles"] = view.storedRoles
	bind["newUserDefaultGroups"] = view.storedGroups
	bind["newUserDefaultRoleChoices"] = view.roleChoices
	bind["newUserDefaultGroupChoices"] = view.groupChoices
	bind["expectedDefaultRoleIds"] = view.expectedRoleIDs
	bind["expectedDefaultGroupIds"] = view.expectedGroupID
}

func parsePostedIDsStrict(values []string) ([]int64, bool) {
	ids := make([]int64, 0, len(values))
	for _, value := range values {
		id, err := strconv.ParseInt(value, 10, 64)
		if err != nil || id <= 0 {
			return nil, false
		}
		ids = append(ids, id)
	}
	return ids, true
}

func idSetFromSlice(ids []int64) map[int64]bool {
	set := make(map[int64]bool, len(ids))
	for _, id := range ids {
		set[id] = true
	}
	return set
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

		defaultsView, err := loadNewUserDefaultsView(r.Context(), apiClient, jwtInfo, nil)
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
		_, newUserDefaultsSaved := sess.TakeFlash(r.URL.Path, "newUserDefaultsSaved")
		newUserDefaultsError, hasNewUserDefaultsError := sess.TakeFlash(r.URL.Path, "newUserDefaultsError")
		if savedSuccessfully || newUserDefaultsSaved || hasNewUserDefaultsError {
			err = httpSession.Save(r, w, sess)
			if err != nil {
				httpHelper.InternalServerError(w, r, err)
				return
			}
		}

		bind := map[string]interface{}{
			"settings":             settingsInfo,
			"storedSettings":       settingsInfo,
			"savedSuccessfully":    savedSuccessfully,
			"newUserDefaultsSaved": newUserDefaultsSaved,
		}
		if hasNewUserDefaultsError {
			bind["newUserDefaultsError"] = newUserDefaultsError
		}
		applyNewUserDefaultsBind(bind, defaultsView)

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
	signIn render.StepUpPreparer,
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
			AccountHubEnabled:                         r.FormValue("accountHubEnabled") == "on",
		}

		renderError := func(message, errorField string) {
			defaultsView, loadErr := loadNewUserDefaultsView(r.Context(), apiClient, jwtInfo, nil)
			if loadErr != nil {
				render.HandleAPIError(httpHelper, w, r, loadErr)
				return
			}
			bind := map[string]interface{}{
				"settings":       settingsInfo,
				"storedSettings": settingsGeneralFrom(currentSettingsResp),
				"error":          message,
				"errorField":     errorField,
			}
			applyNewUserDefaultsBind(bind, defaultsView)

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
			// Always sent, the cleared box as false: the admin API requires both (#783 decision 5, #1276).
			AccountDeletionEnabled: &settingsInfo.AccountDeletionEnabled,
			AccountHubEnabled:      &settingsInfo.AccountHubEnabled,
		}

		updatedResp, err := apiClient.UpdateSettingsGeneral(r.Context(), jwtInfo.TokenResponse.AccessToken, updateReq)
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, "/admin/settings/general")
				return
			}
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

func HandleNewUserDefaultsPost(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient settingsNewUserDefaultsAPI,
	signIn render.StepUpPreparer,
	baseURL string,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.InternalServerError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		if err := r.ParseForm(); err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		redrawGeneral := func(overrideForm *newUserDefaultsForm, message, errorField string) {
			currentSettingsResp, err := apiClient.GetSettingsGeneral(r.Context(), jwtInfo.TokenResponse.AccessToken)
			if err != nil {
				render.HandleAPIError(httpHelper, w, r, err)
				return
			}
			defaultsView, err := loadNewUserDefaultsView(r.Context(), apiClient, jwtInfo, overrideForm)
			if err != nil {
				render.HandleAPIError(httpHelper, w, r, err)
				return
			}

			settingsInfo := settingsGeneralFrom(currentSettingsResp)
			bind := map[string]interface{}{
				"settings":                  settingsInfo,
				"storedSettings":            settingsInfo,
				"newUserDefaultsError":      message,
				"newUserDefaultsErrorField": errorField,
			}
			applyNewUserDefaultsBind(bind, defaultsView)

			if renderErr := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_settings_general.html", bind); renderErr != nil {
				httpHelper.InternalServerError(w, r, renderErr)
			}
		}

		roleIDs, roleIDsOK := parsePostedIDsStrict(r.PostForm["roleId"])
		groupIDs, groupIDsOK := parsePostedIDsStrict(r.PostForm["groupId"])
		expectedRoleIDs, expectedRoleIDsOK := parsePostedIDsStrict(r.PostForm["expectedRoleId"])
		expectedGroupIDs, expectedGroupIDsOK := parsePostedIDsStrict(r.PostForm["expectedGroupId"])
		if !roleIDsOK || !groupIDsOK || !expectedRoleIDsOK || !expectedGroupIDsOK {
			redrawGeneral(nil, i18n.T(r.Context(), "adminconsole.admin_settings.general.new_users.error_invalid_selection"), "")
			return
		}

		submittedForm := newUserDefaultsForm{
			selectedRoleIDs:  idSetFromSlice(roleIDs),
			selectedGroupIDs: idSetFromSlice(groupIDs),
			expectedRoleIDs:  expectedRoleIDs,
			expectedGroupIDs: expectedGroupIDs,
		}

		updateReq := &api.UpdateSettingsNewUserDefaultsRequest{
			RoleIDs:          roleIDs,
			GroupIDs:         groupIDs,
			ExpectedRoleIDs:  expectedRoleIDs,
			ExpectedGroupIDs: expectedGroupIDs,
		}

		if _, err := apiClient.UpdateSettingsNewUserDefaults(r.Context(), jwtInfo.TokenResponse.AccessToken, updateReq); err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, "/admin/settings/general")
				return
			}
			render.HandleAPIErrorWithCallback(httpHelper, w, r, err, func(message string) {
				var apiErr *apiclient.APIError
				if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusConflict && apiErr.Code == "CONCURRENT_UPDATE" {
					// Redirect back to General with the conflict message flashed so the page reloads
					// the current stored selections and fresh expected sets instead of keeping stale
					// expectations at the POST-only URL (#1122 decisions 8 and 13).
					sess, sessErr := httpSession.Get(r, builtin.AdminConsoleSessionName)
					if sessErr != nil {
						httpHelper.InternalServerError(w, r, sessErr)
						return
					}
					pagePath := "/admin/settings/general"
					sess.TakeFlash(pagePath, "newUserDefaultsSaved")
					sess.SetFlash(pagePath, "newUserDefaultsError", message)
					if sessErr = httpSession.Save(r, w, sess); sessErr != nil {
						httpHelper.InternalServerError(w, r, sessErr)
						return
					}
					http.Redirect(w, r, baseURL+pagePath+"#formNewUserDefaults", http.StatusFound)
					return
				}
				// Keep the submitted selections and original expected sets for 400 refusals, where
				// the stored sets matched.
				redrawGeneral(&submittedForm, message, render.ErrorField(err, newUserDefaultsErrorFields))
			})
			return
		}

		sess, err := httpSession.Get(r, builtin.AdminConsoleSessionName)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		pagePath := "/admin/settings/general"
		sess.TakeFlash(pagePath, "newUserDefaultsError")
		sess.SetFlash(pagePath, "newUserDefaultsSaved", "true")
		if err = httpSession.Save(r, w, sess); err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		http.Redirect(w, r, baseURL+pagePath+"#formNewUserDefaults", http.StatusFound)
	}
}
