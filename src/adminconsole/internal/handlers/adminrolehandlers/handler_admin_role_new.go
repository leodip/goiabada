package adminrolehandlers

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/sessionstore"
)

const (
	rolePresetUserSupport   = "user-support"
	rolePresetAccessManager = "access-manager"
)

// rolePresetPermissions maps each New role preset to its exact authserver permission identifiers
// (#1128 decisions 1-3, 5). Lookup resolution matches only these identifiers on the authserver
// resource and never accepts browser-supplied permission IDs.
var rolePresetPermissions = map[string][]string{
	rolePresetUserSupport: {
		builtin.SupportUsersPermissionIdentifier,
	},
	rolePresetAccessManager: {
		builtin.GrantPermissionsPermissionIdentifier,
		builtin.ReadUsersPermissionIdentifier,
	},
}

var errPresetPermissionsUnresolved = errors.New("preset permissions could not be resolved unambiguously")

func HandleNewGet(
	httpHelper HTTPHelper,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		bind := map[string]interface{}{}

		err := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_roles_new.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

// roleNewAPI is what the new role page needs: the names-only lookups to resolve a preset's
// permissions when a full administrator chooses one, and the one write it makes.
type roleNewAPI interface {
	GetLookupResources(ctx context.Context, accessToken string) ([]api.LookupResourceResponse, error)
	GetLookupResourcePermissions(ctx context.Context, accessToken string, resourceID int64) ([]api.LookupPermissionResponse, error)
	CreateRole(ctx context.Context, accessToken string, request *api.CreateRoleRequest) (*api.RoleResponse, error)
}

func resolvePresetPermissionIDs(
	ctx context.Context,
	apiClient roleNewAPI,
	accessToken string,
	requiredPerms []string,
) ([]int64, error) {
	resources, err := apiClient.GetLookupResources(ctx, accessToken)
	if err != nil {
		return nil, err
	}

	var authServerResourceID int64
	resourceMatches := 0
	for _, res := range resources {
		if res.ResourceIdentifier == builtin.AuthServerResourceIdentifier {
			authServerResourceID = res.ID
			resourceMatches++
		}
	}
	if resourceMatches != 1 || authServerResourceID <= 0 {
		return nil, errPresetPermissionsUnresolved
	}

	perms, err := apiClient.GetLookupResourcePermissions(ctx, accessToken, authServerResourceID)
	if err != nil {
		return nil, err
	}

	ids := make([]int64, 0, len(requiredPerms))
	seenIDs := make(map[int64]bool, len(requiredPerms))
	for _, wantIdent := range requiredPerms {
		var matchedID int64
		matches := 0
		for _, p := range perms {
			if p.PermissionIdentifier == wantIdent {
				matchedID = p.ID
				matches++
			}
		}
		if matches != 1 || matchedID <= 0 || seenIDs[matchedID] {
			return nil, errPresetPermissionsUnresolved
		}
		seenIDs[matchedID] = true
		ids = append(ids, matchedID)
	}

	return ids, nil
}

func HandleNewPost(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient roleNewAPI,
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

		rawIdentifier := r.PostFormValue("roleIdentifier")
		rawDescription := r.PostFormValue("description")
		draftDescription := render.NormalizeDescriptionLineEndings(rawDescription)
		resolvedDescription, _ := render.ResolveSubmittedDescription("", rawDescription)
		canUsePresets := jwtInfo.HasAbility(abilities.FullAdministrator)

		renderError := func(message, errorField, selectedPreset string) {
			bind := map[string]interface{}{
				"error":          message,
				"errorField":     errorField,
				"roleIdentifier": rawIdentifier,
				"description":    draftDescription,
			}
			if canUsePresets && selectedPreset != "" {
				bind["preset"] = selectedPreset
			}

			err := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_roles_new.html", bind)
			if err != nil {
				httpHelper.InternalServerError(w, r, err)
			}
		}

		// Read preset only from the POST body so query-string attempts are ignored and repeated
		// values are detected as ambiguous (#1128 decision 5).
		presetValues := r.PostForm["preset"]
		selectedPreset := ""
		var requiredPerms []string

		if len(presetValues) > 1 || (len(presetValues) == 1 && presetValues[0] != "") {
			if !canUsePresets {
				renderError(i18n.T(r.Context(), "adminconsole.refusal.manage_scope_required"), "", "")
				return
			}
			if len(presetValues) != 1 {
				renderError(i18n.T(r.Context(), "adminconsole.refusal.role_new.preset_invalid"), "preset", "")
				return
			}
			selectedPreset = presetValues[0]
			requiredPerms, ok = rolePresetPermissions[selectedPreset]
			if !ok {
				renderError(i18n.T(r.Context(), "adminconsole.refusal.role_new.preset_invalid"), "preset", "")
				return
			}
		}

		var permissionIDs []int64
		if selectedPreset != "" {
			var err error
			permissionIDs, err = resolvePresetPermissionIDs(r.Context(), apiClient, jwtInfo.TokenResponse.AccessToken, requiredPerms)
			if err != nil {
				if errors.Is(err, errPresetPermissionsUnresolved) {
					renderError(i18n.T(r.Context(), "adminconsole.refusal.role_new.preset_permissions_unavailable"), "", selectedPreset)
					return
				}
				render.HandleAPIErrorWithCallback(httpHelper, w, r, err, func(message string) {
					renderError(message, "", selectedPreset)
				})
				return
			}
		}

		createReq := &api.CreateRoleRequest{
			RoleIdentifier: strings.TrimSpace(rawIdentifier),
			Description:    resolvedDescription,
			PermissionIDs:  permissionIDs,
		}

		created, err := apiClient.CreateRole(r.Context(), jwtInfo.TokenResponse.AccessToken, createReq)
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, "/admin/roles/new")
				return
			}
			render.HandleAPIErrorWithCallback(httpHelper, w, r, err, func(message string) {
				renderError(message, render.ErrorField(err, roleErrorFields), selectedPreset)
			})
			return
		}

		sess, err := httpSession.Get(r, builtin.AdminConsoleSessionName)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		pagePath := fmt.Sprintf("/admin/roles/%v/permissions", created.ID)
		sess.SetFlash(pagePath, "roleCreated", "true")
		err = httpSession.Save(r, w, sess)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		http.Redirect(w, r, baseURL+pagePath, http.StatusFound)
	}
}
