package adminrolehandlers

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/inputvalidation"
	"github.com/leodip/goiabada/core/sessionstore"
)

const (
	roleVisibilityAllClients      = "all_clients"
	roleVisibilitySelectedClients = "selected_clients"
	maxRoleDescriptionLength      = 100
)

// roleDetailsGetAPI is what the role details page GET needs: the role with callerCan and
// visibleClients, plus the names-only client lookup when an authorized editor can change it.
type roleDetailsGetAPI interface {
	GetRole(ctx context.Context, accessToken string, roleID int64) (*api.GetRoleResponse, error)
	GetLookupClients(ctx context.Context, accessToken string) ([]api.LookupClientResponse, error)
}

// roleDetailsPostAPI is what the role details page POST needs: the role with callerCan and
// visibleClients, the names-only client lookup for redraws, and the write.
type roleDetailsPostAPI interface {
	GetRole(ctx context.Context, accessToken string, roleID int64) (*api.GetRoleResponse, error)
	GetLookupClients(ctx context.Context, accessToken string) ([]api.LookupClientResponse, error)
	UpdateRole(ctx context.Context, accessToken string, roleID int64, request *api.UpdateRoleRequest) (*api.RoleResponse, error)
}

type roleDetailsForm struct {
	roleIdentifier               string
	expectedRoleIdentifier       string
	description                  string
	expectedDescription          string
	includeInAccessToken         bool
	includeInIDToken             bool
	visibleToAllClients          bool
	selectedClientIDs            map[int64]bool
	expectedIncludeInAccessToken bool
	expectedIncludeInIDToken     bool
	expectedVisibleToAllClients  bool
	expectedClientIDs            []int64
}

func storedRoleDetailsForm(role *api.RoleResponse) roleDetailsForm {
	selected := make(map[int64]bool, len(role.ClientIDs))
	for _, id := range role.ClientIDs {
		selected[id] = true
	}
	expected := make([]int64, len(role.ClientIDs))
	copy(expected, role.ClientIDs)
	return roleDetailsForm{
		roleIdentifier:               role.RoleIdentifier,
		expectedRoleIdentifier:       role.RoleIdentifier,
		description:                  role.Description,
		expectedDescription:          role.Description,
		includeInAccessToken:         role.IncludeInAccessToken,
		includeInIDToken:             role.IncludeInIDToken,
		visibleToAllClients:          role.VisibleToAllClients,
		selectedClientIDs:            selected,
		expectedIncludeInAccessToken: role.IncludeInAccessToken,
		expectedIncludeInIDToken:     role.IncludeInIDToken,
		expectedVisibleToAllClients:  role.VisibleToAllClients,
		expectedClientIDs:            expected,
	}
}

func encodeExpectedRoleDescription(description string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(description))
}

func parsePostedExpectedDescriptionStrict(values []string) (string, bool) {
	if len(values) != 1 {
		return "", false
	}
	raw := values[0]
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(raw)
	if err != nil {
		return "", false
	}
	// Re-encoding rejects whitespace (including \r and \n ignored by encoding/base64), padding, and
	// any non-canonical representation under RFC 4648 sections 3.2, 3.5 and 5 (#1151 decision 8).
	if base64.RawURLEncoding.EncodeToString(decoded) != raw {
		return "", false
	}
	if !utf8.Valid(decoded) {
		return "", false
	}
	text := string(decoded)
	if inputvalidation.TextLength(text) > maxRoleDescriptionLength || inputvalidation.ContainsAngleBrackets(text) {
		return "", false
	}
	return text, true
}

func parsePostedExpectedRoleIdentifierStrict(values []string) (string, bool) {
	if len(values) != 1 {
		return "", false
	}
	if inputvalidation.NewIdentifierValidator().Validate(values[0], true) != nil {
		return "", false
	}
	return values[0], true
}

func parsePostedVisibilityStrict(values []string) (bool, bool) {
	if len(values) != 1 {
		return false, false
	}
	switch values[0] {
	case roleVisibilityAllClients:
		return true, true
	case roleVisibilitySelectedClients:
		return false, true
	default:
		return false, false
	}
}

func parsePostedBoolStrict(values []string) (bool, bool) {
	if len(values) != 1 {
		return false, false
	}
	switch values[0] {
	case "true":
		return true, true
	case "false":
		return false, true
	default:
		return false, false
	}
}

func sameClientIDSet(a, b []int64) bool {
	setA := make(map[int64]struct{}, len(a))
	for _, id := range a {
		setA[id] = struct{}{}
	}
	setB := make(map[int64]struct{}, len(b))
	for _, id := range b {
		setB[id] = struct{}{}
	}
	if len(setA) != len(setB) {
		return false
	}
	for id := range setA {
		if _, ok := setB[id]; !ok {
			return false
		}
	}
	return true
}

func parsePostedClientIDsStrict(values []string) ([]int64, bool) {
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

func loadVisibleClientChoices(
	ctx context.Context,
	apiClient roleDetailsGetAPI,
	jwtInfo oauthclient.JWTInfo,
	callerCanChange bool,
	form roleDetailsForm,
) ([]RoleVisibleClientChoice, error) {
	if !jwtInfo.HasAbility(abilities.RolesWrite) || !callerCanChange || !jwtInfo.HasAbility(abilities.LookupClients) {
		return []RoleVisibleClientChoice{}, nil
	}
	clients, err := apiClient.GetLookupClients(ctx, jwtInfo.TokenResponse.AccessToken)
	if err != nil {
		return nil, err
	}
	choices := make([]RoleVisibleClientChoice, 0, len(clients))
	for _, client := range clients {
		choices = append(choices, RoleVisibleClientChoice{
			ID:          client.ID,
			Identifier:  client.ClientIdentifier,
			Description: client.Description,
			Selected:    !form.visibleToAllClients && form.selectedClientIDs[client.ID],
		})
	}
	sort.Slice(choices, func(i, j int) bool {
		return choices[i].Identifier < choices[j].Identifier
	})
	return choices, nil
}

func sortedVisibleClients(clients []api.RoleVisibleClientResponse) []api.RoleVisibleClientResponse {
	sorted := make([]api.RoleVisibleClientResponse, len(clients))
	copy(sorted, clients)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].ClientIdentifier < sorted[j].ClientIdentifier
	})
	return sorted
}

func renderRoleDetails(
	httpHelper HTTPHelper,
	w http.ResponseWriter,
	r *http.Request,
	roleResp *api.GetRoleResponse,
	form roleDetailsForm,
	clientChoices []RoleVisibleClientChoice,
	extra map[string]interface{},
) {
	role := &roleResp.Role
	visibleClients := sortedVisibleClients(roleResp.VisibleClients)
	expected := form.expectedClientIDs
	if expected == nil {
		expected = []int64{}
	}

	bind := map[string]interface{}{
		"roleId":                       role.ID,
		"storedRole":                   role,
		"callerCan":                    roleResp.CallerCan,
		"roleIdentifier":               form.roleIdentifier,
		"expectedRoleIdentifier":       form.expectedRoleIdentifier,
		"description":                  form.description,
		"expectedDescription":          encodeExpectedRoleDescription(form.expectedDescription),
		"includeInAccessToken":         form.includeInAccessToken,
		"includeInIdToken":             form.includeInIDToken,
		"visibleToAllClients":          form.visibleToAllClients,
		"clients":                      clientChoices,
		"visibleClients":               visibleClients,
		"expectedIncludeInAccessToken": form.expectedIncludeInAccessToken,
		"expectedIncludeInIdToken":     form.expectedIncludeInIDToken,
		"expectedVisibleToAllClients":  form.expectedVisibleToAllClients,
		"expectedClientIds":            expected,
		"noVisibleClients":             !role.VisibleToAllClients && len(role.ClientIDs) == 0 && len(visibleClients) == 0,
	}
	for k, v := range extra {
		bind[k] = v
	}

	if err := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_roles_details.html", bind); err != nil {
		httpHelper.InternalServerError(w, r, err)
	}
}

func HandleDetailsGet(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient roleDetailsGetAPI,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		idStr := r.PathValue("roleId")
		if len(idStr) == 0 {
			httpHelper.NotFound(w, r)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			httpHelper.NotFound(w, r)
			return
		}

		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.InternalServerError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		roleResp, err := apiClient.GetRole(r.Context(), jwtInfo.TokenResponse.AccessToken, id)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if roleResp == nil {
			httpHelper.NotFound(w, r)
			return
		}

		form := storedRoleDetailsForm(&roleResp.Role)
		clientChoices, err := loadVisibleClientChoices(r.Context(), apiClient, jwtInfo, roleResp.CallerCan.Change, form)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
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

		renderRoleDetails(httpHelper, w, r, roleResp, form, clientChoices,
			map[string]interface{}{"savedSuccessfully": savedSuccessfully})
	}
}

func HandleDetailsPost(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient roleDetailsPostAPI,
	signIn render.StepUpPreparer,
	baseURL string,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		idStr := r.PathValue("roleId")
		if len(idStr) == 0 {
			httpHelper.NotFound(w, r)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			httpHelper.NotFound(w, r)
			return
		}

		jwtInfo, ok := reqctx.JWTInfoFrom(r.Context())
		if !ok {
			httpHelper.InternalServerError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		pagePath := fmt.Sprintf("/admin/roles/%v/details", id)

		// The role as stored, used for the page title, header, local stale-edit checks and
		// conflict recovery; ordinary validation refusals keep what was typed together with its
		// original expectations and rename baseline.
		roleResp, err := apiClient.GetRole(r.Context(), jwtInfo.TokenResponse.AccessToken, id)
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, pagePath)
				return
			}
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if roleResp == nil {
			httpHelper.NotFound(w, r)
			return
		}
		role := &roleResp.Role

		if err = r.ParseForm(); err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		rawIdentifier := r.PostFormValue("roleIdentifier")
		roleIdentifier := strings.TrimSpace(rawIdentifier)
		includeInAccessToken := r.PostFormValue("includeInAccessToken") == "on"
		includeInIDToken := r.PostFormValue("includeInIdToken") == "on"

		redraw := func(resp *api.GetRoleResponse, form roleDetailsForm, message, errorField string) {
			clientChoices, lookupErr := loadVisibleClientChoices(r.Context(), apiClient, jwtInfo, resp.CallerCan.Change, form)
			if lookupErr != nil {
				if render.IsStepUpRequired(lookupErr) {
					render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, pagePath)
					return
				}
				render.HandleAPIError(httpHelper, w, r, lookupErr)
				return
			}
			extra := map[string]interface{}{"error": message}
			if errorField != "" {
				extra["errorField"] = errorField
			}
			renderRoleDetails(httpHelper, w, r, resp, form, clientChoices, extra)
		}

		storedForm := storedRoleDetailsForm(role)
		expectedRoleIdentifier, expectedRoleIdentifierOK := parsePostedExpectedRoleIdentifierStrict(r.PostForm["expectedRoleIdentifier"])
		if !expectedRoleIdentifierOK {
			// Refuse missing, repeated or malformed original identifier locally without calling
			// UpdateRole, showing the current stored state for review (#1151 decision 6).
			redraw(roleResp, storedForm, i18n.T(r.Context(), "adminconsole.admin_roles.details.error_stale_form"), "")
			return
		}
		expectedDescription, expectedDescriptionOK := parsePostedExpectedDescriptionStrict(r.PostForm["expectedDescription"])
		descValues := r.PostForm["description"]
		if !expectedDescriptionOK || len(descValues) != 1 {
			// Refuse missing, repeated or malformed original description or missing/repeated
			// submitted description locally without calling UpdateRole (#1151 decisions 6 and 8).
			redraw(roleResp, storedForm, i18n.T(r.Context(), "adminconsole.admin_roles.details.error_stale_form"), "")
			return
		}
		expectedIncludeInAccessToken, expectedAccessOK := parsePostedBoolStrict(r.PostForm["expectedIncludeInAccessToken"])
		expectedIncludeInIDToken, expectedIDOK := parsePostedBoolStrict(r.PostForm["expectedIncludeInIdToken"])
		if !expectedAccessOK || !expectedIDOK {
			// Refuse missing, repeated, query-only or malformed token-switch baselines locally
			// without calling UpdateRole, discarding any draft and showing the current stored
			// state for review (#1202 decision 7).
			redraw(roleResp, storedForm, i18n.T(r.Context(), "adminconsole.admin_roles.details.error_stale_form"), "")
			return
		}
		expectedVisibleToAll, expectedVisibilityOK := parsePostedVisibilityStrict(r.PostForm["expectedVisibility"])
		expectedClientIDs, expectedClientIDsOK := parsePostedClientIDsStrict(r.PostForm["expectedClientId"])
		if expectedVisibilityOK && expectedVisibleToAll && len(expectedClientIDs) > 0 {
			expectedClientIDsOK = false
		}
		if !expectedVisibilityOK || !expectedClientIDsOK {
			// Refuse missing, repeated, query-only, malformed or contradictory visibility
			// baselines locally without calling UpdateRole, discarding any draft and showing
			// the current stored state for review (#1202 decision 7).
			redraw(roleResp, storedForm, i18n.T(r.Context(), "adminconsole.admin_roles.details.error_stale_form"), "")
			return
		}
		rawDescription := descValues[0]
		draftDescription := render.NormalizeDescriptionLineEndings(rawDescription)
		description, descriptionChanged := render.ResolveSubmittedDescription(expectedDescription, rawDescription)
		if expectedRoleIdentifier != role.RoleIdentifier {
			// Another save renamed the role after this tab loaded. Discard the stale draft and
			// show the current stored details immediately without calling UpdateRole (#1151 decision 6).
			redraw(roleResp, storedForm, i18n.T(r.Context(), "adminconsole.admin_roles.details.error_identifier_changed"), "")
			return
		}

		visibleToAll, visibilityValid := parsePostedVisibilityStrict(r.PostForm["visibility"])
		var selectedClientIDs []int64
		selectedOK := true
		if visibilityValid && !visibleToAll {
			selectedClientIDs, selectedOK = parsePostedClientIDsStrict(r.PostForm["clientId"])
		} else {
			selectedClientIDs = []int64{}
		}

		if !visibilityValid || !selectedOK {
			// Refuse missing or malformed submitted visibility fields locally without calling
			// UpdateRole, redrawing the stored visibility and its matching expectation together so
			// malformed input can never widen a restricted role's visibility.
			safeForm := roleDetailsForm{
				roleIdentifier:               rawIdentifier,
				expectedRoleIdentifier:       expectedRoleIdentifier,
				description:                  draftDescription,
				expectedDescription:          expectedDescription,
				includeInAccessToken:         includeInAccessToken,
				includeInIDToken:             includeInIDToken,
				visibleToAllClients:          storedForm.visibleToAllClients,
				selectedClientIDs:            storedForm.selectedClientIDs,
				expectedIncludeInAccessToken: expectedIncludeInAccessToken,
				expectedIncludeInIDToken:     expectedIncludeInIDToken,
				expectedVisibleToAllClients:  storedForm.expectedVisibleToAllClients,
				expectedClientIDs:            storedForm.expectedClientIDs,
			}
			redraw(roleResp, safeForm, i18n.T(r.Context(), "adminconsole.admin_roles.details.error_invalid_visibility"), "")
			return
		}

		selectedMap := make(map[int64]bool, len(selectedClientIDs))
		for _, cid := range selectedClientIDs {
			selectedMap[cid] = true
		}
		submittedForm := roleDetailsForm{
			roleIdentifier:               rawIdentifier,
			expectedRoleIdentifier:       expectedRoleIdentifier,
			description:                  draftDescription,
			expectedDescription:          expectedDescription,
			includeInAccessToken:         includeInAccessToken,
			includeInIDToken:             includeInIDToken,
			visibleToAllClients:          visibleToAll,
			selectedClientIDs:            selectedMap,
			expectedIncludeInAccessToken: expectedIncludeInAccessToken,
			expectedIncludeInIDToken:     expectedIncludeInIDToken,
			expectedVisibleToAllClients:  expectedVisibleToAll,
			expectedClientIDs:            expectedClientIDs,
		}

		accessSwitchChanged := includeInAccessToken != expectedIncludeInAccessToken
		idSwitchChanged := includeInIDToken != expectedIncludeInIDToken
		visibilityChanged := visibleToAll != expectedVisibleToAll ||
			(!visibleToAll && !sameClientIDSet(selectedClientIDs, expectedClientIDs))

		if visibilityChanged && expectedVisibleToAll != role.VisibleToAllClients {
			// Another save changed the visibility mode (for example between All clients and an
			// empty restricted selection, where both ID lists are empty) after the page loaded.
			// Require review of the fresh stored state before saving a visibility change.
			redraw(roleResp, storedForm, i18n.T(r.Context(), "adminconsole.admin_roles.details.error_visibility_changed"), "")
			return
		}

		updateReq := &api.UpdateRoleRequest{
			RoleIdentifier:         roleIdentifier,
			ExpectedRoleIdentifier: expectedRoleIdentifier,
		}
		if descriptionChanged {
			updateReq.Description = &description
			updateReq.ExpectedDescription = &expectedDescription
		}
		if idSwitchChanged {
			updateReq.IncludeInIDToken = &includeInIDToken
			updateReq.ExpectedIncludeInIDToken = &expectedIncludeInIDToken
		}
		if accessSwitchChanged {
			updateReq.IncludeInAccessToken = &includeInAccessToken
			updateReq.ExpectedIncludeInAccessToken = &expectedIncludeInAccessToken
		}
		if visibilityChanged {
			clientIDs := []int64{}
			if !visibleToAll {
				clientIDs = selectedClientIDs
			}
			updateReq.VisibleToAllClients = &visibleToAll
			updateReq.ClientIDs = &clientIDs
			updateReq.ExpectedVisibleToAllClients = &expectedVisibleToAll
			updateReq.ExpectedClientIDs = &expectedClientIDs
		}

		_, err = apiClient.UpdateRole(r.Context(), jwtInfo.TokenResponse.AccessToken, id, updateReq)
		if err != nil {
			if render.IsStepUpRequired(err) {
				render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, pagePath)
				return
			}
			render.HandleAPIErrorWithCallback(httpHelper, w, r, err, func(message string) {
				if render.IsConcurrentUpdate(err) {
					// Reload fresh stored state after a concurrent-update conflict so the
					// administrator reviews the current settings and edit permissions before saving again.
					freshResp, reloadErr := apiClient.GetRole(r.Context(), jwtInfo.TokenResponse.AccessToken, id)
					if reloadErr != nil {
						if render.IsStepUpRequired(reloadErr) {
							render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, pagePath)
							return
						}
						render.HandleAPIError(httpHelper, w, r, reloadErr)
						return
					}
					if freshResp == nil {
						httpHelper.NotFound(w, r)
						return
					}
					redraw(freshResp, storedRoleDetailsForm(&freshResp.Role), message, "")
					return
				}
				redraw(roleResp, submittedForm, message, render.ErrorField(err, roleErrorFields))
			})
			return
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
