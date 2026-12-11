package adminrolehandlers

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/pagination"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/adminconsole/internal/sessionkeys"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/leodip/goiabada/core/sessionstore"
)

const (
	rolePermissionsDraftTTL       = 30 * time.Minute
	maxRolePermissionsDrafts      = 5
	maxRolePermissionsDraftsBytes = 64 * 1024
	roleReachPageSize             = 200
	maxRoleReachReadAttempts      = 3
	newAdminsPageSize             = 10
)

var errRolePermissionsDraftTooLarge = errors.New("role permissions confirmation draft exceeds session budget")

type rolePermissionsDraft struct {
	ID                    string
	RoleID                int64
	PermissionIDs         []int64
	ExpectedPermissionIDs []int64
	PermissionScopes      map[string]string
	ExpiresAt             int64
}

// storedRolePermissionsDraft is the compact session encoding of rolePermissionsDraft: permission
// ID lists are delta-varint encoded in base64, and scope strings deduplicate their resource
// identifier prefix so large valid roles stay well inside maxRolePermissionsDraftsBytes.
type storedRolePermissionsDraft struct {
	ID        string            `json:"id"`
	RoleID    int64             `json:"roleId"`
	PermIDs   string            `json:"p,omitempty"`
	ExpIDs    string            `json:"e,omitempty"`
	Resources []string          `json:"r,omitempty"`
	Scopes    map[string]string `json:"s,omitempty"`
	ExpiresAt int64             `json:"expiresAt"`
}

// rolePermissionsAPI is what the role Permissions tab needs: the role's current permissions and
// the resources to choose from.
type rolePermissionsAPI interface {
	GetRolePermissions(ctx context.Context, accessToken string, roleID int64) (*api.RoleResponse, []api.PermissionResponse, error)
	GetAllResources(ctx context.Context, accessToken string) ([]api.ResourceResponse, error)
}

// rolePermissionsConfirmReadAPI is what drawing the role permissions confirmation page needs:
// fresh reads of the role and its permissions, resources and permissions when resolving added or
// missing choices, and the full reach when adding an administrative permission.
type rolePermissionsConfirmReadAPI interface {
	GetRolePermissions(ctx context.Context, accessToken string, roleID int64) (*api.RoleResponse, []api.PermissionResponse, error)
	GetAllResources(ctx context.Context, accessToken string) ([]api.ResourceResponse, error)
	GetPermissionsByResource(ctx context.Context, accessToken string, resourceID int64) ([]api.PermissionResponse, error)
	GetRoleReach(ctx context.Context, accessToken string, roleID int64, page, size int) (*api.GetRoleReachResponse, error)
}

// rolePermissionsConfirmWriteAPI adds the write that Confirm makes on top of the confirmation
// page's reads (used to redraw on refusals).
type rolePermissionsConfirmWriteAPI interface {
	rolePermissionsConfirmReadAPI
	UpdateRolePermissions(ctx context.Context, accessToken string, roleID int64, request *api.UpdateRolePermissionsRequest) error
}

func HandlePermissionsGet(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient rolePermissionsAPI,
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
		accessToken := jwtInfo.TokenResponse.AccessToken

		role, rolePermissions, err := apiClient.GetRolePermissions(r.Context(), accessToken, id)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if role == nil {
			httpHelper.NotFound(w, r)
			return
		}

		granted := make([]GrantedPermission, 0, len(rolePermissions))
		for _, permission := range rolePermissions {
			granted = append(granted, GrantedPermission{
				ID:    permission.ID,
				Scope: permissionScope(permission),
			})
		}
		sort.Slice(granted, func(i, j int) bool {
			return granted[i].Scope < granted[j].Scope
		})

		resources, err := apiClient.GetAllResources(r.Context(), accessToken)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		sort.Slice(resources, func(i, j int) bool {
			return resources[i].ResourceIdentifier < resources[j].ResourceIdentifier
		})

		sess, err := httpSession.Get(r, builtin.AdminConsoleSessionName)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		_, roleCreated := sess.TakeFlash(r.URL.Path, "roleCreated")
		_, savedSuccessfully := sess.TakeFlash(r.URL.Path, "savedSuccessfully")
		_, draftExpired := sess.TakeFlash(r.URL.Path, "draftExpired")
		if roleCreated || savedSuccessfully || draftExpired {
			err = httpSession.Save(r, w, sess)
			if err != nil {
				httpHelper.InternalServerError(w, r, err)
				return
			}
		}

		bind := map[string]interface{}{
			"role": RolePermissionsDisplay{
				RoleID:         role.ID,
				RoleIdentifier: role.RoleIdentifier,
			},
			"granted":           granted,
			"resources":         render.ResourceChoices(resources),
			"roleCreated":       roleCreated,
			"savedSuccessfully": savedSuccessfully,
			"draftExpired":      draftExpired,
		}

		err = httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_roles_permissions.html", bind)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}
}

func HandlePermissionsPost(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		idStr := r.PathValue("roleId")
		if len(idStr) == 0 {
			render.JSONNotFound(httpHelper, w, r)
			return
		}
		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			render.JSONNotFound(httpHelper, w, r)
			return
		}

		if _, ok := reqctx.JWTInfoFrom(r.Context()); !ok {
			httpHelper.JSONError(w, r, reqctx.ErrNoJWTInfo)
			return
		}

		body, err := io.ReadAll(r.Body)
		if err != nil {
			render.JSONBadRequestBody(httpHelper, w, r)
			return
		}

		var data PermissionsPostInput
		if err = json.Unmarshal(body, &data); err != nil {
			render.JSONBadRequestBody(httpHelper, w, r)
			return
		}

		draftID, err := newDraftID()
		if err != nil {
			httpHelper.JSONError(w, r, err)
			return
		}

		now := time.Now().UTC()
		draft := rolePermissionsDraft{
			ID:                    draftID,
			RoleID:                id,
			PermissionIDs:         uniqueInt64s(data.PermissionIDs),
			ExpectedPermissionIDs: uniqueInt64s(data.ExpectedPermissionIDs),
			PermissionScopes:      filterScopesForDraft(data.PermissionScopes, data.PermissionIDs, data.ExpectedPermissionIDs),
			ExpiresAt:             now.Add(rolePermissionsDraftTTL).Unix(),
		}

		sess, err := httpSession.Get(r, builtin.AdminConsoleSessionName)
		if err != nil {
			httpHelper.JSONError(w, r, err)
			return
		}

		if err = upsertRolePermissionsDraft(sess, draft, now); err != nil {
			if errors.Is(err, errRolePermissionsDraftTooLarge) {
				httpHelper.JSONError(w, r, oauth.NewErrorDetailWithHTTPStatus(
					"role_permissions_draft_too_large",
					i18n.T(r.Context(), "adminconsole.admin_roles.permissions.draft_too_large"),
					http.StatusRequestEntityTooLarge,
				))
				return
			}
			httpHelper.JSONError(w, r, err)
			return
		}

		if err = httpSession.Save(r, w, sess); err != nil {
			httpHelper.JSONError(w, r, err)
			return
		}

		redirectURL := fmt.Sprintf("/admin/roles/%d/permissions/confirm?draft=%s", id, url.QueryEscape(draftID))
		httpHelper.EncodeJSON(w, r, PermissionsDraftResult{
			Success:     true,
			RedirectURL: redirectURL,
		})
	}
}

func HandlePermissionsConfirmGet(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient rolePermissionsConfirmReadAPI,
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
		accessToken := jwtInfo.TokenResponse.AccessToken

		sess, err := httpSession.Get(r, builtin.AdminConsoleSessionName)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		now := time.Now().UTC()
		draftID := strings.TrimSpace(r.URL.Query().Get("draft"))
		draft, found := findRolePermissionsDraft(sess, draftID, id, now)
		if !found {
			pagePath := fmt.Sprintf("/admin/roles/%v/permissions", id)
			sess.SetFlash(pagePath, "draftExpired", "true")
			if saveErr := httpSession.Save(r, w, sess); saveErr != nil {
				httpHelper.InternalServerError(w, r, saveErr)
				return
			}
			http.Redirect(w, r, baseURL+pagePath, http.StatusFound)
			return
		}

		pageInt := pagination.ParsePage(r.URL.Query().Get("page"))
		renderConfirmationPage(
			httpHelper, httpSession, apiClient, w, r, sess, accessToken,
			id, draft, pageInt, "", nil, true, now,
		)
	}
}

func HandlePermissionsConfirmPost(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient rolePermissionsConfirmWriteAPI,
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
		accessToken := jwtInfo.TokenResponse.AccessToken

		sess, err := httpSession.Get(r, builtin.AdminConsoleSessionName)
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		now := time.Now().UTC()
		draftID := strings.TrimSpace(r.PostFormValue("draft"))
		draft, found := findRolePermissionsDraft(sess, draftID, id, now)
		if !found {
			pagePath := fmt.Sprintf("/admin/roles/%v/permissions", id)
			sess.SetFlash(pagePath, "draftExpired", "true")
			if saveErr := httpSession.Save(r, w, sess); saveErr != nil {
				httpHelper.InternalServerError(w, r, saveErr)
				return
			}
			http.Redirect(w, r, baseURL+pagePath, http.StatusFound)
			return
		}

		expectedUsers, okUsers := parseNonNegativeCount(r.PostFormValue("expectedUserCount"))
		expectedGroups, okGroups := parseNonNegativeCount(r.PostFormValue("expectedGroupCount"))
		expectedClients, okClients := parseNonNegativeCount(r.PostFormValue("expectedClientCount"))
		expectedFingerprint := strings.TrimSpace(r.PostFormValue("expectedReachFingerprint"))

		if !okUsers || !okGroups || !okClients {
			renderConfirmationPage(
				httpHelper, httpSession, apiClient, w, r, sess, accessToken,
				id, draft, 1,
				i18n.T(r.Context(), "adminconsole.admin_roles.delete.holders_changed"),
				nil, false, now,
			)
			return
		}

		updateReq := &api.UpdateRolePermissionsRequest{
			PermissionIDs:            nonNilInt64s(draft.PermissionIDs),
			ExpectedPermissionIDs:    nonNilInt64s(draft.ExpectedPermissionIDs),
			ExpectedUserCount:        &expectedUsers,
			ExpectedGroupCount:       &expectedGroups,
			ExpectedClientCount:      &expectedClients,
			ExpectedReachFingerprint: expectedFingerprint,
		}

		err = apiClient.UpdateRolePermissions(r.Context(), accessToken, id, updateReq)
		if err != nil {
			var apiErr *apiclient.APIError
			if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
				handleConfirmNotFound(httpHelper, httpSession, apiClient, w, r, sess, accessToken, id, draft, now)
				return
			}

			render.HandleAPIErrorWithCallback(httpHelper, w, r, err, func(message string) {
				if errors.As(err, &apiErr) && apiErr.Code == "ROLE_HOLDERS_CHANGED" {
					override := &roleHolderCountsOverride{
						userCount:   apiErr.UserCount,
						groupCount:  apiErr.GroupCount,
						clientCount: apiErr.ClientCount,
					}
					renderConfirmationPage(
						httpHelper, httpSession, apiClient, w, r, sess, accessToken,
						id, draft, 1, "", override, false, now,
					)
					return
				}

				renderConfirmationPage(
					httpHelper, httpSession, apiClient, w, r, sess, accessToken,
					id, draft, 1, message, nil, false, now,
				)
			})
			return
		}

		if err = deleteRolePermissionsDraft(sess, draft.ID, now); err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
		pagePath := fmt.Sprintf("/admin/roles/%v/permissions", id)
		sess.SetFlash(pagePath, "savedSuccessfully", "true")
		if err = httpSession.Save(r, w, sess); err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}

		http.Redirect(w, r, baseURL+pagePath, http.StatusFound)
	}
}

type roleHolderCountsOverride struct {
	userCount   *int
	groupCount  *int
	clientCount *int
}

// handleConfirmNotFound distinguishes a deleted role from a chosen permission that was deleted
// meanwhile (#1117 decision 9): when the role is gone the console answers not found; when the
// role still exists and at least one chosen permission is gone, the draft is updated without the
// gone permission(s) against the fresh stored set and the confirmation page is redrawn naming it.
func handleConfirmNotFound(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient rolePermissionsConfirmReadAPI,
	w http.ResponseWriter,
	r *http.Request,
	sess *sessionstore.Session,
	accessToken string,
	roleID int64,
	draft rolePermissionsDraft,
	now time.Time,
) {
	role, storedPerms, err := apiClient.GetRolePermissions(r.Context(), accessToken, roleID)
	if err != nil {
		render.HandleAPIError(httpHelper, w, r, err)
		return
	}
	if role == nil {
		httpHelper.NotFound(w, r)
		return
	}
	if len(draft.PermissionIDs) == 0 {
		httpHelper.NotFound(w, r)
		return
	}

	permsByID, remainingChosen, missingIDs, err := resolveConfirmationPermissions(r.Context(), apiClient, accessToken, storedPerms, draft)
	if err != nil {
		render.HandleAPIError(httpHelper, w, r, err)
		return
	}
	if len(missingIDs) == 0 {
		httpHelper.NotFound(w, r)
		return
	}

	goneMessage := deletedPermissionsMessage(r.Context(), missingIDs, draft.PermissionScopes)

	revisedID, err := newDraftID()
	if err != nil {
		httpHelper.InternalServerError(w, r, err)
		return
	}
	oldDraftID := draft.ID
	draft.ID = revisedID
	draft.PermissionIDs = remainingChosen
	draft.ExpectedPermissionIDs = permissionIDsOf(storedPerms)
	draft.PermissionScopes = filterScopesForDraft(draft.PermissionScopes, draft.PermissionIDs, draft.ExpectedPermissionIDs)
	if err = replaceRolePermissionsDraft(sess, oldDraftID, draft, now); err != nil {
		httpHelper.InternalServerError(w, r, err)
		return
	}
	if err = httpSession.Save(r, w, sess); err != nil {
		httpHelper.InternalServerError(w, r, err)
		return
	}

	renderResolvedConfirmationPage(
		httpHelper, apiClient, w, r, accessToken,
		role, permsByID, draft, 1, goneMessage, nil,
	)
}

func renderConfirmationPage(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient rolePermissionsConfirmReadAPI,
	w http.ResponseWriter,
	r *http.Request,
	sess *sessionstore.Session,
	accessToken string,
	roleID int64,
	draft rolePermissionsDraft,
	pageInt int,
	errorMsg string,
	countsOverride *roleHolderCountsOverride,
	dropMissingChosen bool,
	now time.Time,
) {
	role, storedPerms, err := apiClient.GetRolePermissions(r.Context(), accessToken, roleID)
	if err != nil {
		render.HandleAPIError(httpHelper, w, r, err)
		return
	}
	if role == nil {
		httpHelper.NotFound(w, r)
		return
	}

	permsByID, remainingChosen, missingIDs, err := resolveConfirmationPermissions(r.Context(), apiClient, accessToken, storedPerms, draft)
	if err != nil {
		render.HandleAPIError(httpHelper, w, r, err)
		return
	}

	if dropMissingChosen && len(missingIDs) > 0 {
		errorMsg = deletedPermissionsMessage(r.Context(), missingIDs, draft.PermissionScopes)
		revisedID, err := newDraftID()
		if err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
		oldDraftID := draft.ID
		draft.ID = revisedID
		draft.PermissionIDs = remainingChosen
		draft.ExpectedPermissionIDs = permissionIDsOf(storedPerms)
		draft.PermissionScopes = filterScopesForDraft(draft.PermissionScopes, draft.PermissionIDs, draft.ExpectedPermissionIDs)
		if err = replaceRolePermissionsDraft(sess, oldDraftID, draft, now); err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
		if err = httpSession.Save(r, w, sess); err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}

	renderResolvedConfirmationPage(
		httpHelper, apiClient, w, r, accessToken,
		role, permsByID, draft, pageInt, errorMsg, countsOverride,
	)
}

func renderResolvedConfirmationPage(
	httpHelper HTTPHelper,
	apiClient rolePermissionsConfirmReadAPI,
	w http.ResponseWriter,
	r *http.Request,
	accessToken string,
	role *api.RoleResponse,
	permsByID map[int64]api.PermissionResponse,
	draft rolePermissionsDraft,
	pageInt int,
	errorMsg string,
	countsOverride *roleHolderCountsOverride,
) {
	added, removed, addsAdmin := diffDraftPermissions(draft, permsByID)

	userCount, groupCount, clientCount := role.UserCount, role.GroupCount, role.ClientCount
	if countsOverride != nil {
		if countsOverride.userCount != nil {
			userCount = *countsOverride.userCount
		}
		if countsOverride.groupCount != nil {
			groupCount = *countsOverride.groupCount
		}
		if countsOverride.clientCount != nil {
			clientCount = *countsOverride.clientCount
		}
		errorMsg = roleHoldersChangedSentence(r.Context(), userCount, groupCount, clientCount)
	}

	var reachFingerprint string
	var newAdminsSentence string
	var pageEntries []NewAdminEntry
	var remainingNewAdmins int
	var nextNewAdminsPage int
	var newAdminsPaginator *pagination.Paginator

	if addsAdmin {
		reach, err := readRoleReach(r.Context(), apiClient, accessToken, role.ID)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		reachFingerprint = reach.fingerprint
		newAdminsSentence = newAdministratorsSentence(r.Context(), len(reach.newAdminUsers), len(reach.newAdminClients))

		allEntries := buildNewAdminEntries(reach.newAdminUsers, reach.newAdminClients)
		total := len(allEntries)
		clamped := pagination.ClampPage(total, newAdminsPageSize, pageInt)
		start := (clamped - 1) * newAdminsPageSize
		end := start + newAdminsPageSize
		if start > total {
			start = total
		}
		if end > total {
			end = total
		}
		pageEntries = allEntries[start:end]
		remainingNewAdmins = total - end
		if remainingNewAdmins > 0 {
			nextNewAdminsPage = clamped + 1
		}
		newAdminsPaginator = pagination.New(total, newAdminsPageSize, clamped, 5)
	}

	confirmLink := fmt.Sprintf("/admin/roles/%d/permissions/confirm?draft=%s", role.ID, url.QueryEscape(draft.ID))

	bind := map[string]interface{}{
		"role":                         role,
		"draftId":                      draft.ID,
		"confirmLink":                  confirmLink,
		"error":                        errorMsg,
		"addedPermissions":             added,
		"removedPermissions":           removed,
		"userCount":                    userCount,
		"groupCount":                   groupCount,
		"clientCount":                  clientCount,
		"addsAdministrativePermission": addsAdmin,
		"reachFingerprint":             reachFingerprint,
		"newAdministratorsSentence":    newAdminsSentence,
		"newAdmins":                    pageEntries,
		"remainingNewAdmins":           remainingNewAdmins,
		"nextNewAdminsPage":            nextNewAdminsPage,
		"newAdminsPaginator":           newAdminsPaginator,
	}

	if err := httpHelper.RenderTemplate(w, r, "/layouts/menu_layout.html", "/admin_roles_permissions_confirm.html", bind); err != nil {
		httpHelper.InternalServerError(w, r, err)
	}
}

func resolveConfirmationPermissions(
	ctx context.Context,
	apiClient rolePermissionsConfirmReadAPI,
	accessToken string,
	storedPerms []api.PermissionResponse,
	draft rolePermissionsDraft,
) (map[int64]api.PermissionResponse, []int64, []int64, error) {
	permsByID := make(map[int64]api.PermissionResponse, len(storedPerms))
	for _, p := range storedPerms {
		permsByID[p.ID] = p
	}

	needLookup := false
	for _, id := range draft.PermissionIDs {
		if _, ok := permsByID[id]; !ok {
			needLookup = true
			break
		}
	}
	if !needLookup {
		for _, id := range draft.ExpectedPermissionIDs {
			if _, ok := permsByID[id]; !ok {
				needLookup = true
				break
			}
		}
	}

	if needLookup {
		resources, err := apiClient.GetAllResources(ctx, accessToken)
		if err != nil {
			return nil, nil, nil, err
		}
		for _, res := range resources {
			resPerms, err := apiClient.GetPermissionsByResource(ctx, accessToken, res.ID)
			if err != nil {
				var apiErr *apiclient.APIError
				if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
					continue
				}
				return nil, nil, nil, err
			}
			for _, p := range resPerms {
				if p.Resource.ResourceIdentifier == "" {
					p.Resource = res
				}
				permsByID[p.ID] = p
			}
		}
	}

	remaining := make([]int64, 0, len(draft.PermissionIDs))
	var missing []int64
	for _, id := range draft.PermissionIDs {
		if _, ok := permsByID[id]; ok {
			remaining = append(remaining, id)
		} else {
			missing = append(missing, id)
		}
	}

	return permsByID, remaining, missing, nil
}

func diffDraftPermissions(
	draft rolePermissionsDraft,
	permsByID map[int64]api.PermissionResponse,
) (added []GrantedPermission, removed []GrantedPermission, addsAdmin bool) {
	expectedSet := make(map[int64]struct{}, len(draft.ExpectedPermissionIDs))
	for _, id := range draft.ExpectedPermissionIDs {
		expectedSet[id] = struct{}{}
	}
	chosenSet := make(map[int64]struct{}, len(draft.PermissionIDs))
	for _, id := range draft.PermissionIDs {
		chosenSet[id] = struct{}{}
	}

	for _, id := range draft.PermissionIDs {
		if _, wasExpected := expectedSet[id]; wasExpected {
			continue
		}
		if p, ok := permsByID[id]; ok {
			added = append(added, GrantedPermission{ID: id, Scope: permissionScope(p)})
			if builtin.IsAdministrativePermission(p.Resource.ResourceIdentifier, p.PermissionIdentifier) {
				addsAdmin = true
			}
		} else if scope := strings.TrimSpace(draft.PermissionScopes[strconv.FormatInt(id, 10)]); scope != "" {
			added = append(added, GrantedPermission{ID: id, Scope: scope})
		}
	}

	for _, id := range draft.ExpectedPermissionIDs {
		if _, isChosen := chosenSet[id]; isChosen {
			continue
		}
		if p, ok := permsByID[id]; ok {
			removed = append(removed, GrantedPermission{ID: id, Scope: permissionScope(p)})
		} else if scope := strings.TrimSpace(draft.PermissionScopes[strconv.FormatInt(id, 10)]); scope != "" {
			removed = append(removed, GrantedPermission{ID: id, Scope: scope})
		}
	}

	sort.Slice(added, func(i, j int) bool { return added[i].Scope < added[j].Scope })
	sort.Slice(removed, func(i, j int) bool { return removed[i].Scope < removed[j].Scope })
	return added, removed, addsAdmin
}

type roleReachSummary struct {
	fingerprint     string
	newAdminUsers   []api.RoleReachUserResponse
	newAdminClients []api.RoleReachClientResponse
}

// readRoleReach reads every page of the role's reach 200 at a time and keeps only users and
// clients not already marked as administrators (#1117 decision 15). Every page must answer the
// same fingerprint; if a page's fingerprint differs, the whole read starts again from page 1 up
// to maxRoleReachReadAttempts times.
func readRoleReach(
	ctx context.Context,
	apiClient rolePermissionsConfirmReadAPI,
	accessToken string,
	roleID int64,
) (roleReachSummary, error) {
	for attempt := 0; attempt < maxRoleReachReadAttempts; attempt++ {
		first, err := apiClient.GetRoleReach(ctx, accessToken, roleID, 1, roleReachPageSize)
		if err != nil {
			return roleReachSummary{}, err
		}

		fingerprint := first.Fingerprint
		var newUsers []api.RoleReachUserResponse
		var newClients []api.RoleReachClientResponse
		for _, u := range first.Users {
			if !u.IsAdministrator {
				newUsers = append(newUsers, u)
			}
		}
		for _, c := range first.Clients {
			if !c.IsAdministrator {
				newClients = append(newClients, c)
			}
		}

		maxTotal := first.UserTotal
		if first.ClientTotal > maxTotal {
			maxTotal = first.ClientTotal
		}
		totalPages := 1
		if maxTotal > 0 {
			totalPages = (maxTotal + roleReachPageSize - 1) / roleReachPageSize
		}

		mismatch := false
		for page := 2; page <= totalPages; page++ {
			resp, err := apiClient.GetRoleReach(ctx, accessToken, roleID, page, roleReachPageSize)
			if err != nil {
				return roleReachSummary{}, err
			}
			if resp.Fingerprint != fingerprint {
				mismatch = true
				break
			}
			for _, u := range resp.Users {
				if !u.IsAdministrator {
					newUsers = append(newUsers, u)
				}
			}
			for _, c := range resp.Clients {
				if !c.IsAdministrator {
					newClients = append(newClients, c)
				}
			}
		}

		if !mismatch {
			return roleReachSummary{
				fingerprint:     fingerprint,
				newAdminUsers:   newUsers,
				newAdminClients: newClients,
			}, nil
		}
	}

	return roleReachSummary{}, errs.New("role reach changed while reading pages")
}

func buildNewAdminEntries(users []api.RoleReachUserResponse, clients []api.RoleReachClientResponse) []NewAdminEntry {
	entries := make([]NewAdminEntry, 0, len(users)+len(clients))
	for _, u := range users {
		uResp := u.UserResponse
		entries = append(entries, NewAdminEntry{
			Kind:     "user",
			Primary:  uResp.Email,
			FullName: render.UserFullName(&uResp),
			Username: uResp.Username,
		})
	}
	for _, c := range clients {
		entries = append(entries, NewAdminEntry{
			Kind:        "client",
			Primary:     c.ClientIdentifier,
			Description: c.Description,
		})
	}
	return entries
}

func newAdministratorsSentence(ctx context.Context, userCount, clientCount int) string {
	switch {
	case userCount == 0 && clientCount == 0:
		return i18n.T(ctx, "adminconsole.admin_roles.permissions_confirm.will_become_administrators.none")
	case userCount > 0 && clientCount == 0:
		return i18n.TCount(ctx, "adminconsole.admin_roles.permissions_confirm.will_become_administrators_users", userCount, nil)
	case userCount == 0 && clientCount > 0:
		return i18n.TCount(ctx, "adminconsole.admin_roles.permissions_confirm.will_become_administrators_clients", clientCount, nil)
	default:
		usersPhrase := i18n.TCount(ctx, "adminconsole.admin_roles.permissions_confirm.count_user", userCount, nil)
		clientsPhrase := i18n.TCount(ctx, "adminconsole.admin_roles.permissions_confirm.count_client", clientCount, nil)
		return i18n.T(ctx, "adminconsole.admin_roles.permissions_confirm.will_become_administrators_both", map[string]any{
			"users":   usersPhrase,
			"clients": clientsPhrase,
		})
	}
}

func roleHoldersChangedSentence(ctx context.Context, userCount, groupCount, clientCount int) string {
	usersPhrase := i18n.TCount(ctx, "adminconsole.admin_roles.permissions_confirm.count_user", userCount, nil)
	groupsPhrase := i18n.TCount(ctx, "adminconsole.admin_roles.permissions_confirm.count_group", groupCount, nil)
	clientsPhrase := i18n.TCount(ctx, "adminconsole.admin_roles.permissions_confirm.count_client", clientCount, nil)
	return i18n.T(ctx, "adminconsole.admin_roles.permissions_confirm.holders_changed", map[string]any{
		"users":   usersPhrase,
		"groups":  groupsPhrase,
		"clients": clientsPhrase,
	})
}

func deletedPermissionsMessage(ctx context.Context, missingIDs []int64, scopes map[string]string) string {
	names := make([]string, 0, len(missingIDs))
	allNamed := len(missingIDs) > 0
	for _, id := range missingIDs {
		scope := strings.TrimSpace(scopes[strconv.FormatInt(id, 10)])
		if scope == "" {
			allNamed = false
			break
		}
		names = append(names, scope)
	}

	switch {
	case allNamed && len(names) == 1:
		return i18n.T(ctx, "adminconsole.admin_roles.permissions_confirm.permission_not_found", map[string]any{
			"permission": names[0],
		})
	case allNamed && len(names) > 1:
		return i18n.T(ctx, "adminconsole.admin_roles.permissions_confirm.permissions_not_found", map[string]any{
			"permissions": strings.Join(names, i18n.T(ctx, "common.list_separator")),
		})
	default:
		return i18n.T(ctx, "adminconsole.admin_roles.permissions_confirm.chosen_permission_not_found")
	}
}

func permissionScope(p api.PermissionResponse) string {
	return p.Resource.ResourceIdentifier + ":" + p.PermissionIdentifier
}

func permissionIDsOf(perms []api.PermissionResponse) []int64 {
	ids := make([]int64, 0, len(perms))
	for _, p := range perms {
		ids = append(ids, p.ID)
	}
	return ids
}

func uniqueInt64s(ids []int64) []int64 {
	out := make([]int64, 0, len(ids))
	seen := make(map[int64]struct{}, len(ids))
	for _, id := range ids {
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out
}

func nonNilInt64s(ids []int64) []int64 {
	if ids == nil {
		return []int64{}
	}
	return ids
}

func filterScopesForDraft(scopes map[string]string, chosen, expected []int64) map[string]string {
	if len(scopes) == 0 {
		return nil
	}
	allowed := make(map[string]struct{}, len(chosen)+len(expected))
	for _, id := range chosen {
		allowed[strconv.FormatInt(id, 10)] = struct{}{}
	}
	for _, id := range expected {
		allowed[strconv.FormatInt(id, 10)] = struct{}{}
	}
	out := make(map[string]string, len(allowed))
	for k, v := range scopes {
		if _, ok := allowed[k]; !ok {
			continue
		}
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			out[k] = trimmed
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func changedScopesForDraft(draft rolePermissionsDraft) map[string]string {
	if len(draft.PermissionScopes) == 0 {
		return nil
	}
	chosenSet := make(map[int64]struct{}, len(draft.PermissionIDs))
	for _, id := range draft.PermissionIDs {
		chosenSet[id] = struct{}{}
	}
	expectedSet := make(map[int64]struct{}, len(draft.ExpectedPermissionIDs))
	for _, id := range draft.ExpectedPermissionIDs {
		expectedSet[id] = struct{}{}
	}
	out := make(map[string]string)
	for _, id := range draft.PermissionIDs {
		if _, ok := expectedSet[id]; !ok {
			key := strconv.FormatInt(id, 10)
			if scope := draft.PermissionScopes[key]; scope != "" {
				out[key] = scope
			}
		}
	}
	for _, id := range draft.ExpectedPermissionIDs {
		if _, ok := chosenSet[id]; !ok {
			key := strconv.FormatInt(id, 10)
			if scope := draft.PermissionScopes[key]; scope != "" {
				out[key] = scope
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func encodeCompactInt64s(ids []int64) string {
	if len(ids) == 0 {
		return ""
	}
	buf := make([]byte, 0, len(ids)*2)
	var prev int64
	for _, id := range ids {
		buf = binary.AppendVarint(buf, id-prev)
		prev = id
	}
	return base64.RawStdEncoding.EncodeToString(buf)
}

func decodeCompactInt64s(encoded string) ([]int64, error) {
	if encoded == "" {
		return nil, nil
	}
	raw, err := base64.RawStdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, errs.Wrap(err, "unable to decode compact permission IDs")
	}
	var ids []int64
	var prev int64
	for len(raw) > 0 {
		delta, n := binary.Varint(raw)
		if n <= 0 {
			return nil, errs.New("invalid varint in compact permission IDs")
		}
		prev += delta
		ids = append(ids, prev)
		raw = raw[n:]
	}
	return ids, nil
}

func packStoredDraft(d rolePermissionsDraft) storedRolePermissionsDraft {
	out := storedRolePermissionsDraft{
		ID:        d.ID,
		RoleID:    d.RoleID,
		PermIDs:   encodeCompactInt64s(d.PermissionIDs),
		ExpIDs:    encodeCompactInt64s(d.ExpectedPermissionIDs),
		ExpiresAt: d.ExpiresAt,
	}
	if len(d.PermissionScopes) == 0 {
		return out
	}

	keys := make([]string, 0, len(d.PermissionScopes))
	for k := range d.PermissionScopes {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	resIndex := make(map[string]int)
	out.Scopes = make(map[string]string, len(d.PermissionScopes))
	for _, k := range keys {
		scope := d.PermissionScopes[k]
		res, perm, hasColon := strings.Cut(scope, ":")
		if !hasColon {
			out.Scopes[k] = ":" + scope
			continue
		}
		idx, ok := resIndex[res]
		if !ok {
			idx = len(out.Resources)
			out.Resources = append(out.Resources, res)
			resIndex[res] = idx
		}
		out.Scopes[k] = strconv.Itoa(idx) + ":" + perm
	}
	return out
}

func unpackStoredDraft(s storedRolePermissionsDraft) (rolePermissionsDraft, error) {
	permIDs, err := decodeCompactInt64s(s.PermIDs)
	if err != nil {
		return rolePermissionsDraft{}, err
	}
	expIDs, err := decodeCompactInt64s(s.ExpIDs)
	if err != nil {
		return rolePermissionsDraft{}, err
	}
	var scopes map[string]string
	if len(s.Scopes) > 0 {
		scopes = make(map[string]string, len(s.Scopes))
		for k, v := range s.Scopes {
			idxStr, perm, hasColon := strings.Cut(v, ":")
			if !hasColon {
				scopes[k] = v
				continue
			}
			if idxStr == "" {
				scopes[k] = perm
				continue
			}
			idx, parseErr := strconv.Atoi(idxStr)
			if parseErr != nil || idx < 0 || idx >= len(s.Resources) {
				return rolePermissionsDraft{}, errs.New("invalid resource index in stored draft")
			}
			scopes[k] = s.Resources[idx] + ":" + perm
		}
	}
	return rolePermissionsDraft{
		ID:                    s.ID,
		RoleID:                s.RoleID,
		PermissionIDs:         permIDs,
		ExpectedPermissionIDs: expIDs,
		PermissionScopes:      scopes,
		ExpiresAt:             s.ExpiresAt,
	}, nil
}

func marshalRolePermissionsDrafts(drafts []rolePermissionsDraft) ([]byte, error) {
	packed := make([]storedRolePermissionsDraft, len(drafts))
	for i, d := range drafts {
		packed[i] = packStoredDraft(d)
	}
	encoded, err := json.Marshal(packed)
	if err != nil {
		return nil, errs.Wrap(err, "unable to encode role permissions drafts")
	}
	return encoded, nil
}

func newDraftID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", errs.Wrap(err, "unable to generate role permissions draft identifier")
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func loadRolePermissionsDrafts(sess *sessionstore.Session, now time.Time) ([]rolePermissionsDraft, bool) {
	raw, ok := sess.Values[sessionkeys.RolePermissionsDrafts].(string)
	if !ok || raw == "" {
		return nil, false
	}

	var stored []storedRolePermissionsDraft
	if err := json.Unmarshal([]byte(raw), &stored); err != nil {
		return nil, true
	}

	nowUnix := now.Unix()
	live := make([]rolePermissionsDraft, 0, len(stored))
	pruned := false
	for _, s := range stored {
		if s.ID == "" || s.ExpiresAt <= nowUnix {
			pruned = true
			continue
		}
		d, err := unpackStoredDraft(s)
		if err != nil {
			pruned = true
			continue
		}
		live = append(live, d)
	}
	return live, pruned
}

func saveRolePermissionsDrafts(sess *sessionstore.Session, drafts []rolePermissionsDraft) error {
	if len(drafts) == 0 {
		delete(sess.Values, sessionkeys.RolePermissionsDrafts)
		return nil
	}
	if len(drafts) > maxRolePermissionsDrafts {
		drafts = drafts[len(drafts)-maxRolePermissionsDrafts:]
	}

	encoded, err := marshalRolePermissionsDrafts(drafts)
	if err != nil {
		return err
	}
	for len(encoded) > maxRolePermissionsDraftsBytes && len(drafts) > 1 {
		drafts = drafts[1:]
		encoded, err = marshalRolePermissionsDrafts(drafts)
		if err != nil {
			return err
		}
	}
	if len(encoded) > maxRolePermissionsDraftsBytes && len(drafts) == 1 && len(drafts[0].PermissionScopes) > 0 {
		// Scope names are fallback labels for permissions deleted mid-confirmation; drop unchanged
		// entries first, then all scope hints if needed, so large valid permission sets fit.
		drafts[0].PermissionScopes = changedScopesForDraft(drafts[0])
		encoded, err = marshalRolePermissionsDrafts(drafts)
		if err != nil {
			return err
		}
		if len(encoded) > maxRolePermissionsDraftsBytes && len(drafts[0].PermissionScopes) > 0 {
			drafts[0].PermissionScopes = nil
			encoded, err = marshalRolePermissionsDrafts(drafts)
			if err != nil {
				return err
			}
		}
	}
	if len(encoded) > maxRolePermissionsDraftsBytes {
		return errs.WithStack(errRolePermissionsDraftTooLarge)
	}

	sess.Values[sessionkeys.RolePermissionsDrafts] = string(encoded)
	return nil
}

func findRolePermissionsDraft(sess *sessionstore.Session, draftID string, roleID int64, now time.Time) (rolePermissionsDraft, bool) {
	live, pruned := loadRolePermissionsDrafts(sess, now)
	if pruned {
		_ = saveRolePermissionsDrafts(sess, live)
	}
	if draftID == "" {
		return rolePermissionsDraft{}, false
	}
	for _, d := range live {
		if d.ID == draftID && d.RoleID == roleID {
			return d, true
		}
	}
	return rolePermissionsDraft{}, false
}

func upsertRolePermissionsDraft(sess *sessionstore.Session, draft rolePermissionsDraft, now time.Time) error {
	return replaceRolePermissionsDraft(sess, draft.ID, draft, now)
}

func replaceRolePermissionsDraft(sess *sessionstore.Session, oldDraftID string, draft rolePermissionsDraft, now time.Time) error {
	live, _ := loadRolePermissionsDrafts(sess, now)
	updated := make([]rolePermissionsDraft, 0, len(live)+1)
	for _, d := range live {
		if d.ID == oldDraftID || d.ID == draft.ID {
			continue
		}
		updated = append(updated, d)
	}
	updated = append(updated, draft)
	return saveRolePermissionsDrafts(sess, updated)
}

func deleteRolePermissionsDraft(sess *sessionstore.Session, draftID string, now time.Time) error {
	live, _ := loadRolePermissionsDrafts(sess, now)
	remaining := make([]rolePermissionsDraft, 0, len(live))
	for _, d := range live {
		if d.ID == draftID {
			continue
		}
		remaining = append(remaining, d)
	}
	return saveRolePermissionsDrafts(sess, remaining)
}
