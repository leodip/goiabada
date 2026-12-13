package adminrolehandlers

import (
	"bytes"
	"compress/flate"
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
	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/leodip/goiabada/core/sessionstore"
)

const (
	rolePermissionsDraftTTL  = 30 * time.Minute
	maxRolePermissionsDrafts = 5
	// maxRolePermissionsDraftsBytes bounds the JSON-encoded drafts held in a session.
	// sessionstore.MaxSessionDataBytes is ~1 MiB of sealed base64 (~768 KiB plaintext), so a
	// 256 KiB cap leaves ample headroom for tokens and other session entries while keeping full
	// scope labels for large roles.
	maxRolePermissionsDraftsBytes = 256 * 1024
	maxDecodedDraftScopesBytes    = 2 * 1024 * 1024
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
	PendingMissingIDs     []int64
	PermissionScopes      map[string]string
	ExpiresAt             int64
}

// storedRolePermissionsDraft is the compact session encoding of rolePermissionsDraft: permission
// ID lists are delta-varint encoded in base64 and scope labels are flate-compressed in base64 so
// every accepted draft retains names for all chosen permissions within maxRolePermissionsDraftsBytes.
type storedRolePermissionsDraft struct {
	ID         string `json:"id"`
	RoleID     int64  `json:"roleId"`
	PermIDs    string `json:"p,omitempty"`
	ExpIDs     string `json:"e,omitempty"`
	MissingIDs string `json:"m,omitempty"`
	Scopes     string `json:"s,omitempty"`
	ExpiresAt  int64  `json:"expiresAt"`
}

// rolePermissionsAPI is what the role Permissions tab needs: the role with callerCan, its current
// permissions, and the names-only resource lookup when held (#1127 decisions 13, 14).
type rolePermissionsAPI interface {
	GetRole(ctx context.Context, accessToken string, roleID int64) (*api.GetRoleResponse, error)
	GetRolePermissions(ctx context.Context, accessToken string, roleID int64) (*api.RoleResponse, []api.PermissionResponse, error)
	GetLookupResources(ctx context.Context, accessToken string) ([]api.LookupResourceResponse, error)
}

// rolePermissionsConfirmReadAPI is what drawing the role permissions confirmation page needs:
// fresh reads of the role with callerCan and its permissions, names-only resource/permission
// lookups when held to resolve added or missing choices, and the full reach when adding an
// administrative permission and roles.reach.read is held (#1127 decisions 13, 14).
type rolePermissionsConfirmReadAPI interface {
	GetRole(ctx context.Context, accessToken string, roleID int64) (*api.GetRoleResponse, error)
	GetRolePermissions(ctx context.Context, accessToken string, roleID int64) (*api.RoleResponse, []api.PermissionResponse, error)
	GetLookupResources(ctx context.Context, accessToken string) ([]api.LookupResourceResponse, error)
	GetLookupResourcePermissions(ctx context.Context, accessToken string, resourceID int64) ([]api.LookupPermissionResponse, error)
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

		// Read the role's own envelope for callerCan beside the permissions read (#1127 decision 13).
		roleResp, err := apiClient.GetRole(r.Context(), accessToken, id)
		if err != nil {
			render.HandleAPIError(httpHelper, w, r, err)
			return
		}
		if roleResp == nil {
			httpHelper.NotFound(w, r)
			return
		}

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
				ID:               permission.ID,
				Scope:            permissionScope(permission),
				IsAdministrative: builtin.IsAdministrativePermission(permission.Resource.ResourceIdentifier, permission.PermissionIdentifier),
			})
		}
		sort.Slice(granted, func(i, j int) bool {
			return granted[i].Scope < granted[j].Scope
		})

		// Read the names-only resource lookup only when lookup.permissions is held and the picker
		// will be drawn (#1127 decision 14).
		resourceChoices := []render.Choice{}
		if jwtInfo.HasAbility(abilities.LookupPermissions) && jwtInfo.HasAbility(abilities.RolesWrite) && roleResp.CallerCan.Change {
			resources, resErr := apiClient.GetLookupResources(r.Context(), accessToken)
			if resErr != nil {
				render.HandleAPIError(httpHelper, w, r, resErr)
				return
			}
			sort.Slice(resources, func(i, j int) bool {
				return resources[i].ResourceIdentifier < resources[j].ResourceIdentifier
			})
			resourceChoices = render.LookupResourceChoices(resources)
		}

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
			"callerCan":         roleResp.CallerCan,
			"granted":           granted,
			"resources":         resourceChoices,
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
			jwtInfo.HasAbility(abilities.LookupPermissions),
			jwtInfo.HasAbility(abilities.RolesReachRead),
			id, draft, pageInt, "", nil, true, baseURL, now,
		)
	}
}

func HandlePermissionsConfirmPost(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient rolePermissionsConfirmWriteAPI,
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

		canLookup := jwtInfo.HasAbility(abilities.LookupPermissions)
		canReadReach := jwtInfo.HasAbility(abilities.RolesReachRead)

		if !okUsers || !okGroups || !okClients {
			renderConfirmationPage(
				httpHelper, httpSession, apiClient, w, r, sess, accessToken,
				canLookup, canReadReach,
				id, draft, 1,
				i18n.T(r.Context(), "adminconsole.admin_roles.delete.holders_changed"),
				nil, false, baseURL, now,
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

		pagePath := fmt.Sprintf("/admin/roles/%v/permissions", id)
		err = apiClient.UpdateRolePermissions(r.Context(), accessToken, id, updateReq)
		if err != nil {
			if render.IsStepUpRequired(err) {
				// Discard the confirmation draft only when a verified subject is present to bind
				// the step-up handshake, so returning to /permissions starts a fresh confirmation
				// and a missing-subject refusal leaves the session untouched (#1171 decision 5).
				if jwtInfo.IDToken != nil && jwtInfo.IDToken.StringClaim("sub") != "" {
					if delErr := deleteRolePermissionsDraft(sess, draft.ID, now); delErr != nil {
						httpHelper.InternalServerError(w, r, delErr)
						return
					}
					if saveErr := httpSession.Save(r, w, sess); saveErr != nil {
						httpHelper.InternalServerError(w, r, saveErr)
						return
					}
				}
				render.HandleStepUpRedirect(httpHelper, w, r, signIn, baseURL, pagePath)
				return
			}
			var apiErr *apiclient.APIError
			if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
				handleConfirmNotFound(httpHelper, httpSession, apiClient, w, r, sess, accessToken, canLookup, id, draft, baseURL, now)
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
						canLookup, canReadReach,
						id, draft, 1, "", override, false, baseURL, now,
					)
					return
				}

				renderConfirmationPage(
					httpHelper, httpSession, apiClient, w, r, sess, accessToken,
					canLookup, canReadReach,
					id, draft, 1, message, nil, false, baseURL, now,
				)
			})
			return
		}

		if err = deleteRolePermissionsDraft(sess, draft.ID, now); err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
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
// role still exists and at least one chosen permission is gone, the draft is replaced under a new
// identifier without the gone permission(s) against the fresh stored set and the browser is
// redirected to the new GET confirmation address so reloading works cleanly.
func handleConfirmNotFound(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient rolePermissionsConfirmReadAPI,
	w http.ResponseWriter,
	r *http.Request,
	sess *sessionstore.Session,
	accessToken string,
	canLookupPermissions bool,
	roleID int64,
	draft rolePermissionsDraft,
	baseURL string,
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

	permsByID, remainingChosen, missingIDs, err := resolveConfirmationPermissions(r.Context(), apiClient, accessToken, canLookupPermissions, storedPerms, draft)
	if err != nil {
		render.HandleAPIError(httpHelper, w, r, err)
		return
	}
	if len(missingIDs) == 0 {
		httpHelper.NotFound(w, r)
		return
	}

	redirectWithRevisedDraft(
		httpHelper, httpSession, w, r, sess, roleID, draft,
		storedPerms, permsByID, remainingChosen, missingIDs, 1, baseURL, now,
	)
}

func redirectWithRevisedDraft(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	w http.ResponseWriter,
	r *http.Request,
	sess *sessionstore.Session,
	roleID int64,
	draft rolePermissionsDraft,
	storedPerms []api.PermissionResponse,
	permsByID map[int64]api.PermissionResponse,
	remainingChosen []int64,
	missingIDs []int64,
	pageInt int,
	baseURL string,
	now time.Time,
) {
	revisedID, err := newDraftID()
	if err != nil {
		httpHelper.InternalServerError(w, r, err)
		return
	}
	oldDraftID := draft.ID
	draft.ID = revisedID
	draft.PermissionIDs = remainingChosen
	draft.ExpectedPermissionIDs = permissionIDsOf(storedPerms)
	draft.PendingMissingIDs = uniqueInt64s(append(append([]int64(nil), draft.PendingMissingIDs...), missingIDs...))
	draft.PermissionScopes = scopesForRevisedDraft(draft.PermissionScopes, permsByID, draft.PermissionIDs, draft.ExpectedPermissionIDs, draft.PendingMissingIDs)
	if err = replaceRolePermissionsDraft(sess, oldDraftID, draft, now); err != nil {
		httpHelper.InternalServerError(w, r, err)
		return
	}
	if err = httpSession.Save(r, w, sess); err != nil {
		httpHelper.InternalServerError(w, r, err)
		return
	}

	//nolint:gosec // G710: the configured base URL, a fixed path around the role's numeric id, a server-generated draft id, and a parsed page number
	http.Redirect(w, r, baseURL+confirmDraftURL(roleID, revisedID, pageInt), http.StatusFound)
}

func confirmDraftURL(roleID int64, draftID string, pageInt int) string {
	u := fmt.Sprintf("/admin/roles/%d/permissions/confirm?draft=%s", roleID, url.QueryEscape(draftID))
	if pageInt > 1 {
		u += "&page=" + strconv.Itoa(pageInt)
	}
	return u
}

func renderConfirmationPage(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient rolePermissionsConfirmReadAPI,
	w http.ResponseWriter,
	r *http.Request,
	sess *sessionstore.Session,
	accessToken string,
	canLookupPermissions bool,
	canReadReach bool,
	roleID int64,
	draft rolePermissionsDraft,
	pageInt int,
	errorMsg string,
	countsOverride *roleHolderCountsOverride,
	dropMissingChosen bool,
	baseURL string,
	now time.Time,
) {
	// Read the role's own envelope for callerCan beside the permissions read (#1127 decision 13).
	roleResp, err := apiClient.GetRole(r.Context(), accessToken, roleID)
	if err != nil {
		render.HandleAPIError(httpHelper, w, r, err)
		return
	}
	if roleResp == nil {
		httpHelper.NotFound(w, r)
		return
	}

	role, storedPerms, err := apiClient.GetRolePermissions(r.Context(), accessToken, roleID)
	if err != nil {
		render.HandleAPIError(httpHelper, w, r, err)
		return
	}
	if role == nil {
		httpHelper.NotFound(w, r)
		return
	}

	permsByID, remainingChosen, missingIDs, err := resolveConfirmationPermissions(r.Context(), apiClient, accessToken, canLookupPermissions, storedPerms, draft)
	if err != nil {
		render.HandleAPIError(httpHelper, w, r, err)
		return
	}

	if dropMissingChosen && len(missingIDs) > 0 {
		redirectWithRevisedDraft(
			httpHelper, httpSession, w, r, sess, roleID, draft,
			storedPerms, permsByID, remainingChosen, missingIDs, pageInt, baseURL, now,
		)
		return
	}

	consumePendingNotice := false
	if dropMissingChosen && errorMsg == "" && len(draft.PendingMissingIDs) > 0 {
		errorMsg = deletedPermissionsMessage(r.Context(), draft.PendingMissingIDs, draft.PermissionScopes)
		consumePendingNotice = true
	}

	renderResolvedConfirmationPage(
		httpHelper, httpSession, apiClient, w, r, sess, accessToken,
		canReadReach, role, roleResp.CallerCan, permsByID, draft, pageInt, errorMsg, countsOverride, consumePendingNotice, now,
	)
}

func renderResolvedConfirmationPage(
	httpHelper HTTPHelper,
	httpSession sessionstore.Store,
	apiClient rolePermissionsConfirmReadAPI,
	w http.ResponseWriter,
	r *http.Request,
	sess *sessionstore.Session,
	accessToken string,
	canReadReach bool,
	role *api.RoleResponse,
	callerCan api.RoleCallerCanResponse,
	permsByID map[int64]api.PermissionResponse,
	draft rolePermissionsDraft,
	pageInt int,
	errorMsg string,
	countsOverride *roleHolderCountsOverride,
	consumePendingNotice bool,
	now time.Time,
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

	// Read reach only when adding an administrative permission and roles.reach.read is held
	// (#1127 decision 14): only authserver:manage holds roles.reach.read and can add one.
	if addsAdmin && canReadReach {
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

	if consumePendingNotice {
		draft.PendingMissingIDs = nil
		draft.PermissionScopes = filterScopesForDraft(draft.PermissionScopes, draft.PermissionIDs, draft.ExpectedPermissionIDs)
		if err := upsertRolePermissionsDraft(sess, draft, now); err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
		if err := httpSession.Save(r, w, sess); err != nil {
			httpHelper.InternalServerError(w, r, err)
			return
		}
	}

	confirmLink := confirmDraftURL(role.ID, draft.ID, 1)

	bind := map[string]interface{}{
		"role":                         role,
		"callerCan":                    callerCan,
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
	canLookupPermissions bool,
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
		if !canLookupPermissions {
			// Without lookup.permissions we cannot inspect the resource catalog to know whether
			// an added permission was deleted; keep every drafted ID and fall back to the draft's
			// scope labels (#1127 decision 14).
			return permsByID, append([]int64(nil), draft.PermissionIDs...), nil, nil
		}
		resources, err := apiClient.GetLookupResources(ctx, accessToken)
		if err != nil {
			return nil, nil, nil, err
		}
		for _, res := range resources {
			resPerms, err := apiClient.GetLookupResourcePermissions(ctx, accessToken, res.ID)
			if err != nil {
				var apiErr *apiclient.APIError
				if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
					continue
				}
				return nil, nil, nil, err
			}
			for _, p := range resPerms {
				permsByID[p.ID] = api.PermissionResponse{
					ID:                   p.ID,
					PermissionIdentifier: p.PermissionIdentifier,
					Description:          p.Description,
					ResourceID:           res.ID,
					Resource: api.ResourceResponse{
						ID:                 res.ID,
						ResourceIdentifier: res.ResourceIdentifier,
						Description:        res.Description,
					},
				}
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
			if resID, permID, ok := strings.Cut(scope, ":"); ok && builtin.IsAdministrativePermission(resID, permID) {
				addsAdmin = true
			}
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

func filterScopesForDraft(scopes map[string]string, idLists ...[]int64) map[string]string {
	if len(scopes) == 0 {
		return nil
	}
	total := 0
	for _, ids := range idLists {
		total += len(ids)
	}
	allowed := make(map[string]struct{}, total)
	for _, ids := range idLists {
		for _, id := range ids {
			allowed[strconv.FormatInt(id, 10)] = struct{}{}
		}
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

func scopesForRevisedDraft(
	existing map[string]string,
	permsByID map[int64]api.PermissionResponse,
	chosen, expected, pendingMissing []int64,
) map[string]string {
	merged := make(map[string]string, len(chosen)+len(expected)+len(pendingMissing))
	for k, v := range existing {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			merged[k] = trimmed
		}
	}
	for _, id := range chosen {
		key := strconv.FormatInt(id, 10)
		if _, ok := merged[key]; !ok {
			if p, found := permsByID[id]; found {
				merged[key] = permissionScope(p)
			}
		}
	}
	for _, id := range expected {
		key := strconv.FormatInt(id, 10)
		if _, ok := merged[key]; !ok {
			if p, found := permsByID[id]; found {
				merged[key] = permissionScope(p)
			}
		}
	}
	return filterScopesForDraft(merged, chosen, expected, pendingMissing)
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

func encodeCompactScopes(scopes map[string]string) (string, error) {
	if len(scopes) == 0 {
		return "", nil
	}
	keys := make([]string, 0, len(scopes))
	for k := range scopes {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var plain []byte
	for _, k := range keys {
		v := scopes[k]
		plain = binary.AppendVarint(plain, int64(len(k)))
		plain = append(plain, k...)
		plain = binary.AppendVarint(plain, int64(len(v)))
		plain = append(plain, v...)
	}

	var compressed bytes.Buffer
	fw, err := flate.NewWriter(&compressed, flate.DefaultCompression)
	if err != nil {
		return "", errs.Wrap(err, "unable to initialize scope compressor")
	}
	if _, err = fw.Write(plain); err != nil {
		_ = fw.Close()
		return "", errs.Wrap(err, "unable to compress draft scopes")
	}
	if err = fw.Close(); err != nil {
		return "", errs.Wrap(err, "unable to finalize compressed draft scopes")
	}
	return base64.RawStdEncoding.EncodeToString(compressed.Bytes()), nil
}

func decodeCompactScopes(encoded string) (map[string]string, error) {
	if encoded == "" {
		return nil, nil
	}
	raw, err := base64.RawStdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, errs.Wrap(err, "unable to decode compact draft scopes")
	}
	fr := flate.NewReader(bytes.NewReader(raw))
	defer func() { _ = fr.Close() }()

	plain, err := io.ReadAll(io.LimitReader(fr, maxDecodedDraftScopesBytes+1))
	if err != nil {
		return nil, errs.Wrap(err, "unable to decompress compact draft scopes")
	}
	if len(plain) > maxDecodedDraftScopesBytes {
		return nil, errs.New("decompressed draft scopes exceed limit")
	}

	scopes := make(map[string]string)
	for len(plain) > 0 {
		kLen, n := binary.Varint(plain)
		if n <= 0 || kLen < 0 || kLen > int64(len(plain)-n) {
			return nil, errs.New("invalid key length in compact draft scopes")
		}
		plain = plain[n:]
		k := string(plain[:kLen])
		plain = plain[kLen:]

		vLen, n := binary.Varint(plain)
		if n <= 0 || vLen < 0 || vLen > int64(len(plain)-n) {
			return nil, errs.New("invalid value length in compact draft scopes")
		}
		plain = plain[n:]
		v := string(plain[:vLen])
		plain = plain[vLen:]

		scopes[k] = v
	}
	if len(scopes) == 0 {
		return nil, nil
	}
	return scopes, nil
}

func packStoredDraft(d rolePermissionsDraft) (storedRolePermissionsDraft, error) {
	encodedScopes, err := encodeCompactScopes(d.PermissionScopes)
	if err != nil {
		return storedRolePermissionsDraft{}, err
	}
	return storedRolePermissionsDraft{
		ID:         d.ID,
		RoleID:     d.RoleID,
		PermIDs:    encodeCompactInt64s(d.PermissionIDs),
		ExpIDs:     encodeCompactInt64s(d.ExpectedPermissionIDs),
		MissingIDs: encodeCompactInt64s(d.PendingMissingIDs),
		Scopes:     encodedScopes,
		ExpiresAt:  d.ExpiresAt,
	}, nil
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
	missingIDs, err := decodeCompactInt64s(s.MissingIDs)
	if err != nil {
		return rolePermissionsDraft{}, err
	}
	scopes, err := decodeCompactScopes(s.Scopes)
	if err != nil {
		return rolePermissionsDraft{}, err
	}
	return rolePermissionsDraft{
		ID:                    s.ID,
		RoleID:                s.RoleID,
		PermissionIDs:         permIDs,
		ExpectedPermissionIDs: expIDs,
		PendingMissingIDs:     missingIDs,
		PermissionScopes:      scopes,
		ExpiresAt:             s.ExpiresAt,
	}, nil
}

func marshalRolePermissionsDrafts(drafts []rolePermissionsDraft) ([]byte, error) {
	packed := make([]storedRolePermissionsDraft, len(drafts))
	for i, d := range drafts {
		p, err := packStoredDraft(d)
		if err != nil {
			return nil, err
		}
		packed[i] = p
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
