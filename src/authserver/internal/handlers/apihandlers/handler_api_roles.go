package apihandlers

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/leodip/goiabada/authserver/internal/accountvalidation"
	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/authserver/internal/apiresponse"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/errcode"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/inputvalidation"
)

// errRoleNotFound is returned from a role write transaction when the role vanished before the lock
// was acquired.
var errRoleNotFound = errors.New("role not found")

// errRoleIdentifierTaken distinguishes a unique violation on roles.role_identifier from one on
// roles_visible_clients inside the same update transaction, so identifier races keep answering 400
// handler.role.identifier_in_use while visibility-list races answer 409 CONCURRENT_UPDATE.
var errRoleIdentifierTaken = errors.New("role identifier taken")

// errRoleIdentifierChanged is returned from UpdateRole's transaction when the role's stored
// identifier read under the administrators' lock differs from expectedRoleIdentifier (#1151).
var errRoleIdentifierChanged = errors.New("role identifier changed")

// errRoleDescriptionChanged is returned from UpdateRole's transaction when the role's stored
// description read under the administrators' lock differs from expectedDescription (#1151).
var errRoleDescriptionChanged = errors.New("role description changed")

// errRoleTokenSettingsChanged is returned from UpdateRole's transaction when a supplied role token
// switch's stored value read under the administrators' lock differs from expectedIncludeInIdToken
// or expectedIncludeInAccessToken (#1202 decisions 5 and 6).
var errRoleTokenSettingsChanged = errors.New("role token settings changed")

// errRoleVisibilityChanged is returned from UpdateRole's transaction when the role's stored
// visibility mode or visible-client set read under the administrators' lock differs from the
// caller's expectedVisibleToAllClients or expectedClientIds (#1151).
var errRoleVisibilityChanged = errors.New("role visibility changed")

// errRoleHoldersChanged is returned from a role permissions save or role deletion transaction when
// the direct holder counts read under the administrators' lock differ from the counts the caller
// was shown (#1116 decision 17).
type errRoleHoldersChanged struct {
	counts record.RoleHolderCounts
}

func (e *errRoleHoldersChanged) Error() string {
	return "role holders changed"
}

// errRoleReachChanged is returned from a role permissions save adding an administrative permission
// when the reach fingerprint computed under the administrators' lock differs from the fingerprint
// the caller sent (#1116 decision 18).
var errRoleReachChanged = errors.New("role reach changed")

func handleRoleHoldersChanged(w http.ResponseWriter, r *http.Request, err error) bool {
	var changed *errRoleHoldersChanged
	if !errors.As(err, &changed) {
		return false
	}
	msg := i18n.NewLocalizedError(errcode.RoleHoldersChanged, nil).Localize(r.Context())
	apiresponse.WriteErrorWithRoleHolderCounts(
		w, msg, "ROLE_HOLDERS_CHANGED",
		changed.counts.UserCount, changed.counts.GroupCount, changed.counts.ClientCount,
		http.StatusConflict,
	)
	return true
}

func writeRoleReachChanged(w http.ResponseWriter, r *http.Request) {
	writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.RoleReachChanged, nil), "ROLE_REACH_CHANGED", http.StatusConflict)
}

func roleIdentifierTaken(w http.ResponseWriter, r *http.Request, err error) bool {
	if !errors.Is(err, errRoleIdentifierTaken) {
		return false
	}
	writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeRoleIdentifierInUse, nil))
	return true
}

// decodeJSONBodyWithKeys decodes a JSON object into dst and returns the top-level keys present in
// the object, so optional booleans and slices can distinguish an omitted key from an explicit null.
func decodeJSONBodyWithKeys(r *http.Request, dst any) (map[string]json.RawMessage, error) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(body, &keys); err != nil {
		return nil, err
	}
	if keys == nil {
		return nil, errs.New("request body must be a JSON object")
	}
	if err := json.Unmarshal(body, dst); err != nil {
		return nil, err
	}
	return keys, nil
}

func getJSONKey(keys map[string]json.RawMessage, name string) (json.RawMessage, bool) {
	if raw, ok := keys[name]; ok {
		return raw, true
	}
	for k, raw := range keys {
		if strings.EqualFold(k, name) {
			return raw, true
		}
	}
	return nil, false
}

func hasJSONKey(keys map[string]json.RawMessage, name string) bool {
	_, ok := getJSONKey(keys, name)
	return ok
}

// hasNullJSONArrayElement reports whether raw (a decoded JSON integer array) contains a null
// element. Go's encoding/json turns JSON null elements into 0 for []int64, so decoding into
// []*int64 catches null elements before client lookup or set comparison.
func hasNullJSONArrayElement(raw json.RawMessage) bool {
	var ptrs []*int64
	if err := json.Unmarshal(raw, &ptrs); err != nil {
		return false
	}
	for _, p := range ptrs {
		if p == nil {
			return true
		}
	}
	return false
}

func validateRoleTokenSwitchKeys(w http.ResponseWriter, includeInID, includeInAccess *bool, keys map[string]json.RawMessage) bool {
	if hasJSONKey(keys, "includeInIdToken") && includeInID == nil {
		writeJSONError(w, "includeInIdToken must be a boolean.", "VALIDATION_ERROR", http.StatusBadRequest)
		return false
	}
	if hasJSONKey(keys, "includeInAccessToken") && includeInAccess == nil {
		writeJSONError(w, "includeInAccessToken must be a boolean.", "VALIDATION_ERROR", http.StatusBadRequest)
		return false
	}
	return true
}

func parseRoleDisclosureCreate(w http.ResponseWriter, req *api.CreateRoleRequest, keys map[string]json.RawMessage) (
	includeInID, includeInAccess, visibleToAll bool, wantedClientIDs []int64, ok bool,
) {
	if !validateRoleTokenSwitchKeys(w, req.IncludeInIDToken, req.IncludeInAccessToken, keys) {
		return false, false, false, nil, false
	}
	includeInID = true
	if req.IncludeInIDToken != nil {
		includeInID = *req.IncludeInIDToken
	}
	includeInAccess = true
	if req.IncludeInAccessToken != nil {
		includeInAccess = *req.IncludeInAccessToken
	}

	hasVisible := hasJSONKey(keys, "visibleToAllClients")
	rawClientIDs, hasClientIDs := getJSONKey(keys, "clientIds")
	if !hasVisible && !hasClientIDs {
		return includeInID, includeInAccess, true, []int64{}, true
	}
	if !hasVisible || req.VisibleToAllClients == nil {
		writeJSONError(w, "visibleToAllClients is required when clientIds is provided and must be a boolean.", "VALIDATION_ERROR", http.StatusBadRequest)
		return false, false, false, nil, false
	}
	if !hasClientIDs || req.ClientIDs == nil || *req.ClientIDs == nil {
		writeJSONError(w, "clientIds is required when visibleToAllClients is provided: send [] when visibleToAllClients is true, or the chosen client ids (or [] for none) when false.", "VALIDATION_ERROR", http.StatusBadRequest)
		return false, false, false, nil, false
	}
	if hasNullJSONArrayElement(rawClientIDs) {
		writeJSONError(w, "clientIds must not contain null elements.", "VALIDATION_ERROR", http.StatusBadRequest)
		return false, false, false, nil, false
	}

	if *req.VisibleToAllClients {
		if len(*req.ClientIDs) > 0 {
			writeJSONError(w, "clientIds must be empty when visibleToAllClients is true.", "VALIDATION_ERROR", http.StatusBadRequest)
			return false, false, false, nil, false
		}
		return includeInID, includeInAccess, true, []int64{}, true
	}

	return includeInID, includeInAccess, false, firstOccurrences(*req.ClientIDs), true
}

const maxLengthRoleDescription = 100

func validateExpectedRoleIdentifier(
	w http.ResponseWriter,
	identifierValidator *inputvalidation.IdentifierValidator,
	expectedRoleIdentifier string,
	keys map[string]json.RawMessage,
) bool {
	raw, has := getJSONKey(keys, "expectedRoleIdentifier")
	if !has || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		writeJSONError(w, "expectedRoleIdentifier is required.", "VALIDATION_ERROR", http.StatusBadRequest)
		return false
	}
	if identifierValidator.Validate(expectedRoleIdentifier, true) != nil {
		writeJSONError(w, "expectedRoleIdentifier must be a valid role identifier.", "VALIDATION_ERROR", http.StatusBadRequest)
		return false
	}
	return true
}

func parseRoleDescriptionUpdate(
	w http.ResponseWriter,
	r *http.Request,
	req *api.UpdateRoleRequest,
	rootObj *strictJSONObject,
) (replaceDescription bool, desiredDescription, expectedDescription string, ok bool) {
	rawDesc, hasDesc, descErr := rootObj.lookupKey("description", "description", jsonPointer("description"))
	if descErr != nil {
		writeExpectedFieldError(w, descErr)
		return false, "", "", false
	}
	rawExp, hasExp, expErr := rootObj.lookupKey("expectedDescription", "expectedDescription", jsonPointer("expectedDescription"))
	if expErr != nil {
		writeExpectedFieldError(w, expErr)
		return false, "", "", false
	}
	descProvided := hasDesc && !isJSONNull(rawDesc)
	expProvided := hasExp && !isJSONNull(rawExp)
	if !descProvided && !expProvided {
		return false, "", "", true
	}
	if !descProvided || req.Description == nil {
		apiresponse.WriteErrorAt(w, "description is required when expectedDescription is provided and must be a string.", "VALIDATION_ERROR", jsonPointer("description"), http.StatusBadRequest)
		return false, "", "", false
	}
	if !expProvided || req.ExpectedDescription == nil {
		apiresponse.WriteErrorAt(w, "expectedDescription is required when updating description and must be a string.", "VALIDATION_ERROR", jsonPointer("expectedDescription"), http.StatusBadRequest)
		return false, "", "", false
	}
	if !validateRoleDescriptionField(w, r, *req.Description) {
		return false, "", "", false
	}
	if inputvalidation.TextLength(*req.ExpectedDescription) > maxLengthRoleDescription {
		writeJSONError(w, "expectedDescription must be at most 100 characters.", "VALIDATION_ERROR", http.StatusBadRequest)
		return false, "", "", false
	}
	if inputvalidation.ContainsAngleBrackets(*req.ExpectedDescription) {
		writeJSONError(w, "expectedDescription must not contain angle brackets.", "VALIDATION_ERROR", http.StatusBadRequest)
		return false, "", "", false
	}
	return true, *req.Description, *req.ExpectedDescription, true
}

func parseRoleDisclosureUpdate(w http.ResponseWriter, req *api.UpdateRoleRequest, rootObj *strictJSONObject) (
	replaceVisibility, visibleToAll, expectedVisibleToAll bool, wantedClientIDs, expectedClientIDs []int64, ok bool,
) {
	rawVisible, hasVisible, visErr := rootObj.lookupKey("visibleToAllClients", "visibleToAllClients", jsonPointer("visibleToAllClients"))
	if visErr != nil {
		writeExpectedFieldError(w, visErr)
		return false, false, false, nil, nil, false
	}
	rawClientIDs, hasClientIDs, clientErr := rootObj.lookupKey("clientIds", "clientIds", jsonPointer("clientIds"))
	if clientErr != nil {
		writeExpectedFieldError(w, clientErr)
		return false, false, false, nil, nil, false
	}
	rawExpVisible, hasExpVisible, expVisErr := rootObj.lookupKey("expectedVisibleToAllClients", "expectedVisibleToAllClients", jsonPointer("expectedVisibleToAllClients"))
	if expVisErr != nil {
		writeExpectedFieldError(w, expVisErr)
		return false, false, false, nil, nil, false
	}
	rawExpected, hasExpected, expClientErr := rootObj.lookupKey("expectedClientIds", "expectedClientIds", jsonPointer("expectedClientIds"))
	if expClientErr != nil {
		writeExpectedFieldError(w, expClientErr)
		return false, false, false, nil, nil, false
	}

	visProvided := hasVisible && !isJSONNull(rawVisible)
	clientIDsProvided := hasClientIDs && !isJSONNull(rawClientIDs)
	expVisProvided := hasExpVisible && !isJSONNull(rawExpVisible)
	expClientIDsProvided := hasExpected && !isJSONNull(rawExpected)
	if !visProvided && !clientIDsProvided && !expVisProvided && !expClientIDsProvided {
		return false, false, false, nil, nil, true
	}

	if !visProvided || req.VisibleToAllClients == nil {
		apiresponse.WriteErrorAt(w, "visibleToAllClients is required when updating client visibility and must be a boolean.", "VALIDATION_ERROR", jsonPointer("visibleToAllClients"), http.StatusBadRequest)
		return false, false, false, nil, nil, false
	}
	if !expVisProvided || req.ExpectedVisibleToAllClients == nil {
		apiresponse.WriteErrorAt(w, "expectedVisibleToAllClients is required when updating client visibility and must be a boolean.", "VALIDATION_ERROR", jsonPointer("expectedVisibleToAllClients"), http.StatusBadRequest)
		return false, false, false, nil, nil, false
	}
	if !expClientIDsProvided || req.ExpectedClientIDs == nil || *req.ExpectedClientIDs == nil {
		apiresponse.WriteErrorAt(w, "expectedClientIds is required when updating client visibility: send [] when expectedVisibleToAllClients is true, or the client ids as you last read them (or [] for none) when false.", "VALIDATION_ERROR", jsonPointer("expectedClientIds"), http.StatusBadRequest)
		return false, false, false, nil, nil, false
	}
	if hasNullJSONArrayElement(rawExpected) {
		writeJSONError(w, "expectedClientIds must not contain null elements.", "VALIDATION_ERROR", http.StatusBadRequest)
		return false, false, false, nil, nil, false
	}
	if *req.ExpectedVisibleToAllClients && len(*req.ExpectedClientIDs) > 0 {
		writeJSONError(w, "expectedClientIds must be empty when expectedVisibleToAllClients is true.", "VALIDATION_ERROR", http.StatusBadRequest)
		return false, false, false, nil, nil, false
	}
	if !clientIDsProvided || req.ClientIDs == nil || *req.ClientIDs == nil {
		apiresponse.WriteErrorAt(w, "clientIds is required when updating client visibility: send [] when visibleToAllClients is true, or the chosen client ids (or [] for none) when false.", "VALIDATION_ERROR", jsonPointer("clientIds"), http.StatusBadRequest)
		return false, false, false, nil, nil, false
	}
	if hasNullJSONArrayElement(rawClientIDs) {
		writeJSONError(w, "clientIds must not contain null elements.", "VALIDATION_ERROR", http.StatusBadRequest)
		return false, false, false, nil, nil, false
	}

	if *req.VisibleToAllClients {
		if len(*req.ClientIDs) > 0 {
			writeJSONError(w, "clientIds must be empty when visibleToAllClients is true.", "VALIDATION_ERROR", http.StatusBadRequest)
			return false, false, false, nil, nil, false
		}
		return true, true, *req.ExpectedVisibleToAllClients, []int64{}, *req.ExpectedClientIDs, true
	}

	return true, false, *req.ExpectedVisibleToAllClients, firstOccurrences(*req.ClientIDs), *req.ExpectedClientIDs, true
}

type roleVisibleClientsBatchReader interface {
	GetRoleVisibleClientsByRoleIDs(ctx context.Context, tx *sql.Tx, roleIDs []int64) ([]record.RoleVisibleClient, error)
}

func loadRoleVisibleClientIDsByRoleID(ctx context.Context, database roleVisibleClientsBatchReader, roles []record.Role) (map[int64][]int64, error) {
	var restrictedIDs []int64
	for i := range roles {
		if !roles[i].VisibleToAllClients {
			restrictedIDs = append(restrictedIDs, roles[i].ID)
		}
	}
	if len(restrictedIDs) == 0 {
		return nil, nil
	}
	links, err := database.GetRoleVisibleClientsByRoleIDs(ctx, nil, restrictedIDs)
	if err != nil {
		return nil, errs.Wrap(err, "database error loading role visible clients")
	}
	byRole := make(map[int64][]int64, len(restrictedIDs))
	for _, link := range links {
		byRole[link.RoleID] = append(byRole[link.RoleID], link.ClientID)
	}
	return byRole, nil
}

func visibleClientIDsFromLinks(links []record.RoleVisibleClient) []int64 {
	if len(links) == 0 {
		return []int64{}
	}
	ids := make([]int64, len(links))
	for i, link := range links {
		ids[i] = link.ClientID
	}
	return ids
}

type roleClientsLookup interface {
	GetClientsByIDs(ctx context.Context, tx *sql.Tx, clientIDs []int64) ([]record.Client, error)
}

func validateVisibleClientsExist(w http.ResponseWriter, r *http.Request, database roleClientsLookup, clientIDs []int64) bool {
	if len(clientIDs) == 0 {
		return true
	}
	clients, err := database.GetClientsByIDs(r.Context(), nil, clientIDs)
	if err != nil {
		writeInternalServerError(w, r, errs.Wrap(err, "database error getting clients by IDs for role visibility"), "client_ids", clientIDs)
		return false
	}
	if len(clients) != len(clientIDs) {
		writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
		return false
	}
	return true
}

func validateRoleDescriptionField(w http.ResponseWriter, r *http.Request, description string) bool {
	if inputvalidation.TextLength(description) > maxLengthRoleDescription {
		writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeRoleDescriptionTooLong, map[string]any{"max": maxLengthRoleDescription}))
		return false
	}

	if err := accountvalidation.ValidateNoAngleBrackets(description, i18n.ErrCodeDescriptionAngleBrackets); err != nil {
		writeValidationError(w, r, err)
		return false
	}

	return true
}

func validateRoleIdentifierField(w http.ResponseWriter, r *http.Request, identifierValidator *inputvalidation.IdentifierValidator, roleIdentifier string) bool {
	if strings.TrimSpace(roleIdentifier) == "" {
		writeValidationError(w, r, refusalAt(i18n.NewLocalizedError(i18n.ErrCodeRoleIdentifierRequired, nil), "roleIdentifier"))
		return false
	}

	if err := identifierValidator.Validate(roleIdentifier, true); err != nil {
		writeValidationError(w, r, err)
		return false
	}

	return true
}

func validateRoleFields(w http.ResponseWriter, r *http.Request, identifierValidator *inputvalidation.IdentifierValidator,
	roleIdentifier, description string) bool {
	if strings.TrimSpace(roleIdentifier) == "" {
		writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeRoleIdentifierRequired, nil))
		return false
	}

	if !validateRoleDescriptionField(w, r, description) {
		return false
	}

	if err := identifierValidator.Validate(roleIdentifier, true); err != nil {
		writeValidationError(w, r, err)
		return false
	}

	return true
}

func parseExpectedHolderCountQuery(r *http.Request, name string) (int, bool) {
	raw := strings.TrimSpace(r.URL.Query().Get(name))
	if raw == "" {
		return 0, false
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// rolesDatabase is what the role CRUD endpoints need: the role rows, holder counts, client
// visibility links, initial permission validation and creation, and what the administrative policy
// and last-administrator guard read.
type rolesDatabase interface {
	administrativeRolePolicyDatabase
	roleAssignmentPolicyDatabase
	lastAdministratorDatabase
	CountHoldersPerRole(ctx context.Context, tx *sql.Tx) (map[int64]record.RoleHolderCounts, error)
	CountRoleHolders(ctx context.Context, tx *sql.Tx, roleID int64) (record.RoleHolderCounts, error)
	CreateRole(ctx context.Context, tx *sql.Tx, role *record.Role) error
	CreateRolePermission(ctx context.Context, tx *sql.Tx, rolePermission *record.RolePermission) error
	CreateRoleVisibleClient(ctx context.Context, tx *sql.Tx, link *record.RoleVisibleClient) error
	DeleteRole(ctx context.Context, tx *sql.Tx, roleID int64) error
	DeleteRoleVisibleClient(ctx context.Context, tx *sql.Tx, roleVisibleClientID int64) error
	GetAllRoles(ctx context.Context, tx *sql.Tx) ([]record.Role, error)
	GetClientsByIDs(ctx context.Context, tx *sql.Tx, clientIDs []int64) ([]record.Client, error)
	GetPermissionByID(ctx context.Context, tx *sql.Tx, permissionID int64) (*record.Permission, error)
	GetRoleByID(ctx context.Context, tx *sql.Tx, roleID int64) (*record.Role, error)
	GetRoleByRoleIdentifier(ctx context.Context, tx *sql.Tx, roleIdentifier string) (*record.Role, error)
	GetRoleVisibleClientsByRoleID(ctx context.Context, tx *sql.Tx, roleID int64) ([]record.RoleVisibleClient, error)
	GetRoleVisibleClientsByRoleIDs(ctx context.Context, tx *sql.Tx, roleIDs []int64) ([]record.RoleVisibleClient, error)
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
	UpdateRole(ctx context.Context, tx *sql.Tx, role *record.Role) error
}

func HandleRolesGet(database rolesDatabase) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		roles, err := database.GetAllRoles(r.Context(), nil)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting all roles"))
			return
		}

		var counts map[int64]record.RoleHolderCounts
		var decisions map[int64]roleListDecision
		var visibleClientIDs map[int64][]int64
		if len(roles) > 0 {
			counts, err = database.CountHoldersPerRole(r.Context(), nil)
			if err != nil {
				writeInternalServerError(w, r, errs.Wrap(err, "database error counting holders per role"))
				return
			}
			roleIDs := make([]int64, len(roles))
			for i := range roles {
				roleIDs[i] = roles[i].ID
			}
			decisions, err = rolesListDecisions(r, database, roleIDs)
			if err != nil {
				writeInternalServerError(w, r, err)
				return
			}
			visibleClientIDs, err = loadRoleVisibleClientIDsByRoleID(r.Context(), database, roles)
			if err != nil {
				writeInternalServerError(w, r, err)
				return
			}
		}

		roleResponses := apimapping.ToRoleResponses(roles, counts, visibleClientIDs)
		items := make([]api.RoleListItemResponse, len(roleResponses))
		for i, roleResp := range roleResponses {
			decision := decisions[roleResp.ID]
			items[i] = api.RoleListItemResponse{
				RoleResponse:               roleResp,
				CallerCan:                  decision.callerCan,
				EligibleForNewUserDefaults: decision.eligibleForNewUserDefaults,
			}
		}
		writeJSON(w, r, http.StatusOK, api.GetRolesResponse{Roles: items})
	}
}

func HandleRoleCreatePost(
	database rolesDatabase,
	identifierValidator *inputvalidation.IdentifierValidator,
	auditLogger AuditLogger,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var createReq api.CreateRoleRequest
		keys, err := decodeJSONBodyWithKeys(r, &createReq)
		if err != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}

		if !validateRoleFields(w, r, identifierValidator, createReq.RoleIdentifier, createReq.Description) {
			return
		}

		includeInID, includeInAccess, visibleToAll, wantedClientIDs, ok := parseRoleDisclosureCreate(w, &createReq, keys)
		if !ok {
			return
		}

		existingRole, err := database.GetRoleByRoleIdentifier(r.Context(), nil, createReq.RoleIdentifier)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error checking role existence by identifier"), "role_identifier", createReq.RoleIdentifier)
			return
		}
		if existingRole != nil {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeRoleIdentifierInUse, nil))
			return
		}

		permissionIDs := firstOccurrences(createReq.PermissionIDs)
		for _, permissionID := range permissionIDs {
			permission, permErr := database.GetPermissionByID(r.Context(), nil, permissionID)
			if permErr != nil {
				writeInternalServerError(w, r, errs.Wrap(permErr, "database error getting permission by ID for role creation"), "permission_id", permissionID)
				return
			}
			if permission == nil {
				writeJSONError(w, "Permission not found", "NOT_FOUND", http.StatusNotFound)
				return
			}
		}

		if !validateVisibleClientsExist(w, r, database, wantedClientIDs) {
			return
		}

		administrative, allowed := roleCreateGrantCeilingAllows(w, r, database, auditLogger, permissionIDs)
		if !allowed {
			return
		}

		var createdRole *record.Role
		err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			// New roles start with both token switches on and visible to all clients unless
			// overridden explicitly (#1116 decision 4, #1119 decisions 10 and 12).
			role := &record.Role{
				RoleIdentifier:       strings.TrimSpace(createReq.RoleIdentifier),
				Description:          strings.TrimSpace(createReq.Description),
				IncludeInIDToken:     includeInID,
				IncludeInAccessToken: includeInAccess,
				VisibleToAllClients:  visibleToAll,
			}
			if createErr := database.CreateRole(r.Context(), tx, role); createErr != nil {
				if errors.Is(createErr, data.ErrUniqueViolation) {
					return errRoleIdentifierTaken
				}
				return errs.Wrap(createErr, "database error creating role")
			}
			for _, permissionID := range permissionIDs {
				if permErr := database.CreateRolePermission(r.Context(), tx, &record.RolePermission{
					RoleID:       role.ID,
					PermissionID: permissionID,
				}); permErr != nil {
					return errs.Wrapf(permErr, "database error adding permission %d to role", permissionID)
				}
			}
			for _, clientID := range wantedClientIDs {
				if visErr := database.CreateRoleVisibleClient(r.Context(), tx, &record.RoleVisibleClient{
					RoleID:   role.ID,
					ClientID: clientID,
				}); visErr != nil {
					return errs.Wrapf(visErr, "database error adding visible client %d to role", clientID)
				}
			}
			createdRole = role
			return nil
		})
		if roleIdentifierTaken(w, r, err) {
			return
		}
		if err != nil {
			writeInternalServerError(w, r, err, "role_identifier", createReq.RoleIdentifier)
			return
		}

		auditLogger.Log(r.Context(), audit.EventCreatedRole, map[string]interface{}{
			"role_id":         createdRole.ID,
			"role_identifier": createdRole.RoleIdentifier,
			"logged_in_user":  callerSubject(r),
		})
		for _, permissionID := range permissionIDs {
			auditLogger.Log(r.Context(), audit.EventAddedRolePermission, map[string]interface{}{
				"role_id":        createdRole.ID,
				"permission_id":  permissionID,
				"logged_in_user": callerSubject(r),
			})
		}
		recordRoleAdministrativePermissionChanges(r, auditLogger, administrative, createdRole.ID, permissionIDs, nil, record.RoleHolderCounts{})

		writeJSON(w, r, http.StatusCreated, api.CreateRoleResponse{
			Role: *apimapping.ToRoleResponse(createdRole, record.RoleHolderCounts{}, wantedClientIDs),
		})
	}
}

func HandleRoleGet(database rolesDatabase) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		idStr := r.PathValue("id")
		if idStr == "" {
			writeJSONError(w, "Role ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid role ID", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		role, err := database.GetRoleByID(r.Context(), nil, id)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting role by ID"), "role_id", id)
			return
		}
		if role == nil {
			writeJSONError(w, "Role not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		counts, err := database.CountRoleHolders(r.Context(), nil, role.ID)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error counting role holders"), "role_id", role.ID)
			return
		}

		callerCan, err := roleCallerCan(r, database, role.ID)
		if err != nil {
			writeInternalServerError(w, r, err, "role_id", role.ID)
			return
		}

		visibleClients := []api.RoleVisibleClientResponse{}
		var visibleClientIDs []int64
		if !role.VisibleToAllClients {
			links, visErr := database.GetRoleVisibleClientsByRoleID(r.Context(), nil, role.ID)
			if visErr != nil {
				writeInternalServerError(w, r, errs.Wrap(visErr, "database error getting role visible clients"), "role_id", role.ID)
				return
			}
			linkClientIDs := visibleClientIDsFromLinks(links)
			if len(linkClientIDs) > 0 {
				clients, clientsErr := database.GetClientsByIDs(r.Context(), nil, linkClientIDs)
				if clientsErr != nil {
					writeInternalServerError(w, r, errs.Wrap(clientsErr, "database error getting clients for role visibility"), "role_id", role.ID)
					return
				}
				visibleClients = apimapping.ToRoleVisibleClientResponses(clients)
				visibleClientIDs = make([]int64, len(visibleClients))
				for i, c := range visibleClients {
					visibleClientIDs[i] = c.ID
				}
			}
		}

		writeJSON(w, r, http.StatusOK, api.GetRoleResponse{
			Role:           *apimapping.ToRoleResponse(role, counts, visibleClientIDs),
			CallerCan:      callerCan,
			VisibleClients: visibleClients,
		})
	}
}

func HandleRoleUpdatePut(
	database rolesDatabase,
	identifierValidator *inputvalidation.IdentifierValidator,
	auditLogger AuditLogger,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		idStr := r.PathValue("id")
		if idStr == "" {
			writeJSONError(w, "Role ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid role ID", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		role, err := database.GetRoleByID(r.Context(), nil, id)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting role by ID for update"), "role_id", id)
			return
		}
		if role == nil {
			writeJSONError(w, "Role not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		// Shadow the token-switch expectation fields with json.RawMessage so wrong-typed,
		// duplicate, or ambiguously cased expectation keys surface as 400 VALIDATION_ERROR with
		// error_field rather than INVALID_REQUEST_BODY (#1202 decision 6).
		var rawReq struct {
			api.UpdateRoleRequest
			ExpectedIncludeInIDToken     json.RawMessage `json:"expectedIncludeInIdToken"`
			ExpectedIncludeInAccessToken json.RawMessage `json:"expectedIncludeInAccessToken"`
		}
		rootObj, ok := decodePutBody(w, r, &rawReq, putDecodeOptions{
			schemaType: reflect.TypeOf(api.UpdateRoleRequest{}),
			missingRefusals: map[string]putFieldRefusal{
				"roleIdentifier":         localizedRequiredField(i18n.ErrCodeRoleIdentifierRequired, "roleIdentifier"),
				"expectedRoleIdentifier": validationRequiredField("expectedRoleIdentifier", "expectedRoleIdentifier is required."),
			},
		})
		if !ok {
			return
		}
		updateReq := rawReq.UpdateRoleRequest
		keys := rootObj.rawKeyMap()

		if !validateRoleIdentifierField(w, r, identifierValidator, updateReq.RoleIdentifier) {
			return
		}

		if !validateExpectedRoleIdentifier(w, identifierValidator, updateReq.ExpectedRoleIdentifier, keys) {
			return
		}

		replaceDescription, desiredDescription, expectedDescription, ok := parseRoleDescriptionUpdate(w, r, &updateReq, rootObj)
		if !ok {
			return
		}

		tokenSwitches, fieldErr := parseRoleTokenSwitchUpdates(rootObj)
		if fieldErr != nil {
			writeExpectedFieldError(w, fieldErr)
			return
		}

		replaceVisibility, visibleToAll, expectedVisibleToAll, wantedClientIDs, expectedClientIDs, ok := parseRoleDisclosureUpdate(w, &updateReq, rootObj)
		if !ok {
			return
		}

		if replaceVisibility && !validateVisibleClientsExist(w, r, database, wantedClientIDs) {
			return
		}

		// Only authserver:manage writes to an administrative role; re-checked inside the
		// transaction under the administrators' lock (#1116 decisions 12 and 15).
		if !roleTargetCeilingAllows(w, r, database, auditLogger, role.ID) {
			return
		}
		holdsManage := callerHoldsManage(r)

		visibleClientKey := func(link record.RoleVisibleClient) int64 { return link.ClientID }
		visibleClientRowID := func(link record.RoleVisibleClient) int64 { return link.ID }

		var updatedRole *record.Role
		var counts record.RoleHolderCounts
		var resultVisibleClientIDs []int64
		err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			if _, lockErr := lockAdministrators(r.Context(), database, tx); lockErr != nil {
				return lockErr
			}
			current, readErr := database.GetRoleByID(r.Context(), tx, role.ID)
			if readErr != nil {
				return errs.Wrap(readErr, "database error reloading role under lock")
			}
			if current == nil {
				return errRoleNotFound
			}
			if !holdsManage {
				if ceilingErr := checkRoleTargetCeilingTx(r.Context(), database, tx, current.ID); ceilingErr != nil {
					return ceilingErr
				}
			}

			// Compare expected originals under the administrators' lock after rechecking
			// authority and before looking up name availability (#1151 decisions 1, 2, 3 and 5,
			// #1202 decisions 5 and 6).
			if current.RoleIdentifier != updateReq.ExpectedRoleIdentifier {
				return errRoleIdentifierChanged
			}
			if replaceDescription && current.Description != expectedDescription {
				return errRoleDescriptionChanged
			}
			if tokenSwitches.replaceID && current.IncludeInIDToken != tokenSwitches.expectedID {
				return errRoleTokenSettingsChanged
			}
			if tokenSwitches.replaceAccess && current.IncludeInAccessToken != tokenSwitches.expectedAccess {
				return errRoleTokenSettingsChanged
			}

			var insertIDs []int64
			var removeRowIDs []int64
			var txVisibleClientIDs []int64
			if replaceVisibility {
				if current.VisibleToAllClients != expectedVisibleToAll {
					return errRoleVisibilityChanged
				}
				storedLinks, loadErr := database.GetRoleVisibleClientsByRoleID(r.Context(), tx, current.ID)
				if loadErr != nil {
					return errs.Wrap(loadErr, "database error loading role visible clients before update")
				}
				if !sameSet(storedLinks, visibleClientKey, expectedClientIDs) {
					return errRoleVisibilityChanged
				}
				insertIDs, removeRowIDs = replaceSet(storedLinks, visibleClientKey, visibleClientRowID, wantedClientIDs)
				current.VisibleToAllClients = visibleToAll
				txVisibleClientIDs = wantedClientIDs
			}

			targetIdentifier := strings.TrimSpace(updateReq.RoleIdentifier)
			existingRole, lookupErr := database.GetRoleByRoleIdentifier(r.Context(), tx, targetIdentifier)
			if lookupErr != nil {
				return errs.Wrap(lookupErr, "database error checking role existence by identifier for update")
			}
			if existingRole != nil && existingRole.ID != current.ID {
				return errRoleIdentifierTaken
			}

			current.RoleIdentifier = targetIdentifier
			if replaceDescription {
				current.Description = resolveUpdatedDescription(current.Description, desiredDescription)
			}
			if tokenSwitches.replaceID {
				current.IncludeInIDToken = tokenSwitches.desiredID
			}
			if tokenSwitches.replaceAccess {
				current.IncludeInAccessToken = tokenSwitches.desiredAccess
			}
			if updateErr := database.UpdateRole(r.Context(), tx, current); updateErr != nil {
				if errors.Is(updateErr, data.ErrUniqueViolation) {
					return errRoleIdentifierTaken
				}
				return errs.Wrap(updateErr, "database error updating role")
			}
			if replaceVisibility {
				for _, rowID := range removeRowIDs {
					if deleteErr := database.DeleteRoleVisibleClient(r.Context(), tx, rowID); deleteErr != nil {
						return errs.Wrapf(deleteErr, "database error deleting role visible client %d", rowID)
					}
				}
				for _, clientID := range insertIDs {
					if createErr := database.CreateRoleVisibleClient(r.Context(), tx, &record.RoleVisibleClient{
						RoleID:   current.ID,
						ClientID: clientID,
					}); createErr != nil {
						return errs.Wrapf(createErr, "database error adding visible client %d to role", clientID)
					}
				}
			} else if !current.VisibleToAllClients {
				storedLinks, loadErr := database.GetRoleVisibleClientsByRoleID(r.Context(), tx, current.ID)
				if loadErr != nil {
					return errs.Wrap(loadErr, "database error loading role visible clients after update")
				}
				txVisibleClientIDs = visibleClientIDsFromLinks(storedLinks)
			}

			txCounts, countErr := database.CountRoleHolders(r.Context(), tx, current.ID)
			if countErr != nil {
				return errs.Wrap(countErr, "database error counting role holders after update")
			}
			updatedRole = current
			counts = txCounts
			resultVisibleClientIDs = txVisibleClientIDs
			return nil
		})
		if handleAdministratorChangeRefused(w, r, auditLogger, err) {
			return
		}
		if errors.Is(err, errRoleNotFound) {
			writeJSONError(w, "Role not found", "NOT_FOUND", http.StatusNotFound)
			return
		}
		if errors.Is(err, errRoleIdentifierChanged) {
			writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.RoleIdentifierChanged, nil), "CONCURRENT_UPDATE", http.StatusConflict)
			return
		}
		if errors.Is(err, errRoleDescriptionChanged) {
			writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.RoleDescriptionChanged, nil), "CONCURRENT_UPDATE", http.StatusConflict)
			return
		}
		if errors.Is(err, errRoleTokenSettingsChanged) {
			writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.RoleTokenSettingsChanged, nil), "CONCURRENT_UPDATE", http.StatusConflict)
			return
		}
		if errors.Is(err, errRoleVisibilityChanged) {
			writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.RoleVisibilityChanged, nil), "CONCURRENT_UPDATE", http.StatusConflict)
			return
		}
		if roleIdentifierTaken(w, r, err) {
			return
		}
		if err != nil {
			writeListSaveFailure(w, r, err, "role_id", role.ID, "role_identifier", updateReq.RoleIdentifier)
			return
		}

		auditLogger.Log(r.Context(), audit.EventUpdatedRole, map[string]interface{}{
			"role_id":         updatedRole.ID,
			"role_identifier": updatedRole.RoleIdentifier,
			"logged_in_user":  callerSubject(r),
		})

		writeJSON(w, r, http.StatusOK, api.UpdateRoleResponse{
			Role: *apimapping.ToRoleResponse(updatedRole, counts, resultVisibleClientIDs),
		})
	}
}

func HandleRoleDelete(
	database rolesDatabase,
	auditLogger AuditLogger,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		idStr := r.PathValue("id")
		if idStr == "" {
			writeJSONError(w, "Role ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid role ID", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		role, err := database.GetRoleByID(r.Context(), nil, id)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting role by ID for deletion"), "role_id", id)
			return
		}
		if role == nil {
			writeJSONError(w, "Role not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		expectedUsers, ok := parseExpectedHolderCountQuery(r, "expectedUserCount")
		if !ok {
			writeJSONError(w, "expectedUserCount is required and must be a non-negative integer.", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}
		expectedGroups, ok := parseExpectedHolderCountQuery(r, "expectedGroupCount")
		if !ok {
			writeJSONError(w, "expectedGroupCount is required and must be a non-negative integer.", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}
		expectedClients, ok := parseExpectedHolderCountQuery(r, "expectedClientCount")
		if !ok {
			writeJSONError(w, "expectedClientCount is required and must be a non-negative integer.", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}
		expectedCounts := record.RoleHolderCounts{
			UserCount:   expectedUsers,
			GroupCount:  expectedGroups,
			ClientCount: expectedClients,
		}

		// Grant ceiling before the transaction, re-checked under the administrators' lock (#1116
		// decisions 12 and 15).
		if !roleDeletionCeilingAllows(w, r, database, auditLogger, role.ID) {
			return
		}
		holdsManage := callerHoldsManage(r)

		var deletedRoleIdentifier string
		var revokedAdminIdentifiers []string
		var deletedCounts record.RoleHolderCounts
		err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			administrators, lockErr := lockAdministrators(r.Context(), database, tx)
			if lockErr != nil {
				return lockErr
			}
			current, readErr := database.GetRoleByID(r.Context(), tx, role.ID)
			if readErr != nil {
				return errs.Wrap(readErr, "database error reloading role under lock")
			}
			if current == nil {
				return errRoleNotFound
			}
			storedPerms, permsErr := database.GetRolePermissionsByRoleID(r.Context(), tx, current.ID)
			if permsErr != nil {
				return errs.Wrap(permsErr, "database error loading role permissions under lock")
			}
			adminPermIDs, adminIdentifiers, adminErr := roleAdministrativePermissionsFromRows(r.Context(), database, tx, storedPerms)
			if adminErr != nil {
				return adminErr
			}
			if !holdsManage && len(adminPermIDs) > 0 {
				return &errAdministratorChangeRefused{refusal: roleDeletionRefusal(current.ID, adminPermIDs)}
			}

			counts, countErr := database.CountRoleHolders(r.Context(), tx, current.ID)
			if countErr != nil {
				return errs.Wrap(countErr, "database error counting role holders under lock")
			}
			if counts != expectedCounts {
				return &errRoleHoldersChanged{counts: counts}
			}

			if holdsManage {
				containsManage := slices.ContainsFunc(storedPerms, func(rp record.RolePermission) bool {
					return rp.PermissionID == administrators.manageID
				})
				if decideErr := administrators.decide(r.Context(), containsManage); decideErr != nil {
					return decideErr
				}
			}
			if deleteErr := database.DeleteRole(r.Context(), tx, current.ID); deleteErr != nil {
				return errs.Wrap(deleteErr, "database error deleting role")
			}
			if holdsManage {
				if guardErr := administrators.leavesAnAdministrator(r.Context()); guardErr != nil {
					return guardErr
				}
			}

			deletedRoleIdentifier = current.RoleIdentifier
			revokedAdminIdentifiers = adminIdentifiers
			deletedCounts = counts
			return nil
		})
		if handleAdministratorChangeRefused(w, r, auditLogger, err) {
			return
		}
		if errors.Is(err, errRoleNotFound) {
			writeJSONError(w, "Role not found", "NOT_FOUND", http.StatusNotFound)
			return
		}
		if handleRoleHoldersChanged(w, r, err) {
			return
		}
		if errors.Is(err, errLastAdministrator) {
			writeLastAdministrator(w, r)
			return
		}
		if err != nil {
			writeInternalServerError(w, r, err, "role_id", role.ID, "role_identifier", role.RoleIdentifier)
			return
		}

		auditLogger.Log(r.Context(), audit.EventDeletedRole, map[string]interface{}{
			"role_id":         role.ID,
			"role_identifier": deletedRoleIdentifier,
			"logged_in_user":  callerSubject(r),
		})
		recordRoleAdministrativePermissionIdentifiers(r, auditLogger, changeRevoked, role.ID, revokedAdminIdentifiers, deletedCounts)

		writeJSON(w, r, http.StatusOK, api.SuccessResponse{Success: true})
	}
}
