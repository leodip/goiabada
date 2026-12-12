package apihandlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"

	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
)

// clientPermissionsDatabase is what the client permission endpoints need: the client's grants and
// the catalogue they are granted from, and what the administrative policy reads to judge a save.
type clientPermissionsDatabase interface {
	clientTargetPolicyDatabase
	AcquireManagePermissionRow(ctx context.Context, tx *sql.Tx) (int64, error)
	ClientLoadPermissions(ctx context.Context, tx *sql.Tx, client *record.Client) error
	CreateClientPermission(ctx context.Context, tx *sql.Tx, clientPermission *record.ClientPermission) error
	DeleteClientPermission(ctx context.Context, tx *sql.Tx, clientPermissionID int64) error
	GetClientByID(ctx context.Context, tx *sql.Tx, clientID int64) (*record.Client, error)
	GetClientPermissionsByClientID(ctx context.Context, tx *sql.Tx, clientID int64) ([]record.ClientPermission, error)
	GetPermissionByID(ctx context.Context, tx *sql.Tx, permissionID int64) (*record.Permission, error)
	PermissionsLoadResources(ctx context.Context, tx *sql.Tx, permissions []record.Permission) error
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
}

// HandleClientPermissionsGet - GET /api/v1/admin/clients/{id}/permissions
func HandleClientPermissionsGet(
	database clientPermissionsDatabase,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		idStr := r.PathValue("id")
		if len(idStr) == 0 {
			writeJSONError(w, "Client ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid client ID format", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		client, err := database.GetClientByID(r.Context(), nil, id)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting client by ID for permissions"), "client_id", id)
			return
		}
		if client == nil {
			writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		if err := database.ClientLoadPermissions(r.Context(), nil, client); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error loading client permissions"), "client_id", client.ID)
			return
		}

		if client.Permissions != nil {
			if err := database.PermissionsLoadResources(r.Context(), nil, client.Permissions); err != nil {
				writeInternalServerError(w, r, errs.Wrap(err, "database error loading permission resources"), "client_id", client.ID)
				return
			}
		}

		resp := api.GetClientPermissionsResponse{
			Client:      *apimapping.ToClientResponse(r.Context(), client),
			Permissions: apimapping.ToPermissionResponses(client.Permissions),
		}

		writeJSON(w, r, http.StatusOK, resp)
	}
}

// HandleClientPermissionsPut - PUT /api/v1/admin/clients/{id}/permissions
// Replaces the full set of permissions assigned to a client. Validation,
// security, and audit logging are done here to support non-admin-console clients.
func HandleClientPermissionsPut(
	database clientPermissionsDatabase,
	auditLogger AuditLogger,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		idStr := r.PathValue("id")
		if len(idStr) == 0 {
			writeJSONError(w, "Client ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid client ID format", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		client, err := database.GetClientByID(r.Context(), nil, id)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting client by ID for permissions update"), "client_id", id)
			return
		}
		if client == nil {
			writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		var request api.UpdateClientPermissionsRequest
		if decodeErr := json.NewDecoder(r.Body).Decode(&request); decodeErr != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}

		// The set as the caller loaded it, required as it is on every list save: absent or null
		// decodes to nil and is refused, [] means the caller read no grants (#428).
		if request.ExpectedPermissionIDs == nil {
			writeJSONError(w, "expectedPermissionIds is required: send the permission ids as you last read them, or [] if there were none.", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		wanted := firstOccurrences(request.PermissionIDs)

		// Validate that all requested permissions exist
		wantedPermissions := make([]record.Permission, 0, len(wanted))
		for _, permissionID := range wanted {
			permission, getErr := database.GetPermissionByID(r.Context(), nil, permissionID)
			if getErr != nil {
				writeInternalServerError(w, r, errs.Wrap(getErr, "database error getting permission by ID for validation"), "permission_id", permissionID, "client_id", client.ID)
				return
			}
			if permission == nil {
				writeJSONError(w, "Permission not found", "NOT_FOUND", http.StatusNotFound)
				return
			}
			wantedPermissions = append(wantedPermissions, *permission)
		}

		// The admin console's own client requires authserver:browser-sessions: it requests a
		// client_credentials token with that permission before it starts listening, and stops when
		// refused (#1033 decision 1). Answered after this endpoint's own 400s and 404 and before
		// both the grant and target ceilings. The authserver resource lookup stays directly on
		// database.Get... here rather than behind a helper taking database so the administrative
		// route-classification guard sees it as a read ahead of the ceilings.
		if client.IsSystemLevelClient() {
			hasBrowserSessions := false
			if candidates := browserSessionsPermissions(wantedPermissions); len(candidates) > 0 {
				authServerResource, resErr := database.GetResourceByResourceIdentifier(r.Context(), nil, builtin.AuthServerResourceIdentifier)
				if resErr != nil {
					writeInternalServerError(w, r, errs.Wrap(resErr, "database error getting authserver resource for console client permissions check"), "client_id", client.ID)
					return
				}
				if authServerResource == nil {
					writeInternalServerError(w, r, errs.New("the authserver resource does not exist"), "client_id", client.ID)
					return
				}
				hasBrowserSessions = slices.ContainsFunc(candidates, func(p record.Permission) bool {
					return p.ResourceID == authServerResource.ID
				})
			}
			if !hasBrowserSessions {
				writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeClientPermissionsAdminConsoleBrowserSessionsRequired, nil))
				return
			}
		}

		// The grant ceiling, after the request's 400 and 404 answers and before the transaction:
		// only authserver:manage grants or revokes an administrative permission. What it read is
		// what the save's administrative_permission_changed records are written from (#402).
		administrative, allowed := grantCeilingAllows(w, r, database, auditLogger, targetKindClient, client.ID, wanted, request.ExpectedPermissionIDs)
		if !allowed {
			return
		}

		// The grant ceiling judged what the save changes; this judges whom it changes (#402
		// decision 1). Re-checked inside the transaction under the administrators' lock ahead of
		// the expected-set comparison (#1135 decisions 2-5).
		if !clientTargetCeilingAllows(w, r, database, auditLogger, client) {
			return
		}
		holdsManage := callerHoldsManage(r)

		grantKey := func(cp record.ClientPermission) int64 { return cp.PermissionID }
		grantID := func(cp record.ClientPermission) int64 { return cp.ID }

		// One transaction, so a failure part way through commits nothing and the 500 is true, where
		// the autocommitted writes this replaced could leave a grant made or a revocation done under
		// a 500 (#406). Takes the administrators' lock as its first statement so a concurrent write
		// re-reading whether this client is an administrator sees any administrative grant this save
		// commits (#1116 decision 15), reloads the client under that lock (returning 404 without
		// audit if it disappeared), and for callers below authserver:manage re-checks the client
		// target ceiling ahead of reading the stored permissions so a promotion refusal takes
		// priority over a stale expected list (#1135 decisions 2-5). Opened through RunInTransaction,
		// so a deadlock victim is rerun whole (#301). The body is safe to rerun: the plan is
		// recomputed from the rows read on the transaction on every attempt, and nothing is written
		// to the response inside it (#428).
		//
		// A permission deleted after the validation above read it fails the insert's foreign key,
		// which undoes the whole save as one 500; the second lookup the add loop made went with the
		// loop, and so did the "get one, then delete it" lookup, whose nil answer this save
		// reported as a 404 after the grants before it were already written (#406).
		granted, revoked := []int64{}, []int64{}
		err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			if _, lockErr := database.AcquireManagePermissionRow(r.Context(), tx); lockErr != nil {
				return errs.Wrap(lockErr, "unable to take the administrators' lock")
			}
			current, readErr := database.GetClientByID(r.Context(), tx, client.ID)
			if readErr != nil {
				return errs.Wrap(readErr, "database error reloading client under lock")
			}
			if current == nil {
				return errClientNotFound
			}
			if !holdsManage {
				if ceilingErr := checkClientTargetCeilingTx(r.Context(), database, tx, current); ceilingErr != nil {
					return ceilingErr
				}
			}
			stored, loadErr := database.GetClientPermissionsByClientID(r.Context(), tx, current.ID)
			if loadErr != nil {
				return errs.Wrap(loadErr, "database error loading client permissions before update")
			}
			if !sameSet(stored, grantKey, request.ExpectedPermissionIDs) {
				return errListChanged
			}

			insert, remove := replaceSet(stored, grantKey, grantID, wanted)
			for _, rowID := range remove {
				if deleteErr := database.DeleteClientPermission(r.Context(), tx, rowID); deleteErr != nil {
					return errs.Wrapf(deleteErr, "database error deleting client permission %d", rowID)
				}
			}
			for _, permissionID := range insert {
				if createErr := database.CreateClientPermission(r.Context(), tx, &record.ClientPermission{
					ClientID:     current.ID,
					PermissionID: permissionID,
				}); createErr != nil {
					return errs.Wrapf(createErr, "database error granting permission %d", permissionID)
				}
			}
			// Assigned only by an attempt that reached its end, as the user and group saves do.
			// Never nil, so the record names an empty list rather than null (#402).
			granted = append([]int64{}, insert...)
			revoked = append([]int64{}, revokedKeys(stored, grantKey, wanted)...)
			return nil
		})
		if handleAdministratorChangeRefused(w, r, auditLogger, err) {
			return
		}
		if errors.Is(err, errClientNotFound) {
			writeJSONError(w, "Client not found", "NOT_FOUND", http.StatusNotFound)
			return
		}
		if err != nil {
			writeListSaveFailure(w, r, err, "client_id", client.ID)
			return
		}

		// Audit consolidated update, once the save has committed (#428), naming what it granted and
		// revoked, where it named only the client and a grant of authserver:manage to a client
		// left no trace of which permission it was (#402).
		auditLogger.Log(r.Context(), audit.EventUpdatedClientPermissions, map[string]interface{}{
			"client_id":              client.ID,
			"granted_permission_ids": granted,
			"revoked_permission_ids": revoked,
			"logged_in_user":         callerSubject(r),
		})
		recordAdministrativePermissionChanges(r, auditLogger, administrative, targetKindClient, client.ID, granted, revoked)

		// Respond success
		resp := api.SuccessResponse{Success: true}
		writeJSON(w, r, http.StatusOK, resp)
	}
}

// browserSessionsPermissions returns the entries in permissions whose identifier is
// browser-sessions, so the caller queries the authserver resource only when a candidate is present.
func browserSessionsPermissions(permissions []record.Permission) []record.Permission {
	var candidates []record.Permission
	for _, p := range permissions {
		if p.PermissionIdentifier == builtin.BrowserSessionsPermissionIdentifier {
			candidates = append(candidates, p)
		}
	}
	return candidates
}
