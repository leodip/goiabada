package apihandlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/leodip/goiabada/authserver/internal/accountvalidation"
	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/inputvalidation"
)

// errPermissionNotFound is returned from HandleResourcePermissionsPut's transaction when a
// submitted permission ID does not belong to the locked resource's stored permissions.
var errPermissionNotFound = errors.New("permission not found")

type errPermissionValidation struct {
	err *i18n.LocalizedError
}

func (e *errPermissionValidation) Error() string {
	return e.err.Error()
}

type errMissingBuiltInPermission struct {
	identifier string
}

func (e *errMissingBuiltInPermission) Error() string {
	return "built-in permission missing from system resource: " + e.identifier
}

// permissionsDatabase is what the permission endpoints need: the resource that owns a permission,
// its locking read, the administrators' lock for authserver saves, and the permission rows under it.
type permissionsDatabase interface {
	AcquireManagePermissionRow(ctx context.Context, tx *sql.Tx) (int64, error)
	CreatePermission(ctx context.Context, tx *sql.Tx, permission *record.Permission) error
	DeletePermission(ctx context.Context, tx *sql.Tx, permissionID int64) error
	GetAllPermissionRenames(ctx context.Context, tx *sql.Tx) ([]record.PermissionRename, error)
	GetPermissionsByResourceID(ctx context.Context, tx *sql.Tx, resourceID int64) ([]record.Permission, error)
	GetResourceByID(ctx context.Context, tx *sql.Tx, resourceID int64) (*record.Resource, error)
	GetResourceByIDForUpdate(ctx context.Context, tx *sql.Tx, resourceID int64) (*record.Resource, error)
	PermissionsLoadResources(ctx context.Context, tx *sql.Tx, permissions []record.Permission) error
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
	UpdatePermission(ctx context.Context, tx *sql.Tx, permission *record.Permission) error
}

func HandlePermissionsByResourceGet(
	database permissionsDatabase,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		resourceIDStr := r.PathValue("resourceId")
		if len(resourceIDStr) == 0 {
			writeJSONError(w, "Resource ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		resourceID, err := strconv.ParseInt(resourceIDStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid resource ID format", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		permissions, err := database.GetPermissionsByResourceID(r.Context(), nil, resourceID)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting permissions"), "resource_id", resourceID)
			return
		}

		// Ensure permissions is never nil
		if permissions == nil {
			permissions = []record.Permission{}
		}

		// Load resource information for each permission if we have any
		var renamesByPermissionID map[int64]record.PermissionRename
		if len(permissions) > 0 {
			err = database.PermissionsLoadResources(r.Context(), nil, permissions)
			if err != nil {
				writeInternalServerError(w, r, err)
				return
			}

			if permissions[0].Resource.ResourceIdentifier == builtin.AuthServerResourceIdentifier {
				renames, renameErr := database.GetAllPermissionRenames(r.Context(), nil)
				if renameErr != nil {
					writeInternalServerError(w, r, errs.Wrap(renameErr, "database error getting permission renames"), "resource_id", resourceID)
					return
				}
				if len(renames) > 0 {
					renamesByPermissionID = make(map[int64]record.PermissionRename, len(renames))
					for _, rename := range renames {
						renamesByPermissionID[rename.PermissionID] = rename
					}
				}
			}
		}

		response := api.GetPermissionsByResourceResponse{
			Permissions: apimapping.ToResourcePermissionResponses(permissions, renamesByPermissionID),
		}

		writeJSON(w, r, http.StatusOK, response)
	}
}

// HandleResourcePermissionsPut - PUT /api/v1/admin/resources/{resourceId}/permissions
// Replaces the full set of permission definitions for a resource.
func HandleResourcePermissionsPut(
	database permissionsDatabase,
	identifierValidator *inputvalidation.IdentifierValidator,
	auditLogger AuditLogger,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		resourceIDStr := r.PathValue("resourceId")
		if len(resourceIDStr) == 0 {
			writeJSONError(w, "Resource ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		resourceID, err := strconv.ParseInt(resourceIDStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid resource ID format", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		resource, err := database.GetResourceByID(r.Context(), nil, resourceID)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting resource by ID for permissions update"), "resource_id", resourceID)
			return
		}
		if resource == nil {
			writeJSONError(w, "Resource not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		var req api.UpdateResourcePermissionsRequest
		if decodeErr := json.NewDecoder(r.Body).Decode(&req); decodeErr != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}

		// The list as the caller loaded it, required as it is on every list save: absent or null
		// decodes to nil and is refused, [] means the caller read no permissions (#428).
		if req.ExpectedPermissions == nil {
			writeJSONError(w, "expectedPermissions is required: send the resource's permissions as you last read them, or [] if there were none.", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		// Deduplicate identifiers and validate entries
		seenIdentifiers := map[string]bool{}
		seenIDs := map[int64]bool{}
		for i := range req.Permissions {
			// Reject duplicate IDs (prevents bypass of built-in permission protection)
			if req.Permissions[i].ID > 0 {
				if seenIDs[req.Permissions[i].ID] {
					writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodePermissionDuplicateIDs, nil))
					return
				}
				seenIDs[req.Permissions[i].ID] = true
			}

			// Trim inputs
			rawIdentifier := strings.TrimSpace(req.Permissions[i].PermissionIdentifier)
			rawDescription := strings.TrimSpace(req.Permissions[i].Description)

			// Explicitly forbid HTML angle brackets in description
			if validateNoAngleBracketsErr := accountvalidation.ValidateNoAngleBrackets(rawDescription,
				i18n.ErrCodeAdminResourcePermissionsDescriptionHTMLNotAllowed); validateNoAngleBracketsErr != nil {
				writeValidationError(w, r, validateNoAngleBracketsErr)
				return
			}

			// The identifier is validated as it was sent, trimmed and nothing else. It used to be
			// run through the HTML sanitizer first, which meant "valid<b" was stored as "valid":
			// the sanitizer dropped everything from the "<" onwards and IdentifierValidator.Validate then
			// saw a name the caller never asked for. It is now refused instead (#275).
			if len(rawIdentifier) == 0 {
				writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodePermissionIdentifierRequired, nil))
				return
			}

			if validateIdentifierErr := identifierValidator.Validate(rawIdentifier, true); validateIdentifierErr != nil {
				writeValidationError(w, r, validateIdentifierErr)
				return
			}

			const maxLengthDescription = 100
			if inputvalidation.TextLength(rawDescription) > maxLengthDescription {
				writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeAdminResourcePermissionsDescriptionTooLong, map[string]any{"max": maxLengthDescription}))
				return
			}

			if seenIdentifiers[rawIdentifier] {
				writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodePermissionDuplicated, map[string]any{"identifier": rawIdentifier}))
				return
			}
			seenIdentifiers[rawIdentifier] = true

			// Persist the trimmed values back on request for subsequent operations
			req.Permissions[i].PermissionIdentifier = rawIdentifier
			req.Permissions[i].Description = rawDescription
		}

		// Use the pre-transaction resource lookup only for a fast 404 and to choose the lock order.
		// Inside the transaction, verify the target under lock before relying on its identity or
		// applying policy, and never acquire the administrators' lock after the resource lock
		// (#1202 decision 11).
		takeManageLock := resource.ResourceIdentifier == builtin.AuthServerResourceIdentifier

		// One transaction per save, serialized on the resource row so concurrent permission saves
		// on one resource never merge item by item and an otherwise valid, authorized stale writer
		// receives 409 CONCURRENT_UPDATE (#406, #428, #1202 decision 11). For authserver, AcquireManagePermissionRow
		// runs before GetResourceByIDForUpdate on every attempt because on MySQL
		// AcquireManagePermissionRow locks authserver:manage exclusively and joins authserver
		// FOR SHARE; custom resources take GetResourceByIDForUpdate first without the
		// administrators' lock so distinct resources remain independent. Opened through
		// RunInTransaction so a deadlock victim is rerun whole (#301), rebuilding the plan from
		// each attempt's locked read and emitting responses and audit events only after the
		// transaction finishes.
		err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			if takeManageLock {
				if _, lockErr := database.AcquireManagePermissionRow(r.Context(), tx); lockErr != nil {
					return errs.Wrap(lockErr, "unable to take the administrators' lock")
				}
			}
			currentResource, readErr := database.GetResourceByIDForUpdate(r.Context(), tx, resource.ID)
			if readErr != nil {
				return errs.Wrap(readErr, "database error reloading resource under lock")
			}
			if currentResource == nil {
				return errResourceNotFound
			}
			if !takeManageLock && currentResource.ResourceIdentifier == builtin.AuthServerResourceIdentifier {
				// Never acquire the administrators' lock after the resource lock (#1202 decision 11).
				return errs.New("resource became authserver after lock order was chosen")
			}

			stored, loadErr := database.GetPermissionsByResourceID(r.Context(), tx, currentResource.ID)
			if loadErr != nil {
				return errs.Wrap(loadErr, "database error loading resource permissions before update")
			}

			storedByID := make(map[int64]record.Permission, len(stored))
			storedByIdentifier := make(map[string]record.Permission, len(stored))
			for _, p := range stored {
				storedByID[p.ID] = p
				storedByIdentifier[p.PermissionIdentifier] = p
			}

			// System-level resource protection: validate built-in permissions for the authserver
			// resource against the locked state.
			if currentResource.ResourceIdentifier == builtin.AuthServerResourceIdentifier {
				for _, builtInIdentifier := range builtin.AuthServerPermissionIdentifiers() {
					existingPerm, found := storedByIdentifier[builtInIdentifier]
					if !found {
						return &errMissingBuiltInPermission{identifier: builtInIdentifier}
					}

					var requestEntry *api.ResourcePermissionUpsert
					for i := range req.Permissions {
						if req.Permissions[i].ID == existingPerm.ID {
							requestEntry = &req.Permissions[i]
							break
						}
					}

					if requestEntry == nil {
						return &errPermissionValidation{err: i18n.NewLocalizedError(i18n.ErrCodePermissionBuiltInDeleted, map[string]any{"identifier": builtInIdentifier})}
					}

					if requestEntry.PermissionIdentifier != builtInIdentifier {
						return &errPermissionValidation{err: i18n.NewLocalizedError(i18n.ErrCodePermissionBuiltInRenamed, map[string]any{"identifier": builtInIdentifier})}
					}
				}

				// Nobody adds a permission to authserver or renames an existing permission there
				// (#1126 decision 11). Built-in renames were answered above with built_in_renamed;
				// any remaining add or rename is answered here, while unknown IDs fall through to 404.
				for _, p := range req.Permissions {
					if p.ID <= 0 {
						return &errPermissionValidation{err: i18n.NewLocalizedError(i18n.ErrCodePermissionAuthServerAddNotAllowed, nil)}
					}
					if existingPerm, ok := storedByID[p.ID]; ok && p.PermissionIdentifier != existingPerm.PermissionIdentifier {
						return &errPermissionValidation{err: i18n.NewLocalizedError(i18n.ErrCodePermissionAuthServerRenamed, map[string]any{"identifier": existingPerm.PermissionIdentifier})}
					}
				}
			}

			// Compare the entire expectedPermissions list (exact ID, identifier, and description)
			// against the locked rows. When the list matches, verify permission ownership and
			// identifier availability before the administrative description ceiling so the save's
			// own 404/400 answers take precedence with no refusal audit. When the list is stale,
			// still enforce the administrative description ceiling before answering 409
			// CONCURRENT_UPDATE so a caller below authserver:manage gets 403 MANAGE_SCOPE_REQUIRED.
			listMatches := sameSet(stored, permissionEntryOf, req.ExpectedPermissions)
			if listMatches {
				for _, p := range req.Permissions {
					if p.ID > 0 {
						if _, ok := storedByID[p.ID]; !ok {
							return errPermissionNotFound
						}
					}
					if other, exists := storedByIdentifier[p.PermissionIdentifier]; exists && other.ID != p.ID {
						return &errPermissionValidation{err: i18n.NewLocalizedError(i18n.ErrCodePermissionIdentifierInUse, map[string]any{"identifier": p.PermissionIdentifier})}
					}
				}
			}

			// Only authserver:manage rewrites what an administrative permission says it confers (#402).
			if ceilingErr := checkPermissionDescriptionCeiling(r, currentResource, stored, req.Permissions, req.ExpectedPermissions); ceilingErr != nil {
				return ceilingErr
			}

			if !listMatches {
				return errListChanged
			}

			named := make(map[int64]bool, len(req.Permissions))
			for _, p := range req.Permissions {
				if p.ID <= 0 {
					continue
				}
				named[p.ID] = true
			}

			// A stored row the request does not name is dropped: its identifier cannot be wanted,
			// since an entry carrying it under another id was refused above.
			for _, p := range stored {
				if named[p.ID] {
					continue
				}
				if deleteErr := database.DeletePermission(r.Context(), tx, p.ID); deleteErr != nil {
					return errs.Wrapf(deleteErr, "database error deleting permission %d", p.ID)
				}
			}
			for _, p := range req.Permissions {
				if p.ID <= 0 {
					continue
				}
				cur := storedByID[p.ID]
				if cur.PermissionIdentifier == p.PermissionIdentifier && cur.Description == p.Description {
					continue
				}
				cur.PermissionIdentifier = p.PermissionIdentifier
				cur.Description = p.Description
				if updateErr := database.UpdatePermission(r.Context(), tx, &cur); updateErr != nil {
					return errs.Wrapf(updateErr, "database error updating permission %d", cur.ID)
				}
			}
			for _, p := range req.Permissions {
				if p.ID > 0 {
					continue
				}
				if createErr := database.CreatePermission(r.Context(), tx, &record.Permission{
					ResourceID:           currentResource.ID,
					PermissionIdentifier: p.PermissionIdentifier,
					Description:          p.Description,
				}); createErr != nil {
					return errs.Wrapf(createErr, "database error creating permission %s", p.PermissionIdentifier)
				}
			}
			return nil
		})
		if handleAdministratorChangeRefused(w, r, auditLogger, err) {
			return
		}
		if errors.Is(err, errResourceNotFound) {
			writeJSONError(w, "Resource not found", "NOT_FOUND", http.StatusNotFound)
			return
		}
		if errors.Is(err, errPermissionNotFound) {
			writeJSONError(w, "Permission not found", "NOT_FOUND", http.StatusNotFound)
			return
		}
		var validationErr *errPermissionValidation
		if errors.As(err, &validationErr) {
			writeValidationError(w, r, validationErr.err)
			return
		}
		var missingBuiltIn *errMissingBuiltInPermission
		if errors.As(err, &missingBuiltIn) {
			writeInternalServerError(w, r,
				errs.Errorf("built-in permission %q is missing from the system resource; the database may be corrupted or mis-seeded", missingBuiltIn.identifier),
				"built_in_identifier", missingBuiltIn.identifier, "resource_id", resource.ID)
			return
		}
		if err != nil {
			writeListSaveFailure(w, r, err, "resource_id", resource.ID)
			return
		}

		// Audit consolidated update, once the save has committed (#428).
		auditLogger.Log(r.Context(), audit.EventUpdatedResourcePermissions, map[string]interface{}{
			"resource_id":    resource.ID,
			"logged_in_user": callerSubject(r),
		})

		// Respond success
		resp := api.SuccessResponse{Success: true}
		writeJSON(w, r, http.StatusOK, resp)
	}
}

// permissionEntryOf is a stored permission as the loaded-list comparison sees it, in the shape the
// caller sends its loaded entries: id, identifier and description, so a rename or a changed
// description by another save makes the caller's list outdated as surely as an added or dropped
// permission does. The caller's entries are compared as sent: it echoes what it read, and stored
// values were trimmed when they were written (#428).
func permissionEntryOf(p record.Permission) api.ResourcePermissionUpsert {
	return api.ResourcePermissionUpsert{ID: p.ID, PermissionIdentifier: p.PermissionIdentifier, Description: p.Description}
}

// Note: The previous validation endpoint [/resources/validate-permission] was removed.
