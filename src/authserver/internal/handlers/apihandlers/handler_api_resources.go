package apihandlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"sort"
	"strconv"
	"strings"

	"github.com/leodip/goiabada/authserver/internal/accountvalidation"
	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/errcode"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/inputvalidation"
)

// errResourceNotFound is returned from HandleResourceUpdatePut's transaction when the resource
// disappeared before the locking read.
var errResourceNotFound = errors.New("resource not found")

// errResourceSettingsChanged is returned from HandleResourceUpdatePut's transaction when any field
// of the locked resource row differs from the caller's expectedSettings (#1202 decision 6).
var errResourceSettingsChanged = errors.New("resource settings changed")

// errResourceIdentifierTaken is returned from HandleResourceUpdatePut's transaction when another
// resource already holds the desired resourceIdentifier, including a concurrent rename collision.
var errResourceIdentifierTaken = errors.New("resource identifier taken")

// errResourceSystemLevelIdentifierFixed is returned from HandleResourceUpdatePut's transaction
// when a caller attempts to rename a system-level resource.
var errResourceSystemLevelIdentifierFixed = errors.New("system-level resource identifier fixed")

// errResourceIdentifierNamesClient is returned from HandleResourceUpdatePut's transaction when a
// renamed resource identifier already names a client (#151).
var errResourceIdentifierNamesClient = errors.New("resource identifier names client")

// resourcesDatabase is what the resource endpoints need: the resource row, its locking read for
// settings updates, and the client row an identifier may not name (#151).
type resourcesDatabase interface {
	CreateResource(ctx context.Context, tx *sql.Tx, resource *record.Resource) error
	DeleteResource(ctx context.Context, tx *sql.Tx, resourceID int64) error
	GetAllResources(ctx context.Context, tx *sql.Tx) ([]record.Resource, error)
	GetClientByClientIdentifier(ctx context.Context, tx *sql.Tx, clientIdentifier string) (*record.Client, error)
	GetResourceByID(ctx context.Context, tx *sql.Tx, resourceID int64) (*record.Resource, error)
	GetResourceByIDForUpdate(ctx context.Context, tx *sql.Tx, resourceID int64) (*record.Resource, error)
	GetResourceByResourceIdentifier(ctx context.Context, tx *sql.Tx, resourceIdentifier string) (*record.Resource, error)
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
	UpdateResource(ctx context.Context, tx *sql.Tx, resource *record.Resource) error
}

func HandleResourcesGet(
	database resourcesDatabase,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		resources, err := database.GetAllResources(r.Context(), nil)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting all resources"))
			return
		}

		// Sort resources by identifier for consistent ordering
		sort.Slice(resources, func(i, j int) bool {
			return resources[i].ResourceIdentifier < resources[j].ResourceIdentifier
		})

		response := api.GetResourcesResponse{
			Resources: apimapping.ToResourceResponses(resources),
		}

		writeJSON(w, r, http.StatusOK, response)
	}
}

// HandleResourceCreatePost - POST /api/v1/admin/resources
func HandleResourceCreatePost(
	database resourcesDatabase,
	identifierValidator *inputvalidation.IdentifierValidator,
	auditLogger AuditLogger,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var createReq api.CreateResourceRequest
		if err := json.NewDecoder(r.Body).Decode(&createReq); err != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}

		// Validate resource identifier is present
		if strings.TrimSpace(createReq.ResourceIdentifier) == "" {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeResourceIdentifierRequired, nil))
			return
		}

		// Validate description length
		const maxLengthDescription = 100
		if inputvalidation.TextLength(createReq.Description) > maxLengthDescription {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeResourceDescriptionTooLong, map[string]any{"max": maxLengthDescription}))
			return
		}

		if err := accountvalidation.ValidateNoAngleBrackets(createReq.Description, i18n.ErrCodeDescriptionAngleBrackets); err != nil {
			writeValidationError(w, r, err)
			return
		}

		// Validate identifier format
		if err := identifierValidator.Validate(createReq.ResourceIdentifier, true); err != nil {
			writeValidationError(w, r, err)
			return
		}

		// Check uniqueness
		existing, err := database.GetResourceByResourceIdentifier(r.Context(), nil, createReq.ResourceIdentifier)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error checking resource by identifier"), "resource_identifier", createReq.ResourceIdentifier)
			return
		}
		if existing != nil {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeResourceIdentifierInUse, nil))
			return
		}

		// A resource identifier may not name a client either. The two namespaces are separate
		// tables with separate uniqueness checks, and a string held by both makes an access
		// token's aud resolvable as a client, which is how a session-bound access token passed
		// every ID-token-hint check in #109's logout (#151). Under concurrency the check is
		// advisory: no index spans the two tables, so this create and a client create naming the
		// same string, overlapping, can both commit; the startup warning reports such a pair.
		clashingClient, err := database.GetClientByClientIdentifier(r.Context(), nil, createReq.ResourceIdentifier)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error checking client by resource identifier"), "resource_identifier", createReq.ResourceIdentifier)
			return
		}
		if clashingClient != nil {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeResourceIdentifierNamesClient, nil))
			return
		}

		// Create resource
		resource := &record.Resource{
			ResourceIdentifier: strings.TrimSpace(createReq.ResourceIdentifier),
			Description:        strings.TrimSpace(createReq.Description),
		}
		if err := database.CreateResource(r.Context(), nil, resource); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error creating resource"), "resource_identifier", resource.ResourceIdentifier)
			return
		}

		// Audit log
		auditLogger.Log(r.Context(), audit.EventCreatedResource, map[string]interface{}{
			"resource_id":         resource.ID,
			"resource_identifier": resource.ResourceIdentifier,
			"logged_in_user":      callerSubject(r),
		})

		// Response
		response := api.CreateResourceResponse{
			Resource: *apimapping.ToResourceResponse(resource),
		}
		writeJSON(w, r, http.StatusCreated, response)
	}
}

// HandleResourceGet - GET /api/v1/admin/resources/{id}
func HandleResourceGet(
	database resourcesDatabase,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		idStr := r.PathValue("id")
		if idStr == "" {
			writeJSONError(w, "Resource ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid resource ID", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		resource, err := database.GetResourceByID(r.Context(), nil, id)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting resource by ID"), "resource_id", id)
			return
		}
		if resource == nil {
			writeJSONError(w, "Resource not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		response := api.GetResourceResponse{
			Resource: *apimapping.ToResourceResponse(resource),
		}
		writeJSON(w, r, http.StatusOK, response)
	}
}

// HandleResourceUpdatePut - PUT /api/v1/admin/resources/{id}
func HandleResourceUpdatePut(
	database resourcesDatabase,
	identifierValidator *inputvalidation.IdentifierValidator,
	auditLogger AuditLogger,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		idStr := r.PathValue("id")
		if idStr == "" {
			writeJSONError(w, "Resource ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid resource ID", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		resource, err := database.GetResourceByID(r.Context(), nil, id)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting resource by ID for update"), "resource_id", id)
			return
		}
		if resource == nil {
			writeJSONError(w, "Resource not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		// Shadow ExpectedSettings with json.RawMessage so malformed or wrong-typed expectedSettings
		// values surface as 400 VALIDATION_ERROR from parseExpectedResourceSettings instead of
		// INVALID_REQUEST_BODY (#1202 decision 6).
		var rawReq struct {
			api.UpdateResourceRequest
			ExpectedSettings json.RawMessage `json:"expectedSettings"`
		}
		rootObj, ok := decodePutBody(w, r, &rawReq, putDecodeOptions{
			schemaType: reflect.TypeOf(api.UpdateResourceRequest{}),
			skipFields: map[string]bool{"expectedSettings": true},
			missingRefusals: map[string]putFieldRefusal{
				"resourceIdentifier": localizedRequiredField(i18n.ErrCodeResourceIdentifierRequired, "resourceIdentifier"),
			},
		})
		if !ok {
			return
		}
		updateReq := rawReq.UpdateResourceRequest

		expected, fieldErr := parseExpectedResourceSettings(rootObj)
		if fieldErr != nil {
			writeExpectedFieldError(w, fieldErr)
			return
		}

		// Validate identifier present
		if strings.TrimSpace(updateReq.ResourceIdentifier) == "" {
			writeValidationError(w, r, refusalAt(i18n.NewLocalizedError(i18n.ErrCodeResourceIdentifierRequired, nil), "resourceIdentifier"))
			return
		}

		// Validate description length
		const maxLengthDescription = 100
		if inputvalidation.TextLength(updateReq.Description) > maxLengthDescription {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeResourceDescriptionTooLong, map[string]any{"max": maxLengthDescription}))
			return
		}

		if validateNoAngleBracketsErr := accountvalidation.ValidateNoAngleBrackets(updateReq.Description, i18n.ErrCodeDescriptionAngleBrackets); validateNoAngleBracketsErr != nil {
			writeValidationError(w, r, validateNoAngleBracketsErr)
			return
		}

		// Validate identifier format
		if validateIdentifierErr := identifierValidator.Validate(updateReq.ResourceIdentifier, true); validateIdentifierErr != nil {
			writeValidationError(w, r, validateIdentifierErr)
			return
		}

		trimmedResourceIdentifier := strings.TrimSpace(updateReq.ResourceIdentifier)
		var updatedResource *record.Resource
		err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			updatedResource = nil
			// Take the locking resource read as the first statement of every attempt so concurrent
			// updates serialize and MySQL's snapshot stays unfixed across the wait (#1202 decision 6).
			current, readErr := database.GetResourceByIDForUpdate(r.Context(), tx, resource.ID)
			if readErr != nil {
				return errs.Wrap(readErr, "database error reloading resource under lock")
			}
			if current == nil {
				return errResourceNotFound
			}

			// System-level resource protection: block identifier changes before conflict or
			// uniqueness checks.
			if current.IsSystemLevelResource() && trimmedResourceIdentifier != current.ResourceIdentifier {
				return errResourceSystemLevelIdentifierFixed
			}

			// Compare expectedSettings byte-for-byte against the locked row before checking
			// identifier availability or mutating (#1202 decision 6).
			if current.ResourceIdentifier != expected.ResourceIdentifier ||
				current.Description != expected.Description {
				return errResourceSettingsChanged
			}

			// Uniqueness check (excluding this resource)
			existing, lookupErr := database.GetResourceByResourceIdentifier(r.Context(), tx, trimmedResourceIdentifier)
			if lookupErr != nil {
				return errs.Wrap(lookupErr, "database error checking resource by identifier for update")
			}
			if existing != nil && existing.ID != current.ID {
				return errResourceIdentifierTaken
			}

			// A new identifier may not name a client either (#151). The check fires only when the
			// request actually changes the identifier, so a row that already holds a collision,
			// from before this check existed, keeps its other edits: renaming either side is a
			// breaking change for the integrations using it.
			if trimmedResourceIdentifier != current.ResourceIdentifier {
				clashingClient, lookupErr := database.GetClientByClientIdentifier(r.Context(), tx, trimmedResourceIdentifier)
				if lookupErr != nil {
					return errs.Wrap(lookupErr, "database error checking client by resource identifier for update")
				}
				if clashingClient != nil {
					return errResourceIdentifierNamesClient
				}
			}

			updated := *current
			updated.ResourceIdentifier = trimmedResourceIdentifier
			updated.Description = resolveUpdatedDescription(current.Description, updateReq.Description)

			if writeErr := database.UpdateResource(r.Context(), tx, &updated); writeErr != nil {
				if errors.Is(writeErr, data.ErrUniqueViolation) {
					return errResourceIdentifierTaken
				}
				return errs.Wrap(writeErr, "database error updating resource")
			}
			updatedResource = &updated
			return nil
		})
		if errors.Is(err, errResourceNotFound) {
			writeJSONError(w, "Resource not found", "NOT_FOUND", http.StatusNotFound)
			return
		}
		if errors.Is(err, errResourceSystemLevelIdentifierFixed) {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeResourceSystemLevelIdentifierFixed, nil))
			return
		}
		if errors.Is(err, errResourceSettingsChanged) {
			writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.ResourceSettingsChanged, nil), "CONCURRENT_UPDATE", http.StatusConflict)
			return
		}
		if errors.Is(err, errResourceIdentifierTaken) {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeResourceIdentifierInUse, nil))
			return
		}
		if errors.Is(err, errResourceIdentifierNamesClient) {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeResourceIdentifierNamesClient, nil))
			return
		}
		if err != nil {
			writeInternalServerError(w, r, err, "resource_id", resource.ID, "resource_identifier", trimmedResourceIdentifier)
			return
		}

		// Audit
		auditLogger.Log(r.Context(), audit.EventUpdatedResource, map[string]interface{}{
			"resource_id":         updatedResource.ID,
			"resource_identifier": updatedResource.ResourceIdentifier,
			"logged_in_user":      callerSubject(r),
		})

		// Response
		response := api.UpdateResourceResponse{
			Resource: *apimapping.ToResourceResponse(updatedResource),
		}
		writeJSON(w, r, http.StatusOK, response)
	}
}

// HandleResourceDelete - DELETE /api/v1/admin/resources/{id}
func HandleResourceDelete(
	database resourcesDatabase,
	auditLogger AuditLogger,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		idStr := r.PathValue("id")
		if idStr == "" {
			writeJSONError(w, "Resource ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid resource ID", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		resource, err := database.GetResourceByID(r.Context(), nil, id)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting resource by ID for deletion"), "resource_id", id)
			return
		}
		if resource == nil {
			writeJSONError(w, "Resource not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		if resource.IsSystemLevelResource() {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeResourceSystemLevelDeleteNotAllowed, nil))
			return
		}

		if err := database.DeleteResource(r.Context(), nil, resource.ID); err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error deleting resource"), "resource_id", resource.ID, "resource_identifier", resource.ResourceIdentifier)
			return
		}

		auditLogger.Log(r.Context(), audit.EventDeletedResource, map[string]interface{}{
			"resource_id":         resource.ID,
			"resource_identifier": resource.ResourceIdentifier,
			"logged_in_user":      callerSubject(r),
		})

		resp := api.SuccessResponse{Success: true}
		writeJSON(w, r, http.StatusOK, resp)
	}
}
