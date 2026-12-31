package apihandlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/leodip/goiabada/authserver/internal/accountvalidation"
	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/inputvalidation"
)

// groupAttributesDatabase is what the group attribute endpoints need: the group, the attributes
// hanging off it, the administrators' lock, and a transaction.
// It embeds what the administrative policy reads to judge whether the group is an administrator.
type groupAttributesDatabase interface {
	administrativeGroupPolicyDatabase
	AcquireManagePermissionRow(ctx context.Context, tx *sql.Tx) (int64, error)
	CreateGroupAttribute(ctx context.Context, tx *sql.Tx, groupAttribute *record.GroupAttribute) error
	DeleteGroupAttribute(ctx context.Context, tx *sql.Tx, groupAttributeID int64) error
	GetGroupAttributeByID(ctx context.Context, tx *sql.Tx, groupAttributeID int64) (*record.GroupAttribute, error)
	GetGroupAttributesByGroupID(ctx context.Context, tx *sql.Tx, groupID int64) ([]record.GroupAttribute, error)
	GetGroupByID(ctx context.Context, tx *sql.Tx, groupID int64) (*record.Group, error)
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
	UpdateGroupAttribute(ctx context.Context, tx *sql.Tx, groupAttribute *record.GroupAttribute) error
}

func HandleGroupAttributesGet(
	database groupAttributesDatabase,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		idStr := r.PathValue("id")
		if idStr == "" {
			writeJSONError(w, "Group ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid group ID", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		// Verify group exists
		group, err := database.GetGroupByID(r.Context(), nil, id)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting group by ID for attributes"), "group_id", id)
			return
		}
		if group == nil {
			writeJSONError(w, "Group not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		// Get group attributes
		attributes, err := database.GetGroupAttributesByGroupID(r.Context(), nil, id)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting group attributes by group ID"), "group_id", id)
			return
		}

		response := api.GetGroupAttributesResponse{
			Attributes: apimapping.ToGroupAttributeResponses(attributes),
		}

		// Ensure we never return a nil slice
		if response.Attributes == nil {
			response.Attributes = []api.GroupAttributeResponse{}
		}

		writeJSON(w, r, http.StatusOK, response)
	}
}

func HandleGroupAttributeGet(
	database groupAttributesDatabase,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		idStr := r.PathValue("id")
		if idStr == "" {
			writeJSONError(w, "Group attribute ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid group attribute ID", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		if id < 0 {
			writeJSONError(w, "Group attribute not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		// Get group attribute
		attribute, err := database.GetGroupAttributeByID(r.Context(), nil, id)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting group attribute by ID"), "attribute_id", id)
			return
		}
		if attribute == nil {
			writeJSONError(w, "Group attribute not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		response := api.GetGroupAttributeResponse{
			Attribute: *apimapping.ToGroupAttributeResponse(attribute),
		}

		writeJSON(w, r, http.StatusOK, response)
	}
}

func HandleGroupAttributeCreatePost(
	database groupAttributesDatabase,
	identifierValidator *inputvalidation.IdentifierValidator,
	auditLogger AuditLogger,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		var createReq api.CreateGroupAttributeRequest
		err := json.NewDecoder(r.Body).Decode(&createReq)
		if err != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}

		// Validate required fields
		if createReq.Key == "" {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeAttributeKeyRequired, nil))
			return
		}

		// The group's id rides in the body, so this is no malformed target: it is translated like
		// the other fields' refusals (#559 decision 1).
		if createReq.GroupID <= 0 {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeGroupAttributeGroupIDRequired, nil))
			return
		}

		// Validate key format
		err = identifierValidator.Validate(createReq.Key, false)
		if err != nil {
			writeValidationError(w, r, err)
			return
		}

		// Validate value length
		const maxLengthAttrValue = 250
		if inputvalidation.TextLength(createReq.Value) > maxLengthAttrValue {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeAttributeValueTooLong, map[string]any{"max": maxLengthAttrValue}))
			return
		}

		if validateNoAngleBracketsErr := accountvalidation.ValidateNoAngleBrackets(createReq.Value, i18n.ErrCodeAttributeValueAngleBrackets); validateNoAngleBracketsErr != nil {
			writeValidationError(w, r, validateNoAngleBracketsErr)
			return
		}

		// Verify group exists
		group, err := database.GetGroupByID(r.Context(), nil, createReq.GroupID)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}
		if group == nil {
			writeJSONError(w, "Group not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		// Only authserver:manage writes to an administrative group (#402 decision 1). Re-checked
		// inside the transaction under the administrators' lock (#1135 decisions 2-4).
		if !groupTargetCeilingAllows(w, r, database, auditLogger, group.ID) {
			return
		}
		holdsManage := callerHoldsManage(r)

		var createdAttribute *record.GroupAttribute
		err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			createdAttribute = nil
			if _, lockErr := database.AcquireManagePermissionRow(r.Context(), tx); lockErr != nil {
				return errs.Wrap(lockErr, "unable to take the administrators' lock")
			}
			if !holdsManage {
				if ceilingErr := checkGroupTargetCeilingTx(r.Context(), database, tx, group.ID); ceilingErr != nil {
					return ceilingErr
				}
			}

			groupAttribute := &record.GroupAttribute{
				Key:                  createReq.Key,
				Value:                createReq.Value,
				IncludeInIDToken:     createReq.IncludeInIDToken,
				IncludeInAccessToken: createReq.IncludeInAccessToken,
				GroupID:              createReq.GroupID,
			}
			if writeErr := database.CreateGroupAttribute(r.Context(), tx, groupAttribute); writeErr != nil {
				return errs.Wrap(writeErr, "database error creating group attribute")
			}
			createdAttribute = groupAttribute
			return nil
		})
		if handleAdministratorChangeRefused(w, r, auditLogger, err) {
			return
		}
		if err != nil {
			writeInternalServerError(w, r, err, "group_id", createReq.GroupID, "key", createReq.Key)
			return
		}

		// Audit log
		auditLogger.Log(r.Context(), audit.EventAddedGroupAttribute, map[string]interface{}{
			"group_attribute_id": createdAttribute.ID,
			"group_id":           group.ID,
			"group_identifier":   group.GroupIdentifier,
			"logged_in_user":     callerSubject(r),
		})

		// Return created attribute
		response := api.CreateGroupAttributeResponse{
			Attribute: *apimapping.ToGroupAttributeResponse(createdAttribute),
		}

		writeJSON(w, r, http.StatusCreated, response)
	}
}

func HandleGroupAttributeUpdatePut(
	database groupAttributesDatabase,
	identifierValidator *inputvalidation.IdentifierValidator,
	auditLogger AuditLogger,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		idStr := r.PathValue("id")
		if idStr == "" {
			writeJSONError(w, "Group attribute ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid group attribute ID", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		if id < 0 {
			writeJSONError(w, "Group attribute not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		// Get existing attribute
		attribute, err := database.GetGroupAttributeByID(r.Context(), nil, id)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting group attribute by ID"), "attribute_id", id)
			return
		}
		if attribute == nil {
			writeJSONError(w, "Group attribute not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		var updateReq api.UpdateGroupAttributeRequest
		if _, ok := decodePutBody(w, r, &updateReq, putDecodeOptions{
			missingRefusals: map[string]putFieldRefusal{
				"key": localizedRequiredField(i18n.ErrCodeAttributeKeyRequired, "key"),
			},
		}); !ok {
			return
		}

		// Validate required fields
		if updateReq.Key == "" {
			writeValidationError(w, r, refusalAt(i18n.NewLocalizedError(i18n.ErrCodeAttributeKeyRequired, nil), "key"))
			return
		}

		// Validate key format
		err = identifierValidator.Validate(updateReq.Key, false)
		if err != nil {
			writeValidationError(w, r, err)
			return
		}

		// Validate value length
		const maxLengthAttrValue = 250
		if inputvalidation.TextLength(updateReq.Value) > maxLengthAttrValue {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeAttributeValueTooLong, map[string]any{"max": maxLengthAttrValue}))
			return
		}

		if validateNoAngleBracketsErr := accountvalidation.ValidateNoAngleBrackets(updateReq.Value, i18n.ErrCodeAttributeValueAngleBrackets); validateNoAngleBracketsErr != nil {
			writeValidationError(w, r, validateNoAngleBracketsErr)
			return
		}

		// Only authserver:manage writes to an administrative group (#402 decision 1). Re-checked
		// inside the transaction under the administrators' lock by the owning group's ID (#1135 decisions 2-4).
		if !groupTargetCeilingAllows(w, r, database, auditLogger, attribute.GroupID) {
			return
		}
		holdsManage := callerHoldsManage(r)

		var savedAttribute *record.GroupAttribute
		var groupIdentifier string
		err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			savedAttribute = nil
			groupIdentifier = ""
			if _, lockErr := database.AcquireManagePermissionRow(r.Context(), tx); lockErr != nil {
				return errs.Wrap(lockErr, "unable to take the administrators' lock")
			}
			if !holdsManage {
				if ceilingErr := checkGroupTargetCeilingTx(r.Context(), database, tx, attribute.GroupID); ceilingErr != nil {
					return ceilingErr
				}
			}

			// Get group for audit log
			group, readErr := database.GetGroupByID(r.Context(), tx, attribute.GroupID)
			if readErr != nil {
				return readErr
			}

			updated := *attribute
			updated.Key = updateReq.Key
			updated.Value = updateReq.Value
			updated.IncludeInIDToken = updateReq.IncludeInIDToken
			updated.IncludeInAccessToken = updateReq.IncludeInAccessToken
			if writeErr := database.UpdateGroupAttribute(r.Context(), tx, &updated); writeErr != nil {
				return errs.Wrap(writeErr, "database error updating group attribute")
			}
			savedAttribute = &updated
			if group != nil {
				groupIdentifier = group.GroupIdentifier
			}
			return nil
		})
		if handleAdministratorChangeRefused(w, r, auditLogger, err) {
			return
		}
		if err != nil {
			writeInternalServerError(w, r, err, "attribute_id", attribute.ID, "group_id", attribute.GroupID, "key", updateReq.Key)
			return
		}

		// Audit log
		auditLogger.Log(r.Context(), audit.EventUpdatedGroupAttribute, map[string]interface{}{
			"group_attribute_id": savedAttribute.ID,
			"group_id":           savedAttribute.GroupID,
			"group_identifier":   groupIdentifier,
			"logged_in_user":     callerSubject(r),
		})

		// Return updated attribute
		response := api.UpdateGroupAttributeResponse{
			Attribute: *apimapping.ToGroupAttributeResponse(savedAttribute),
		}

		writeJSON(w, r, http.StatusOK, response)
	}
}

func HandleGroupAttributeDelete(
	database groupAttributesDatabase,
	auditLogger AuditLogger,
) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {

		idStr := r.PathValue("id")
		if idStr == "" {
			writeJSONError(w, "Group attribute ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid group attribute ID", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		if id < 0 {
			writeJSONError(w, "Group attribute not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		// Get existing attribute for audit log
		attribute, err := database.GetGroupAttributeByID(r.Context(), nil, id)
		if err != nil {
			writeInternalServerError(w, r, errs.Wrap(err, "database error getting group attribute by ID"), "attribute_id", id)
			return
		}
		if attribute == nil {
			writeJSONError(w, "Group attribute not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		// Only authserver:manage writes to an administrative group (#402 decision 1). Re-checked
		// inside the transaction under the administrators' lock by the owning group's ID (#1135 decisions 2-4).
		if !groupTargetCeilingAllows(w, r, database, auditLogger, attribute.GroupID) {
			return
		}
		holdsManage := callerHoldsManage(r)

		var groupIdentifier string
		err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			groupIdentifier = ""
			if _, lockErr := database.AcquireManagePermissionRow(r.Context(), tx); lockErr != nil {
				return errs.Wrap(lockErr, "unable to take the administrators' lock")
			}
			if !holdsManage {
				if ceilingErr := checkGroupTargetCeilingTx(r.Context(), database, tx, attribute.GroupID); ceilingErr != nil {
					return ceilingErr
				}
			}

			// Get group for audit log
			group, readErr := database.GetGroupByID(r.Context(), tx, attribute.GroupID)
			if readErr != nil {
				return readErr
			}

			if deleteErr := database.DeleteGroupAttribute(r.Context(), tx, id); deleteErr != nil {
				return errs.Wrap(deleteErr, "database error deleting group attribute")
			}
			if group != nil {
				groupIdentifier = group.GroupIdentifier
			}
			return nil
		})
		if handleAdministratorChangeRefused(w, r, auditLogger, err) {
			return
		}
		if err != nil {
			writeInternalServerError(w, r, err, "attribute_id", id, "group_id", attribute.GroupID, "key", attribute.Key)
			return
		}

		// Audit log
		auditLogger.Log(r.Context(), audit.EventDeleteGroupAttribute, map[string]interface{}{
			"group_attribute_id": id,
			"group_id":           attribute.GroupID,
			"group_identifier":   groupIdentifier,
			"logged_in_user":     callerSubject(r),
		})

		// Return success response
		response := api.SuccessResponse{
			Success: true,
		}

		writeJSON(w, r, http.StatusOK, response)
	}
}
