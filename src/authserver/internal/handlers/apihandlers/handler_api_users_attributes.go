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
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/inputvalidation"
)

// usersAttributesDatabase is what the user attribute endpoints need: the user, the attributes
// hanging off it, the administrators' lock, and a transaction.
// It embeds what the administrative policy reads to judge whether the user is an administrator.
type usersAttributesDatabase interface {
	userTargetPolicyDatabase
	AcquireManagePermissionRow(ctx context.Context, tx *sql.Tx) (int64, error)
	CreateUserAttribute(ctx context.Context, tx *sql.Tx, userAttribute *record.UserAttribute) error
	DeleteUserAttribute(ctx context.Context, tx *sql.Tx, userAttributeID int64) error
	GetUserAttributeByID(ctx context.Context, tx *sql.Tx, userAttributeID int64) (*record.UserAttribute, error)
	GetUserAttributesByUserID(ctx context.Context, tx *sql.Tx, userID int64) ([]record.UserAttribute, error)
	GetUserByID(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
	UpdateUserAttribute(ctx context.Context, tx *sql.Tx, userAttribute *record.UserAttribute) error
}

// HandleUserAttributesGet - GET /api/v1/admin/users/{id}/attributes
func HandleUserAttributesGet(
	database usersAttributesDatabase,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Authentication and authorization handled by middleware

		// Get user ID from URL parameter
		userIDStr := r.PathValue("id")
		if userIDStr == "" {
			writeJSONError(w, "User ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		userID, err := strconv.ParseInt(userIDStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid user ID", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		// Check if user exists
		user, err := database.GetUserByID(r.Context(), nil, userID)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}
		if user == nil {
			writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		// Get user attributes
		attributes, err := database.GetUserAttributesByUserID(r.Context(), nil, userID)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}

		// Create response
		response := api.GetUserAttributesResponse{
			Attributes: apimapping.ToUserAttributeResponses(attributes),
		}

		// Set content type and encode response
		writeJSON(w, r, http.StatusOK, response)
	}
}

// HandleUserAttributeGet - GET /api/v1/admin/user-attributes/{id}
func HandleUserAttributeGet(
	database usersAttributesDatabase,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Authentication and authorization handled by middleware

		// Get attribute ID from URL parameter
		attributeIDStr := r.PathValue("id")
		if attributeIDStr == "" {
			writeJSONError(w, "Attribute ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		attributeID, err := strconv.ParseInt(attributeIDStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid attribute ID", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		// Get user attribute from database
		attribute, err := database.GetUserAttributeByID(r.Context(), nil, attributeID)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}
		if attribute == nil {
			writeJSONError(w, "Attribute not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		// Create response
		response := api.GetUserAttributeResponse{
			Attribute: *apimapping.ToUserAttributeResponse(attribute),
		}

		// Set content type and encode response
		writeJSON(w, r, http.StatusOK, response)
	}
}

// HandleUserAttributeCreatePost - POST /api/v1/admin/user-attributes
func HandleUserAttributeCreatePost(
	database usersAttributesDatabase,
	identifierValidator *inputvalidation.IdentifierValidator,
	auditLogger AuditLogger,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Authentication and authorization handled by middleware

		// Decode the request body
		var req api.CreateUserAttributeRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}

		// Validate required fields
		if req.Key == "" {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeAttributeKeyRequired, nil))
			return
		}

		// Validate user exists
		user, err := database.GetUserByID(r.Context(), nil, req.UserID)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}
		if user == nil {
			writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		// Validate attribute key
		err = identifierValidator.Validate(req.Key, false)
		if err != nil {
			writeValidationError(w, r, err)
			return
		}

		// Validate attribute value length
		const maxLengthAttrValue = 250
		if inputvalidation.TextLength(req.Value) > maxLengthAttrValue {
			writeLocalizedError(w, r, i18n.NewLocalizedError(i18n.ErrCodeAttributeValueTooLong, map[string]any{"max": maxLengthAttrValue}), "VALUE_TOO_LONG", http.StatusBadRequest)
			return
		}

		if validateNoAngleBracketsErr := accountvalidation.ValidateNoAngleBrackets(req.Value, i18n.ErrCodeAttributeValueAngleBrackets); validateNoAngleBracketsErr != nil {
			writeValidationError(w, r, validateNoAngleBracketsErr)
			return
		}

		// Only authserver:manage writes to an administrator (#402 decision 1). Re-checked inside
		// the transaction under the administrators' lock (#1135 decisions 2-4).
		if !userTargetCeilingAllows(w, r, database, auditLogger, user.ID) {
			return
		}
		holdsManage := callerHoldsManage(r)

		var createdAttribute *record.UserAttribute
		err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			createdAttribute = nil
			if _, lockErr := database.AcquireManagePermissionRow(r.Context(), tx); lockErr != nil {
				return errs.Wrap(lockErr, "unable to take the administrators' lock")
			}
			if !holdsManage {
				if ceilingErr := checkUserTargetCeilingTx(r.Context(), database, tx, user.ID); ceilingErr != nil {
					return ceilingErr
				}
			}

			userAttribute := &record.UserAttribute{
				Key:                  req.Key,
				Value:                req.Value,
				IncludeInAccessToken: req.IncludeInAccessToken,
				IncludeInIDToken:     req.IncludeInIDToken,
				UserID:               user.ID,
			}
			if writeErr := database.CreateUserAttribute(r.Context(), tx, userAttribute); writeErr != nil {
				return writeErr
			}
			createdAttribute = userAttribute
			return nil
		})
		if handleAdministratorChangeRefused(w, r, auditLogger, err) {
			return
		}
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}

		// Get logged in user from access token
		jwtToken, ok := reqctx.ValidatedTokenFrom(r.Context())
		var loggedInUser string
		if ok {
			loggedInUser = jwtToken.StringClaim("sub")
		}

		// Log audit event
		auditLogger.Log(r.Context(), audit.EventAddedUserAttribute, map[string]interface{}{
			"user_id":           user.ID,
			"user_attribute_id": createdAttribute.ID,
			"logged_in_user":    loggedInUser,
		})

		// Create response
		response := api.CreateUserAttributeResponse{
			Attribute: *apimapping.ToUserAttributeResponse(createdAttribute),
		}

		// Set content type and encode response
		writeJSON(w, r, http.StatusCreated, response)
	}
}

// HandleUserAttributeUpdatePut - PUT /api/v1/admin/user-attributes/{id}
func HandleUserAttributeUpdatePut(
	database usersAttributesDatabase,
	identifierValidator *inputvalidation.IdentifierValidator,
	auditLogger AuditLogger,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Authentication and authorization handled by middleware

		// Get attribute ID from URL parameter
		attributeIDStr := r.PathValue("id")
		if attributeIDStr == "" {
			writeJSONError(w, "Attribute ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		attributeID, err := strconv.ParseInt(attributeIDStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid attribute ID", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		// Decode the request body
		var req api.UpdateUserAttributeRequest
		if _, ok := decodePutBody(w, r, &req, putDecodeOptions{
			missingRefusals: map[string]putFieldRefusal{
				"key": localizedRequiredField(i18n.ErrCodeAttributeKeyRequired, "key"),
			},
		}); !ok {
			return
		}

		// Get existing attribute
		attribute, err := database.GetUserAttributeByID(r.Context(), nil, attributeID)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}
		if attribute == nil {
			writeJSONError(w, "Attribute not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		// Validate required fields
		if req.Key == "" {
			writeValidationError(w, r, refusalAt(i18n.NewLocalizedError(i18n.ErrCodeAttributeKeyRequired, nil), "key"))
			return
		}

		// Validate attribute key
		err = identifierValidator.Validate(req.Key, false)
		if err != nil {
			writeValidationError(w, r, err)
			return
		}

		// Validate attribute value length
		const maxLengthAttrValue = 250
		if inputvalidation.TextLength(req.Value) > maxLengthAttrValue {
			writeLocalizedError(w, r, i18n.NewLocalizedError(i18n.ErrCodeAttributeValueTooLong, map[string]any{"max": maxLengthAttrValue}), "VALUE_TOO_LONG", http.StatusBadRequest)
			return
		}

		if validateNoAngleBracketsErr := accountvalidation.ValidateNoAngleBrackets(req.Value, i18n.ErrCodeAttributeValueAngleBrackets); validateNoAngleBracketsErr != nil {
			writeValidationError(w, r, validateNoAngleBracketsErr)
			return
		}

		// Only authserver:manage writes to an administrator (#402 decision 1). Re-checked inside
		// the transaction under the administrators' lock by the owning user's ID (#1135 decisions 2-4).
		if !userTargetCeilingAllows(w, r, database, auditLogger, attribute.UserID) {
			return
		}
		holdsManage := callerHoldsManage(r)

		var savedAttribute *record.UserAttribute
		err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			savedAttribute = nil
			if _, lockErr := database.AcquireManagePermissionRow(r.Context(), tx); lockErr != nil {
				return errs.Wrap(lockErr, "unable to take the administrators' lock")
			}
			if !holdsManage {
				if ceilingErr := checkUserTargetCeilingTx(r.Context(), database, tx, attribute.UserID); ceilingErr != nil {
					return ceilingErr
				}
			}

			updated := *attribute
			updated.Key = req.Key
			updated.Value = req.Value
			updated.IncludeInAccessToken = req.IncludeInAccessToken
			updated.IncludeInIDToken = req.IncludeInIDToken

			if writeErr := database.UpdateUserAttribute(r.Context(), tx, &updated); writeErr != nil {
				return writeErr
			}
			savedAttribute = &updated
			return nil
		})
		if handleAdministratorChangeRefused(w, r, auditLogger, err) {
			return
		}
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}

		// Get logged in user from access token
		jwtToken, ok := reqctx.ValidatedTokenFrom(r.Context())
		var loggedInUser string
		if ok {
			loggedInUser = jwtToken.StringClaim("sub")
		}

		// Log audit event
		auditLogger.Log(r.Context(), audit.EventUpdatedUserAttribute, map[string]interface{}{
			"user_id":           savedAttribute.UserID,
			"user_attribute_id": savedAttribute.ID,
			"logged_in_user":    loggedInUser,
		})

		// Create response
		response := api.GetUserAttributeResponse{
			Attribute: *apimapping.ToUserAttributeResponse(savedAttribute),
		}

		// Set content type and encode response
		writeJSON(w, r, http.StatusOK, response)
	}
}

// HandleUserAttributeDelete - DELETE /api/v1/admin/user-attributes/{id}
func HandleUserAttributeDelete(
	database usersAttributesDatabase,
	auditLogger AuditLogger,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Authentication and authorization handled by middleware

		// Get attribute ID from URL parameter
		attributeIDStr := r.PathValue("id")
		if attributeIDStr == "" {
			writeJSONError(w, "Attribute ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		attributeID, err := strconv.ParseInt(attributeIDStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid attribute ID", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		// Check if attribute exists before deleting
		attribute, err := database.GetUserAttributeByID(r.Context(), nil, attributeID)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}
		if attribute == nil {
			writeJSONError(w, "Attribute not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		// Only authserver:manage writes to an administrator (#402 decision 1). Re-checked inside
		// the transaction under the administrators' lock by the owning user's ID (#1135 decisions 2-4).
		if !userTargetCeilingAllows(w, r, database, auditLogger, attribute.UserID) {
			return
		}
		holdsManage := callerHoldsManage(r)

		err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			if _, lockErr := database.AcquireManagePermissionRow(r.Context(), tx); lockErr != nil {
				return errs.Wrap(lockErr, "unable to take the administrators' lock")
			}
			if !holdsManage {
				if ceilingErr := checkUserTargetCeilingTx(r.Context(), database, tx, attribute.UserID); ceilingErr != nil {
					return ceilingErr
				}
			}
			return database.DeleteUserAttribute(r.Context(), tx, attributeID)
		})
		if handleAdministratorChangeRefused(w, r, auditLogger, err) {
			return
		}
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}

		// Get logged in user from access token
		jwtToken, ok := reqctx.ValidatedTokenFrom(r.Context())
		var loggedInUser string
		if ok {
			loggedInUser = jwtToken.StringClaim("sub")
		}

		// Log audit event
		auditLogger.Log(r.Context(), audit.EventDeleteUserAttribute, map[string]interface{}{
			"user_id":           attribute.UserID,
			"user_attribute_id": attributeID,
			"logged_in_user":    loggedInUser,
		})

		// Create response
		response := api.SuccessResponse{
			Success: true,
		}

		// Set content type and encode response
		writeJSON(w, r, http.StatusOK, response)
	}
}
