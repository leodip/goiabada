package apihandlers

import (
	"context"
	"database/sql"
	"net/http"
	"strconv"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/imageupload"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
)

// usersProfilePictureDatabase is what the administrator's user picture endpoints need: the user
// row, the picture attached to it, the administrators' lock, and a transaction.
// It embeds what the administrative policy reads to judge whether the user is an administrator.
type usersProfilePictureDatabase interface {
	userTargetPolicyDatabase
	AcquireManagePermissionRow(ctx context.Context, tx *sql.Tx) (int64, error)
	CreateUserProfilePicture(ctx context.Context, tx *sql.Tx, profilePicture *record.UserProfilePicture) error
	DeleteUserProfilePicture(ctx context.Context, tx *sql.Tx, userID int64) error
	GetUserByID(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	GetUserProfilePictureByUserID(ctx context.Context, tx *sql.Tx, userID int64) (*record.UserProfilePicture, error)
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
	UpdateUserProfilePicture(ctx context.Context, tx *sql.Tx, profilePicture *record.UserProfilePicture) error
	UserHasProfilePicture(ctx context.Context, tx *sql.Tx, userID int64) (bool, error)
}

// HandleUserProfilePicturePost - POST /api/v1/admin/users/{id}/profile-picture
func HandleUserProfilePicturePost(
	database usersProfilePictureDatabase,
	auditLogger AuditLogger,
	baseURL string,
	maxUploadBytes int64,
) http.HandlerFunc {
	rules := imageupload.ProfilePicture(maxUploadBytes)
	return func(w http.ResponseWriter, r *http.Request) {
		// Parse user ID from URL
		idStr := r.PathValue("id")
		if len(idStr) == 0 {
			writeJSONError(w, "User ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		userID, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid user ID", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		// Get user from database
		user, err := database.GetUserByID(r.Context(), nil, userID)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}

		if user == nil {
			writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		data, ok := readUploadedImage(w, r, rules.MaxBytes())
		if !ok {
			return
		}

		result, err := imageupload.Validate(data, rules)
		if err != nil {
			writeValidationError(w, r, err)
			return
		}

		// Only authserver:manage writes to an administrator (#402 decision 1). Re-checked inside
		// the transaction under the administrators' lock (#1135 decisions 2-4).
		if !userTargetCeilingAllows(w, r, database, auditLogger, user.ID) {
			return
		}
		holdsManage := callerHoldsManage(r)

		err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			if _, lockErr := database.AcquireManagePermissionRow(r.Context(), tx); lockErr != nil {
				return errs.Wrap(lockErr, "unable to take the administrators' lock")
			}
			if !holdsManage {
				if ceilingErr := checkUserTargetCeilingTx(r.Context(), database, tx, user.ID); ceilingErr != nil {
					return ceilingErr
				}
			}

			// Decide creation or replacement on the transaction under the administrators' lock.
			existingPicture, readErr := database.GetUserProfilePictureByUserID(r.Context(), tx, user.ID)
			if readErr != nil {
				return readErr
			}

			if existingPicture != nil {
				updated := *existingPicture
				updated.Picture = data
				updated.ContentType = result.ContentType
				return database.UpdateUserProfilePicture(r.Context(), tx, &updated)
			}

			profilePicture := &record.UserProfilePicture{
				UserID:      user.ID,
				Picture:     data,
				ContentType: result.ContentType,
			}
			return database.CreateUserProfilePicture(r.Context(), tx, profilePicture)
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
		auditLogger.Log(r.Context(), audit.EventUpdatedUserProfilePicture, map[string]interface{}{
			"user_id":        user.ID,
			"logged_in_user": loggedInUser,
		})

		response := api.ProfilePictureUploadResponse{
			Success:    true,
			PictureURL: baseURL + "/userinfo/picture/" + user.Subject,
		}

		writeJSON(w, r, http.StatusOK, response)
	}
}

// HandleUserProfilePictureDelete - DELETE /api/v1/admin/users/{id}/profile-picture
func HandleUserProfilePictureDelete(
	database usersProfilePictureDatabase,
	auditLogger AuditLogger,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Parse user ID from URL
		idStr := r.PathValue("id")
		if len(idStr) == 0 {
			writeJSONError(w, "User ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		userID, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid user ID", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		// Get user from database
		user, err := database.GetUserByID(r.Context(), nil, userID)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}

		if user == nil {
			writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		// Only authserver:manage writes to an administrator (#402 decision 1). Re-checked inside
		// the transaction under the administrators' lock (#1135 decisions 2-4).
		if !userTargetCeilingAllows(w, r, database, auditLogger, user.ID) {
			return
		}
		holdsManage := callerHoldsManage(r)

		err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			if _, lockErr := database.AcquireManagePermissionRow(r.Context(), tx); lockErr != nil {
				return errs.Wrap(lockErr, "unable to take the administrators' lock")
			}
			if !holdsManage {
				if ceilingErr := checkUserTargetCeilingTx(r.Context(), database, tx, user.ID); ceilingErr != nil {
					return ceilingErr
				}
			}
			return database.DeleteUserProfilePicture(r.Context(), tx, user.ID)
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
		auditLogger.Log(r.Context(), audit.EventDeletedUserProfilePicture, map[string]interface{}{
			"user_id":        user.ID,
			"logged_in_user": loggedInUser,
		})

		response := api.SuccessResponse{Success: true}

		writeJSON(w, r, http.StatusOK, response)
	}
}

// HandleUserProfilePictureGet - GET /api/v1/admin/users/{id}/profile-picture (check if exists)
func HandleUserProfilePictureGet(
	database usersProfilePictureDatabase,
	baseURL string,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Parse user ID from URL
		idStr := r.PathValue("id")
		if len(idStr) == 0 {
			writeJSONError(w, "User ID is required", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		userID, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeJSONError(w, "Invalid user ID", "VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		// Get user from database
		user, err := database.GetUserByID(r.Context(), nil, userID)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}

		if user == nil {
			writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		// Check if user has profile picture
		hasPicture, err := database.UserHasProfilePicture(r.Context(), nil, userID)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}

		response := api.ProfilePictureInfoResponse{HasPicture: hasPicture}
		if hasPicture {
			response.PictureURL = baseURL + "/userinfo/picture/" + user.Subject
		}

		writeJSON(w, r, http.StatusOK, response)
	}
}
