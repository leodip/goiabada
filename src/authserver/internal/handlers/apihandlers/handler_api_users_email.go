package apihandlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/middleware"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
)

// usersEmailDatabase is what the administrator's user email endpoint needs: the user row, and
// the narrow write of its address.
// It embeds what the administrative policy reads to judge whether the user is an administrator.
type usersEmailDatabase interface {
	userTargetPolicyDatabase
	AcquireManagePermissionRow(ctx context.Context, tx *sql.Tx) (int64, error)
	GetUserByID(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	GetUserByIDForUpdate(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
	SetUserEmail(ctx context.Context, tx *sql.Tx, user *record.User) error
}

// usersEmailValidator is the administrator's update check: the address rules, and that no other
// account holds the address.
type usersEmailValidator interface {
	ValidateEmailChange(ctx context.Context, email string, subject string) error
}

// HandleUserEmailPut - PUT /api/v1/admin/users/{id}/email
func HandleUserEmailPut(
	database usersEmailDatabase,
	emailValidator usersEmailValidator,
	auditLogger AuditLogger,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Authentication and authorization handled by middleware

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

		if refuseSelfCredentialChange(w, r, userID) {
			return
		}

		// Parse request body
		var req api.UpdateUserEmailRequest
		if decodeErr := json.NewDecoder(r.Body).Decode(&req); decodeErr != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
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

		// Validate email data
		email := strings.ToLower(strings.TrimSpace(req.Email))

		err = emailValidator.ValidateEmailChange(r.Context(), email, user.Subject)
		if err != nil {
			writeValidationError(w, r, err)
			return
		}

		// Only authserver:manage writes to an administrator (#402 decision 1). Re-checked inside
		// the transaction under the administrators' lock (#1116 decision 15).
		if !userTargetCeilingAllows(w, r, database, auditLogger, user.ID) {
			return
		}
		holdsManage := callerHoldsManage(r)
		// A verified address is a recovery channel. Check the target under the
		// administrators' lock whenever changing an administrator would need proof.
		verifyTarget := holdsManage && middleware.AdminVerificationDue(r, time.Now())

		// The address group alone, never the row as read: writing that back would undo a disable, a
		// password change or an OTP change made while this request was in flight (#471). The write
		// also clears any pending email change and verification code, and any reset code when the
		// address changes (#947 decision 3).
		user.Email = email
		user.EmailVerified = req.EmailVerified
		user.PendingEmail = sql.NullString{}
		user.EmailVerificationCodeEncrypted = nil
		user.EmailVerificationCodeIssuedAt = sql.NullTime{Valid: false}
		user.ForgotPasswordCodeEncrypted = nil
		user.ForgotPasswordCodeIssuedAt = sql.NullTime{Valid: false}
		user.ForgotPasswordCodeHash = ""

		if holdsManage && !verifyTarget {
			err = database.SetUserEmail(r.Context(), nil, user)
		} else {
			err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
				if _, lockErr := database.AcquireManagePermissionRow(r.Context(), tx); lockErr != nil {
					return errs.Wrap(lockErr, "unable to take the administrators' lock")
				}
				locked, lockedErr := database.GetUserByIDForUpdate(r.Context(), tx, user.ID)
				if lockedErr != nil {
					return errs.Wrap(lockedErr, "unable to read the user under its lock")
				}
				if locked == nil {
					return errAccountGone
				}
				if ceilingErr := checkUserTargetCeilingTx(r.Context(), database, tx, user.ID); ceilingErr != nil {
					return ceilingErr
				}
				return database.SetUserEmail(r.Context(), tx, user)
			})
		}
		if handleCredentialChangeRefused(w, r, auditLogger, verifyTarget, err) {
			return
		}
		if errors.Is(err, errAccountGone) {
			writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
			return
		}
		if err != nil {
			writeEmailTakenOrInternalServerError(w, r, err)
			return
		}

		// Get logged in user from access token
		jwtToken, ok := reqctx.ValidatedTokenFrom(r.Context())
		var loggedInUser string
		if ok {
			loggedInUser = jwtToken.StringClaim("sub")
		}

		// Log audit event
		auditLogger.Log(r.Context(), audit.EventUpdatedUserEmail, map[string]interface{}{
			"user_id":        user.ID,
			"logged_in_user": loggedInUser,
		})

		// Create response
		response := api.UpdateUserResponse{
			User: *apimapping.ToUserResponse(user),
		}

		// Set content type and encode response
		writeJSON(w, r, http.StatusOK, response)
	}
}
