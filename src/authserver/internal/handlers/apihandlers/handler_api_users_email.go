package apihandlers

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/leodip/goiabada/authserver/internal/accountnotice"
	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/middleware"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/identity"
)

// usersEmailDatabase is what the administrator's user email endpoint needs: the user row, and
// the narrow write of its address.
// It embeds what the administrative policy reads to judge whether the user is an administrator.
type usersEmailDatabase interface {
	GetSettingsByIDForShare(context.Context, *sql.Tx, int64) (*record.Settings, error)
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
	auditLogger AuditLogger, notifier AccountNotifier,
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
		obj, ok := decodePutBody(w, r, &req)
		if !ok {
			return
		}
		if !req.Remove {
			if !requirePutField(w, r, obj, "email", putKindString, localizedRequiredField(i18n.ErrCodeEmailRequired, "email")) {
				return
			}
			if !requirePutField(w, r, obj, "emailVerified", putKindBool, nil) {
				return
			}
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

		if req.Remove {
			if email != "" || req.EmailVerified {
				writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeRemoveEmailConflicts, nil))
				return
			}
		} else {
			err = emailValidator.ValidateEmailChange(r.Context(), email, user.Subject)
			if err != nil {
				writeValidationError(w, r, err)
				return
			}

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

		var prior *record.User
		err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			if !holdsManage || verifyTarget {
				if _, lockErr := database.AcquireManagePermissionRow(r.Context(), tx); lockErr != nil {
					return errs.Wrap(lockErr, "unable to take the administrators' lock")
				}
			}
			locked, lockErr := database.GetUserByIDForUpdate(r.Context(), tx, userID)
			if lockErr != nil {
				return lockErr
			}
			if locked == nil {
				return errAccountGone
			}
			if !holdsManage || verifyTarget {
				if ceilingErr := checkUserTargetCeilingTx(r.Context(), database, tx, userID); ceilingErr != nil {
					return ceilingErr
				}
			}
			settings, readErr := database.GetSettingsByIDForShare(r.Context(), tx, 1)
			if readErr != nil {
				return readErr
			}
			if settings == nil {
				return errs.New("missing identifier settings")
			}
			p := settings.Identity()
			if req.Remove {
				// An already disabled account may retain just its permanent
				// subject while the site prepares for no email collection.
				switch {
				case p.Collection == identity.None:
					return i18n.NewLocalizedError(i18n.ErrCodeEmailCollectionDisabled, nil)
				case p.Collection == identity.Required:
					return i18n.NewLocalizedError(i18n.ErrCodeEmailRequiredToRemove, nil)
				case p.Collection != identity.Optional:
					return i18n.NewLocalizedError(i18n.ErrCodeIdentifierPolicyNotMet, nil)
				case locked.Username == "" && (locked.Enabled || p.Mode != identity.Username):
					return i18n.NewLocalizedError(i18n.ErrCodeEmailRemovalRequiresUsername, nil)
				}
			} else if p.Collection == identity.None {
				return i18n.NewLocalizedError(i18n.ErrCodeEmailCollectionDisabled, nil)
			}
			prior = locked
			updated := *locked
			updated.ApplyEmailAddress(email, req.EmailVerified)
			user = &updated
			return database.SetUserEmail(r.Context(), tx, user)
		})
		var localizedErr *i18n.LocalizedError
		if errors.As(err, &localizedErr) {
			writeValidationError(w, r, localizedErr)
			return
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

		if req.Remove && prior.Email != "" {
			defer notifier.Send(r, accountnotice.EmailAddressChanged, accountnotice.To(prior))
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
