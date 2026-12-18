package apihandlers

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/encryption"
	"github.com/leodip/goiabada/authserver/internal/errcode"
	"github.com/leodip/goiabada/authserver/internal/middleware"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/hashutil"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/identity"
)

// errEmailVerificationAccountChanged signals that the account disappeared or changed its email
// address between the preflight read and the transactional issuance write.
var errEmailVerificationAccountChanged = errors.New("the account changed before the verification code could be issued")

// userEmailVerificationCodeDatabase is what the user email verification code endpoint needs: the
// user row, the administrators' lock, a transaction, and the conditional write that stamps the
// code on it. It embeds what the administrative policy reads to judge whether the user is an
// administrator.
type userEmailVerificationCodeDatabase interface {
	userTargetPolicyDatabase
	AcquireManagePermissionRow(ctx context.Context, tx *sql.Tx) (int64, error)
	GetUserByID(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	GetUserByIDForUpdate(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
	TryIssueEmailVerificationCode(ctx context.Context, tx *sql.Tx, userID int64, email string, codeEncrypted []byte,
		issuedAt time.Time) (bool, error)
}

// HandleUserEmailVerificationCodePost - POST /api/v1/admin/users/{id}/email/verification-code
func HandleUserEmailVerificationCodePost(
	database userEmailVerificationCodeDatabase,
	auditLogger AuditLogger,
	dataCipher *encryption.DataCipher,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Authentication and authorization handled by middleware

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

		if refuseSelfCredentialChange(w, r, userID) {
			return
		}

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
		// the transaction under the administrators' lock (#1135 decisions 2-5).
		if !userTargetCeilingAllows(w, r, database, auditLogger, user.ID) {
			return
		}
		if settings, ok := reqctx.SettingsFrom(r.Context()); ok && settings.Identity().Collection == identity.None {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeEmailCollectionDisabled, nil))
			return
		}
		if user.Email == "" {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeEmailNotSet, nil))
			return
		}
		holdsManage := callerHoldsManage(r)
		// Issuing a code clears both verification and any pending email change.
		verifyTarget := holdsManage && middleware.AdminVerificationDue(r, time.Now())

		verificationCode := generateEmailVerificationCode()
		encrypted, err := dataCipher.Encrypt(verificationCode)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}

		// The response and the audit record name the address the code was issued for, so the code is
		// stored only while the account still holds the address read above. Writing back the row as
		// read also undid a disable, a password change or an OTP change made in between (#471).
		var issuedAt time.Time
		err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			issuedAt = time.Time{}
			if _, lockErr := database.AcquireManagePermissionRow(r.Context(), tx); lockErr != nil {
				return errs.Wrap(lockErr, "unable to take the administrators' lock")
			}
			locked, lockedErr := database.GetUserByIDForUpdate(r.Context(), tx, user.ID)
			if lockedErr != nil {
				return errs.Wrap(lockedErr, "unable to read the user under its lock")
			}
			if locked == nil {
				return errEmailVerificationAccountChanged
			}
			if !holdsManage || verifyTarget {
				if ceilingErr := checkUserTargetCeilingTx(r.Context(), database, tx, user.ID); ceilingErr != nil {
					return ceilingErr
				}
			}
			attemptIssuedAt := time.Now().UTC()
			stored, writeErr := database.TryIssueEmailVerificationCode(r.Context(), tx, user.ID, user.Email, encrypted, attemptIssuedAt)
			if writeErr != nil {
				return writeErr
			}
			if !stored {
				return errEmailVerificationAccountChanged
			}
			issuedAt = attemptIssuedAt
			return nil
		})
		if handleCredentialChangeRefused(w, r, auditLogger, verifyTarget, err) {
			return
		}
		if errors.Is(err, errEmailVerificationAccountChanged) {
			writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.EmailVerificationAccountChanged, nil), "CONCURRENT_UPDATE", http.StatusConflict)
			return
		}
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}

		jwtToken, ok := reqctx.ValidatedTokenFrom(r.Context())
		var loggedInUser string
		if ok {
			loggedInUser = jwtToken.StringClaim("sub")
		}

		auditLogger.Log(r.Context(), audit.EventGeneratedEmailVerificationCode, map[string]interface{}{
			"user_id":        user.ID,
			"email_digest":   hashutil.HashString(user.Email),
			"logged_in_user": loggedInUser,
		})

		expiresAt := issuedAt.Add(emailVerificationCodeLifetime)
		response := api.GenerateUserEmailVerificationCodeResponse{
			VerificationCode:          verificationCode,
			VerificationCodeExpiresAt: &expiresAt,
			UserID:                    user.ID,
			Email:                     user.Email,
		}

		writeJSON(w, r, http.StatusOK, response)
	}
}
