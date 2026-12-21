package apihandlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/leodip/goiabada/authserver/internal/errcode"

	"github.com/leodip/goiabada/authserver/internal/accountnotice"
	"github.com/leodip/goiabada/authserver/internal/accountvalidation"
	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/backchannel"
	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/emaildelivery"
	"github.com/leodip/goiabada/authserver/internal/emaillinks"
	"github.com/leodip/goiabada/authserver/internal/emailtemplate"
	"github.com/leodip/goiabada/authserver/internal/encryption"
	"github.com/leodip/goiabada/authserver/internal/middleware"
	"github.com/leodip/goiabada/authserver/internal/otpcredential"
	"github.com/leodip/goiabada/authserver/internal/passwordhash"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/revocation"
	"github.com/leodip/goiabada/authserver/internal/usercreation"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/emailaddress"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/hashutil"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/identity"
	"github.com/leodip/goiabada/core/inputvalidation"
	"github.com/leodip/goiabada/core/personname"
	"github.com/leodip/goiabada/core/securerandom"
)

// usersCrudDatabase is what the user endpoints need: the user row, the writes that change it, and
// the transaction they share.
//
// It embeds the account OTP port because disabling a user's OTP runs through
// otpcredential.Remove, and the revocation port because every credential write here revokes what
// the old credential authorized.
// It embeds what the administrative policy reads to judge whether the user is an administrator.
type usersCrudDatabase interface {
	GetUserByUsername(context.Context, *sql.Tx, string) (*record.User, error)
	GetSettingsByIDForShare(context.Context, *sql.Tx, int64) (*record.Settings, error)
	userTargetPolicyDatabase
	userRemovalDatabase
	accountOTPDatabase
	revocation.Database

	DeleteUser(ctx context.Context, tx *sql.Tx, userID int64) error
	GetUserByEmail(ctx context.Context, tx *sql.Tx, email string) (*record.User, error)
	GetUserByID(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	GetUserByIDForUpdate(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	SetUserPasswordHash(ctx context.Context, tx *sql.Tx, userID int64, passwordHash string) error
	TrySetUserEnabled(ctx context.Context, tx *sql.Tx, userID int64, expected bool, desired bool) (bool, error)
}

// HandleUserGet - GET /api/v1/admin/users/{id}
func HandleUserGet(
	database usersCrudDatabase,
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

		callerCan, err := userCallerCan(r, database, user.ID)
		if err != nil {
			writeInternalServerError(w, r, err, "user_id", user.ID)
			return
		}

		// Warn a manager before editing an administrator's credentials. A write
		// always checks again under lock, including after a concurrent promotion.
		if actor, ok := reqctx.ActingUserIDFrom(r.Context()); ok && actor != user.ID && callerHoldsManage(r) && middleware.AdminVerificationDue(r, time.Now()) {
			administrator, _, statusErr := userAdministrativeStatus(r.Context(), database, nil, user.ID)
			if statusErr != nil {
				writeInternalServerError(w, r, statusErr, "user_id", user.ID)
				return
			}
			callerCan.CredentialVerificationRequired = administrator
		}

		response := api.GetUserResponse{
			User:      *apimapping.ToUserResponse(user),
			CallerCan: callerCan,
		}

		// Set content type and encode response
		writeJSON(w, r, http.StatusOK, response)
	}
}

// Administrators change their own sign-in name and credentials on the auth server's
// account pages (which enforce a fresh sign-in), because Tier 2 Account API refuses
// administrator accounts (#1278).
func refuseSelfCredentialChange(w http.ResponseWriter, r *http.Request, userID int64) bool {
	actor, ok := reqctx.ActingUserIDFrom(r.Context())
	if !ok || actor != userID {
		return false
	}
	writeJSONError(w, "Use the auth server's account pages to change your own email, sign-in username, password, two-factor authentication or recovery codes.", "SELF_CHANGE_REQUIRES_ACCOUNT", http.StatusForbidden)
	return true
}

// The locked target check distinguishes administrators from ordinary users.
// A full administrator who owes verification can retry after signing in again.
// Other callers receive the usual permission refusal.
func handleCredentialChangeRefused(w http.ResponseWriter, r *http.Request, auditLogger AuditLogger, verifyTarget bool, err error) bool {
	var refused *errAdministratorChangeRefused
	if verifyTarget && errors.As(err, &refused) {
		middleware.ChallengeAdminVerification(w, r)
		return true
	}
	return handleAdministratorChangeRefused(w, r, auditLogger, err)
}

// HandleUserPasswordPut - PUT /api/v1/admin/users/{id}/password
func HandleUserPasswordPut(
	database usersCrudDatabase,
	passwordValidator PasswordValidator,
	auditLogger AuditLogger,
	notifier AccountNotifier,
	logoutTokens logoutTokenSender,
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

		if refuseSelfCredentialChange(w, r, userID) {
			return
		}

		// Decode the request body
		var req api.UpdateUserPasswordRequest
		if decodeErr := json.NewDecoder(r.Body).Decode(&req); decodeErr != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}

		// Validate required fields
		if req.NewPassword == "" {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeUserNewPasswordRequired, nil))
			return
		}

		// Get existing user
		user, err := database.GetUserByID(r.Context(), nil, userID)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}
		if user == nil {
			writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		// Validate password
		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			writeInternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}
		err = passwordValidator.ValidatePassword(settings.PasswordPolicy, req.NewPassword,
			accountvalidation.AccountWords{Email: user.Email, Username: user.Username, AppName: settings.AppName})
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
		// A manager who still owes selective verification can reset ordinary users.
		// Reuse the target ceiling under lock so concurrent promotion cannot race the reset.
		verifyTarget := holdsManage && middleware.AdminVerificationDue(r, time.Now())

		// Hash password (outside the transaction, #1116 decision 15)
		passwordHash, err := passwordhash.Hash(req.NewPassword)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}

		// The fourth site, unmentioned by the issue (#106 decision 2). An admin setting
		// someone else's password revokes everything with no exceptSid: the admin's own
		// session is unaffected because it belongs to a different user, and the target's
		// sessions are exactly what must go.
		//
		// Narrow write, not a full-row UpdateUser: the model was loaded before validation, so
		// writing every column back would undo a concurrent disable (decision 14).
		//
		// For callers below authserver:manage, the transaction opens with AcquireManagePermissionRow
		// before taking the user's row with GetUserByIDForUpdate (the lock order the deletions and
		// disable share, preserving MySQL's snapshot for the revocation sweep) and re-checks the
		// target ceiling under both locks (#1116 decision 15).
		//
		// The row the write replaces is read first, under its lock, for the notice below: whether
		// the account had a password is decided from it, so a setup link completed while this
		// request waited can't leave the answer stale (#724 decision 6). Assigned on every
		// attempt, since a deadlock reruns the body. A user deleted before the write is answered
		// 404 with nothing written, as the enabled endpoint answers one (#796 decision 3).
		//
		// Every session of the user ends and none is kept, so every app that knew the user is told
		// (#784 decision 3).
		var replaced *record.User
		notice := userWideNotice(settings, user)
		result, err := revocation.RevokeUserAuthStateTx(r.Context(), database, user.ID, "", notice, func(tx *sql.Tx) error {
			if !holdsManage || verifyTarget {
				if _, lockErr := database.AcquireManagePermissionRow(r.Context(), tx); lockErr != nil {
					return errs.Wrap(lockErr, "unable to take the administrators' lock")
				}
			}
			current, readErr := database.GetUserByIDForUpdate(r.Context(), tx, user.ID)
			if readErr != nil {
				return readErr
			}
			replaced = current
			if current == nil {
				return errAccountGone
			}
			if !holdsManage || verifyTarget {
				if ceilingErr := checkUserTargetCeilingTx(r.Context(), database, tx, user.ID); ceilingErr != nil {
					return ceilingErr
				}
			}
			return database.SetUserPasswordHash(r.Context(), tx, user.ID, passwordHash)
		})
		if handleCredentialChangeRefused(w, r, auditLogger, verifyTarget, err) {
			return
		}
		if errors.Is(err, errAccountGone) {
			// Another request deleted the user after this one read them: this one wrote nothing.
			writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
			return
		}
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}

		// The account's address is told an administrator replaced its password, once this request
		// has been answered, whatever the answer: the change has committed, so a failed read for
		// the response below loses no notice (#724). A first password, on an account whose setup
		// link is pending, replaces nothing and tells nobody (decision 6). It goes to the row the
		// write replaced, as read under its lock. The notifier sends only with SMTP on and to a
		// verified address; a change refused or rolled back above returned before this.
		if replaced != nil && replaced.PasswordHash != "" {
			defer notifier.Send(r, accountnotice.PasswordChangedByAdministrator, accountnotice.To(replaced))
		}

		// Get logged in user from access token
		jwtToken, ok := reqctx.ValidatedTokenFrom(r.Context())
		var loggedInUser string
		if ok {
			loggedInUser = jwtToken.StringClaim("sub")
		}

		// Emit the post-commit audit events. The pre-existing one is unchanged (decision 7).
		auditLogger.Log(r.Context(), audit.EventUpdatedUserAuthentication, map[string]interface{}{
			"user_id":        user.ID,
			"logged_in_user": loggedInUser,
		})
		revocation.LogRevokedUserAuthState(r.Context(), auditLogger, user.ID,
			revocation.ReasonAdminPasswordSet, loggedInUser, result)
		rememberedbrowser.LogOwnerForgotten(r.Context(), auditLogger, rememberedbrowser.OwnerForgottenAudit{
			UserID:        user.ID,
			Reason:        audit.RememberedBrowserReasonAdminPasswordSet,
			AffectedCount: result.ForgottenRememberedBrowserCount,
			ActorSource:   adminActorSource(r),
			LoggedInUser:  loggedInUser,
		})
		logoutTokens.Send(r.Context(), settings.Issuer, result.LogoutDeliveries)

		// Get the updated user to return
		updatedUser, err := database.GetUserByID(r.Context(), nil, userID)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}
		if updatedUser == nil {
			// Deleted after the write committed: what the write did stands, its events, logout
			// tokens and notice above, and there is no user left to answer with (#796 decision 3).
			writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		// Create response
		response := api.UpdateUserResponse{
			User: *apimapping.ToUserResponse(updatedUser),
		}

		// Set content type and encode response
		writeJSON(w, r, http.StatusOK, response)
	}
}

// HandleUserOTPPut - PUT /api/v1/admin/users/{id}/otp
func HandleUserOTPPut(
	database usersCrudDatabase,
	auditLogger AuditLogger,
	notifier AccountNotifier,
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

		if refuseSelfCredentialChange(w, r, userID) {
			return
		}

		// Decode the request body
		var req api.UpdateUserOTPRequest
		if decodeErr := json.NewDecoder(r.Body).Decode(&req); decodeErr != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}

		// Check if trying to enable OTP (not supported)
		if req.Enabled {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeUserOTPEnableNotSupported, nil))
			return
		}

		// Get existing user
		user, err := database.GetUserByID(r.Context(), nil, userID)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}
		if user == nil {
			writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		// Only proceed if user currently has OTP enabled and we're disabling it
		if !user.OTPEnabled {
			writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.UserOTPNotEnabled, nil), "OTP_NOT_ENABLED", http.StatusBadRequest)
			return
		}

		// Only authserver:manage writes to an administrator (#402 decision 1). Re-checked inside
		// the transaction under the administrators' lock (#1116 decision 15).
		if !userTargetCeilingAllows(w, r, database, auditLogger, user.ID) {
			return
		}
		holdsManage := callerHoldsManage(r)
		// A manager who still owes selective verification can reset ordinary users.
		// Reuse the target ceiling under lock so concurrent promotion cannot race the reset.
		verifyTarget := holdsManage && middleware.AdminVerificationDue(r, time.Now())

		// Disable OTP. Clearing the secret, turning otp_enabled off, resetting the consumed-step
		// marker, deleting recovery codes on last-method removal, advancing otp_config_generation, purging remembered
		// browsers, and lowering sessions are one atomic operation, shared with the account API's
		// disable branch (#111 decisions 4 and 13, #1170 decision 4); otpcredential.Remove carries
		// the reasoning. For callers below authserver:manage, the removal runs in a transaction
		// taking AcquireManagePermissionRow first, then GetUserByIDForUpdate, and re-checking the
		// target ceiling before RemoveTx writes (#1116 decision 15).
		var removed otpcredential.RemoveResult
		if holdsManage && !verifyTarget {
			removed, err = otpcredential.Remove(r.Context(), database, user)
		} else {
			err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
				removed = otpcredential.RemoveResult{}
				if _, lockErr := database.AcquireManagePermissionRow(r.Context(), tx); lockErr != nil {
					return errs.Wrap(lockErr, "unable to take the administrators' lock")
				}
				locked, lockedErr := database.GetUserByIDForUpdate(r.Context(), tx, user.ID)
				if lockedErr != nil {
					return errs.Wrap(lockedErr, "unable to read the user under its lock")
				}
				if locked == nil {
					return nil
				}
				if ceilingErr := checkUserTargetCeilingTx(r.Context(), database, tx, user.ID); ceilingErr != nil {
					return ceilingErr
				}
				writeResult, writeErr := otpcredential.RemoveTx(r.Context(), database, tx, user)
				if writeErr != nil || !writeResult.Removed {
					return writeErr
				}
				writeResult.Current = locked
				removed = writeResult
				return nil
			})
			if err != nil {
				removed = otpcredential.RemoveResult{}
			}
		}
		if handleCredentialChangeRefused(w, r, auditLogger, verifyTarget, err) {
			return
		}
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}
		if !removed.Removed {
			// The authenticator is no longer as this request read it, or the user is gone: answered
			// from a re-read, with nothing written and nothing audited (#471 decision 2).
			writeLostOTPChange(w, r, database, user.ID, false)
			return
		}

		// The account's address is told an administrator removed the authenticator app,
		// naming no administrator, once this request has been answered, whatever the answer: the
		// removal has committed, so a failed read for the response below loses no notice (#724).
		// It goes to the user's row as the removal's transaction read it under its lock. A removal
		// refused or lost to a concurrent change above returned before this, and tells nobody.
		to := accountnotice.To(removed.Current)
		defer notifier.Send(r, accountnotice.OTPDisabledByAdministrator, to)

		// Log audit events
		loggedInUser := callerSubject(r)
		auditLogger.Log(r.Context(), audit.EventDisabledOTP, map[string]interface{}{
			"user_id":        user.ID,
			"logged_in_user": loggedInUser,
		})
		if removed.RecoveryCodesDeleted {
			defer notifier.Send(r, accountnotice.RecoveryCodesRemovedByAdministrator, to)
			auditLogger.Log(r.Context(), audit.EventRecoveryCodesDeleted, map[string]interface{}{
				"user_id":        user.ID,
				"logged_in_user": loggedInUser,
			})
		}
		rememberedbrowser.LogOwnerForgotten(r.Context(), auditLogger, rememberedbrowser.OwnerForgottenAudit{
			UserID:        user.ID,
			Reason:        audit.RememberedBrowserReasonAuthenticatorRemoved,
			AffectedCount: removed.ForgottenRememberedBrowserCount,
			ActorSource:   adminActorSource(r),
			LoggedInUser:  loggedInUser,
		})

		// Get the updated user to return
		updatedUser, err := database.GetUserByID(r.Context(), nil, userID)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}
		if updatedUser == nil {
			// Deleted after the removal committed: what the removal did stands, its event and
			// notice above, and there is no user left to answer with (#796 decision 3).
			writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		// Create response
		response := api.UpdateUserResponse{
			User: *apimapping.ToUserResponse(updatedUser),
		}

		// Set content type and encode response
		writeJSON(w, r, http.StatusOK, response)
	}
}

// HandleUserCreatePost - POST /api/v1/admin/users/create
func HandleUserCreatePost(
	pageRenderer PageRenderer,
	database usersCrudDatabase,
	userCreator UserCreator,
	emailValidator EmailValidator,
	profileValidator *accountvalidation.ProfileValidator,
	passwordValidator PasswordValidator,
	auditLogger AuditLogger,
	emailSender EmailSender,
	dataCipher *encryption.DataCipher,
	baseURL string,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Authentication and authorization handled by middleware

		// Decode the request body
		var req api.CreateUserAdminRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}

		// Get settings from context
		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			writeInternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}

		p := settings.Identity()
		req.Username = strings.TrimSpace(req.Username)
		req.Email = strings.ToLower(strings.TrimSpace(req.Email))
		if writeCreateIdentifierRefusal(w, r, p, req.Email, req.Username, req.SetPasswordType) {
			return
		}
		if req.Username != "" {
			if !identity.ValidUsername(req.Username) {
				writeUsernameInvalid(w, r)
				return
			}
			owner, err := database.GetUserByUsername(r.Context(), nil, req.Username)
			if err != nil {
				writeInternalServerError(w, r, err)
				return
			}
			if owner != nil {
				writeUsernameTaken(w, r)
				return
			}
		}
		var err error
		if req.Email != "" {
			// Email format validation; defer a newly introduced domain-label failure until after the
			// length bound so an overlong address that previously reached EMAIL_TOO_LONG keeps that
			// code (#713).
			formatErr := emailValidator.ValidateEmailAddress(req.Email)
			if formatErr != nil && !errors.Is(formatErr, emailaddress.ErrDomainLabel) {
				writeValidationError(w, r, formatErr)
				return
			}

			// Email length validation, at the limit every path that sets an address applies (#632)
			if inputvalidation.TextLength(req.Email) > accountvalidation.MaxEmailLength {
				writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.UserEmailTooLong, map[string]any{"max": accountvalidation.MaxEmailLength}), "EMAIL_TOO_LONG", http.StatusBadRequest)
				return
			}

			if formatErr != nil {
				writeValidationError(w, r, formatErr)
				return
			}

			// Check for duplicate email
			existingUser, lookupErr := database.GetUserByEmail(r.Context(), nil, req.Email)
			if lookupErr != nil {
				writeInternalServerError(w, r, lookupErr)
				return
			}
			if existingUser != nil {
				writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.EmailAlreadyExists, nil), "EMAIL_ALREADY_EXISTS", http.StatusConflict)
				return
			}

		} else {
			req.EmailVerified = false
		}
		// Names are checked as they are stored: trimmed and normalized to NFC first, as the two
		// profile updates do (#669 decisions 2 and 6).
		req.GivenName = accountvalidation.NormalizeName(req.GivenName)
		req.MiddleName = accountvalidation.NormalizeName(req.MiddleName)
		req.FamilyName = accountvalidation.NormalizeName(req.FamilyName)

		err = profileValidator.ValidateName(req.GivenName, i18n.ErrCodeProfileGivenNameInvalid)
		if err != nil {
			writeValidationError(w, r, err)
			return
		}

		err = profileValidator.ValidateName(req.MiddleName, i18n.ErrCodeProfileMiddleNameInvalid)
		if err != nil {
			writeValidationError(w, r, err)
			return
		}

		err = profileValidator.ValidateName(req.FamilyName, i18n.ErrCodeProfileFamilyNameInvalid)
		if err != nil {
			writeValidationError(w, r, err)
			return
		}

		// setPasswordType is published as enum [now, email] and left out of the schema's required
		// array, which in OpenAPI means absent is allowed and a present value must be one of the
		// two. The document was therefore already right; the handler was not. It compared against
		// the two values and refused nothing else, so on a deployment with SMTP configured a third
		// value took neither the password branch nor the email branch: the account was created
		// enabled, holding authserver:manage-account, with no password, no forgot-password code and
		// no setup email. Nobody was ever told it existed. A passwordless row cannot be signed in
		// to -- bcrypt refuses an empty hash for every password, the empty one included -- so the
		// defect was a silent provisioning failure rather than a way in, and this refusal is what
		// the contract already promised (#350).
		if req.SetPasswordType != "" &&
			req.SetPasswordType != api.SetPasswordTypeNow &&
			req.SetPasswordType != api.SetPasswordTypeEmail {

			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeUserSetPasswordTypeInvalid, nil))
			return
		}

		// One boolean decides both arms, so they are exhaustive by construction and no value can
		// take neither again. Email is the significant value; everything else, absent included,
		// sets the password now, which is what a deployment with no SMTP has always done for every
		// value. Defaulting the other way would make an omitted field send mail the caller never
		// asked for.
		sendSetupEmail := settings.SMTPEnabled && req.SetPasswordType == api.SetPasswordTypeEmail

		// Password handling
		var passwordHash string
		if !sendSetupEmail {
			if req.Password == "" {
				writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeUserPasswordRequired, nil))
				return
			}

			// Validate password

			err = passwordValidator.ValidatePassword(settings.PasswordPolicy, req.Password,
				accountvalidation.AccountWords{Email: req.Email, Username: req.Username, AppName: settings.AppName})
			if err != nil {
				writeValidationError(w, r, err)
				return
			}

			// Hash password
			passwordHash, err = passwordhash.Hash(req.Password)
			if err != nil {
				writeInternalServerError(w, r, err)
				return
			}
		}

		input := &usercreation.Input{
			Username:      req.Username,
			Email:         req.Email,
			EmailVerified: req.EmailVerified,
			PasswordHash:  passwordHash,
			GivenName:     req.GivenName,
			MiddleName:    req.MiddleName,
			FamilyName:    req.FamilyName,
		}

		// The setup email's code is issued before the create and inserted with the row, so nothing
		// writes the user after the insert: a save of the row as created could undo whatever
		// another request changed in between (#471 decision 4). A create that loses its address
		// below discards the code with the row.
		//
		// The email is rendered here too, before the create, so a fault in rendering it refuses the
		// request with nothing written; once the user exists, only the send is left to fail, and a
		// failed send no longer fails the request (#725).
		var setupEmail *emaildelivery.SendEmailInput
		if sendSetupEmail {
			verificationCode := securerandom.String(32)
			input.ForgotPasswordCodeEncrypted, err = dataCipher.Encrypt(verificationCode)
			if err != nil {
				writeInternalServerError(w, r, err)
				return
			}

			// The hash is how the reset link finds this row again, since the link carries
			// the code and no email address (#112). The encryption above stays: it is what
			// proves a submitted code matches, where the hash only locates the row.
			input.ForgotPasswordCodeHash = hashutil.HashString(verificationCode)
			input.ForgotPasswordCodeIssuedAt = sql.NullTime{Time: time.Now().UTC(), Valid: true}

			setupEmail, err = renderSetupEmail(r, pageRenderer, input, verificationCode, baseURL)
			if err != nil {
				writeInternalServerError(w, r, err)
				return
			}
		}

		// Create user using UserCreator
		created, err := userCreator.CreateUser(r.Context(), input)
		if err != nil {
			if errors.Is(err, usercreation.ErrIdentifierPolicy) {
				var policyErr *usercreation.IdentifierPolicyError
				if errors.As(err, &policyErr) && writeCreateIdentifierRefusal(w, r, policyErr.Policy, req.Email, req.Username, req.SetPasswordType) {
					return
				}
				writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeIdentifierPolicyNotMet, nil))
				return
			}
			// Recheck after rollback. PostgreSQL cannot read a transaction
			// that already failed a unique constraint.
			if req.Username != "" && errors.Is(err, data.ErrUniqueViolation) {
				owner, readErr := database.GetUserByUsername(r.Context(), nil, req.Username)
				if readErr != nil {
					writeInternalServerError(w, r, readErr)
					return
				}
				if owner != nil {
					writeUsernameTaken(w, r)
					return
				}
			}
			writeEmailTakenOrInternalServerError(w, r, errs.Wrap(err, "failed to create user"))
			return
		}
		createdUser := created.User

		// Get logged in user from access token
		jwtToken, ok := reqctx.ValidatedTokenFrom(r.Context())
		var loggedInUser string
		if ok {
			loggedInUser = jwtToken.StringClaim("sub")
		}

		// Log audit event
		auditDetails := created.AuditDetails()
		auditDetails["logged_in_user"] = loggedInUser
		auditLogger.Log(r.Context(), audit.EventCreatedUser, auditDetails)

		response := api.CreateUserResponse{
			User: *apimapping.ToUserResponse(createdUser),
		}

		// The user exists, so a send that fails is reported in the answer rather than as a
		// failure of the request: the administrator is on the page and can set a password or ask
		// the user to use "Forgot password?" (#725 decision 12). The member is present exactly when
		// a setup email was attempted.
		if setupEmail != nil {
			sent := true
			_, err = emailSender.SendEmail(r.Context(), emaildelivery.SMTPConfigFromSettings(settings), setupEmail)
			if err != nil {
				sent = false
				slog.ErrorContext(r.Context(), "unable to send the setup email of a new user",
					"user_id", createdUser.ID, "error", err)
			}
			response.SetupEmailSent = &sent
		}

		// Set content type and encode response
		writeJSON(w, r, http.StatusCreated, response)
	}
}

// renderSetupEmail renders the email that lets a new user create their password, before the user
// it is for is created. The email is the new user's, in their language by the rule every email to
// a user follows, not the administrator's: a user created here has chosen no page language and has
// no Language and region yet, so it is in English. Once they choose, subsequent emails honor it.
func renderSetupEmail(r *http.Request, pageRenderer PageRenderer,
	input *usercreation.Input, verificationCode string, baseURL string) (*emaildelivery.SendEmailInput, error) {

	newUser := &record.User{
		Email:      input.Email,
		GivenName:  input.GivenName,
		MiddleName: input.MiddleName,
		FamilyName: input.FamilyName,
	}
	// The email greets a user with no name by their address and says how long the link works
	// (#818 decisions 4 and 15).
	values := emailtemplate.Values{
		Name:   emailtemplate.RecipientName(personname.FullName(newUser.GivenName, newUser.MiddleName, newUser.FamilyName), newUser.Email),
		Link:   emaillinks.ResetPasswordLink(baseURL, verificationCode, ""),
		Expiry: emaillinks.SetupLinkLifetime,
	}

	emailReq := r.WithContext(i18n.WithRecipientLanguage(r.Context(), newUser.PageLanguage, newUser.Locale))
	message, err := pageRenderer.RenderEmail(emailReq, emailtemplate.NewUserSetup, values)
	if err != nil {
		return nil, err
	}

	return &emaildelivery.SendEmailInput{
		To:       newUser.Email,
		Subject:  message.Subject,
		HTMLBody: message.HTML,
	}, nil
}

// errUserAlreadyDisabled is what HandleUserEnabledPut's write callback returns to
// revocation.RevokeUserAuthStateTx when the compare-and-set found the account already disabled.
// It exists so the transaction ends before the sweep and without committing: a nil return would
// sweep a user a previous disable already dealt with, and any other error would be reported as a
// fault, when the honest answer is "nothing to do".
var errUserAlreadyDisabled = errors.New("the user is already disabled")

// HandleUserEnabledPut - PUT /api/v1/admin/users/{id}/enabled
func HandleUserEnabledPut(
	database usersCrudDatabase,
	auditLogger AuditLogger,
	logoutTokens logoutTokenSender,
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

		// Decode the request body
		var req api.UpdateUserEnabledRequest
		if decodeErr := json.NewDecoder(r.Body).Decode(&req); decodeErr != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}

		// Get existing user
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
		// the transaction under the administrators' lock (#1116 decision 15).
		if !userTargetCeilingAllows(w, r, database, auditLogger, user.ID) {
			return
		}
		holdsManage := callerHoldsManage(r)

		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			writeInternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}

		// Get logged in user from access token
		jwtToken, ok := reqctx.ValidatedTokenFrom(r.Context())
		var loggedInUser string
		if ok {
			loggedInUser = jwtToken.StringClaim("sub")
		}

		// This endpoint serves BOTH directions, so the write is a compare-and-set and the
		// revocation is conditional on it (#106 findings 4 and 21, decision 14).
		//
		// Only the enabled-to-disabled transition revokes. Enabling must not, since there is
		// no credential change to invalidate, and re-disabling an already-disabled account
		// must not either: it would advance the generation and evict sessions that a previous
		// disable already dealt with, so a repeated request would not be idempotent.
		// TrySetUserEnabled reports whether it actually flipped the row, and that report is
		// the condition. Both directions use it, so neither stays on the full-row UpdateUser
		// that decision 14 rules out.
		//
		// The sweep is conditional on the write, and RevokeUserAuthStateTx carries that without a
		// switch: the write callback returns errUserAlreadyDisabled when nothing flipped, which
		// ends the transaction before the sweep, exactly as the password reset's
		// errResetPasswordClaimLost does when its conditional write claims no row (#425). The
		// helper opens it through RunInTransaction, so a deadlock reruns the compare-and-set and
		// the sweep together (#301); the compare-and-set asks the row again on every attempt.
		disableWithRevocation := func() (revocation.UserAuthStateResult, bool, error) {
			// Disabling a holder of manage can remove the last administrator, so the write takes
			// the administrators' lock as the transaction's first statement, decides from the
			// user's grants as read under it, and is rolled back, sweep and all, when it would
			// leave no enabled user holding manage (#402 decisions 10 and 11). A disable ends every
			// session of the user, so every app that knew the user is told (#784 decision 3).
			//
			// The user's row is read under its lock right after the administrators' lock, the
			// order both deletions take them in, and on MySQL before any ordinary read: at
			// MySQL's REPEATABLE READ the first ordinary read fixes the snapshot every later one
			// answers, so the sessions and refresh tokens the sweep reads include what a sign-in
			// committed while this waited for the row (#796 decision 1). A user deleted before the
			// write is answered 404 with nothing written (#796 decision 3).
			notice := userWideNotice(settings, user)
			result, txErr := revocation.RevokeUserAuthStateTx(r.Context(), database, userID, "", notice, func(tx *sql.Tx) error {
				administrators, lockErr := lockAdministrators(r.Context(), database, tx)
				if lockErr != nil {
					return lockErr
				}
				locked, lockedErr := database.GetUserByIDForUpdate(r.Context(), tx, userID)
				if lockedErr != nil {
					return errs.Wrap(lockedErr, "unable to read the user under its lock")
				}
				if locked == nil {
					return errAccountGone
				}
				if !holdsManage {
					if ceilingErr := checkUserTargetCeilingTx(r.Context(), database, tx, userID); ceilingErr != nil {
						return ceilingErr
					}
				} else {
					holdsManagePerm, readErr := administrators.userHoldsManage(r.Context(), database, userID)
					if readErr != nil {
						return readErr
					}
					if decideErr := administrators.decide(r.Context(), holdsManagePerm); decideErr != nil {
						return decideErr
					}
				}
				flipped, setErr := database.TrySetUserEnabled(r.Context(), tx, userID, true, false)
				if setErr != nil {
					return setErr
				}
				if !flipped {
					// Already disabled. Nothing was written, so there is nothing to commit and
					// nothing to sweep. The sentinel is not a deadlock, so the transaction rolls
					// the empty attempt back once and hands it straight back.
					return errUserAlreadyDisabled
				}
				if holdsManage {
					return administrators.leavesAnAdministrator(r.Context())
				}
				return nil
			})
			if errors.Is(txErr, errUserAlreadyDisabled) {
				return revocation.UserAuthStateResult{}, false, nil
			}
			if txErr != nil {
				return revocation.UserAuthStateResult{}, false, txErr
			}
			return result, true, nil
		}

		var result revocation.UserAuthStateResult
		transitioned := false

		if req.Enabled {
			// Enabling. Narrow write, no revocation, no new event. Uses the same
			// compare-and-set so this direction does not stay on the full-row UpdateUser. It runs
			// under the user's row (after the administrators' lock for callers below
			// authserver:manage, #1116 decision 15), so a user deleted before the write is told
			// from one already enabled, whose request keeps its answer and event (#796 decision 3).
			// Safe to rerun: the compare-and-set asks the row again.
			err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
				if !holdsManage {
					if _, lockErr := database.AcquireManagePermissionRow(r.Context(), tx); lockErr != nil {
						return errs.Wrap(lockErr, "unable to take the administrators' lock")
					}
				}
				locked, lockedErr := database.GetUserByIDForUpdate(r.Context(), tx, userID)
				if lockedErr != nil {
					return errs.Wrap(lockedErr, "unable to read the user under its lock")
				}
				if locked == nil {
					return errAccountGone
				}
				if !holdsManage {
					if ceilingErr := checkUserTargetCeilingTx(r.Context(), database, tx, userID); ceilingErr != nil {
						return ceilingErr
					}
				}
				current, readErr := database.GetSettingsByIDForShare(r.Context(), tx, 1)
				if readErr != nil {
					return readErr
				}
				if current == nil {
					return errs.New("missing identifier settings")
				}
				if refusal := enableIdentifierRefusal(current.Identity(), locked.Email, locked.Username); refusal != nil {
					return refusal
				}
				_, setErr := database.TrySetUserEnabled(r.Context(), tx, userID, false, true)
				return setErr
			})
		} else {
			result, transitioned, err = disableWithRevocation()
		}
		var localizedErr *i18n.LocalizedError
		if errors.As(err, &localizedErr) {
			writeValidationError(w, r, localizedErr)
			return
		}
		if handleAdministratorChangeRefused(w, r, auditLogger, err) {
			return
		}
		if errors.Is(err, errLastAdministrator) {
			writeLastAdministrator(w, r)
			return
		}
		if errors.Is(err, errAccountGone) {
			// Another request deleted the user after this one read them: this one wrote nothing.
			writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
			return
		}
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}

		// Unchanged in both directions, per decision 7: the endpoint's existing event still
		// fires for every successful request, including the ones that revoke nothing.
		auditLogger.Log(r.Context(), audit.EventUpdatedUserDetails, map[string]interface{}{
			"user_id":        userID,
			"logged_in_user": loggedInUser,
		})

		// Only on a real disable transition, and only after its commit.
		if transitioned {
			revocation.LogRevokedUserAuthState(r.Context(), auditLogger, userID,
				revocation.ReasonAccountDisabled, loggedInUser, result)
			rememberedbrowser.LogOwnerForgotten(r.Context(), auditLogger, rememberedbrowser.OwnerForgottenAudit{
				UserID:        userID,
				Reason:        audit.RememberedBrowserReasonAccountDisabled,
				AffectedCount: result.ForgottenRememberedBrowserCount,
				ActorSource:   adminActorSource(r),
				LoggedInUser:  loggedInUser,
			})
			logoutTokens.Send(r.Context(), settings.Issuer, result.LogoutDeliveries)
		}

		// Get the updated user to return
		updatedUser, err := database.GetUserByID(r.Context(), nil, userID)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}
		if updatedUser == nil {
			// Deleted after the write committed: what the write did stands, its events above
			// and a disable's logout tokens, and there is no user left to answer with (#796
			// decision 3).
			writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
			return
		}

		// Create response
		response := api.UpdateUserResponse{
			User: *apimapping.ToUserResponse(updatedUser),
		}

		// Set content type and encode response
		writeJSON(w, r, http.StatusOK, response)
	}
}

// HandleUserDelete - DELETE /api/v1/admin/users/{id}
func HandleUserDelete(
	database usersCrudDatabase,
	auditLogger AuditLogger,
	notifier AccountNotifier,
	logoutTokens logoutTokenSender,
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

		// Check if user exists before deleting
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
		// the transaction under the administrators' lock (#1116 decision 15).
		if !userTargetCeilingAllows(w, r, database, auditLogger, user.ID) {
			return
		}
		holdsManage := callerHoldsManage(r)

		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			writeInternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}

		// Delete user from database. Deleting a holder of manage can remove the last
		// administrator, so the deletion runs in a transaction that takes the administrators' lock
		// first, decides from the user's grants as read under it, and is rolled back when it would
		// leave no enabled user holding manage (#402 decisions 10 and 11).
		//
		// The user's row is read under its lock after the administrators' lock, the order the
		// user's own deletion takes them in, for the notice below: it goes to the address the row
		// had when the deletion committed (#783 decision 10). Before reading sessions and deleting
		// the user, the transaction purges the owner's remembered browsers (active and stale alike)
		// under the held owner row lock so the actual removed count is captured before DeleteUser's
		// cascade and rolls back atomically on any refusal or fault (#1170 decisions 4 and 12). The
		// deletion ends every session of the user, so every app that knew the user is told (#784
		// decision 3): the apps are read under the user's row, as a credential change takes it
		// before the sessions' rows, and before the deletion's cascade takes the sessions and grants
		// they are read from. Safe to rerun: deleted, deliveries, and forgottenRememberedBrowsers
		// are the committing attempt's.
		var deleted *record.User
		var deliveries []backchannel.Delivery
		var forgottenRememberedBrowsers int64
		err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			deleted = nil
			deliveries = nil
			forgottenRememberedBrowsers = 0
			administrators, lockErr := lockAdministrators(r.Context(), database, tx)
			if lockErr != nil {
				return lockErr
			}
			locked, lockedErr := database.GetUserByIDForUpdate(r.Context(), tx, userID)
			if lockedErr != nil {
				return errs.Wrap(lockedErr, "unable to read the user under its lock")
			}
			if locked == nil {
				return errAccountGone
			}
			if !holdsManage {
				if ceilingErr := checkUserTargetCeilingTx(r.Context(), database, tx, userID); ceilingErr != nil {
					return ceilingErr
				}
			} else {
				holdsManagePerm, readErr := administrators.userHoldsManage(r.Context(), database, userID)
				if readErr != nil {
					return readErr
				}
				if decideErr := administrators.decide(r.Context(), holdsManagePerm); decideErr != nil {
					return decideErr
				}
			}
			forgotten, purgeErr := database.DeleteRememberedBrowsersByUserID(r.Context(), tx, userID)
			if purgeErr != nil {
				return errs.Wrap(purgeErr, "unable to purge remembered browsers before user deletion")
			}
			told, collectErr := revocation.UserWideDeliveries(r.Context(), database, tx, userID, locked.Subject,
				sessionLive(settings))
			if collectErr != nil {
				return collectErr
			}
			if deleteErr := database.DeleteUser(r.Context(), tx, userID); deleteErr != nil {
				return errs.Wrap(deleteErr, "unable to delete the user")
			}
			if holdsManage {
				if leaveErr := administrators.leavesAnAdministrator(r.Context()); leaveErr != nil {
					return leaveErr
				}
			}
			deleted = locked
			deliveries = told
			forgottenRememberedBrowsers = forgotten
			return nil
		})
		if handleAdministratorChangeRefused(w, r, auditLogger, err) {
			return
		}
		if errors.Is(err, errLastAdministrator) {
			writeLastAdministrator(w, r)
			return
		}
		if errors.Is(err, errAccountGone) {
			// Another request deleted the user after this one read them: this one deleted nothing.
			writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
			return
		}
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}

		// The user is told an administrator deleted their account, naming no administrator, once
		// this request has been answered (#783 decision 10). The notice is captured now, from the
		// row the deletion read under its lock, so the job needs nothing of the account, which is
		// gone. The notifier sends only with SMTP on and to a verified address; a deletion refused
		// or rolled back above returned before this, and tells nobody.
		defer notifier.Send(r, accountnotice.AccountDeletedByAdministrator, accountnotice.To(deleted))

		// Get logged in user from access token
		jwtToken, ok := reqctx.ValidatedTokenFrom(r.Context())
		var loggedInUser string
		if ok {
			loggedInUser = jwtToken.StringClaim("sub")
		}

		// Log audit event
		auditLogger.Log(r.Context(), audit.EventDeletedUser, map[string]interface{}{
			"user_id":        userID,
			"logged_in_user": loggedInUser,
		})
		rememberedbrowser.LogOwnerForgotten(r.Context(), auditLogger, rememberedbrowser.OwnerForgottenAudit{
			UserID:        userID,
			Reason:        audit.RememberedBrowserReasonAccountDeleted,
			AffectedCount: forgottenRememberedBrowsers,
			ActorSource:   adminActorSource(r),
			LoggedInUser:  loggedInUser,
		})
		logoutTokens.Send(r.Context(), settings.Issuer, deliveries)

		// Create response
		response := api.SuccessResponse{
			Success: true,
		}

		// Set content type and encode response
		writeJSON(w, r, http.StatusOK, response)
	}
}

// sessionLive judges a session valid within its idle timeout and maximum lifetime under settings,
// whatever max_age any client asked for: only such a session's end tells its apps (#784 decision 1).
func sessionLive(settings *record.Settings) revocation.SessionLive {
	return revocation.LiveUnder(settings)
}

// userWideNotice is the logout notice of an end of every session of user, none kept: every app that
// knew the user is told (#784 decision 3).
func userWideNotice(settings *record.Settings, user *record.User) revocation.LogoutNotice {
	return revocation.LogoutNotice{Subject: user.Subject, UserWide: true, Live: sessionLive(settings)}
}

func writeCreateIdentifierRefusal(w http.ResponseWriter, r *http.Request, p identity.Policy, email, username, setPasswordType string) bool {
	if p.Mode == identity.Username && username == "" {
		writeLocalizedError(w, r, i18n.NewLocalizedError(i18n.ErrCodeUsernameRequired, nil), "USERNAME_REQUIRED", http.StatusBadRequest)
		return true
	}
	if p.Collection == identity.None && setPasswordType == api.SetPasswordTypeEmail {
		writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeSetupEmailUnavailable, nil))
		return true
	}
	if p.Collection == identity.None && email != "" {
		writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeEmailCollectionDisabled, nil))
		return true
	}
	if email == "" && (p.Collection == identity.Required || setPasswordType == api.SetPasswordTypeEmail) {
		writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeUserEmailRequired, nil))
		return true
	}
	if email == "" && username == "" {
		writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeSignInIdentifierRequired, nil))
		return true
	}
	if !p.Accepts(email, username) {
		writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodeIdentifierPolicyNotMet, nil))
		return true
	}
	return false
}

func enableIdentifierRefusal(p identity.Policy, email, username string) *i18n.LocalizedError {
	if p.Accepts(email, username) {
		return nil
	}
	switch {
	case p.Mode == identity.Username && username == "" && p.Collection == identity.Required && email == "":
		return i18n.NewLocalizedError(i18n.ErrCodeEnableUsernameAndEmailRequired, nil)
	case p.Mode == identity.Username && username == "":
		return i18n.NewLocalizedError(i18n.ErrCodeEnableUsernameRequired, nil)
	case p.Collection == identity.Required && email == "":
		return i18n.NewLocalizedError(i18n.ErrCodeEnableEmailRequired, nil)
	case p.Collection == identity.None && email != "":
		return i18n.NewLocalizedError(i18n.ErrCodeEmailCollectionDisabled, nil)
	case p.Mode == identity.Mixed && email == "" && username == "":
		return i18n.NewLocalizedError(i18n.ErrCodeEnableSignInIdentifierRequired, nil)
	default:
		return i18n.NewLocalizedError(i18n.ErrCodeIdentifierPolicyNotMet, nil)
	}
}

func writeUsernameInvalid(w http.ResponseWriter, r *http.Request) {
	writeLocalizedError(w, r, i18n.NewLocalizedError(i18n.ErrCodeProfileUsernameInvalid, nil), "USERNAME_INVALID", http.StatusBadRequest)
}

func writeUsernameTaken(w http.ResponseWriter, r *http.Request) {
	writeLocalizedError(w, r, i18n.NewLocalizedError(i18n.ErrCodeProfileUsernameTaken, nil), "USERNAME_ALREADY_EXISTS", http.StatusConflict)
}
