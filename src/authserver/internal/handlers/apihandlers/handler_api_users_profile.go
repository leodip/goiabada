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

	"github.com/leodip/goiabada/authserver/internal/accountnotice"
	"github.com/leodip/goiabada/authserver/internal/accountvalidation"
	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/middleware"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/identity"
)

// usersProfileDatabase is what the administrator's user profile and address endpoints need: the
// user row, the administrators' lock, a transaction, and the narrow writes of its profile and
// address columns. It embeds what the administrative policy reads to judge whether the user is an
// administrator.
type usersProfileDatabase interface {
	GetSettingsByIDForShare(context.Context, *sql.Tx, int64) (*record.Settings, error)
	userTargetPolicyDatabase
	AcquireManagePermissionRow(ctx context.Context, tx *sql.Tx) (int64, error)
	GetUserByID(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	GetUserByIDForUpdate(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
	SetUserProfile(ctx context.Context, tx *sql.Tx, user *record.User, withPageLanguage bool) error
	SetUserAddress(ctx context.Context, tx *sql.Tx, user *record.User) error
}

// HandleUserProfilePut - PUT /api/v1/admin/users/{id}/profile
func HandleUserProfilePut(
	database usersProfileDatabase,
	profileValidator *accountvalidation.ProfileValidator,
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

		// Parse request body
		var req api.UpdateUserProfileRequest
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

		// Parse zoneInfo if provided
		zoneInfoCountry := req.ZoneInfoCountryName
		zoneInfo := req.ZoneInfo

		// Validate profile data
		input := &accountvalidation.ValidateProfileInput{
			Username:            strings.TrimSpace(req.Username),
			GivenName:           accountvalidation.NormalizeName(req.GivenName),
			MiddleName:          accountvalidation.NormalizeName(req.MiddleName),
			FamilyName:          accountvalidation.NormalizeName(req.FamilyName),
			Nickname:            strings.TrimSpace(req.Nickname),
			Website:             strings.TrimSpace(req.Website),
			Gender:              req.Gender,
			DateOfBirth:         strings.TrimSpace(req.DateOfBirth),
			ZoneInfoCountryName: zoneInfoCountry,
			ZoneInfo:            zoneInfo,
			Locale:              req.Locale,
			PageLanguage:        req.PageLanguage,
			Subject:             user.Subject,
		}

		err = profileValidator.ValidateProfile(r.Context(), input)
		if err != nil {
			writeValidationError(w, r, err)
			return
		}

		// Only authserver:manage writes to an administrator (#402 decision 1). Re-checked inside
		// the transaction under the administrators' lock (#1135 decisions 2-5).
		if !userTargetCeilingAllows(w, r, database, auditLogger, user.ID) {
			return
		}
		holdsManage := callerHoldsManage(r)

		var gender string
		if len(input.Gender) > 0 {
			if g, ok := accountvalidation.ParseGender(input.Gender); ok {
				gender = g.String()
			}
		}

		var birthDate sql.NullTime
		if len(input.DateOfBirth) > 0 {
			layout := "2006-01-02"
			parsedTime, parseErr := time.Parse(layout, input.DateOfBirth)
			if parseErr == nil {
				birthDate = sql.NullTime{Time: parsedTime, Valid: true}
			}
		}

		var savedUser *record.User
		var rename, verifyTarget bool
		err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			savedUser = nil
			rename = false
			verifyTarget = false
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
			if !holdsManage {
				if ceilingErr := checkUserTargetCeilingTx(r.Context(), database, tx, user.ID); ceilingErr != nil {
					return ceilingErr
				}
			}
			if locked.Username != input.Username {
				current, readErr := database.GetSettingsByIDForShare(r.Context(), tx, 1)
				if readErr != nil {
					return readErr
				}
				if current == nil {
					return errs.New("missing identifier settings")
				}
				p := current.Identity()
				if p.Mode != identity.Email {
					rename = true
					if id, ok := reqctx.ActingUserIDFrom(r.Context()); ok && id == locked.ID {
						return errSelfUsername
					}
					verifyTarget = holdsManage && middleware.AdminVerificationDue(r, time.Now())
					if verifyTarget {
						if ceilingErr := checkUserTargetCeilingTx(r.Context(), database, tx, locked.ID); ceilingErr != nil {
							return ceilingErr
						}
					}
					if input.Username == "" {
						if p.Mode == identity.Username {
							return i18n.NewLocalizedError(i18n.ErrCodeUsernameRequired, nil)
						}
						if locked.Email == "" {
							return i18n.NewLocalizedError(i18n.ErrCodeUsernameRequiredWithoutEmail, nil)
						}
					}
				}
			}

			updated := *locked
			updated.Username = input.Username
			updated.GivenName = input.GivenName
			updated.MiddleName = input.MiddleName
			updated.FamilyName = input.FamilyName
			updated.Nickname = input.Nickname
			updated.Website = input.Website
			updated.Gender = gender
			updated.BirthDate = birthDate
			updated.ZoneInfoCountryName = input.ZoneInfoCountryName
			updated.ZoneInfo = input.ZoneInfo
			updated.Locale = input.Locale
			// Left out, the page language is not written: the column keeps what the row holds when
			// the save runs, so a client that does not know the field neither resets the user to
			// Automatic nor undoes a choice saved since the read above (#631 decisions 8 and 9).
			if input.PageLanguage != nil {
				updated.PageLanguage = *input.PageLanguage
			}

			// Only the profile columns: writing back the whole row would undo a disable, a
			// password change or an OTP change made since, and could write enabled back past the
			// last-administrator guard (#471).
			if writeErr := database.SetUserProfile(r.Context(), tx, &updated, input.PageLanguage != nil); writeErr != nil {
				return writeErr
			}
			savedUser = &updated
			return nil
		})
		if errors.Is(err, errSelfUsername) {
			refuseSelfCredentialChange(w, r, userID)
			return
		}
		if errors.Is(err, data.ErrUniqueViolation) {
			writeUsernameTaken(w, r)
			return
		}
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
			writeInternalServerError(w, r, err)
			return
		}

		if rename {
			defer notifier.Send(r, accountnotice.UsernameChanged, accountnotice.To(savedUser))
		}
		// Get logged in user from access token
		jwtToken, ok := reqctx.ValidatedTokenFrom(r.Context())
		var loggedInUser string
		if ok {
			loggedInUser = jwtToken.StringClaim("sub")
		}

		// Log audit event
		auditLogger.Log(r.Context(), audit.EventUpdatedUserProfile, map[string]interface{}{
			"user_id":        savedUser.ID,
			"logged_in_user": loggedInUser,
		})

		// Create response
		response := api.UpdateUserResponse{
			User: *apimapping.ToUserResponse(savedUser),
		}

		// Set content type and encode response
		writeJSON(w, r, http.StatusOK, response)
	}
}

// HandleUserAddressPut - PUT /api/v1/admin/users/{id}/address
func HandleUserAddressPut(
	database usersProfileDatabase,
	addressValidator *accountvalidation.AddressValidator,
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

		// Parse request body
		var req api.UpdateUserAddressRequest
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

		// Validate address data
		input := &accountvalidation.ValidateAddressInput{
			AddressLine1:      strings.TrimSpace(req.AddressLine1),
			AddressLine2:      strings.TrimSpace(req.AddressLine2),
			AddressLocality:   strings.TrimSpace(req.AddressLocality),
			AddressRegion:     strings.TrimSpace(req.AddressRegion),
			AddressPostalCode: strings.TrimSpace(req.AddressPostalCode),
			AddressCountry:    strings.TrimSpace(req.AddressCountry),
		}

		err = addressValidator.ValidateAddress(input)
		if err != nil {
			writeValidationError(w, r, err)
			return
		}

		// Only authserver:manage writes to an administrator (#402 decision 1). Re-checked inside
		// the transaction under the administrators' lock (#1135 decisions 2-5).
		if !userTargetCeilingAllows(w, r, database, auditLogger, user.ID) {
			return
		}
		holdsManage := callerHoldsManage(r)

		var savedUser *record.User
		err = database.RunInTransaction(r.Context(), func(tx *sql.Tx) error {
			savedUser = nil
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
			if !holdsManage {
				if ceilingErr := checkUserTargetCeilingTx(r.Context(), database, tx, user.ID); ceilingErr != nil {
					return ceilingErr
				}
			}

			updated := *locked
			updated.AddressLine1 = input.AddressLine1
			updated.AddressLine2 = input.AddressLine2
			updated.AddressLocality = input.AddressLocality
			updated.AddressRegion = input.AddressRegion
			updated.AddressPostalCode = input.AddressPostalCode
			updated.AddressCountry = input.AddressCountry

			// Only the address columns, for the profile save's reason (#471).
			if writeErr := database.SetUserAddress(r.Context(), tx, &updated); writeErr != nil {
				return writeErr
			}
			savedUser = &updated
			return nil
		})
		if handleAdministratorChangeRefused(w, r, auditLogger, err) {
			return
		}
		if errors.Is(err, errAccountGone) {
			writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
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
		auditLogger.Log(r.Context(), audit.EventUpdatedUserAddress, map[string]interface{}{
			"user_id":        savedUser.ID,
			"logged_in_user": loggedInUser,
		})

		// Create response
		response := api.UpdateUserResponse{
			User: *apimapping.ToUserResponse(savedUser),
		}

		// Set content type and encode response
		writeJSON(w, r, http.StatusOK, response)
	}
}
