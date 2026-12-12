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
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/phonecountries"
)

// HandlePhoneCountriesGet - GET /api/v1/admin/phone-countries
func HandlePhoneCountriesGet() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Authentication and authorization handled by middleware

		// Get phone countries
		phoneCountries := phonecountries.All()

		// Convert to API response
		phoneCountryResponses := make([]api.PhoneCountryResponse, len(phoneCountries))
		for i, pc := range phoneCountries {
			phoneCountryResponses[i] = api.PhoneCountryResponse{
				UniqueID:    pc.UniqueID,
				Alpha2:      pc.Alpha2,
				Emoji:       pc.Emoji,
				CallingCode: pc.CallingCode,
				Name:        pc.Name,
			}
		}

		response := api.GetPhoneCountriesResponse{
			PhoneCountries: phoneCountryResponses,
		}

		// Set content type and encode response
		writeJSON(w, r, http.StatusOK, response)
	}
}

// usersPhoneDatabase is what the administrator's user phone endpoint needs: the user row, the
// administrators' lock, a transaction, and the narrow write of its phone columns. It embeds what
// the administrative policy reads to judge whether the user is an administrator.
type usersPhoneDatabase interface {
	userTargetPolicyDatabase
	AcquireManagePermissionRow(ctx context.Context, tx *sql.Tx) (int64, error)
	GetUserByID(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	GetUserByIDForUpdate(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
	SetUserPhone(ctx context.Context, tx *sql.Tx, user *record.User) error
}

// HandleUserPhonePut - PUT /api/v1/admin/users/{id}/phone
func HandleUserPhonePut(
	database usersPhoneDatabase,
	phoneValidator *accountvalidation.PhoneValidator,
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
		var req api.UpdateUserPhoneRequest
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

		// Validate phone data
		input := &accountvalidation.ValidatePhoneInput{
			PhoneCountryUniqueID: req.PhoneCountryUniqueID,
			PhoneNumber:          strings.TrimSpace(req.PhoneNumber),
		}

		err = phoneValidator.ValidatePhone(input)
		if err != nil {
			writeValidationError(w, r, err)
			return
		}

		// Look up the phone country. ValidatePhone has already refused a country it does not know, so
		// this is a second line, and it says the validator's sentence under the code it always wrote
		// (#559).
		phoneCountry, found := phonecountries.ByUniqueID(input.PhoneCountryUniqueID)
		if !found && len(input.PhoneCountryUniqueID) > 0 {
			writeValidationError(w, r, i18n.NewLocalizedError(i18n.ErrCodePhoneCountryInvalid, nil))
			return
		}

		// Only authserver:manage writes to an administrator (#402 decision 1). Re-checked inside
		// the transaction under the administrators' lock (#1135 decisions 2-5).
		if !userTargetCeilingAllows(w, r, database, auditLogger, user.ID) {
			return
		}
		holdsManage := callerHoldsManage(r)

		var phoneCountryUniqueID, phoneCallingCode, phoneNumber string
		var phoneVerified bool
		if strings.TrimSpace(input.PhoneNumber) != "" {
			phoneCountryUniqueID = input.PhoneCountryUniqueID
			phoneCallingCode = phoneCountry.CallingCode
			phoneNumber = input.PhoneNumber
			phoneVerified = req.PhoneNumberVerified
		}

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
			updated.PhoneNumberCountryUniqueID = phoneCountryUniqueID
			updated.PhoneNumberCountryCallingCode = phoneCallingCode
			updated.PhoneNumber = phoneNumber
			updated.PhoneNumberVerified = phoneVerified

			// Only the phone columns: writing back the whole row would undo a disable, a password
			// change or an OTP change made since (#471).
			if writeErr := database.SetUserPhone(r.Context(), tx, &updated); writeErr != nil {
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
		auditLogger.Log(r.Context(), audit.EventUpdatedUserPhone, map[string]interface{}{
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
