package apihandlers

import (
	"context"
	"database/sql"
	"net/http"

	"github.com/leodip/goiabada/authserver/internal/accountops"
	"github.com/leodip/goiabada/authserver/internal/apimapping"
	"github.com/leodip/goiabada/authserver/internal/encryption"
	"github.com/leodip/goiabada/authserver/internal/errcode"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
)

// otpEnrollmentLifetime is kept as a package alias for existing tests.
const otpEnrollmentLifetime = accountops.OTPEnrollmentLifetime

// maxOTPRequestBodyBytes is kept as a package alias for existing body-limit tests.
const maxOTPRequestBodyBytes = maxAccountMutationBodyBytes

// writeLostOTPChange answers an enable or a disable whose compare-and-set matched nothing, from
// what the user's row shows now (#471 decision 2, #796 decision 3). Kept here for the Admin API's
// disable handler (handler_api_users_crud.go).
func writeLostOTPChange(w http.ResponseWriter, r *http.Request, database userByIDReader, userID int64,
	wantEnabled bool) {

	current, err := database.GetUserByID(r.Context(), nil, userID)
	if err != nil {
		writeInternalServerError(w, r, err)
		return
	}
	if current == nil {
		writeJSONError(w, "User not found", "NOT_FOUND", http.StatusNotFound)
		return
	}
	if current.OTPEnabled == wantEnabled {
		if wantEnabled {
			writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountOTPAlreadyEnabled, nil), "OTP_ALREADY_ENABLED", http.StatusBadRequest)
		} else {
			writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.UserOTPNotEnabled, nil), "OTP_NOT_ENABLED", http.StatusBadRequest)
		}
		return
	}
	writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountChangedSinceLoaded, nil), "CONCURRENT_UPDATE", http.StatusConflict)
}

type userByIDReader interface {
	GetUserByID(ctx context.Context, tx *sql.Tx, userID int64) (*record.User, error)
}

type accountOTPDatabase = accountops.OTPDatabase

// HandleAccountOTPEnrollmentGet - GET /api/v1/account/otp/enrollment
func HandleAccountOTPEnrollmentGet(
	database accountOTPDatabase,
	otpSecretGenerator OTPSecretGenerator,
	dataCipher *encryption.DataCipher,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, subject, ok := accountCaller(w, r)
		if !ok {
			return
		}

		// Settings are only required when minting a new seed, so read them without
		// failing early on an existing pending enrollment or missing/enabled user.
		settings, _ := reqctx.SettingsFrom(r.Context())

		result, err := accountops.GetOTPEnrollment(r.Context(), database, otpSecretGenerator, dataCipher, accountops.GetOTPEnrollmentInput{
			Subject:  subject,
			Settings: settings,
		})
		if err != nil {
			writeAccountOpsError(w, r, err)
			return
		}

		writeJSON(w, r, http.StatusOK, api.AccountOTPEnrollmentResponse{
			Base64Image: result.Base64Image,
			SecretKey:   result.SecretKey,
		})
	}
}

// HandleAccountOTPPut - PUT /api/v1/account/otp
func HandleAccountOTPPut(
	database accountOTPDatabase,
	auditLogger AuditLogger,
	dataCipher *encryption.DataCipher,
	notifier AccountNotifier,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, subject, ok := accountCaller(w, r)
		if !ok {
			return
		}

		var req api.UpdateAccountOTPRequest
		obj, ok := decodeAccountPutBody(w, r, &req, true, nil)
		if !ok {
			return
		}
		if req.Enabled && !requirePutField(w, r, obj, "otpCode", putKindString, codedRequiredField(errcode.AccountOTPCodeRequired, "OTP_CODE_REQUIRED", "otpCode")) {
			return
		}

		user, err := accountops.GetProfile(r.Context(), database, subject)
		if err != nil {
			writeAccountOpsError(w, r, err)
			return
		}

		notices := deferNotices(r, notifier)
		defer notices.Flush()

		var res accountops.UpdateOTPResult
		if req.Enabled {
			res, err = accountops.EnableOTP(r.Context(), database, auditLogger, dataCipher, notices, accountops.EnableOTPInput{
				Subject: subject,
				OTPCode: req.OTPCode,
				User:    user,
			})
		} else {
			res, err = accountops.DisableOTP(r.Context(), database, auditLogger, notices, accountops.DisableOTPInput{
				Subject: subject,
				User:    user,
			})
		}
		if err != nil {
			writeAccountOpsError(w, r, err)
			return
		}

		writeJSON(w, r, http.StatusOK, api.UpdateAccountOTPResponse{
			User:          *apimapping.ToUserResponse(res.User),
			RecoveryCodes: res.RecoveryCodes,
		})
	}
}
