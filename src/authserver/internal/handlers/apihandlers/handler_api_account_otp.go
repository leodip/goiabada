package apihandlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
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

// maxOTPRequestBodyBytes bounds the PUT's body, which is read whole because it is parsed twice:
// once into the request and once as a raw object, to see whether the caller sent a secretKey at
// all. A legitimate body here is a few hundred bytes.
const maxOTPRequestBodyBytes = 64 * 1024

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

// admittedBy runs guard over the request and reports whether it let the request through.
func admittedBy(guard func(http.Handler) http.Handler, w http.ResponseWriter, r *http.Request) bool {
	admitted := false
	guard(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { admitted = true })).ServeHTTP(w, r)
	return admitted
}

// HandleAccountOTPPut - PUT /api/v1/account/otp
func HandleAccountOTPPut(
	database accountOTPDatabase,
	auditLogger AuditLogger,
	credentialFailures CredentialFailureRecorder,
	dataCipher *encryption.DataCipher,
	notifier AccountNotifier,
	requireConsoleClient func(http.Handler) http.Handler,
	requireNoRememberedBrowser func(http.Handler) http.Handler,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, subject, ok := accountCaller(w, r)
		if !ok {
			return
		}

		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxOTPRequestBodyBytes))
		if err != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}

		var rawFields map[string]json.RawMessage
		if unmarshalErr := json.Unmarshal(body, &rawFields); unmarshalErr != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}
		var req api.UpdateAccountOTPRequest
		reqErr := json.Unmarshal(body, &req)

		if reqErr == nil {
			if req.Enabled && !admittedBy(requireConsoleClient, w, r) {
				return
			}
			if !admittedBy(requireNoRememberedBrowser, w, r) {
				return
			}
		}

		if _, sent := rawFields["secretKey"]; sent {
			writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountOTPSecretKeyNotAccepted, nil), "SECRET_KEY_NOT_ACCEPTED", http.StatusBadRequest)
			return
		}

		if reqErr != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}

		user, err := accountops.GetProfile(r.Context(), database, subject)
		if err != nil {
			writeAccountOpsError(w, r, err)
			return
		}

		if !verifyAccountPassword(w, r, user, subject, req.Password, auditLogger, credentialFailures, errcode.AccountPasswordIncorrect) {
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
