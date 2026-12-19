package apihandlers

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/leodip/goiabada/authserver/internal/accountops"
	"github.com/leodip/goiabada/authserver/internal/encryption"
	"github.com/leodip/goiabada/authserver/internal/errcode"
	"github.com/leodip/goiabada/authserver/internal/recoverycode"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
)

type accountDeletionDatabase = accountops.DeletionDatabase

// errAccountGone is kept as an alias for Admin API handlers and existing tests.
var errAccountGone = accountops.ErrAccountGone

// HandleAccountDeletionPost - POST /api/v1/account/deletion
func HandleAccountDeletionPost(
	database accountDeletionDatabase,
	auditLogger AuditLogger,
	credentialFailures CredentialFailureRecorder,
	dataCipher *encryption.DataCipher,
	notifier AccountNotifier,
	logoutTokens logoutTokenSender,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, subject, ok := accountCaller(w, r)
		if !ok {
			return
		}

		settings, ok := reqctx.SettingsFrom(r.Context())
		if !ok {
			writeInternalServerError(w, r, reqctx.ErrNoSettings)
			return
		}
		if err := accountops.CheckAccountDeletionEnabled(settings); err != nil {
			writeAccountOpsError(w, r, err)
			return
		}

		var req api.DeleteAccountRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSONError(w, "Invalid request body", "INVALID_REQUEST_BODY", http.StatusBadRequest)
			return
		}
		otpCode := strings.TrimSpace(req.OTPCode)
		recoveryCodeSent := !recoverycode.IsBlankRecoveryCode(req.RecoveryCode)
		if otpCode != "" && recoveryCodeSent {
			writeLocalizedError(w, r, i18n.NewLocalizedError(errcode.AccountDeletionOneSecondFactor, nil),
				"VALIDATION_ERROR", http.StatusBadRequest)
			return
		}

		user, err := accountops.GetProfile(r.Context(), database, subject)
		if err != nil {
			writeAccountOpsError(w, r, err)
			return
		}

		sole, err := accountops.CheckSoleAdministrator(r.Context(), database, user)
		if err != nil {
			writeInternalServerError(w, r, err)
			return
		}
		if sole {
			writeAccountOpsError(w, r, accountops.ErrLastAdministrator)
			return
		}

		if !verifyAccountPassword(w, r, user, subject, req.Password, auditLogger, credentialFailures, errcode.AccountPasswordIncorrect) {
			return
		}

		notices := deferNotices(r, notifier)
		defer notices.Flush()

		failures := requestCredentialFailureRecorder{r: r, recorder: credentialFailures}
		otpVerified := false
		if signinmethods.Default().HoldsAnyRegisteredAtLevel(signinmethods.Level2, user) && user.OTPEnabled && otpCode != "" {
			if verifyErr := accountops.VerifyDeletionOTPCode(r.Context(), database, auditLogger, failures, dataCipher, notices, user, subject, otpCode); verifyErr != nil {
				writeAccountOpsError(w, r, verifyErr)
				return
			}
			otpVerified = true
		}

		if err := accountops.DeleteAccount(r.Context(), database, auditLogger, failures, notices, logoutTokens, accountops.DeleteAccountInput{
			Subject:         subject,
			Settings:        settings,
			User:            user,
			OTPCodeVerified: otpVerified,
			RecoveryCode:    req.RecoveryCode,
		}); err != nil {
			writeAccountOpsError(w, r, err)
			return
		}

		writeJSON(w, r, http.StatusOK, api.SuccessResponse{Success: true})
	}
}
